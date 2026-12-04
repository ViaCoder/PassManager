//! PassManager 服务：持有已解锁的库，代 Agent 使用凭据，返回脱敏结果。

pub mod agent;
pub mod dial;
pub mod git;
pub mod http;
pub mod lookup;
pub(crate) mod managed;
pub mod online;
pub mod qr_child;
pub mod redact;
pub mod relay;
mod server;
pub mod server_files;
pub mod ssh;
pub mod template;
mod tokens;

use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use pm_platform::harden::{self, Report};
use pm_platform::seal::{self, Sealer};
use pm_platform::{InstallInfo, Layout, Mode};
use pm_proto::*;
use pm_vault::{Entry, Pin, PinKind, Vault, VaultError, domain, validate_entry};
use serde_json::Value;
use tokio::sync::{Mutex, Semaphore};
use zeroize::Zeroizing;

use crate::redact::Redactor;
use crate::tokens::TokenStore;

#[derive(Debug, Clone)]
pub struct ApiErr {
    pub code: String,
    pub message: String,
}

pub fn err(code: &str, message: impl Into<String>) -> ApiErr {
    ApiErr { code: code.into(), message: message.into() }
}

type R = Result<Value, ApiErr>;

fn ok(v: impl serde::Serialize) -> R {
    Ok(serde_json::to_value(v).unwrap_or(Value::Null))
}

/// 本服务的构建信息（见 build.rs）：只有从发布标签构建时才有标签与提交。
pub fn build_info() -> pm_proto::agent_text::BuildInfo {
    let s = |v: &str| (!v.is_empty()).then(|| v.to_string());
    pm_proto::agent_text::BuildInfo {
        version: env!("CARGO_PKG_VERSION").into(),
        tag: s(env!("PM_BUILD_TAG")),
        commit: s(env!("PM_BUILD_COMMIT")),
    }
}

pub(crate) fn log(msg: &str) {
    eprintln!("[PassManager] {msg}");
}

struct Inner {
    vault: Option<Vault>,
    redactor: Arc<Redactor>,
    last_activity: Instant,
    pending: Vec<PendingPinView>,
    failures: u32,
    blocked_until: Option<Instant>,
}

/// SHA256SUMS 的大小上限（一个发布只有几行）。
const MAX_SUMS: u64 = 64 << 10;

/// agent-bin 目录里当前发布的 SHA256SUMS（管理员从 GitHub 发布页复制过来，和 agent-bin 里的程序同一来源）：
/// 接入说明据此给出各平台发布包的下载命令和 SHA-256。没有、太大或读不了时为空（说明里只给源码构建）。
pub fn release_sums(layout: &Layout) -> Vec<pm_proto::agent_text::ReleaseAsset> {
    let p = layout.data_dir.join("agent-bin").join("SHA256SUMS");
    match std::fs::symlink_metadata(&p) {
        Ok(md) if md.file_type().is_file() && md.len() <= MAX_SUMS => match std::fs::read(&p) {
            Ok(b) => pm_proto::agent_text::parse_sums(&String::from_utf8_lossy(&b)),
            Err(_) => Vec::new(),
        },
        _ => Vec::new(),
    }
}

/// 客户端自动更新：服务器正在运行的正式发布比客户端的 `have` 新、agent-bin 里有它的发布记录、
/// 而且程序文件此刻的 SHA-256 与记录一致时，按客户端给的平台顺序返回第一个可用的程序；否则 `Ok(None)`。
/// `Err` 是需要管理员处理的不一致（记日志，客户端照常运行旧版本）。
pub fn client_offer(
    agent_bin: &std::path::Path,
    own: &pm_proto::agent_text::BuildInfo,
    targets: &[String],
    have: &str,
) -> Result<Option<pm_proto::update::ClientUpdateView>, String> {
    use pm_proto::update::{MAX_BINARY, MAX_RELEASE_FILE, RELEASE_FILE, newer, parse_release};
    // 1. 服务器自己必须是正式发布构建，而且比客户端新
    if own.pinned().is_none() || !newer(&own.version, have) {
        return Ok(None);
    }
    // 2. 发布记录：普通文件（不跟随符号链接）、不太大；只取服务器自己这个版本的行
    let p = agent_bin.join(RELEASE_FILE);
    let text = match std::fs::symlink_metadata(&p) {
        Ok(md) if md.file_type().is_file() && md.len() <= MAX_RELEASE_FILE => {
            std::fs::read(&p).map_err(|e| format!("读取 {RELEASE_FILE} 失败：{e}"))?
        }
        _ => return Ok(None),
    };
    let recs: Vec<_> = parse_release(&String::from_utf8_lossy(&text)).into_iter().filter(|r| r.version == own.version).collect();
    // 3. 按客户端的顺序找第一个有记录的平台（最多看 4 个）
    for t in targets.iter().take(4) {
        let Some(rec) = recs.iter().find(|r| &r.target == t) else { continue };
        let f = agent_bin.join(format!("PassManager-{t}"));
        let md = std::fs::symlink_metadata(&f).map_err(|e| format!("找不到 PassManager-{t}：{e}"))?;
        if !md.file_type().is_file() || md.len() == 0 || md.len() > MAX_BINARY {
            return Err(format!("PassManager-{t} 不是普通文件或大小不对"));
        }
        let bin = std::fs::read(&f).map_err(|e| format!("读取 PassManager-{t} 失败：{e}"))?;
        // 4. 程序此刻的 SHA-256 必须与发布记录一致（有人换过文件就不提供）
        let sha = hex::encode(pm_crypto::sha256(&bin));
        if sha != rec.sha256 {
            return Err(format!("PassManager-{t} 与发布记录 {RELEASE_FILE} 不一致（重新运行 agent-bundle.sh）"));
        }
        return Ok(Some(pm_proto::update::ClientUpdateView::new(&own.version, t, &sha, &bin)));
    }
    Ok(None)
}

pub struct Shared {
    pub layout: Layout,
    pub info: InstallInfo,
    sealer: Box<dyn Sealer>,
    l1_reason: Option<String>,
    device: Result<Zeroizing<[u8; 32]>, String>,
    inner: Mutex<Inner>,
    argon: Semaphore,
    tokens: std::sync::Mutex<TokenStore>,
    /// 就绪状态缓存（时间, 是否就绪），避免每个请求都读取报告与库文件头。
    ready_cache: std::sync::Mutex<Option<(Instant, bool)>>,
    /// 服务器模式（局域网在线版）的运行时状态。
    pub(crate) online: Option<online::Online>,
    /// 无口令库是否是从 .bak 恢复的（安全状态页显示）。
    recovered: std::sync::atomic::AtomicBool,
    /// ssh-agent 桥的签名速率限制（全局：每分钟 30 次）。
    sign_limiter: std::sync::Mutex<agent::SignLimiter>,
    /// `passmanager run --http` 的运行与每个凭据的用量。
    relay_runs: Arc<std::sync::Mutex<relay::Runs>>,
    /// 托管证书的立即续期请求与唤醒。
    pub(crate) managed: managed::Control,
    /// 经客户端网络连接 SSH 主机时等待中的票据。
    pub(crate) dials: dial::Dials,
}

/// 会话类型。
pub(crate) enum Session {
    Agent,
    Admin {
        ready: bool,
    },
    /// 服务器模式：本机 root（`passmanager login|token|status|lock`）。
    Root,
    /// 服务器模式：网页管理（一次性链接登录）。
    Web,
}

/// 服务启动失败。`config` 为真表示配置错误（服务器模式以退出码 78 退出，systemd 不再重启）；
/// 否则是暂时性故障（退出码 75，有限次重试）。
#[derive(Debug)]
pub struct RunError {
    pub config: bool,
    pub message: String,
}

impl RunError {
    fn config(m: impl Into<String>) -> Self {
        Self { config: true, message: m.into() }
    }
    fn transient(m: impl Into<String>) -> Self {
        Self { config: false, message: m.into() }
    }
}

impl std::fmt::Display for RunError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl Shared {
    /// 构造服务状态：自检、加载安装信息、解封设备密钥。
    pub fn init(layout: Layout) -> Result<Self, String> {
        pm_crypto::selftest::run_all().map_err(|e| format!("启动自检失败：{e}"))?;
        let info = match InstallInfo::load(&layout) {
            Ok(i) => i,
            Err(_) if layout.mode == Mode::User => {
                let i = default_user_info();
                std::fs::create_dir_all(&layout.data_dir).map_err(|e| e.to_string())?;
                set_private_dir(&layout.data_dir);
                i.store(&layout).map_err(|e| e.to_string())?;
                i
            }
            Err(e) => return Err(format!("读取安装信息失败（请运行 sudo PassManager install）：{e}")),
        };
        let sealer = seal::by_method(&info.seal_method, &layout).ok_or_else(|| format!("未知的封存方式 {}", info.seal_method))?;
        let l1_reason = if sealer.level() == 1 {
            Some(match layout.mode {
                Mode::User => "用户模式：服务与 Agent 运行在同一个系统用户下，设备密钥只能以文件形式保存。".to_string(),
                Mode::System => "当前环境没有可用的系统级封存方式（例如容器或非 systemd 的 Linux）。".to_string(),
            })
        } else {
            None
        };
        // 设备密钥：已封存则解封；用户模式 / Windows / 文件方式在首次启动时生成并封存。
        #[cfg(target_os = "macos")]
        let root_key = ROOT_PHASE_KEY.lock().unwrap().take();
        #[cfg(not(target_os = "macos"))]
        let root_key: Option<Zeroizing<[u8; 32]>> = None;
        let device = if let Some(k) = root_key {
            Ok(k)
        } else if sealer.is_provisioned() {
            sealer.unseal().map_err(|e| format!("无法解封设备密钥：{e}"))
        } else if layout.mode == Mode::User || cfg!(windows) || info.seal_method == seal::file::METHOD {
            let mut rand = |b: &mut [u8]| pm_crypto::rng::fill(b).map_err(std::io::Error::other);
            let key: Zeroizing<[u8; 32]> = Zeroizing::new(pm_crypto::rng::random_array().map_err(|e| e.to_string())?);
            sealer.seal(&key, &mut rand).map_err(|e| format!("封存设备密钥失败：{e}"))?;
            sealer.unseal().map_err(|e| format!("无法解封设备密钥：{e}"))
        } else {
            Err("设备密钥不存在。如果系统重装或硬件发生变化，库已无法恢复；请重新运行 sudo PassManager install。".into())
        };
        let tokens = TokenStore::load(layout.data_dir.join("tokens.json"));
        Ok(Self {
            layout,
            info,
            sealer,
            l1_reason,
            device,
            inner: Mutex::new(Inner {
                vault: None,
                redactor: Arc::new(Redactor::empty()),
                last_activity: Instant::now(),
                pending: vec![],
                failures: 0,
                blocked_until: None,
            }),
            argon: Semaphore::new(1),
            tokens: std::sync::Mutex::new(tokens),
            ready_cache: std::sync::Mutex::new(None),
            online: None,
            recovered: std::sync::atomic::AtomicBool::new(false),
            sign_limiter: std::sync::Mutex::new(agent::SignLimiter::new(30, Duration::from_secs(60))),
            relay_runs: Arc::new(std::sync::Mutex::new(relay::Runs::default())),
            managed: managed::Control::default(),
            dials: dial::Dials::default(),
        })
    }

    /// 服务器模式：在 `init` 的基础上加载内层通道密钥与证书，并自动解锁无口令库。
    /// 返回的错误都是配置错误（设备密钥解不开、密钥文件缺失、库被降级等），重启也不会好。
    pub fn init_server(layout: Layout) -> Result<Self, RunError> {
        #[cfg(target_os = "linux")]
        if let Ok(i) = InstallInfo::load(&layout)
            && let Some(s) = &i.server
        {
            pm_platform::seal::linux::set_tpm_socket(s.tpm_socket.clone().map(Into::into));
        }
        let mut me = Self::init(layout).map_err(RunError::config)?;
        let Some(cfg) = me.info.server.clone() else { return Err(RunError::config("install.json 没有 server 配置")) };
        cfg.validate().map_err(RunError::config)?;
        let dk = *me.device_key().map_err(|e| RunError::config(e.message))?;
        let dk = Zeroizing::new(dk);
        let keys = server_files::load_server_keys(&me.layout, &dk)
            .map_err(RunError::config)?
            .ok_or_else(|| RunError::config("内层通道密钥不存在：请以 root 运行 passmanager init"))?;
        me.online = Some(online::Online::new(cfg, keys));
        online::load_stored_cert(&me, me.online.as_ref().unwrap());
        if me.vault_exists() {
            let mut v = Vault::open_device_only(&me.layout.vault_path(), &dk, me.sealer.level())
                .map_err(|e| RunError::config(format!("无法打开密码库：{e}")))?;
            if v.recovered_from_backup() {
                log("WARNING: vault.pmv was missing or damaged; opened vault.pmv.bak");
                me.recovered.store(true, std::sync::atomic::Ordering::SeqCst);
            }
            // reseal 把 L2 升级为 L3 后：文件头记录的等级随之升级（只允许升级）。
            if v.header().seal_level < me.sealer.level() {
                v.upgrade_seal_level(me.sealer.level()).map_err(|e| RunError::config(format!("更新封存等级失败：{e}")))?;
                log("vault seal level upgraded");
            }
            if me.ready() {
                let inner = me.inner.get_mut();
                inner.vault = Some(v);
                inner.last_activity = Instant::now();
                Self::rebuild_redactor(inner);
                log("vault unlocked (device-only mode)");
            } else {
                log("security check failed; vault stays locked");
            }
        }
        Ok(me)
    }

    /// 无口令库：用设备密钥解锁（网页"解锁"、root 命令）。
    async fn unlock_device_only(&self) -> Result<(), ApiErr> {
        if self.online.is_none() {
            return Err(err("BAD_REQUEST", "只有服务器模式（无口令库）可以这样解锁"));
        }
        if self.inner.lock().await.vault.is_some() {
            return Ok(());
        }
        if !self.vault_exists() {
            return Err(self.locked_err());
        }
        if !self.ready() {
            return Err(err("NOT_READY", "安全检查未通过，库保持锁定。"));
        }
        let dk = Zeroizing::new(*self.device_key()?);
        let path = self.layout.vault_path();
        let level = self.sealer.level();
        let v = tokio::task::spawn_blocking(move || Vault::open_device_only(&path, &dk, level))
            .await
            .map_err(|e| err("INTERNAL", e.to_string()))?
            .map_err(|e| err("INTERNAL", format!("无法打开密码库：{e}")))?;
        let mut inner = self.inner.lock().await;
        inner.vault = Some(v);
        inner.last_activity = Instant::now();
        Self::rebuild_redactor(&mut inner);
        log("vault unlocked");
        Ok(())
    }

    /// 消耗注册码并为该 Agent 生成访问令牌（只经双层加密通道返回这一次）。按来源限速；
    /// 审计只记录标签、来源地址与结果，从不记录注册码。
    pub(crate) fn enroll(&self, code: &str, source: Option<std::net::IpAddr>) -> Option<Zeroizing<String>> {
        let on = self.online.as_ref()?;
        let src = source.map(|a| a.to_string()).unwrap_or_else(|| "unknown".into());
        match on.enroll_redeem(code, &src) {
            online::Redeem::Ok(label) => match self.tokens.lock().unwrap().create(&label) {
                Ok((id, token)) => {
                    log(&format!("enroll: ok, token {id} (\"{label}\") from {src}"));
                    Some(Zeroizing::new(token))
                }
                Err(_) => {
                    log(&format!("enroll: failed to create a token (\"{label}\") from {src}"));
                    None
                }
            },
            online::Redeem::Invalid => {
                log(&format!("enroll: rejected (unknown, used or expired code) from {src}"));
                None
            }
            online::Redeem::Blocked => {
                log(&format!("enroll: rejected (too many failed attempts) from {src}"));
                None
            }
        }
    }

    fn server_status(&self, locked: bool) -> ServerStatusView {
        let (report, runtime) = self.security_state();
        let ready = report.passed() && runtime.is_empty();
        let mut issues: Vec<String> = report.failing().map(|f| format!("{}：{}", f.title, f.detail.lines().next().unwrap_or(""))).collect();
        issues.extend(runtime);
        let on = self.online.as_ref();
        let cs = on.map(|o| o.cert_state.lock().unwrap());
        ServerStatusView {
            domain: on.map(|o| o.cfg.domain.clone()).unwrap_or_default(),
            web_port: on.map(|o| o.cfg.web_port).unwrap_or(0),
            agent_port: on.map(|o| o.cfg.agent_port).unwrap_or(0),
            lan: on.map(|o| o.cfg.lan.clone()).unwrap_or_default(),
            allow: on.map(|o| o.cfg.allow.clone()).unwrap_or_default(),
            admin_allow: on.and_then(|o| o.cfg.admin_allow.clone()),
            locked,
            initialized: self.vault_exists(),
            vault_mode: if on.is_some() { "无口令（设备密钥）".into() } else { "口令".into() },
            level: self.sealer.level(),
            seal_method: self.sealer.method().into(),
            tpm_device: tpm_present(),
            tpm_rng: match pm_crypto::rng::tpm_status() {
                pm_crypto::rng::TpmStatus::Active => "已启用（第三个熵源）".into(),
                pm_crypto::rng::TpmStatus::Absent | pm_crypto::rng::TpmStatus::NotProbed => "没有 TPM 设备".into(),
                pm_crypto::rng::TpmStatus::Disabled(w) => format!("已停用：{w}"),
            },
            cert_not_after: cs.as_ref().and_then(|c| c.not_after),
            cert_error: cs.as_ref().and_then(|c| c.error.clone()),
            tokens: self.tokens.lock().unwrap().list().len(),
            pending_enrollments: on.map(|o| o.pending_count()).unwrap_or(0),
            server_key_fingerprint: on.map(|o| pm_net::enroll::fpr_text(&o.keys.fingerprint())).unwrap_or_default(),
            vault_recovered_from_backup: self.recovered.load(std::sync::atomic::Ordering::SeqCst),
            ready,
            issues,
            managed_certs: Vec::new(),
        }
    }

    fn device_key(&self) -> Result<&[u8; 32], ApiErr> {
        self.device.as_ref().map(|k| &**k).map_err(|e| err("NOT_READY", e.clone()))
    }

    fn vault_exists(&self) -> bool {
        self.layout.vault_path().exists() || pm_vault::store::backup_path(&self.layout.vault_path()).exists()
    }

    /// 安全检查报告 + 运行时问题。
    pub fn security_state(&self) -> (Report, Vec<String>) {
        let report = match self.layout.mode {
            Mode::User => harden::check(&harden::Ctx { layout: &self.layout, info: &self.info }),
            Mode::System => match Report::load(&self.layout) {
                Ok(r) => r,
                Err(e) => Report {
                    findings: vec![harden::Finding::manual(
                        "report",
                        "安全检查报告",
                        format!("无法读取安全检查报告：{e}"),
                        "重启服务（服务启动时会以管理员权限自动生成报告），或运行 sudo PassManager harden。",
                    )],
                    ..Default::default()
                },
            },
        };
        let mut issues = Vec::new();
        match &self.device {
            Err(e) => issues.push(e.clone()),
            Ok(dk) => {
                if self.vault_exists() {
                    match Vault::read_header(&self.layout.vault_path()) {
                        Ok(h) => {
                            if let Err(e) = Vault::check_device(&h, dk, self.sealer.level()) {
                                issues.push(e.to_string());
                            }
                        }
                        Err(e) => issues.push(format!("无法读取库文件：{e}")),
                    }
                }
            }
        }
        (report, issues)
    }

    pub fn ready(&self) -> bool {
        let (r, issues) = self.security_state();
        let ok = r.passed() && issues.is_empty();
        *self.ready_cache.lock().unwrap() = Some((Instant::now(), ok));
        ok
    }

    /// 带 10 秒缓存的就绪状态（用于 Agent 的每个请求）。
    fn ready_cached(&self) -> bool {
        if let Some((t, ok)) = *self.ready_cache.lock().unwrap()
            && t.elapsed() < Duration::from_secs(10)
        {
            return ok;
        }
        self.ready()
    }

    async fn touch(&self) {
        self.inner.lock().await.last_activity = Instant::now();
    }

    fn rebuild_redactor(inner: &mut Inner) {
        // 每次打开库之后都会走到这里：把显式化了的 `ops` 保存下来（只有条目数进日志）。
        if let Some(v) = inner.vault.as_mut().filter(|v| v.migrated_ops > 0) {
            log(&format!("entries with empty ops now list every use explicitly: {}", v.migrated_ops));
            match v.save() {
                Ok(()) => v.migrated_ops = 0,
                Err(e) => log(&format!("WARNING: could not save migrated entries: {e}")),
            }
        }
        inner.redactor = Arc::new(match &inner.vault {
            Some(v) => {
                let values: Vec<(String, &str)> = v.payload.entries.iter().flat_map(|e| e.secret_values()).collect();
                Redactor::build(values.iter().map(|(l, s)| (l.as_str(), *s))).with_aliases(&v.payload.aliases)
            }
            None => Redactor::empty(),
        });
    }

    /// 锁定：丢弃内存中的全部密钥。
    pub async fn lock(&self) {
        let mut inner = self.inner.lock().await;
        if inner.vault.take().is_some() {
            log("vault locked");
        }
        Self::rebuild_redactor(&mut inner);
    }

    // ---- 握手 ----

    async fn backoff_ok(&self) -> bool {
        let inner = self.inner.lock().await;
        inner.blocked_until.is_none_or(|t| Instant::now() >= t)
    }

    async fn record_failure(&self) {
        let mut inner = self.inner.lock().await;
        inner.failures += 1;
        if inner.failures >= 3 {
            let secs = 2u64.saturating_pow(inner.failures - 3).min(3600);
            inner.blocked_until = Some(Instant::now() + Duration::from_secs(secs));
        }
    }

    async fn record_success(&self) {
        let mut inner = self.inner.lock().await;
        inner.failures = 0;
        inner.blocked_until = None;
    }

    pub(crate) fn verify_token(&self, token: &str) -> bool {
        self.tokens.lock().unwrap().verify(token).is_some()
    }

    /// 令牌有效时返回它的 id（经客户端转发的票据只认发起请求的那个令牌）。
    pub(crate) fn token_id(&self, token: &str) -> Option<String> {
        self.tokens.lock().unwrap().verify(token)
    }

    /// 口令握手：校验口令；库锁定且安全检查通过时同时解锁。
    pub(crate) async fn password_login(self: &Arc<Self>, password: String) -> Option<Session> {
        let password = Zeroizing::new(password);
        if !self.backoff_ok().await || !self.vault_exists() {
            return None;
        }
        let dk = *self.device_key().ok()?;
        let dk = Zeroizing::new(dk);
        let ready = self.ready();
        let _permit = self.argon.acquire().await.ok()?;
        let header = self.inner.lock().await.vault.as_ref().map(|v| v.header().clone());
        let me = self.clone();
        let pw = password.clone();
        let result = tokio::task::spawn_blocking(move || -> Result<Option<Vault>, VaultError> {
            if let Some(h) = header {
                if Vault::check_password(&h, &pw, &dk) { Ok(None) } else { Err(VaultError::WrongPassword) }
            } else {
                Vault::open(&me.layout.vault_path(), &pw, &dk, me.sealer.level()).map(Some)
            }
        })
        .await
        .ok()?;
        match result {
            Ok(v) => {
                self.record_success().await;
                if let Some(v) = v
                    && ready
                {
                    let mut inner = self.inner.lock().await;
                    inner.vault = Some(v);
                    inner.last_activity = Instant::now();
                    Self::rebuild_redactor(&mut inner);
                    log("vault unlocked");
                }
                Some(Session::Admin { ready })
            }
            Err(VaultError::WrongPassword) => {
                self.record_failure().await;
                None
            }
            Err(e) => {
                log(&format!("unlock failed: {e}"));
                self.record_failure().await;
                None
            }
        }
    }

    /// 首次设置口令并创建库。
    pub(crate) async fn setup(self: &Arc<Self>, password: String) -> Option<Session> {
        let password = Zeroizing::new(password);
        if self.vault_exists() || password.chars().count() < 8 {
            return None;
        }
        let dk = Zeroizing::new(*self.device_key().ok()?);
        let _permit = self.argon.acquire().await.ok()?;
        let me = self.clone();
        let level = self.sealer.level();
        let v = tokio::task::spawn_blocking(move || -> Result<Vault, String> {
            let (params, _) = pm_crypto::kdf::calibrate().map_err(|e| e.to_string())?;
            Vault::create(&me.layout.vault_path(), &password, &dk, level, params).map_err(|e| e.to_string())
        })
        .await
        .ok()?;
        match v {
            Ok(v) => {
                log("vault created");
                let ready = self.ready();
                if ready {
                    let mut inner = self.inner.lock().await;
                    inner.vault = Some(v);
                    inner.last_activity = Instant::now();
                    Self::rebuild_redactor(&mut inner);
                }
                Some(Session::Admin { ready })
            }
            Err(e) => {
                log(&format!("setup failed: {e}"));
                None
            }
        }
    }

    // ---- 请求分发 ----

    pub(crate) async fn dispatch(self: &Arc<Self>, session: &Session, req: Request) -> Response {
        // 解锁后如果安全检查变为不通过（例如有人重新开启了免口令提权），立即锁定并拒绝使用。
        if matches!(session, Session::Agent) && !matches!(req, Request::Status | Request::Lock) && !self.ready_cached() {
            if self.inner.lock().await.vault.is_some() {
                log("security check no longer passes; locking vault");
                self.lock().await;
            }
            return Response::err(
                "NOT_READY",
                "PassManager security check failed, the vault stays locked. Ask the user to run: PassManager",
            );
        }
        let server = self.online.is_some();
        // 自动更新的应答是公开的发布程序：不做别名脱敏（扫描几十 MB 的 base64 既慢，又可能改坏程序）
        let is_update = matches!(req, Request::ClientUpdate { .. });
        // root 命令行的 update 读出条目、合并域名后整条写回：这份应答不能脱敏，否则会把 alias:// 写进绑定（命令行不打印它）
        let raw_for_root = matches!(session, Session::Root) && matches!(req, Request::Entries);
        let r = match session {
            Session::Agent if !req.is_usage() => Err(err("FORBIDDEN", "this operation is only available in the PassManager TUI")),
            Session::Admin { ready: false } if !matches!(req, Request::Status | Request::Security | Request::Lock) => {
                Err(err("NOT_READY", "安全检查未通过，库保持锁定。请在\"诊断\"页处理问题后重新打开 PassManager。"))
            }
            // 一次性登录链接只能由服务器上的 root 生成。
            Session::Admin { .. } | Session::Web | Session::Agent if matches!(req, Request::LoginLink | Request::AutoLoginLink) => {
                Err(err("FORBIDDEN", "login links can only be created by root on the server"))
            }
            // "显示"按钮只属于网页管理（root 一次性链接登录的会话）；Agent、本机 TUI 与 root 命令行都不能用它。
            _ if matches!(req, Request::ShowEntry { .. }) && !matches!(session, Session::Web) => {
                Err(err("FORBIDDEN", "showing a stored value is only available in the web UI"))
            }
            // 两步验证同样只属于网页管理：Agent、本机 TUI 与 root 命令行都拿不到验证码，也不能导入或删除。
            _ if req.is_otp() && !otp_session_ok(session) => Err(err("FORBIDDEN", "two-factor accounts are only available in the web UI")),
            // 服务器模式：信任新指纹只能在网页"主机指纹"页做；root 命令行和旧版 TUI 都不行。
            _ if matches!(req, Request::TrustPins { .. }) && !trust_session_ok(server, session) => {
                Err(err("FORBIDDEN", "in server mode new fingerprints can only be trusted in the web UI (Host fingerprints page)"))
            }
            // 服务器模式：密钥只写不读；没有口令；令牌只能通过注册码经双层加密通道发放。
            _ if server && matches!(req, Request::Reveal { .. }) => Err(err("FORBIDDEN", "secrets are write-only in server mode")),
            _ if server && matches!(req, Request::ChangePassword { .. }) => Err(err("BAD_REQUEST", "server mode has no password")),
            _ if server && matches!(req, Request::CreateToken { .. }) => {
                Err(err("FORBIDDEN", "use an enrollment code (passmanager show --label <name>) to create tokens in server mode"))
            }
            _ if !server
                && matches!(
                    req,
                    Request::EnrollCreate { .. }
                        | Request::AgentSetup { .. }
                        | Request::EnrollPeek { .. }
                        | Request::Enrollments
                        | Request::EnrollCancel { .. }
                        | Request::LoginLink
                        | Request::AutoLoginLink
                        | Request::Unlock
                        | Request::ManagedCerts
                        | Request::PutManagedCert { .. }
                        | Request::DeleteManagedCert { .. }
                        | Request::RenewManagedCert { .. }
                ) =>
            {
                Err(err("BAD_REQUEST", "only available in server mode"))
            }
            Session::Root | Session::Web
                if !matches!(
                    req,
                    Request::Status
                        | Request::Security
                        | Request::ServerStatus
                        | Request::Lock
                        | Request::LoginLink
                        | Request::AutoLoginLink
                        | Request::Tokens
                        | Request::RevokeToken { .. }
                        | Request::Enrollments
                        | Request::EnrollCancel { .. }
                ) && !self.ready_cached() =>
            {
                Err(err("NOT_READY", "安全检查未通过，库保持锁定。请查看\"安全状态\"（passmanager status）。"))
            }
            _ => match req {
                // Agent 显式要求经客户端：在这个作用域里处理里面的 SSH 类请求（见 dial.rs）。只包 SSH 类请求，
                // 其他请求包起来会绕过上面针对它们的检查，直接拒绝。
                Request::ViaClient { request }
                    if matches!(*request, Request::Ssh { .. } | Request::Upload { .. } | Request::Download { .. }) =>
                {
                    dial::VIA_CLIENT.scope(true, self.handle(*request)).await
                }
                Request::ViaClient { .. } => Err(err("BAD_REQUEST", "via_client wraps one ssh, upload or download request")),
                req => self.handle(req).await,
            },
        };
        let mut resp = match r {
            Ok(v) => Response { ok: true, data: Some(v), code: None, message: None },
            Err(e) => Response::err(&e.code, e.message),
        };
        // 给 Agent 与服务器上 root 命令行的一切（结果与错误，包括上游错误里的 URL）都再过一遍别名脱敏：这是别名不泄露的最后一道关。
        // 真实地址只在网页管理里显示（用户要求 root 执行命令也不能打印它）。
        if scrubbed_session(session) && !is_update && !raw_for_root {
            let redactor = self.inner.lock().await.redactor.clone();
            if redactor.has_aliases() {
                if let Some(d) = resp.data.as_mut() {
                    scrub_aliases(&redactor, d);
                }
                if let Some(m) = resp.message.as_mut() {
                    *m = redactor.redact_str(m);
                }
            }
        }
        resp
    }

    fn locked_err(&self) -> ApiErr {
        let server = self.online.is_some();
        if !self.vault_exists() {
            if server {
                err(
                    "NOT_INITIALIZED",
                    "PassManager server is not initialized. Ask the administrator to run on the server: passmanager init",
                )
            } else {
                err("NOT_INITIALIZED", "PassManager has not been set up yet. Ask the user to run: sudo PassManager install")
            }
        } else if !self.ready() {
            if server {
                err(
                    "NOT_READY",
                    "PassManager security check failed on the server, the vault stays locked. Ask the administrator to run on the server: passmanager status",
                )
            } else {
                err("NOT_READY", "PassManager security check failed, the vault stays locked. Ask the user to run: PassManager")
            }
        } else if server {
            err(
                "LOCKED",
                "The vault is locked. Ask the administrator to unlock it in the PassManager web UI or run on the server: passmanager unlock",
            )
        } else {
            err("LOCKED", "The vault is locked. Ask the user to run: PassManager unlock")
        }
    }

    /// `lookup tang`：取本机 tangd 当前签名密钥的指纹，返回填好本服务器地址与指纹的步骤。
    async fn tang_lookup(&self) -> R {
        let on = self.online.as_ref();
        let up = on.and_then(|o| o.cfg.tang.as_deref()).and_then(|t| pm_platform::paths::parse_tang(t).ok());
        let (Some(on), Some(up)) = (on, up) else {
            return Err(err("NO_TANG", "this PassManager server does not offer Tang (network-bound encryption)"));
        };
        let thps = pm_web::tang::thumbprints(up)
            .await
            .map_err(|e| err("UPSTREAM_ERROR", format!("Tang on the PassManager server is not working: {e}")))?;
        ok(lookup::tang_view(&on.web_origin(), &thps))
    }

    async fn handle(self: &Arc<Self>, req: Request) -> R {
        self.touch().await;
        match req {
            Request::ClientUpdate { targets, have } => {
                // 只在服务器模式提供（本机模式没有 agent-bin）
                if self.online.is_none() {
                    return ok(Option::<pm_proto::update::ClientUpdateView>::None);
                }
                let dir = self.layout.data_dir.join("agent-bin");
                let own = build_info();
                // 读文件和算哈希放到阻塞线程里，不占异步线程
                let have2 = have.clone();
                let r = tokio::task::spawn_blocking(move || client_offer(&dir, &own, &targets, &have2))
                    .await
                    .map_err(|e| err("INTERNAL", e.to_string()))?;
                match r {
                    Ok(Some(v)) => {
                        // 客户端报的版本只留可见 ASCII，最多 40 个字符
                        let have: String = have.chars().filter(|c| c.is_ascii_graphic()).take(40).collect();
                        log(&format!("agent: client update {have} -> {} ({})", v.version, v.target));
                        ok(Some(v))
                    }
                    Ok(None) => ok(Option::<pm_proto::update::ClientUpdateView>::None),
                    Err(m) => {
                        log(&format!("WARNING: client update not offered: {m}"));
                        ok(Option::<pm_proto::update::ClientUpdateView>::None)
                    }
                }
            }
            Request::Status => {
                let locked = self.inner.lock().await.vault.is_none();
                ok(StatusView {
                    initialized: self.vault_exists(),
                    locked,
                    level: self.sealer.level(),
                    mode: format!("{:?}", self.layout.mode).to_lowercase(),
                    ready: self.ready(),
                })
            }
            Request::Lock => {
                self.lock().await;
                ok("locked")
            }
            Request::Security => {
                let (report, runtime_issues) = self.security_state();
                ok(SecurityView {
                    level: self.sealer.level(),
                    method: self.sealer.method().into(),
                    description: self.sealer.describe(),
                    l1_reason: self.l1_reason.clone(),
                    mode: format!("{:?}", self.layout.mode).to_lowercase(),
                    report,
                    runtime_issues,
                    warnings: self
                        .inner
                        .lock()
                        .await
                        .vault
                        .as_ref()
                        .map(|v| v.payload.entries.iter().flat_map(pm_vault::entry_risks).collect())
                        .unwrap_or_default(),
                })
            }
            // 0.3.8 及更早客户端的 list：不再返回任何条目信息。新客户端在本地处理 list，从不发送这个请求，
            // 所以这条消息是写给旧客户端的 Agent 的：它们没有 lookup 工具，但 http / ssh / scp 照常可用。
            Request::List => Err(err(
                "USE_LOOKUP",
                "this PassManager server no longer lists entries. Skip list: call http, ssh or scp directly and write {{secret}} \
                 where the secret goes; PassManager picks the credential for the target host. Ask the user to upgrade this \
                 PassManager client (0.3.9 adds lookup).",
            )),
            // Tang 的说明不涉及密码库：只要本服务器配置了 tangd。
            Request::Lookup { target, use_ }
                if lookup::is_tang(&target, use_.as_deref(), self.online.as_ref().map(|o| o.web_origin()).as_deref()) =>
            {
                self.tang_lookup().await
            }
            Request::Lookup { target, use_ } => {
                let inner = self.inner.lock().await;
                let v = inner.vault.as_ref().ok_or_else(|| self.locked_err())?;
                ok(lookup::lookup(&v.payload, &target, use_.as_deref())?)
            }
            Request::GitHosts => {
                let inner = self.inner.lock().await;
                let v = inner.vault.as_ref().ok_or_else(|| self.locked_err())?;
                let mut hosts: Vec<String> = v
                    .payload
                    .entries
                    .iter()
                    .filter(|e| e.ops.iter().any(|o| o == pm_vault::OP_GIT))
                    .flat_map(|e| e.domains.iter().cloned())
                    .filter(|d| v.payload.aliased_host(&domain::pattern_parts(d).0).is_none())
                    .collect();
                hosts.sort();
                hosts.dedup();
                ok(hosts)
            }
            Request::Http { method, url, headers, body } => self.do_http(&method, &url, &headers, body.as_deref()).await,
            Request::AgentKeys => {
                let inner = self.inner.lock().await;
                let v = inner.vault.as_ref().ok_or_else(|| self.locked_err())?;
                ok(v.payload
                    .entries
                    .iter()
                    .filter(|e| e.is_private_key() && e.allows(pm_vault::OP_SSH))
                    .filter_map(|e| {
                        agent::public_blob(&e.secret).ok().map(|b| AgentKeyView { blob: STANDARD.encode(b), comment: e.name.clone() })
                    })
                    .collect::<Vec<_>>())
            }
            Request::AgentSign { key, data, flags, binding } => self.agent_sign(&key, &data, flags, binding).await,
            Request::GitProxy { .. } => Err(err("BAD_REQUEST", "git proxy requests must be the streaming form")),
            Request::Relay { .. } => Err(err("BAD_REQUEST", "relay requests must be the streaming form")),
            Request::RelayOpen { origin, max_requests, max_bytes, require } => {
                let run = {
                    let inner = self.inner.lock().await;
                    let v = inner.vault.as_ref().ok_or_else(|| self.locked_err())?;
                    relay::open(&v.payload, &origin, max_requests, max_bytes, &require)
                };
                let run = match run {
                    Ok(r) => r,
                    Err(e) => {
                        log(&format!("relay refused: open code={}", e.code));
                        return Err(e);
                    }
                };
                let (label, entry) = (run.label.clone(), run.entry.clone());
                let id = self.relay_runs.lock().unwrap_or_else(|e| e.into_inner()).insert(run)?;
                log(&format!("relay: open entry={entry} origin={label}"));
                ok(RelayRunView { run: id, origin: label })
            }
            Request::RelayClose { run } => {
                let closed = self.relay_runs.lock().unwrap_or_else(|e| e.into_inner()).close(&run);
                ok(closed)
            }
            Request::RelayPolicies => {
                let inner = self.inner.lock().await;
                let v = inner.vault.as_ref().ok_or_else(|| self.locked_err())?;
                let mut list: Vec<RelayPolicyView> =
                    v.payload.relay.iter().map(|p| relay_view(p, v.payload.relay_switch(&p.entry))).collect();
                list.sort_by(|a, b| a.entry.cmp(&b.entry));
                ok(list)
            }
            Request::PutRelayPolicy { policy } => {
                let mut require = Vec::new();
                for r in &policy.require {
                    require.push(pm_vault::relay::parse_require(r).map_err(|m| err("BAD_REQUEST", m))?);
                }
                let mut p = pm_vault::RelayPolicy {
                    entry: policy.entry.trim().to_string(),
                    allow: policy.allow,
                    auth: policy.auth,
                    require,
                    response_headers: policy.response_headers,
                    max_requests_run: policy.max_requests_run,
                    max_bytes_run: policy.max_bytes_run,
                    max_requests_day: policy.max_requests_day,
                    max_bytes_day: policy.max_bytes_day,
                };
                let open = policy.open;
                let mut view = None;
                self.mutate(|v| {
                    let e = v.payload.entry(&p.entry).ok_or_else(|| err("UNKNOWN_CREDENTIAL", format!("条目 {} 不存在", p.entry)))?;
                    pm_vault::relay::validate_relay_mode(&mut p, e, open).map_err(|m| err("BAD_REQUEST", m))?;
                    // 开关只由 RelaySwitch 改：保存策略不会把关着的中继打开
                    let (off, _) = v.payload.relay_switch(&p.entry);
                    v.payload.set_relay_switch(&p.entry, off, open);
                    view = Some(relay_view(&p, (off, open)));
                    v.payload.relay.retain(|x| x.entry != p.entry);
                    v.payload.relay.push(p);
                    Ok(())
                })
                .await?;
                let view = view.unwrap_or_default();
                log(&format!("relay policy saved: {}", view.entry));
                ok(view)
            }
            Request::DeleteRelayPolicy { entry } => {
                self.mutate(|v| {
                    let before = v.payload.relay.len();
                    v.payload.relay.retain(|x| x.entry != entry);
                    if v.payload.relay.len() == before {
                        return Err(err("UNKNOWN_CREDENTIAL", format!("条目 {entry} 没有中继策略")));
                    }
                    v.payload.set_relay_switch(&entry, false, false);
                    Ok(())
                })
                .await?;
                log(&format!("relay policy deleted: {entry}"));
                ok("deleted")
            }
            Request::RelaySwitch { entry, on } => {
                let mut view = None;
                self.mutate(|v| {
                    view = Some(relay_switch_apply(&mut v.payload, &entry, on)?);
                    Ok(())
                })
                .await?;
                let view = view.unwrap_or_default();
                log(&format!("relay switch: entry={} on={} open={}", view.entry, !view.off, view.open));
                ok(view)
            }
            Request::SudoSwitch { entry, mode } => {
                let mode = pm_vault::SudoMode::parse(&mode).ok_or_else(|| err("BAD_REQUEST", "mode 只能是 off、on 或 only"))?;
                let mut view = None;
                self.mutate(|v| {
                    view = Some(sudo_switch_apply(&mut v.payload, &entry, mode)?);
                    Ok(())
                })
                .await?;
                let view = view.unwrap_or_default();
                log(&format!("sudo switch: entry={} mode={}", view.entry, view.mode));
                ok(view)
            }
            Request::ManagedCerts => ok(managed::views(self).await),
            Request::PutManagedCert { cert } => {
                let mut c = pm_vault::ManagedCert { domain: cert.domain, target: cert.target, dir: cert.dir, after: cert.after };
                pm_vault::managed_cert::validate_managed_cert(&mut c).map_err(|m| err("BAD_REQUEST", m))?;
                // 目标必须能解析成 SSH 目标，且库里要有能登录它的凭据（现在就检查，不等到夜里续期才发现）
                let (_, dest) = ssh::parse_route(&c.target)?;
                {
                    let inner = self.inner.lock().await;
                    let v = inner.vault.as_ref().ok_or_else(|| self.locked_err())?;
                    http::ssh_credentials(&v.payload, dest.name.as_deref(), &dest.host, dest.port)?;
                }
                let saved = c.clone();
                self.mutate(|v| {
                    v.payload.managed_certs.retain(|x| x.domain != c.domain);
                    v.payload.managed_certs.push(c);
                    Ok(())
                })
                .await?;
                log(&format!("managed cert saved: {} -> {}", saved.domain, saved.target));
                self.managed.request(&saved.domain);
                ok(managed::view(self, &saved, None))
            }
            Request::DeleteManagedCert { domain } => {
                let domain = domain.trim().to_ascii_lowercase();
                self.mutate(|v| {
                    let before = v.payload.managed_certs.len();
                    v.payload.managed_certs.retain(|x| x.domain != domain);
                    if v.payload.managed_certs.len() == before {
                        return Err(err("UNKNOWN_CREDENTIAL", format!("没有 {domain} 的托管证书")));
                    }
                    Ok(())
                })
                .await?;
                server_files::remove_managed_cert(&self.layout, &domain);
                let mut st = server_files::load_managed_states(&self.layout);
                st.remove(&domain);
                server_files::store_managed_states(&self.layout, &st);
                log(&format!("managed cert deleted: {domain}"));
                ok("deleted")
            }
            Request::RenewManagedCert { domain } => {
                let domain = domain.trim().to_ascii_lowercase();
                {
                    let inner = self.inner.lock().await;
                    let v = inner.vault.as_ref().ok_or_else(|| self.locked_err())?;
                    if v.payload.managed_cert(&domain).is_none() {
                        return Err(err("UNKNOWN_CREDENTIAL", format!("没有 {domain} 的托管证书")));
                    }
                }
                self.managed.request(&domain);
                log(&format!("managed cert renewal requested: {domain}"));
                ok("requested")
            }
            Request::Ssh { target, command } => {
                let (_, dest) = ssh::parse_route(&target)?;
                // 命令里不能提到设了别名的主机（否则可以在别的主机上直接访问原地址）。文字检查挡不住有意的拼接，
                // 所以结果仍然全部脱敏；见 docs/DEPLOY-LAN.md 的说明。
                {
                    let inner = self.inner.lock().await;
                    let v = inner.vault.as_ref().ok_or_else(|| self.locked_err())?;
                    if http::mentions_aliased_host(&v.payload, &command) {
                        return Err(err("ALIAS_ONLY", "this target is not available to agents directly"));
                    }
                }
                // 命令里不代入凭据（远端命令能把它改个样子打印出来）；能解析成凭据的占位符直接拒绝。
                let command = {
                    let inner = self.inner.lock().await;
                    let v = inner.vault.as_ref().ok_or_else(|| self.locked_err())?;
                    http::refuse_secrets_in_command(&v.payload, &command, &dest.host, dest.port)?;
                    Zeroizing::new(command)
                };
                // 命令以 `sudo ` 开头时先选出 sudo 的口令（默认关闭：条目打开了 sudo 开关，或主机有"只作 sudo 口令"的条目）。
                let rest = command.trim_start().strip_prefix("sudo ").map(|r| Zeroizing::new(r.trim_start().to_string()));
                let source = match rest {
                    Some(_) => {
                        let inner = self.inner.lock().await;
                        let v = inner.vault.as_ref().ok_or_else(|| self.locked_err())?;
                        http::sudo_source(&v.payload, dest.name.as_deref(), &dest.host, dest.port)?
                    }
                    None => http::SudoSource::None,
                };
                // sudo 开关打开时先解析 sudo 的选项：不支持的写法在连主机之前就拒绝
                let plan = match (&rest, &source) {
                    (Some(r), http::SudoSource::Login | http::SudoSource::Only(_)) => Some(ssh::parse_sudo(r)?),
                    _ => None,
                };
                let (session, t, redactor) = self.ssh_session(&target).await?;
                // 有口令时由服务通过 stdin 交给 sudo，命令行按解析结果套上包装；没有时命令原样执行。
                let pw = match source {
                    http::SudoSource::Login if !t.secret.is_empty() => Some(t.secret.clone()),
                    http::SudoSource::Only(p) => Some(p),
                    _ => None,
                };
                let (cmd, sudo) = match (plan, pw.as_ref()) {
                    (Some(pl), Some(p)) => (Zeroizing::new(ssh::sudo_line(&pl)), Some(p.as_str())),
                    _ => (command.clone(), None),
                };
                let r = ssh::exec(&session.handle, &cmd, sudo, &redactor).await;
                ssh::close(session).await;
                ok(r?)
            }
            Request::Upload { target, path, data_base64 } => {
                let data = STANDARD.decode(data_base64.as_bytes()).map_err(|_| err("BAD_REQUEST", "data_base64 is not valid base64"))?;
                if data.len() > MAX_FILE {
                    return Err(err("TOO_LARGE", "file exceeds 64 MiB"));
                }
                let (session, _t, _) = self.ssh_session(&target).await?;
                let r = ssh::upload(&session.handle, &path, &data).await;
                ssh::close(session).await;
                r?;
                ok(serde_json::json!({ "uploaded": path, "size": data.len() }))
            }
            Request::Download { target, path } => {
                let (session, _t, redactor) = self.ssh_session(&target).await?;
                let r = ssh::download(&session.handle, &path).await;
                ssh::close(session).await;
                let data = r?;
                let (red, n) = redactor.redact(&data);
                ok(DownloadResult { size: red.len(), data_base64: STANDARD.encode(&red), redactions: n })
            }
            Request::Aliases => {
                let inner = self.inner.lock().await;
                let v = inner.vault.as_ref().ok_or_else(|| self.locked_err())?;
                let mut list: Vec<AliasView> = v
                    .payload
                    .aliases
                    .iter()
                    .map(|a| AliasView { name: a.name.clone(), url: a.url.clone(), note: a.note.clone() })
                    .collect();
                list.sort_by(|a, b| a.name.cmp(&b.name));
                ok(list)
            }
            Request::PutAlias { name, url, note } => {
                let mut a = pm_vault::Alias { name, url, note };
                pm_vault::validate_alias(&mut a).map_err(|m| err("BAD_REQUEST", m))?;
                let view = AliasView { name: a.name.clone(), url: a.url.clone(), note: a.note.clone() };
                self.mutate(|v| {
                    let host = pm_vault::alias_parts(&a.url).map(|p| p.0).unwrap_or_default();
                    if let Some(other) = v.payload.aliased_host(&host).filter(|o| o.name != a.name) {
                        return Err(err("BAD_REQUEST", format!("这台主机已经有别名 {}", other.name)));
                    }
                    v.payload.aliases.retain(|x| x.name != a.name);
                    v.payload.aliases.push(a);
                    Ok(())
                })
                .await?;
                log(&format!("alias saved: {}", view.name));
                ok(view)
            }
            Request::DeleteAlias { name } => {
                self.mutate(|v| {
                    let before = v.payload.aliases.len();
                    v.payload.aliases.retain(|x| x.name != name);
                    if v.payload.aliases.len() == before {
                        return Err(err("UNKNOWN_ALIAS", format!("没有别名 {name}")));
                    }
                    Ok(())
                })
                .await?;
                log(&format!("alias deleted: {name}"));
                ok("deleted")
            }
            Request::Entries => {
                let inner = self.inner.lock().await;
                let v = inner.vault.as_ref().ok_or_else(|| self.locked_err())?;
                let view = |e: &Entry| EntryView {
                    alias: v.payload.alias_of(e).map(|a| a.name.clone()).unwrap_or_default(),
                    sudo: v.payload.sudo_mode(&e.name).as_str().to_string(),
                    ..entry_view(e)
                };
                let mut list: Vec<EntryView> = v.payload.entries.iter().map(view).collect();
                list.sort_by(|a, b| a.name.cmp(&b.name));
                ok(list)
            }
            Request::AddEntry { entry } => {
                let mut e = Entry {
                    name: entry.name.trim().to_string(),
                    secret: Zeroizing::new(String::new()),
                    domains: entry.domains.clone(),
                    note: entry.note.clone(),
                    self_signed: entry.self_signed,
                    auto_accept_host_key: entry.auto_accept_host_key,
                    created: pm_vault::now(),
                    updated: pm_vault::now(),
                    fields: vec![],
                    host_keys: entry.host_keys.clone().unwrap_or_default(),
                    ops: entry.ops.clone().unwrap_or_default(),
                };
                apply_secret(&mut e, None, &entry)?;
                // 名称可以留空：按第一个域名自动生成引用名。
                let auto = e.name.is_empty();
                if auto {
                    e.name = "pending".into();
                }
                validate_entry(&mut e).map_err(|m| err("BAD_REQUEST", m))?;
                let fp = check_kind(&e, entry.kind.as_deref())?;
                let alias = entry.alias.as_deref().map(str::trim).filter(|s| !s.is_empty());
                let alias = alias.map(|n| pm_vault::alias_for_entry(&e, n)).transpose().map_err(|m| err("BAD_REQUEST", m))?;
                let mut name = String::new();
                self.mutate(|v| {
                    // 先检查，后修改：mutate 出错时不保存，但内存里的改动不会撤销。
                    if let Some(a) = &alias {
                        v.payload.alias_conflict(a, None).map_err(|m| err("BAD_REQUEST", m))?;
                    }
                    if auto {
                        let taken: Vec<&str> = v.payload.entries.iter().map(|x| x.name.as_str()).collect();
                        e.name = pm_vault::auto_name(&e.domains, &taken);
                    }
                    if v.payload.entry(&e.name).is_some() {
                        return Err(err("BAD_REQUEST", format!("名称 {} 已存在", e.name)));
                    }
                    name = e.name.clone();
                    v.payload.entries.push(e);
                    v.payload.aliases.extend(alias);
                    Ok(())
                })
                .await?;
                ok(serde_json::json!({"name": name, "public_key": fp}))
            }
            Request::UpdateEntry { original, entry } => {
                let mut fp = None;
                self.mutate(|v| {
                    let idx =
                        v.payload.entries.iter().position(|x| x.name == original).ok_or_else(|| err("UNKNOWN_CREDENTIAL", "条目不存在"))?;
                    let old = v.payload.entries[idx].clone();
                    let name = entry.name.trim();
                    let mut e = Entry {
                        // 编辑时名称留空表示不改。
                        name: if name.is_empty() { old.name.clone() } else { name.to_string() },
                        secret: Zeroizing::new(String::new()),
                        domains: entry.domains.clone(),
                        note: entry.note.clone(),
                        self_signed: entry.self_signed,
                        auto_accept_host_key: entry.auto_accept_host_key,
                        created: old.created,
                        updated: pm_vault::now(),
                        fields: vec![],
                        host_keys: entry.host_keys.clone().unwrap_or_else(|| old.host_keys.clone()),
                        ops: entry.ops.clone().unwrap_or_else(|| old.ops.clone()),
                    };
                    apply_secret(&mut e, Some(&old), &entry)?;
                    validate_entry(&mut e).map_err(|m| err("BAD_REQUEST", m))?;
                    fp = check_kind(&e, entry.kind.as_deref())?;
                    if e.name != original && v.payload.entry(&e.name).is_some() {
                        return Err(err("BAD_REQUEST", format!("名称 {} 已存在", e.name)));
                    }
                    // 别名：None 不改，空字符串取消。名称与绑定都没变时原样保留（命令行设的别名可能带路径）。
                    let cur = v.payload.alias_of(&old).map(|a| a.name.clone());
                    let want = entry.alias.as_deref().map(str::trim).map(str::to_string).or(cur.clone()).unwrap_or_default();
                    let keep = cur.as_deref() == Some(want.as_str()) && e.domains == old.domains;
                    let next = if keep || want.is_empty() {
                        None
                    } else {
                        let a = pm_vault::alias_for_entry(&e, &want).map_err(|m| err("BAD_REQUEST", m))?;
                        v.payload.alias_conflict(&a, cur.as_deref()).map_err(|m| err("BAD_REQUEST", m))?;
                        Some(a)
                    };
                    // 中继策略跟着条目改名；条目已不满足策略（例如去掉了 http 用途、换了字段）时删除策略。
                    if let Some(pos) = v.payload.relay.iter().position(|p| p.entry == old.name) {
                        let mut pol = v.payload.relay[pos].clone();
                        pol.entry = e.name.clone();
                        let (_, open) = v.payload.relay_switch(&old.name);
                        match pm_vault::relay::validate_relay_mode(&mut pol, &e, open) {
                            Ok(()) => {
                                v.payload.relay[pos] = pol;
                                v.payload.rename_relay_switch(&old.name, &e.name);
                            }
                            Err(m) => {
                                log(&format!("relay policy removed: {} ({m})", e.name));
                                v.payload.relay.remove(pos);
                                v.payload.set_relay_switch(&old.name, false, false);
                            }
                        }
                    }
                    // sudo 口令开关跟着条目改名；条目不再有口令（例如换成了私钥或去掉了 password 字段）时关闭。
                    if has_sudo_password(&e) {
                        v.payload.rename_sudo_switch(&old.name, &e.name);
                    } else {
                        v.payload.set_sudo_mode(&old.name, pm_vault::SudoMode::Off);
                    }
                    v.payload.entries[idx] = e;
                    if !keep {
                        v.payload.aliases.retain(|x| Some(x.name.as_str()) != cur.as_deref());
                        v.payload.aliases.extend(next);
                    }
                    Ok(())
                })
                .await?;
                ok(serde_json::json!({"name": entry.name.trim(), "public_key": fp}))
            }
            Request::DeleteEntry { name } => {
                self.mutate(|v| {
                    let gone = v.payload.entry(&name).ok_or_else(|| err("UNKNOWN_CREDENTIAL", "条目不存在"))?;
                    let alias = v.payload.alias_of(gone).map(|a| a.name.clone());
                    v.payload.entries.retain(|e| e.name != name);
                    v.payload.relay.retain(|p| p.entry != name);
                    v.payload.set_relay_switch(&name, false, false);
                    v.payload.set_sudo_mode(&name, pm_vault::SudoMode::Off);
                    // 别名随条目删除：网页上没有别的入口，留下它这台主机就再也解不开了。还有条目用它时保留。
                    let used = |p: &pm_vault::Payload, n: &str| p.entries.iter().any(|e| p.alias_of(e).is_some_and(|a| a.name == n));
                    if let Some(n) = alias.filter(|n| !used(&v.payload, n)) {
                        v.payload.aliases.retain(|x| x.name != n);
                    }
                    Ok(())
                })
                .await?;
                ok("deleted")
            }
            Request::ShowEntry { name } => {
                let inner = self.inner.lock().await;
                let v = inner.vault.as_ref().ok_or_else(|| self.locked_err())?;
                let e = v.payload.entry(&name).ok_or_else(|| err("UNKNOWN_CREDENTIAL", "条目不存在"))?;
                // 每次显示都留一行日志（只有名称，从不记值），事后能查到谁在什么时候看过哪个条目
                log(&format!("web: show entry={}", e.name));
                ok(ShownEntry {
                    secret: e.fields.is_empty().then(|| e.secret.to_string()),
                    fields: e.fields.iter().map(|f| (f.name.clone(), f.value.to_string())).collect(),
                })
            }
            Request::OtpList => {
                let inner = self.inner.lock().await;
                let v = inner.vault.as_ref().ok_or_else(|| self.locked_err())?;
                ok(v.payload.otp.iter().map(otp_view).collect::<Vec<_>>())
            }
            Request::OtpDetail { name, reveal } => {
                let inner = self.inner.lock().await;
                let v = inner.vault.as_ref().ok_or_else(|| self.locked_err())?;
                let a = v.payload.otp.iter().find(|a| a.name == name).ok_or_else(|| err("UNKNOWN_CREDENTIAL", "账户不存在"))?;
                // 每次都留一行日志（只有名称，从不记验证码或种子），事后能查到什么时候看过哪个账户、是否显示了密钥
                log(&format!("web: otp {} name={}", if reveal { "reveal" } else { "code" }, a.name));
                ok(otp_detail(a, pm_vault::now(), reveal))
            }
            Request::OtpImport { texts, twofas, password } => {
                // 先在锁外解析（2FAS 的 PBKDF2 要几毫秒），解析失败的项直接进报告
                let parsed = otp_parse(&texts, twofas.as_ref(), password.as_ref());
                let mut report = OtpImportReport {
                    skipped: parsed.skipped.iter().map(|s| (s.label.clone(), s.reason.clone())).collect(),
                    ..Default::default()
                };
                if !parsed.accounts.is_empty() {
                    let now = pm_vault::now();
                    self.mutate(|v| {
                        for a in parsed.accounts {
                            otp_import_one(&mut v.payload.otp, a, now, &mut report);
                        }
                        Ok(())
                    })
                    .await?;
                }
                // 只记数量
                log(&format!(
                    "web: otp import added={} duplicates={} skipped={}",
                    report.added.len(),
                    report.duplicates.len(),
                    report.skipped.len()
                ));
                ok(report)
            }
            Request::OtpRename { name, new_name } => {
                self.mutate(|v| pm_vault::otp::rename(&mut v.payload.otp, &name, &new_name).map_err(|m| err("BAD_REQUEST", m))).await?;
                log(&format!("web: otp rename name={name}"));
                ok("renamed")
            }
            Request::OtpDelete { name } => {
                self.mutate(|v| {
                    let n = v.payload.otp.len();
                    v.payload.otp.retain(|a| a.name != name);
                    if v.payload.otp.len() == n { Err(err("UNKNOWN_CREDENTIAL", "账户不存在")) } else { Ok(()) }
                })
                .await?;
                log(&format!("web: otp delete name={name}"));
                ok("deleted")
            }
            Request::Reveal { name, password } => {
                self.verify_password(password).await?;
                let inner = self.inner.lock().await;
                let v = inner.vault.as_ref().ok_or_else(|| self.locked_err())?;
                let e = v.payload.entry(&name).ok_or_else(|| err("UNKNOWN_CREDENTIAL", "条目不存在"))?;
                if e.fields.is_empty() {
                    ok(e.secret.as_str())
                } else {
                    ok(e.fields.iter().map(|f| format!("{}: {}", f.name, f.value.as_str())).collect::<Vec<_>>().join("\n"))
                }
            }
            Request::Pins => {
                let inner = self.inner.lock().await;
                let v = inner.vault.as_ref().ok_or_else(|| self.locked_err())?;
                ok(v.payload.pins.iter().map(pin_view).collect::<Vec<_>>())
            }
            Request::PendingPins => ok(self.inner.lock().await.pending.clone()),
            Request::TrustPins { pattern } => {
                let pat = pattern.trim().to_ascii_lowercase();
                let mut removed = Vec::new();
                self.mutate(|v| {
                    v.payload.pins.retain(|p| {
                        let m = pin_matches(&pat, &p.host_port);
                        if m {
                            removed.push(pin_view(p));
                        }
                        !m
                    });
                    Ok(())
                })
                .await?;
                self.inner.lock().await.pending.retain(|p| !pin_matches(&pat, &p.host_port));
                ok(removed)
            }
            // 经客户端的请求在 dispatch 里拆开；到这里的是包了两层的
            Request::ViaClient { .. } => Err(err("BAD_REQUEST", "via_client wraps one ssh, upload or download request")),
            Request::Tokens => {
                let t = self.tokens.lock().unwrap();
                ok(t.list()
                    .iter()
                    .map(|t| TokenView { id: t.id.clone(), label: t.label.clone(), created: t.created, last_used: t.last_used })
                    .collect::<Vec<_>>())
            }
            Request::CreateToken { label } => {
                let (id, token) = self.tokens.lock().unwrap().create(&label).map_err(|e| err("INTERNAL", e.to_string()))?;
                ok(NewToken { id, token })
            }
            Request::RevokeToken { id } => {
                if self.tokens.lock().unwrap().revoke(&id) {
                    ok("revoked")
                } else {
                    Err(err("BAD_REQUEST", "令牌不存在"))
                }
            }
            Request::GetSettings => {
                let inner = self.inner.lock().await;
                let v = inner.vault.as_ref().ok_or_else(|| self.locked_err())?;
                ok(SettingsView { auto_lock_hours: v.payload.settings.auto_lock_hours })
            }
            Request::SetSettings { auto_lock_hours } => {
                self.mutate(|v| {
                    v.payload.settings.auto_lock_hours = auto_lock_hours.min(24 * 30);
                    Ok(())
                })
                .await?;
                ok("saved")
            }
            Request::Unlock => {
                self.unlock_device_only().await?;
                ok("unlocked")
            }
            Request::EnrollCreate { label } => {
                let on = self.online.as_ref().ok_or_else(|| err("BAD_REQUEST", "only available in server mode"))?;
                let v = on.enroll_create(&label).map_err(|m| err("BAD_REQUEST", m))?;
                log(&format!("enrollment code {} created for \"{}\"", v.id, v.label));
                ok(v)
            }
            Request::AgentSetup { label, lang } => {
                let on = self.online.as_ref().ok_or_else(|| err("BAD_REQUEST", "only available in server mode"))?;
                let lang = pm_proto::agent_text::Lang::parse(&lang).map_err(|m| err("BAD_REQUEST", m))?;
                let label = if label.trim().is_empty() { "agent".to_string() } else { label };
                let v = on.enroll_create(&label).map_err(|m| err("BAD_REQUEST", m))?;
                let code = pm_net::enroll::EnrollUrl::parse(&v.url).map_err(|m| err("INTERNAL", m))?.code;
                let sums = release_sums(&self.layout);
                let text =
                    pm_proto::agent_text::setup_text(lang, &on.web_origin(), &code, &v.url, &build_info(), &sums, v.expires_in_secs / 60);
                log(&format!("enrollment code {} created for \"{}\" (setup text)", v.id, v.label));
                ok(pm_proto::AgentSetupView { id: v.id, label: v.label, text, expires_in_secs: v.expires_in_secs })
            }
            Request::EnrollPeek { code, what, peer } => {
                let on = self.online.as_ref().ok_or_else(|| err("BAD_REQUEST", "only available in server mode"))?;
                let clean = |s: &str| s.chars().filter(|c| c.is_ascii_graphic()).take(64).collect::<String>();
                match on.enroll_peek(&code) {
                    Some((id, url)) => {
                        log(&format!("bootstrap: {} for enrollment code {id} from {}", clean(&what), clean(&peer)));
                        ok(pm_proto::EnrollPeekView { url })
                    }
                    None => {
                        log(&format!("bootstrap: unknown or expired code ({}) from {}", clean(&what), clean(&peer)));
                        Err(err("NOT_FOUND", "not found"))
                    }
                }
            }
            Request::Enrollments => ok(self.online.as_ref().map(|o| o.enroll_list()).unwrap_or_default()),
            Request::EnrollCancel { id } => {
                if self.online.as_ref().is_some_and(|o| o.enroll_cancel(&id)) {
                    ok("cancelled")
                } else {
                    Err(err("BAD_REQUEST", "注册码不存在或已过期"))
                }
            }
            Request::LoginLink => {
                let on = self.online.as_ref().ok_or_else(|| err("BAD_REQUEST", "only available in server mode"))?;
                let t = on.links.create();
                log("web login link created");
                ok(format!("{}/l/{t}", on.web_origin()))
            }
            Request::AutoLoginLink => {
                let on = self.online.as_ref().ok_or_else(|| err("BAD_REQUEST", "only available in server mode"))?;
                let t = on.links.create_auto();
                log("web one-click login link created");
                ok(format!("{}/l/{t}", on.web_origin()))
            }
            Request::ServerStatus => {
                let locked = self.inner.lock().await.vault.is_none();
                let mut v = self.server_status(locked);
                v.managed_certs = managed::views(self).await;
                ok(v)
            }
            Request::ChangePassword { old, new } => {
                if new.chars().count() < 8 {
                    return Err(err("BAD_REQUEST", "新口令至少需要 8 个字符"));
                }
                self.verify_password(old).await?;
                let dk = Zeroizing::new(*self.device_key()?);
                let _permit = self.argon.acquire().await.map_err(|_| err("INTERNAL", "semaphore"))?;
                let mut inner = self.inner.lock().await;
                let v = inner.vault.as_mut().ok_or_else(|| self.locked_err())?;
                let kdf = v.header().kdf;
                let new = Zeroizing::new(new);
                tokio::task::block_in_place(|| v.change_password(&new, &dk, kdf)).map_err(|e| err("INTERNAL", e.to_string()))?;
                ok("changed")
            }
        }
    }

    /// git 代理：检查会话与请求，选好条目。
    pub(crate) async fn git_prepare(
        &self,
        session: &Session,
        method: &str,
        url: &str,
    ) -> Result<(git::Service, url::Url, git::Plan), ApiErr> {
        if !matches!(session, Session::Agent | Session::Root) {
            return Err(err("FORBIDDEN", "git proxy is only available to agents"));
        }
        if !self.ready_cached() {
            return Err(err("NOT_READY", "PassManager security check failed, the vault stays locked."));
        }
        let (svc, u, host, port) = git::check_url(method, url)?;
        let inner = self.inner.lock().await;
        let v = inner.vault.as_ref().ok_or_else(|| self.locked_err())?;
        let plan = git::plan(&v.payload, &host, port, inner.redactor.clone())?;
        Ok((svc, u, plan))
    }

    /// 中继：检查会话与运行，准备好这一个请求（失败也记一行日志，便于发现被拒绝的请求）。
    pub(crate) async fn relay_prepare(
        &self,
        session: &Session,
        run: &str,
        method: &str,
        path: &str,
        headers: &[(String, String)],
    ) -> Result<relay::Plan, ApiErr> {
        if !matches!(session, Session::Agent | Session::Root) {
            return Err(err("FORBIDDEN", "the relay is only available to agents"));
        }
        if !self.ready_cached() {
            return Err(err("NOT_READY", "PassManager security check failed, the vault stays locked."));
        }
        let inner = self.inner.lock().await;
        let v = inner.vault.as_ref().ok_or_else(|| self.locked_err())?;
        let r = relay::prepare(&v.payload, &self.relay_runs, run, method, path, headers, inner.redactor.clone());
        if let Err(e) = &r {
            log(&format!("relay refused: method={} last={} code={}", method.to_ascii_uppercase(), relay::last_segment(path), e.code));
        }
        r
    }

    /// 当前的脱敏器（给 Agent 的错误信息用）。
    pub(crate) async fn agent_redactor(&self) -> Arc<Redactor> {
        self.inner.lock().await.redactor.clone()
    }

    /// 中继结束：记录日志与首次看到的自签证书指纹。
    pub(crate) async fn relay_finish(&self, out: relay::Outcome) {
        log(&out.line);
        if let Some((hp, fp)) = out.observed_pin {
            self.record_pin(PinKind::Https, &hp, "x509-spki", &fp).await;
        }
    }

    /// git 代理结束：记录审计与首次看到的自签证书指纹。
    pub(crate) async fn git_finish(&self, url: &str, out: git::Outcome) {
        if let Some(a) = out.audit {
            log(&a);
        }
        if let (Some(fp), Ok(u)) = (out.observed_pin, url::Url::parse(url))
            && let Some(h) = http::host_string(&u)
        {
            let hp = format!("{h}:{}", u.port_or_known_default().unwrap_or(443));
            self.record_pin(PinKind::Https, &hp, "x509-spki", &fp).await;
        }
    }

    /// ssh-agent 桥的签名（条件见 `agent` 模块说明）。失败一律返回 FORBIDDEN / BAD_REQUEST，不签任何东西。
    async fn agent_sign(&self, key: &str, data: &str, flags: u32, binding: Option<AgentBinding>) -> R {
        let dec = |s: &str| STANDARD.decode(s.as_bytes()).map_err(|_| err("BAD_REQUEST", "invalid base64"));
        let key_blob = dec(key)?;
        let data = Zeroizing::new(dec(data)?);
        let Some(b) = binding else {
            return Err(err("FORBIDDEN", "refusing to sign: no session-bind@openssh.com binding (OpenSSH >= 8.9 required)"));
        };
        if b.forwarding {
            return Err(err("FORBIDDEN", "refusing to sign for a forwarded agent session"));
        }
        let host_blob = dec(&b.host_key)?;
        let session_id = dec(&b.session_id)?;
        let host_fp = agent::verify_binding(&host_blob, &session_id, &dec(&b.signature)?).map_err(|m| err("FORBIDDEN", m))?;
        let req = agent::parse_userauth(&data).map_err(|m| err("FORBIDDEN", format!("refusing to sign: {m}")))?;
        if req.session_id != session_id || req.key_blob != key_blob || req.host_key.as_ref().is_some_and(|h| *h != host_blob) {
            return Err(err("FORBIDDEN", "refusing to sign: request does not belong to the bound session"));
        }
        let (name, pem, allowed) = {
            let inner = self.inner.lock().await;
            let v = inner.vault.as_ref().ok_or_else(|| self.locked_err())?;
            let e = v
                .payload
                .entries
                .iter()
                .find(|e| {
                    e.is_private_key()
                        && e.allows(pm_vault::OP_SSH)
                        && agent::public_blob(&e.secret).ok().as_deref() == Some(key_blob.as_slice())
                })
                .ok_or_else(|| err("UNKNOWN_CREDENTIAL", "no stored key matches"))?;
            // 绑定到设了别名的主机的密钥不代签：Agent 不能用 ssh-agent 桥直接登录那台主机。
            if e.domains.iter().any(|d| v.payload.aliased_host(&domain::pattern_parts(d).0).is_some()) {
                return Err(err("ALIAS_ONLY", "this target is not available to agents directly"));
            }
            let pins: Vec<pm_vault::Pin> = v
                .payload
                .pins
                .iter()
                .filter(|p| v.payload.aliased_host(p.host_port.rsplit_once(':').map_or(p.host_port.as_str(), |(h, _)| h)).is_none())
                .cloned()
                .collect();
            (e.name.clone(), e.secret.clone(), agent_allowed_host_keys(e, &pins))
        };
        if !allowed.contains(&host_fp) {
            log(&format!("ssh-agent sign refused: entry={name} host={host_fp} (host key not bound to this entry)"));
            return Err(err(
                "FORBIDDEN",
                format!(
                    "refusing to sign: host key {host_fp} is not bound to \"{name}\". Ask the user to add it in the PassManager web UI."
                ),
            ));
        }
        if !self.sign_limiter.lock().unwrap().allow_at(Instant::now()) {
            return Err(err("RATE_LIMITED", "too many signature requests; try again in a minute"));
        }
        let sig = agent::sign(&pem, &data, flags).map_err(|m| err("INTERNAL", m))?;
        let key_fp = ssh::key_fingerprint(&pem).unwrap_or_default();
        log(&format!("ssh-agent sign: entry={name} key={key_fp} host={host_fp} at={}", pm_vault::now()));
        ok(STANDARD.encode(sig))
    }

    async fn verify_password(&self, password: String) -> Result<(), ApiErr> {
        let password = Zeroizing::new(password);
        if !self.backoff_ok().await {
            return Err(err("WRONG_PASSWORD", "尝试过于频繁，请稍后再试"));
        }
        let dk = Zeroizing::new(*self.device_key()?);
        let _permit = self.argon.acquire().await.map_err(|_| err("INTERNAL", "semaphore"))?;
        let header = {
            let inner = self.inner.lock().await;
            inner.vault.as_ref().ok_or_else(|| self.locked_err())?.header().clone()
        };
        let ok = tokio::task::spawn_blocking(move || Vault::check_password(&header, &password, &dk)).await.unwrap_or(false);
        if ok {
            self.record_success().await;
            Ok(())
        } else {
            self.record_failure().await;
            Err(err("WRONG_PASSWORD", "口令错误"))
        }
    }

    /// 修改载荷并写盘，然后重建脱敏器。
    async fn mutate(&self, f: impl FnOnce(&mut Vault) -> Result<(), ApiErr>) -> Result<(), ApiErr> {
        let mut inner = self.inner.lock().await;
        let v = inner.vault.as_mut().ok_or_else(|| self.locked_err())?;
        f(v)?;
        v.save().map_err(|e| err("INTERNAL", format!("保存失败：{e}")))?;
        Self::rebuild_redactor(&mut inner);
        Ok(())
    }

    async fn record_pin(&self, kind: PinKind, host_port: &str, algo: &str, fp: &str) {
        let _ = self
            .mutate(|v| {
                v.payload.pins.retain(|p| !(p.kind == kind && p.host_port == host_port));
                v.payload.pins.push(Pin {
                    kind,
                    host_port: host_port.into(),
                    algo: algo.into(),
                    fingerprint: fp.into(),
                    first_seen: pm_vault::now(),
                });
                Ok(())
            })
            .await;
    }

    /// `display`：对 Agent 的消息与日志中使用的名称（通常就是 host_port；URL 来自条目里的基础地址时是占位符）。
    async fn pin_mismatch(&self, kind: PinKind, host_port: &str, display: &str, old: &str, new: &str) -> ApiErr {
        let mut inner = self.inner.lock().await;
        inner.pending.retain(|p| p.host_port != host_port);
        inner.pending.push(PendingPinView {
            kind: pin_kind_str(kind).into(),
            host_port: host_port.into(),
            old_fingerprint: old.into(),
            new_fingerprint: new.into(),
            seen_at: pm_vault::now(),
        });
        log(&format!("host key changed for {display}"));
        let what = if kind == PinKind::Ssh { "SSH host key" } else { "TLS certificate" };
        if display != host_port {
            return err(
                "HOST_KEY_CHANGED",
                format!(
                    "The {what} fingerprint of the host in {display} changed. Nothing was sent. Ask the user to check and trust the new fingerprint in the PassManager web UI."
                ),
            );
        }
        let host = host_port.rsplit_once(':').map(|(h, _)| h).unwrap_or(host_port);
        // 怎样信任取决于模式：服务器模式只在网页上，单机模式用 TUI
        let hint = trust_hint(self.online.is_some(), host);
        err("HOST_KEY_CHANGED", format!("The {what} fingerprint of {host_port} changed (old {old}, new {new}). Nothing was sent. {hint}"))
    }

    async fn do_http(&self, method: &str, url: &str, headers: &[(String, String)], body: Option<&str>) -> R {
        let (prepared, expected, redactor) = {
            let inner = self.inner.lock().await;
            let v = inner.vault.as_ref().ok_or_else(|| self.locked_err())?;
            let p = http::prepare(&v.payload, method, url, headers, body)?;
            let expected = if p.self_signed { v.payload.pin(PinKind::Https, &p.host_port()).map(|p| p.fingerprint.clone()) } else { None };
            (p, expected, inner.redactor.clone())
        };
        let host_port = prepared.host_port();
        // URL 来自条目里的基础地址时，对 Agent 的消息与日志只提占位符，不提真实主机。
        let display = prepared.label.clone().unwrap_or_else(|| host_port.clone());
        let self_signed = prepared.self_signed;
        match http::execute(prepared, expected.clone(), &redactor).await? {
            http::Outcome::Done { result, observed_pin } => {
                if self_signed
                    && expected.is_none()
                    && let Some(fp) = observed_pin
                {
                    self.record_pin(PinKind::Https, &host_port, "x509-spki", &fp).await;
                }
                ok(result)
            }
            http::Outcome::PinMismatch { observed } => {
                Err(self.pin_mismatch(PinKind::Https, &host_port, &display, expected.as_deref().unwrap_or("?"), &observed).await)
            }
        }
    }

    /// 第一跳怎么连：Agent 显式要求经客户端（见 [`dial::requested`]）时，请发起请求的客户端去连；否则服务器直接连。
    async fn first_hop(&self, t: &ssh::Target) -> Result<ssh::Via<'static>, ApiErr> {
        if !dial::requested() {
            return Ok(ssh::Via::Direct);
        }
        let stream = dial::request_stream(&self.dials, &t.host, t.port).await?;
        log(&format!("ssh via the client's network: {}", t.host_port()));
        Ok(ssh::Via::Stream(stream, " via the client's network"))
    }

    /// 打开 SSH 会话；目标写成 `跳板>目标` 时先登录跳板，再经跳板登录目标（两跳各用自己绑定的凭据与主机密钥记录）。
    /// Agent 要求经客户端时，第一跳（跳板，或没有跳板时的目标）由发起请求的客户端建立 TCP 连接。
    async fn ssh_session(&self, target: &str) -> Result<(ssh::Session, ssh::Target, Arc<Redactor>), ApiErr> {
        let (jump, dest) = ssh::parse_route(target)?;
        let (jump, (target, expected), redactor) = {
            let inner = self.inner.lock().await;
            let v = inner.vault.as_ref().ok_or_else(|| self.locked_err())?;
            let hop = |d: &ssh::Dest| -> Result<(ssh::Target, Option<String>), ApiErr> {
                http::alias_guard(&v.payload, &d.host)?;
                let (key, pw) = http::ssh_credentials(&v.payload, d.name.as_deref(), &d.host, d.port)?;
                let t = ssh::Target::from_entries(key.as_ref(), pw.as_ref(), &d.host, d.port, &d.user);
                let expected = v.payload.pin(PinKind::Ssh, &t.host_port()).map(|p| p.fingerprint.clone());
                Ok((t, expected))
            };
            (jump.as_ref().map(hop).transpose()?, hop(&dest)?, inner.redactor.clone())
        };
        let Some((jt, jexp)) = jump else {
            let via = self.first_hop(&target).await?;
            return Ok((ssh::Session::new(self.ssh_hop(&target, expected, via).await?, None), target, redactor));
        };
        let via = self.first_hop(&jt).await?;
        let jh = self.ssh_hop(&jt, jexp, via).await?;
        match self.ssh_hop(&target, expected, ssh::Via::Jump(&jh, &jt.host_port())).await {
            Ok(h) => Ok((ssh::Session::new(h, Some(jh)), target, redactor)),
            Err(e) => {
                ssh::disconnect(jh).await;
                Err(e)
            }
        }
    }

    /// 连接一跳：核对或首次记录主机密钥，主机密钥变化时不发送任何认证数据。
    /// 经客户端网络时不首次记录：未确认或变化的主机密钥都进"待确认"，等用户在网页上信任。
    async fn ssh_hop(
        &self,
        t: &ssh::Target,
        expected: Option<String>,
        via: ssh::Via<'_>,
    ) -> Result<russh::client::Handle<ssh::Checker>, ApiErr> {
        match ssh::connect_on(t, expected.clone(), via).await? {
            ssh::Connected::PinMismatch { observed } => {
                Err(self.pin_mismatch(PinKind::Ssh, &t.host_port(), &t.host_port(), expected.as_deref().unwrap_or("?"), &observed).await)
            }
            ssh::Connected::Session { handle, observed } => {
                if let Some((algo, fp)) = observed
                    && expected.as_deref() != Some(fp.as_str())
                {
                    self.record_pin(PinKind::Ssh, &t.host_port(), &algo, &fp).await;
                }
                Ok(handle)
            }
        }
    }

    /// 后台任务：空闲自动锁定、刷新令牌使用时间。
    async fn housekeeping(self: Arc<Self>) {
        loop {
            tokio::time::sleep(Duration::from_secs(30)).await;
            self.tokens.lock().unwrap().flush_if_dirty();
            let expired = {
                let inner = self.inner.lock().await;
                match &inner.vault {
                    Some(v) => {
                        let h = v.payload.settings.auto_lock_hours as u64;
                        h > 0 && inner.last_activity.elapsed() > Duration::from_secs(h * 3600)
                    }
                    None => false,
                }
            };
            if expired {
                log("auto-lock after idle timeout");
                self.lock().await;
            }
        }
    }
}

/// 新建或编辑条目时设置密钥 / 字段。
/// - `entry.fields` 为 Some：按给出的顺序设置全部字段，值为空时沿用原条目同名字段（不存在则报错），未列出的字段删除；
/// - 否则单值：`secret` 非空时替换；为空时沿用原值（原条目是多字段时保留原字段）。
fn apply_secret(e: &mut Entry, old: Option<&Entry>, input: &EntryInput) -> Result<(), ApiErr> {
    if let Some(sl) = &input.secret_lines {
        return apply_secret_lines(e, old, input, sl);
    }
    match &input.fields {
        Some(list) if !list.is_empty() => {
            if input.secret.as_deref().is_some_and(|s| !s.is_empty()) {
                return Err(err("BAD_REQUEST", "多字段条目不能同时提供单独的密钥"));
            }
            let mut fields = Vec::new();
            for f in list {
                let name = f.name.trim().to_string();
                let value = match f.value.as_deref() {
                    Some(v) if !v.is_empty() => Zeroizing::new(v.to_string()),
                    _ => old
                        .and_then(|o| o.field(&name))
                        .map(|x| x.value.clone())
                        .ok_or_else(|| err("BAD_REQUEST", format!("字段 {name} 没有值")))?,
                };
                fields.push(pm_vault::Field { name, value });
            }
            e.fields = fields;
            e.secret = Zeroizing::new(String::new());
        }
        _ => match (input.secret.as_deref(), old) {
            (Some(s), _) if !s.is_empty() => {
                if old.is_some_and(|o| !o.fields.is_empty()) && input.fields.is_none() {
                    return Err(err("BAD_REQUEST", "这是多字段条目，请按字段编辑"));
                }
                e.secret = Zeroizing::new(s.to_string());
            }
            (_, Some(o)) => {
                e.secret = o.secret.clone();
                e.fields = o.fields.clone();
            }
            (_, None) => {}
        },
    }
    Ok(())
}

/// 单值条目按行编辑：在原值上删除若干行、在最后追加若干行（网页遮住时用，网页从不需要知道原值）。
/// 行数与网页看到的不一致时拒绝（期间被改过，删错行的代价太大）；删完必须至少剩一行；什么都没改时原值一个字节都不动。
fn apply_secret_lines(e: &mut Entry, old: Option<&Entry>, input: &EntryInput, sl: &SecretLines) -> Result<(), ApiErr> {
    let o = old.ok_or_else(|| err("BAD_REQUEST", "按行编辑只用于已有的条目"))?;
    if input.secret.is_some() || input.fields.is_some() || !o.fields.is_empty() {
        return Err(err("BAD_REQUEST", "按行编辑只用于单值条目，且不能同时提供整个新值"));
    }
    let lines: Vec<&str> = o.secret.lines().collect();
    if lines.len() != sl.expect || sl.remove.iter().any(|&i| i >= lines.len()) {
        return Err(err("BAD_REQUEST", "这个条目刚被改过，请重新打开编辑页"));
    }
    // 追加的行：去掉行尾空白，空行不算
    let append: Vec<&str> = sl.append.iter().map(|l| l.trim_end()).filter(|l| !l.is_empty()).collect();
    if append.iter().any(|l| l.contains(['\n', '\r'])) {
        return Err(err("BAD_REQUEST", "追加的每一项只能是一行"));
    }
    e.fields = Vec::new();
    if sl.remove.is_empty() && append.is_empty() {
        e.secret = o.secret.clone();
        return Ok(());
    }
    let mut kept: Vec<&str> = lines.iter().enumerate().filter(|(i, _)| !sl.remove.contains(i)).map(|(_, l)| *l).collect();
    kept.extend(append);
    if kept.is_empty() {
        return Err(err("BAD_REQUEST", "至少要保留一行：单值条目不能没有密钥"));
    }
    e.secret = Zeroizing::new(kept.join("\n"));
    Ok(())
}

/// 校验声明的类型。`ssh-key`：必须是能解析的（未加密）SSH 私钥，返回公钥指纹。
fn check_kind(e: &Entry, kind: Option<&str>) -> Result<Option<String>, ApiErr> {
    match kind.unwrap_or("") {
        "" => Ok(e.is_private_key().then(|| ssh::key_fingerprint(&e.secret).ok()).flatten()),
        KIND_PASSWORD => Ok(None),
        KIND_SSH_KEY => {
            if !e.fields.is_empty() {
                return Err(err("BAD_REQUEST", "ssh-key 条目是单个私钥，不能有字段"));
            }
            if !e.is_private_key() {
                return Err(err("BAD_REQUEST", "内容不是 PEM / OpenSSH 私钥（应以 -----BEGIN … PRIVATE KEY----- 开头）"));
            }
            ssh::key_fingerprint(&e.secret).map(Some).map_err(|m| err("BAD_REQUEST", m))
        }
        other => Err(err("BAD_REQUEST", format!("未知的条目类型 {other}（password / ssh-key）"))),
    }
}

fn entry_view(e: &Entry) -> EntryView {
    let public_key = if e.is_private_key() { ssh::key_fingerprint(&e.secret).ok() } else { None };
    EntryView {
        kind: if !e.fields.is_empty() {
            KIND_FIELDS.into()
        } else if e.is_private_key() {
            KIND_SSH_KEY.into()
        } else {
            KIND_PASSWORD.into()
        },
        fields: e.fields.iter().map(|f| f.name.clone()).collect(),
        // 口令 / 令牌按行显示遮罩（只有行数）；SSH 私钥是一整把，多字段条目按字段
        secret_lines: if e.fields.is_empty() && !e.is_private_key() { e.secret.lines().count() } else { 0 },
        host_keys: e.host_keys.clone(),
        ops: e.ops.clone(),
        public_key,
        alias: String::new(),
        sudo: String::new(),
        name: e.name.clone(),
        domains: e.domains.clone(),
        note: e.note.clone(),
        self_signed: e.self_signed,
        auto_accept_host_key: e.auto_accept_host_key,
        private_key: e.is_private_key(),
        created: e.created,
        updated: e.updated,
    }
}

fn pin_kind_str(k: PinKind) -> &'static str {
    match k {
        PinKind::Ssh => "ssh",
        PinKind::Https => "https",
    }
}

/// 条目有没有能交给 sudo 的口令：SSH 私钥没有；多字段条目要有非空的 password 字段。
fn has_sudo_password(e: &Entry) -> bool {
    !e.is_private_key() && e.password().is_some_and(|p| !p.is_empty())
}

/// sudo 口令开关：打开（on 或 only）时条目必须有口令，条目限定了用途又没有 ssh 时加上；关闭时删掉开关记录。
fn sudo_switch_apply(payload: &mut pm_vault::Payload, entry: &str, mode: pm_vault::SudoMode) -> Result<SudoSwitchView, ApiErr> {
    let idx =
        payload.entries.iter().position(|e| e.name == entry).ok_or_else(|| err("UNKNOWN_CREDENTIAL", format!("条目 {entry} 不存在")))?;
    if mode != pm_vault::SudoMode::Off {
        if !has_sudo_password(&payload.entries[idx]) {
            return Err(err("BAD_REQUEST", "这个条目没有口令（SSH 私钥不能用作 sudo 口令，多字段条目要有 password 字段）"));
        }
        if !payload.entries[idx].allows(pm_vault::OP_SSH) {
            let e = &mut payload.entries[idx];
            e.ops.push(pm_vault::OP_SSH.to_string());
            e.updated = pm_vault::now();
        }
    }
    payload.set_sudo_mode(entry, mode);
    Ok(SudoSwitchView { entry: entry.to_string(), mode: payload.sudo_mode(entry).as_str().to_string() })
}

/// 中继开关：`on` 为真时打开（条目没有 http 用途时加上，没有策略时建一份不限制路径的），为假时关闭（策略保留）。
/// `entry` 可以写条目名或 `alias://名称`。返回保存后的策略与状态。
fn relay_switch_apply(payload: &mut pm_vault::Payload, entry: &str, on: bool) -> Result<RelayPolicyView, ApiErr> {
    let name = relay_entry_name(payload, entry)?;
    let idx =
        payload.entries.iter().position(|e| e.name == name).ok_or_else(|| err("UNKNOWN_CREDENTIAL", format!("条目 {name} 不存在")))?;
    let has_policy = payload.relay(&name).is_some();
    let (_, open) = payload.relay_switch(&name);
    if !on {
        // 关闭：策略保留；没有策略时本来就没开，什么都不改
        if has_policy {
            payload.set_relay_switch(&name, true, open);
        }
    } else {
        if payload.entries[idx].is_private_key() {
            return Err(err("BAD_REQUEST", "SSH 私钥不能用作 HTTP 凭据"));
        }
        // 打开：条目没有 http 用途时加上
        if !payload.entries[idx].allows(pm_vault::OP_HTTP) {
            let e = &mut payload.entries[idx];
            e.ops.push(pm_vault::OP_HTTP.to_string());
            e.updated = pm_vault::now();
        }
        // 没有策略：建一份不限制路径的（默认认证头，不设上限）
        let mut open = open;
        if !has_policy {
            let e = &payload.entries[idx];
            let mut p = pm_vault::RelayPolicy {
                entry: name.clone(),
                allow: vec![],
                auth: pm_vault::relay::default_auth(e),
                require: vec![],
                response_headers: vec![],
                max_requests_run: 0,
                max_bytes_run: 0,
                max_requests_day: 0,
                max_bytes_day: 0,
            };
            pm_vault::relay::validate_relay_mode(&mut p, e, true).map_err(|m| err("BAD_REQUEST", m))?;
            payload.relay.push(p);
            open = true;
        }
        payload.set_relay_switch(&name, false, open);
    }
    let state = payload.relay_switch(&name);
    Ok(match payload.relay(&name) {
        Some(p) => relay_view(p, state),
        None => RelayPolicyView { entry: name, off: true, ..Default::default() },
    })
}

/// `RelaySwitch` 的条目名：直接写条目名，或写 `alias://名称`。别名按中继选凭据的规则（这台主机上允许 http 的条目）
/// 找，条目还没有 http 用途时退而找绑定在这台主机上的唯一条目。
fn relay_entry_name(payload: &pm_vault::Payload, s: &str) -> Result<String, ApiErr> {
    let s = s.trim();
    let Some(alias) = s.strip_prefix(http::ALIAS_SCHEME) else {
        return payload.entry(s).map(|e| e.name.clone()).ok_or_else(|| err("UNKNOWN_CREDENTIAL", format!("条目 {s} 不存在")));
    };
    let a = payload.alias(alias).ok_or_else(|| err("UNKNOWN_ALIAS", format!("没有别名 {alias}")))?;
    let (host, port, _) = pm_vault::alias_parts(&a.url).ok_or_else(|| err("INTERNAL", "stored alias is not valid"))?;
    if let Ok(e) = http::select_by_host(payload, &host, port, pm_vault::OP_HTTP) {
        return Ok(e.name.clone());
    }
    let mut owners = payload.entries.iter().filter(|e| payload.alias_of(e).is_some_and(|x| x.name == alias));
    match (owners.next(), owners.next()) {
        (Some(e), None) => Ok(e.name.clone()),
        (None, _) => Err(err("UNKNOWN_CREDENTIAL", format!("别名 {alias} 没有对应的条目"))),
        _ => Err(err("BAD_REQUEST", format!("别名 {alias} 对应多个条目，请写条目名"))),
    }
}

/// 中继策略给 root 看的样子（请求体规则写回 `json:键=值`），带上开关状态 `(off, open)`。
fn relay_view(p: &pm_vault::RelayPolicy, (off, open): (bool, bool)) -> RelayPolicyView {
    RelayPolicyView {
        entry: p.entry.clone(),
        allow: p.allow.clone(),
        auth: p.auth.clone(),
        require: p.require.iter().flat_map(|r| r.values.iter().map(move |v| format!("json:{}={v}", r.key))).collect(),
        response_headers: p.response_headers.clone(),
        max_requests_run: p.max_requests_run,
        max_bytes_run: p.max_bytes_run,
        max_requests_day: p.max_requests_day,
        max_bytes_day: p.max_bytes_day,
        off,
        open,
    }
}

fn pin_view(p: &Pin) -> PinView {
    PinView {
        kind: pin_kind_str(p.kind).into(),
        host_port: p.host_port.clone(),
        algo: p.algo.clone(),
        fingerprint: p.fingerprint.clone(),
        first_seen: p.first_seen,
    }
}

/// 把 JSON 里的每个字符串（包括键）过一遍别名脱敏。
fn scrub_aliases(r: &Redactor, v: &mut Value) {
    match v {
        Value::String(s) => *s = r.redact_str(s),
        Value::Array(a) => a.iter_mut().for_each(|x| scrub_aliases(r, x)),
        Value::Object(m) => {
            let old = std::mem::take(m);
            for (k, mut x) in old {
                scrub_aliases(r, &mut x);
                m.insert(r.redact_str(&k), x);
            }
        }
        _ => {}
    }
}

/// ssh-agent 桥允许的主机密钥：条目上显式绑定的指纹，加上指纹库里主机与条目域名匹配的 SSH 主机密钥（TOFU）。
/// 匹配规则与其他用途相同（通配符、网段只匹配字面 IP、host:port）。
fn agent_allowed_host_keys(e: &Entry, pins: &[pm_vault::Pin]) -> Vec<String> {
    let mut allowed = e.host_keys.clone();
    for p in pins.iter().filter(|p| p.kind == PinKind::Ssh) {
        let (h, port) = p.host_port.rsplit_once(':').map(|(h, port)| (h, port.parse().unwrap_or(22))).unwrap_or((p.host_port.as_str(), 22));
        if domain::matches_any_port(&e.domains, h, port) {
            allowed.push(p.fingerprint.clone());
        }
    }
    allowed
}

/// `pattern` 可为 `host:port`、`host` 或 `*.domain`（任意端口）。
fn pin_matches(pattern: &str, host_port: &str) -> bool {
    if pattern == host_port {
        return true;
    }
    let host = host_port.rsplit_once(':').map(|(h, _)| h).unwrap_or(host_port);
    if pattern.contains(':') && !pattern.starts_with("*.") && pattern.parse::<std::net::IpAddr>().is_err() {
        return false;
    }
    domain::matches(pattern, host)
}

fn default_user_info() -> InstallInfo {
    let user = std::env::var("USER").or_else(|_| std::env::var("USERNAME")).unwrap_or_else(|_| "user".into());
    InstallInfo {
        mode: Mode::User,
        client_user: user.clone(),
        client_uid: current_uid(),
        client_gid: None,
        client_sid: None,
        service_user: user,
        seal_method: seal::file::METHOD.into(),
        seal_level: 1,
        binary: std::env::current_exe().map(|p| p.display().to_string()).unwrap_or_default(),
        server: None,
    }
}

fn current_uid() -> Option<u32> {
    #[cfg(unix)]
    // SAFETY: getuid 无副作用。
    unsafe {
        Some(libc::getuid())
    }
    #[cfg(not(unix))]
    None
}

fn set_private_dir(p: &std::path::Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o700));
    }
    #[cfg(not(unix))]
    let _ = p;
}

/// 是否发现了 TPM（swtpm 套接字或 /dev/tpmrm0）。
fn tpm_present() -> bool {
    #[cfg(target_os = "linux")]
    {
        pm_platform::seal::linux::discover_tpm().is_some()
    }
    #[cfg(not(target_os = "linux"))]
    {
        std::path::Path::new(pm_platform::seal::TPM_DEVICE).exists()
    }
}

pub(crate) static SHUTDOWN: tokio::sync::Notify = tokio::sync::Notify::const_new();

/// 请求服务退出（Windows 服务管理器的停止命令等）。
pub fn request_shutdown() {
    SHUTDOWN.notify_one();
}

/// 运行服务（阻塞直到收到退出信号）。install.json 有 server 配置时以服务器模式运行。
pub fn run(layout: Layout) -> Result<(), RunError> {
    pm_platform::process::harden_process();
    let server = InstallInfo::load(&layout).ok().is_some_and(|i| i.server.is_some());
    if server {
        return run_server(layout);
    }
    let shared = Arc::new(Shared::init(layout).map_err(RunError::transient)?);
    if let Err(e) = &shared.device {
        log(&format!("WARNING: {e}"));
    }
    if shared.sealer.level() == 1 {
        log(&format!("WARNING: {}", seal::L1_WARNING));
    }
    if shared.layout.mode == Mode::User {
        let _ = std::fs::write(shared.layout.data_dir.join("service.pid"), std::process::id().to_string());
    }
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().map_err(|e| RunError::transient(e.to_string()))?;
    rt.block_on(async move {
        tokio::spawn(shared.clone().housekeeping());
        server::serve(shared).await
    })
    .map_err(RunError::transient)
}

/// 服务器模式：本地 socket（root 管理命令）+ 443 网页 + 8443 Agent 通道 + 证书续期。
fn run_server(layout: Layout) -> Result<(), RunError> {
    let shared = Arc::new(Shared::init_server(layout)?);
    if shared.sealer.level() == 1 {
        log(&format!("WARNING: {}", seal::L1_WARNING));
    }
    let cfg = shared.online.as_ref().expect("server mode").cfg.clone();
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().map_err(|e| RunError::transient(e.to_string()))?;
    rt.block_on(async move {
        let bind = |port: u16| {
            let addr = format!("{}:{port}", cfg.bind);
            async move {
                tokio::net::TcpListener::bind(&addr).await.map_err(|e| {
                    let msg = format!("监听 {addr} 失败：{e}");
                    // 没有绑定特权端口的权限是配置问题；端口被占用、地址暂时不可用等按暂时性故障重试。
                    if e.kind() == std::io::ErrorKind::PermissionDenied { RunError::config(msg) } else { RunError::transient(msg) }
                })
            }
        };
        let allowed =
            format!("LAN {} ; allow {}", cfg.lan.join(", "), if cfg.allow.is_empty() { "-".into() } else { cfg.allow.join(", ") });
        if cfg.single_port() {
            let one = bind(cfg.web_port).await?;
            log(&format!("server mode (single port): https://{}:{} for web and agents ({allowed})", cfg.domain, cfg.web_port));
            tokio::spawn(online::serve_single(shared.clone(), one));
        } else {
            let web = bind(cfg.web_port).await?;
            let agents = bind(cfg.agent_port).await?;
            log(&format!("server mode: web https://{}:{} , agents :{} ({allowed})", cfg.domain, cfg.web_port, cfg.agent_port));
            tokio::spawn(online::serve_web(shared.clone(), web));
            tokio::spawn(online::serve_agents(shared.clone(), agents));
        }
        tokio::spawn(shared.clone().housekeeping());
        tokio::spawn(online::cert_loop(shared.clone()));
        server::serve(shared).await.map_err(RunError::transient)
    })
}

/// 仅 macOS 系统模式：在 root 阶段解封设备密钥并准备目录，然后降权。
/// 返回值由 `run_with_layout` 使用。
#[cfg(target_os = "macos")]
pub fn macos_root_phase(layout: &Layout) -> Result<(), String> {
    use pm_platform::harden::Ctx;
    if !pm_platform::process::is_elevated() || layout.mode != Mode::System {
        return Ok(());
    }
    let info = InstallInfo::load(layout).map_err(|e| e.to_string())?;
    // socket 目录：服务账户所有，安装用户的组可进入（先于安全检查创建，检查才能看到它）。
    if let (Ok(svc), Some(gid)) = (nix_user(&info.service_user), info.client_gid) {
        let _ = std::fs::create_dir_all(&layout.run_dir);
        let _ = std::os::unix::fs::chown(&layout.run_dir, Some(svc), Some(gid));
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&layout.run_dir, std::fs::Permissions::from_mode(0o750));
    }
    // 安全检查（root 权限，只检查不修改）。
    let report = harden::check(&Ctx { layout, info: &info });
    let _ = report.store(layout);
    // 预先在 root 阶段读出设备密钥，通过环境以外的方式传递：写入进程内静态变量。
    if let Some(s) = seal::by_method(&info.seal_method, layout)
        && let Ok(k) = s.unseal()
    {
        ROOT_PHASE_KEY.lock().unwrap().replace(k);
    }
    pm_platform::process::drop_privileges(&info.service_user).map_err(|e| format!("降权失败：{e}"))
}

#[cfg(target_os = "macos")]
fn nix_user(name: &str) -> Result<u32, ()> {
    let c = std::ffi::CString::new(name).map_err(|_| ())?;
    // SAFETY: getpwnam 返回静态缓冲区，只读取 uid。
    unsafe {
        let p = libc::getpwnam(c.as_ptr());
        if p.is_null() { Err(()) } else { Ok((*p).pw_uid) }
    }
}

#[cfg(target_os = "macos")]
pub static ROOT_PHASE_KEY: std::sync::Mutex<Option<Zeroizing<[u8; 32]>>> = std::sync::Mutex::new(None);

// ---------------- 两步验证 ----------------

/// 哪些会话的应答要做别名脱敏：Agent 与服务器上的 root 命令行；网页会话（手动查看真实地址的地方）与本机 TUI 不做。
fn scrubbed_session(session: &Session) -> bool {
    matches!(session, Session::Agent | Session::Root)
}

/// 只有网页会话（root 一次性链接登录）能用两步验证。
fn otp_session_ok(session: &Session) -> bool {
    matches!(session, Session::Web)
}

/// 谁可以信任新指纹（清除旧记录）：服务器模式只有网页会话；单机模式还有本机 TUI（Agent 在第一道检查就被拒）。
fn trust_session_ok(server: bool, session: &Session) -> bool {
    // 网页会话在任何模式下都可以
    matches!(session, Session::Web) || !server
}

/// 指纹变化时附在错误里的做法：服务器模式只能在网页"主机指纹"页信任，单机模式用 `PassManager trust <主机>`。
fn trust_hint(server: bool, host: &str) -> String {
    if server {
        // 服务器模式没有 TUI，也不接受 root 命令行信任
        "If the host was reinstalled, ask the user to check and trust the new fingerprint on the Host fingerprints page of the PassManager web UI.".into()
    } else {
        // 单机模式：本机 TUI 的信任对话框
        format!("If the host was reinstalled, ask the user to run: PassManager trust {host}")
    }
}

/// 账户的公开信息（没有种子）。
fn otp_view(a: &pm_vault::OtpAccount) -> OtpView {
    OtpView {
        name: a.name.clone(),
        issuer: a.issuer.clone(),
        account: a.account.clone(),
        kind: match a.params.kind {
            pm_otp::Kind::Totp => "TOTP".into(),
            pm_otp::Kind::Steam => "Steam".into(),
        },
        alg: a.params.alg.name().into(),
        digits: a.params.digits,
        period: a.params.period,
        created: a.created,
    }
}

/// 一个账户在 `now`（Unix 秒）时的详情与验证码；`reveal` 时另外带上种子（Base32 与 otpauth 链接）。
fn otp_detail(a: &pm_vault::OtpAccount, now: u64, reveal: bool) -> OtpDetailView {
    OtpDetailView {
        view: otp_view(a),
        code: pm_otp::code::at(&a.secret, &a.params, now).to_string(),
        remaining: pm_otp::code::remaining(&a.params, now),
        now,
        secret: reveal.then(|| pm_otp::uri::base32(&a.secret).to_string()),
        uri: reveal.then(|| pm_otp::uri::build(&a.issuer, &a.account, &a.secret, &a.params).to_string()),
    }
}

/// 解析导入的内容：每段文本里的链接，以及可选的 2FAS 备份。整份备份读不了时记一项跳过。
fn otp_parse(texts: &[Sensitive], twofas: Option<&Sensitive>, password: Option<&Sensitive>) -> pm_otp::Parsed {
    let mut parsed = pm_otp::Parsed::default();
    for t in texts {
        parsed.extend(pm_otp::parse_text(t.as_str()));
    }
    if let Some(f) = twofas {
        match pm_otp::twofas::parse(f.as_str().as_bytes(), password.map(Sensitive::as_str)) {
            Ok(p) => parsed.extend(p),
            Err(reason) => parsed.skipped.push(pm_otp::Skipped::new("2FAS 备份", reason)),
        }
    }
    parsed
}

/// 把一个账户加进库里的列表，结果记进报告。
fn otp_import_one(list: &mut Vec<pm_vault::OtpAccount>, a: pm_otp::Account, now: u64, report: &mut OtpImportReport) {
    let label = a.label();
    match pm_vault::otp::add(list, a, now) {
        pm_vault::otp::Added::New(n) => report.added.push(n),
        pm_vault::otp::Added::Duplicate(n) => report.duplicates.push(n),
        pm_vault::otp::Added::Full => report.skipped.push((label, format!("账户数已到上限（{} 个）", pm_vault::otp::MAX_ACCOUNTS))),
    }
}

#[cfg(test)]
mod tests {
    /// 按行编辑：删除与追加在服务端完成；行数对不上、删光、与整值同时提供都拒绝；什么都不改时原值逐字节不变。
    #[test]
    fn secret_lines_edit_in_place() {
        use super::*;
        let ent = |secret: &str| Entry {
            name: "k".into(),
            secret: Zeroizing::new(secret.into()),
            domains: vec![],
            note: String::new(),
            self_signed: false,
            auto_accept_host_key: false,
            created: 0,
            updated: 0,
            fields: vec![],
            host_keys: vec![],
            ops: vec![],
        };
        let input = |sl: SecretLines| EntryInput { secret_lines: Some(sl), ..Default::default() };
        let old = ent("key-a\r\nkey-b\nkey-c");
        let run = |sl: SecretLines| {
            let mut e = ent("");
            apply_secret(&mut e, Some(&old), &input(sl)).map(|_| e.secret.to_string()).map_err(|x| x.message)
        };
        // 删第 2 行、追加两行（空行与行尾空白忽略）
        let r = run(SecretLines { expect: 3, remove: vec![1], append: vec!["key-d  ".into(), "".into(), "key-e".into()] });
        assert_eq!(r.unwrap(), "key-a\nkey-c\nkey-d\nkey-e");
        // 什么都不改：原值逐字节不变（包括 CRLF）
        assert_eq!(run(SecretLines { expect: 3, ..Default::default() }).unwrap(), "key-a\r\nkey-b\nkey-c");
        // 行数对不上、行号越界、删光：拒绝，错误里没有值
        for bad in [
            SecretLines { expect: 2, ..Default::default() },
            SecretLines { expect: 3, remove: vec![3], append: vec![] },
            SecretLines { expect: 3, remove: vec![0, 1, 2], append: vec![] },
        ] {
            let m = run(bad).unwrap_err();
            assert!(!m.contains("key-"), "{m}");
        }
        // 与整值同时提供、用在多字段条目上：拒绝
        let mut e = ent("");
        let both = EntryInput {
            secret: Some("x".into()),
            secret_lines: Some(SecretLines { expect: 3, ..Default::default() }),
            ..Default::default()
        };
        assert!(apply_secret(&mut e, Some(&old), &both).is_err());
        let mut multi = ent("");
        multi.fields = vec![pm_vault::Field { name: "u".into(), value: Zeroizing::new("v".into()) }];
        assert!(apply_secret(&mut e, Some(&multi), &input(SecretLines { expect: 0, ..Default::default() })).is_err());
    }

    use super::*;

    /// ssh-agent 桥的主机绑定与其他用途使用同一套匹配规则：通配符（不含顶点）、网段（只匹配字面 IP）、host:port。
    #[test]
    fn agent_host_binding_uses_domain_matcher() {
        let pin = |hp: &str, fp: &str| pm_vault::Pin {
            kind: PinKind::Ssh,
            host_port: hp.into(),
            algo: "ecdsa-sha2-nistp384".into(),
            fingerprint: fp.into(),
            first_seen: 0,
        };
        let pins = vec![
            pin("db1.example.com:22", "FP-db1"),
            pin("example.com:22", "FP-apex"),
            pin("198.51.100.9:22", "FP-lan"),
            pin("198.51.101.9:22", "FP-other-net"),
            pin("db2.example.com:2222", "FP-db2-2222"),
            pin("[2001:db8::5]:22", "FP-v6"),
        ];
        let mut https_pin = pin("db3.example.com:22", "FP-https");
        https_pin.kind = PinKind::Https;
        let mut all = pins.clone();
        all.push(https_pin);
        let e = Entry {
            name: "k".into(),
            secret: Zeroizing::new(String::new()),
            domains: vec!["*.example.com:22".into(), "198.51.100.0/24".into(), "2001:db8::/48".into()],
            note: String::new(),
            self_signed: false,
            auto_accept_host_key: false,
            created: 0,
            updated: 0,
            fields: vec![],
            host_keys: vec!["SHA256:explicit".into()],
            ops: pm_vault::OPS.iter().map(|o| o.to_string()).collect(),
        };
        let got = agent_allowed_host_keys(&e, &all);
        assert_eq!(got, vec!["SHA256:explicit", "FP-db1", "FP-lan", "FP-v6"]);
    }

    #[test]
    fn release_sums_reads_only_a_small_regular_file() {
        let t = tempfile::tempdir().unwrap();
        let l = Layout { mode: Mode::User, data_dir: t.path().join("data"), run_dir: t.path().join("run"), socket: t.path().join("run/s") };
        // 没有文件：空
        assert!(release_sums(&l).is_empty());
        let dir = l.data_dir.join("agent-bin");
        std::fs::create_dir_all(&dir).unwrap();
        // 正常文件：解析出每一行
        let line = format!("{}  PassManager-0.3.0-universal-apple-darwin.tar.gz\n", "a".repeat(64));
        std::fs::write(dir.join("SHA256SUMS"), &line).unwrap();
        let v = release_sums(&l);
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].name, "PassManager-0.3.0-universal-apple-darwin.tar.gz");
        // 太大：不读
        std::fs::write(dir.join("SHA256SUMS"), line.repeat(2000)).unwrap();
        assert!(release_sums(&l).is_empty());
        // 符号链接：不跟随
        std::fs::remove_file(dir.join("SHA256SUMS")).unwrap();
        std::fs::write(t.path().join("elsewhere"), &line).unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(t.path().join("elsewhere"), dir.join("SHA256SUMS")).unwrap();
            assert!(release_sums(&l).is_empty());
        }
    }

    #[test]
    fn client_offer_needs_official_build_record_and_matching_hash() {
        use pm_proto::agent_text::BuildInfo;
        let t = tempfile::tempdir().unwrap();
        let dir = t.path();
        let own = BuildInfo { version: "0.3.11-rc.23".into(), tag: Some("v0.3.11-rc.23".into()), commit: Some("a".repeat(40)) };
        let linux = vec!["x86_64-unknown-linux-gnu".to_string()];
        let mac = vec!["universal-apple-darwin".to_string(), "aarch64-apple-darwin".to_string()];
        let bin = b"\x7fELF new client".to_vec();
        let sha = hex::encode(pm_crypto::sha256(&bin));
        // 没有发布记录：不提供
        std::fs::write(dir.join("PassManager-x86_64-unknown-linux-gnu"), &bin).unwrap();
        assert_eq!(client_offer(dir, &own, &linux, "0.3.11-rc.22"), Ok(None));
        // 有记录（另有一行旧版本、一行 macOS 本架构）
        let rec = format!(
            "# agent-bundle.sh\n0.3.11-rc.22 universal-apple-darwin {}\n0.3.11-rc.23 x86_64-unknown-linux-gnu {sha}\n0.3.11-rc.23 aarch64-apple-darwin {sha}\n",
            "c".repeat(64)
        );
        std::fs::write(dir.join("RELEASE"), &rec).unwrap();
        let v = client_offer(dir, &own, &linux, "0.3.11-rc.22").unwrap().unwrap();
        assert_eq!((v.version.as_str(), v.target.as_str(), v.sha256.as_str()), ("0.3.11-rc.23", "x86_64-unknown-linux-gnu", sha.as_str()));
        assert_eq!(v.binary().unwrap(), bin);
        // 客户端已经是这个版本、或者更新：不提供（从不降级）
        assert_eq!(client_offer(dir, &own, &linux, "0.3.11-rc.23"), Ok(None));
        assert_eq!(client_offer(dir, &own, &linux, "0.3.11"), Ok(None));
        assert_eq!(client_offer(dir, &own, &linux, "garbage"), Ok(None));
        // macOS：通用二进制只有旧版本的记录，于是给本架构的
        std::fs::write(dir.join("PassManager-aarch64-apple-darwin"), &bin).unwrap();
        assert_eq!(client_offer(dir, &own, &mac, "0.3.11-rc.22").unwrap().unwrap().target, "aarch64-apple-darwin");
        // 没有记录的平台：不提供
        assert_eq!(client_offer(dir, &own, &["aarch64-unknown-linux-gnu".to_string()], "0.3.11-rc.22"), Ok(None));
        // 服务器是开发构建：不提供
        let dev = BuildInfo { version: own.version.clone(), ..Default::default() };
        assert_eq!(client_offer(dir, &dev, &linux, "0.3.11-rc.22"), Ok(None));
        // 程序被换过：报错（服务端记日志），不提供
        std::fs::write(dir.join("PassManager-x86_64-unknown-linux-gnu"), b"tampered").unwrap();
        assert!(client_offer(dir, &own, &linux, "0.3.11-rc.22").unwrap_err().contains("不一致"));
        // 程序是符号链接：报错
        #[cfg(unix)]
        {
            std::fs::write(dir.join("real"), &bin).unwrap();
            std::fs::remove_file(dir.join("PassManager-x86_64-unknown-linux-gnu")).unwrap();
            std::os::unix::fs::symlink(dir.join("real"), dir.join("PassManager-x86_64-unknown-linux-gnu")).unwrap();
            assert!(client_offer(dir, &own, &linux, "0.3.11-rc.22").is_err());
            // 发布记录是符号链接：当作没有
            std::fs::rename(dir.join("RELEASE"), dir.join("rec")).unwrap();
            std::os::unix::fs::symlink(dir.join("rec"), dir.join("RELEASE")).unwrap();
            assert_eq!(client_offer(dir, &own, &linux, "0.3.11-rc.22"), Ok(None));
        }
    }
}

#[cfg(test)]
mod relay_switch_tests {
    use super::*;
    use zeroize::Zeroizing;

    fn entry(name: &str, secret: &str, domain: &str, ops: &[&str]) -> pm_vault::Entry {
        pm_vault::Entry {
            name: name.into(),
            secret: Zeroizing::new(secret.into()),
            domains: vec![domain.into()],
            note: String::new(),
            self_signed: false,
            auto_accept_host_key: false,
            created: 0,
            updated: 0,
            fields: vec![],
            host_keys: vec![],
            ops: ops.iter().map(|o| o.to_string()).collect(),
        }
    }

    #[test]
    fn switch_on_without_policy_opens_all_paths() {
        let mut p = pm_vault::Payload { entries: vec![entry("mini", "sk-test-value", "api.example.com", &["git"])], ..Default::default() };
        let v = relay_switch_apply(&mut p, "mini", true).unwrap();
        // 加上 http 用途，建一份不限制路径、没有规则与上限的策略
        assert!(p.entries[0].allows(pm_vault::OP_HTTP) && p.entries[0].allows("git"));
        assert_eq!((v.off, v.open, v.allow.len(), v.auth.as_str()), (false, true, 0, "authorization: Bearer {{secret}}"), "校验后头名小写");
        assert_eq!((p.relay.len(), p.relay_switch("mini")), (1, (false, true)));
        // 关闭：策略保留；再打开：照旧不限制路径
        let v = relay_switch_apply(&mut p, "mini", false).unwrap();
        assert_eq!((v.off, v.open, p.relay.len()), (true, true, 1));
        let v = relay_switch_apply(&mut p, "mini", true).unwrap();
        assert_eq!((v.off, v.open, p.relay.len(), p.entries[0].ops.iter().filter(|o| *o == "http").count()), (false, true, 1, 1));
    }

    #[test]
    fn switch_keeps_existing_rules() {
        let mut p = pm_vault::Payload { entries: vec![entry("or", "sk-test-value", "api.example.com", &["http"])], ..Default::default() };
        p.relay.push(pm_vault::RelayPolicy {
            entry: "or".into(),
            allow: vec!["POST /v1/chat".into()],
            auth: "x-api-key: {{secret}}".into(),
            require: vec![],
            response_headers: vec![],
            max_requests_run: 0,
            max_bytes_run: 0,
            max_requests_day: 9,
            max_bytes_day: 0,
        });
        let v = relay_switch_apply(&mut p, "or", false).unwrap();
        assert_eq!((v.off, v.open, v.allow.clone(), v.max_requests_day), (true, false, vec!["POST /v1/chat".to_string()], 9));
        // 打开后回到按规则放行，开关记录删掉（库可以写回低版本）
        let v = relay_switch_apply(&mut p, "or", true).unwrap();
        assert_eq!((v.off, v.open, v.auth.as_str()), (false, false, "x-api-key: {{secret}}"));
        assert!(p.relay_switch.is_empty());
    }

    #[test]
    fn switch_off_without_policy_and_refusals() {
        let mut p = pm_vault::Payload {
            entries: vec![
                entry("plain", "sk-test-value", "a.example.com", &["http"]),
                entry(
                    "key",
                    &format!("-----BEGIN {k}-----\nAAAA\n-----END {k}-----", k = "OPENSSH PRIVATE KEY"),
                    "b.example.com",
                    &["ssh"],
                ),
            ],
            ..Default::default()
        };
        // 没有策略时关闭：什么都不改
        let v = relay_switch_apply(&mut p, "plain", false).unwrap();
        assert!(v.off && p.relay.is_empty() && p.relay_switch.is_empty());
        // 私钥不能打开，库不变；不存在的条目报错
        assert_eq!(relay_switch_apply(&mut p, "key", true).unwrap_err().code, "BAD_REQUEST");
        assert!(p.relay.is_empty() && !p.entries[1].allows(pm_vault::OP_HTTP));
        assert_eq!(relay_switch_apply(&mut p, "nope", true).unwrap_err().code, "UNKNOWN_CREDENTIAL");
    }

    #[test]
    fn switch_accepts_alias_names() {
        let mut p = pm_vault::Payload { entries: vec![entry("e1", "sk-test-value", "api.example.com", &["git"])], ..Default::default() };
        p.aliases.push(pm_vault::Alias { name: "mini".into(), url: "https://api.example.com".into(), note: String::new() });
        // 条目还没有 http：按绑定在这台主机上的唯一条目找到它
        assert_eq!(relay_entry_name(&p, "alias://mini").unwrap(), "e1");
        let v = relay_switch_apply(&mut p, "alias://mini", true).unwrap();
        assert_eq!((v.entry.as_str(), v.open), ("e1", true));
        // 有 http 之后按中继选凭据的规则找到同一个条目
        assert_eq!(relay_entry_name(&p, "alias://mini").unwrap(), "e1");
        assert_eq!(relay_entry_name(&p, "alias://none").unwrap_err().code, "UNKNOWN_ALIAS");
        // 两个都没有 http 的条目绑定同一台主机：要求写条目名
        let mut q = pm_vault::Payload {
            entries: vec![
                entry("a", "sk-test-value", "api.example.com", &["git"]),
                entry("b", "sk-test-value", "api.example.com", &["ssh"]),
            ],
            aliases: p.aliases.clone(),
            ..Default::default()
        };
        assert_eq!(relay_switch_apply(&mut q, "alias://mini", true).unwrap_err().code, "BAD_REQUEST");
        assert!(q.relay.is_empty());
    }
}

#[cfg(test)]
mod otp_tests {
    use super::*;

    /// RFC 4226 测试种子的 otpauth 链接。
    const LINK: &str = "otpauth://totp/Example:alice?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Example";

    #[test]
    fn otp_session_ok_only_for_web() {
        assert!(otp_session_ok(&Session::Web));
        for s in [Session::Agent, Session::Admin { ready: true }, Session::Root] {
            assert!(!otp_session_ok(&s));
        }
        // 每个两步验证请求都是 is_otp，且都不是使用类（Agent 在第一道检查就被拒）
        let reqs = [
            Request::OtpList,
            Request::OtpDetail { name: "a".into(), reveal: true },
            Request::OtpImport { texts: vec![], twofas: None, password: None },
            Request::OtpRename { name: "a".into(), new_name: "b".into() },
            Request::OtpDelete { name: "a".into() },
        ];
        for r in &reqs {
            assert!(r.is_otp() && !r.is_usage(), "{r:?}");
        }
        assert!(!Request::ShowEntry { name: "a".into() }.is_otp());
    }

    #[test]
    fn alias_addresses_scrubbed_for_agent_and_root() {
        // Agent 与服务器上的 root 命令行看不到别名的真实地址；网页管理（手动查看的地方）与本机 TUI 照常
        assert!(scrubbed_session(&Session::Agent) && scrubbed_session(&Session::Root));
        assert!(!scrubbed_session(&Session::Web) && !scrubbed_session(&Session::Admin { ready: true }));
    }

    #[test]
    fn trust_only_in_web_ui_in_server_mode() {
        // 服务器模式：只有网页会话能信任新指纹
        assert!(trust_session_ok(true, &Session::Web));
        for s in [Session::Root, Session::Admin { ready: true }, Session::Agent] {
            assert!(!trust_session_ok(true, &s));
        }
        // 单机模式：本机 TUI（Admin）照常可以
        assert!(trust_session_ok(false, &Session::Admin { ready: true }));
        // 信任不是使用类请求：Agent 在任何模式下都在第一道检查被拒
        assert!(!Request::TrustPins { pattern: "a".into() }.is_usage());
        // 提示：服务器模式指向网页且不出现命令，单机模式给出命令
        let s = trust_hint(true, "db1.example.com");
        assert!(s.contains("web UI") && s.contains("Host fingerprints") && !s.contains("PassManager trust"), "{s}");
        assert!(trust_hint(false, "db1.example.com").ends_with("PassManager trust db1.example.com"));
    }

    #[test]
    fn otp_parse_collects_links_and_twofas_errors() {
        // 两段文本（第二段两行，其中一行不是链接）+ 一份口令错误的加密 2FAS 备份
        let texts = vec![Sensitive::new(LINK), Sensitive::new(format!("{LINK}\nhello"))];
        let bad = Sensitive::new(r#"{"reference": "a:b:c", "servicesEncrypted": "a:b:c"}"#);
        let p = otp_parse(&texts, Some(&bad), None);
        assert_eq!(p.accounts.len(), 2);
        let labels: Vec<&str> = p.skipped.iter().map(|s| s.label.as_str()).collect();
        assert_eq!(labels, ["（一行文本）", "2FAS 备份"]);
        assert!(p.skipped[1].reason.contains("口令"));
    }

    #[test]
    fn otp_import_one_reports_added_duplicates_and_full() {
        let mut list = Vec::new();
        let mut rep = OtpImportReport::default();
        for a in otp_parse(&[Sensitive::new(format!("{LINK}\n{LINK}"))], None, None).accounts {
            otp_import_one(&mut list, a, 7, &mut rep);
        }
        assert_eq!((rep.added.clone(), rep.duplicates.clone()), (vec!["Example:alice".to_string()], vec!["Example:alice".to_string()]));
        // 到上限：记进 skipped
        for i in 0..pm_vault::otp::MAX_ACCOUNTS {
            let a = pm_otp::Account {
                issuer: "E".into(),
                account: i.to_string(),
                secret: Zeroizing::new(format!("seed-{i:08}").into_bytes()),
                params: pm_otp::Params::default(),
            };
            pm_vault::otp::add(&mut list, a, 0);
        }
        let extra = pm_otp::Account {
            issuer: "E".into(),
            account: "x".into(),
            secret: Zeroizing::new(b"seed-extra-123".to_vec()),
            params: pm_otp::Params::default(),
        };
        otp_import_one(&mut list, extra, 0, &mut rep);
        assert_eq!(rep.skipped.len(), 1);
        assert!(rep.skipped[0].1.contains("上限"));
    }

    #[test]
    fn otp_detail_carries_the_seed_only_when_revealed() {
        let mut list = Vec::new();
        let mut rep = OtpImportReport::default();
        for a in otp_parse(&[Sensitive::new(LINK)], None, None).accounts {
            otp_import_one(&mut list, a, 7, &mut rep);
        }
        let v = otp_view(&list[0]);
        assert_eq!(
            v,
            OtpView {
                name: "Example:alice".into(),
                issuer: "Example".into(),
                account: "alice".into(),
                kind: "TOTP".into(),
                alg: "SHA1".into(),
                digits: 6,
                period: 30,
                created: 7
            }
        );
        // t = 59：计数器 1，RFC 4226 附录 D 的 287082；剩余 1 秒
        let d = otp_detail(&list[0], 59, false);
        assert_eq!((d.code.as_str(), d.remaining, d.now, &d.view), ("287082", 1, 59, &v));
        assert_eq!((d.secret.clone(), d.uri.clone()), (None, None));
        // 不显示密钥时，序列化出去的 JSON 里没有种子（Base32 与原文都没有），Debug 里也没有验证码
        let json = serde_json::to_string(&(&v, &d)).unwrap();
        assert!(!json.contains("GEZDGNBV") && !json.contains("1234567890"), "{json}");
        assert!(!format!("{d:?}").contains("287082"));
        // 显示密钥：Base32 与能导回去的完整链接
        let r = otp_detail(&list[0], 59, true);
        assert_eq!(r.secret.as_deref(), Some("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"));
        let back = pm_otp::uri::parse(r.uri.as_deref().unwrap()).unwrap();
        assert_eq!(
            (back.label(), back.params, back.secret.to_vec()),
            ("Example:alice".to_string(), list[0].params, list[0].secret.to_vec())
        );
    }
}

#[cfg(test)]
mod sudo_switch_tests {
    use super::*;
    use zeroize::Zeroizing;

    fn entry(name: &str, secret: &str, domain: &str) -> pm_vault::Entry {
        pm_vault::Entry {
            name: name.into(),
            secret: Zeroizing::new(secret.into()),
            domains: vec![domain.into()],
            note: String::new(),
            self_signed: false,
            auto_accept_host_key: false,
            created: 0,
            updated: 0,
            fields: vec![],
            host_keys: vec![],
            ops: vec!["ssh".into()],
        }
    }

    /// 私钥样本在运行时拼出来（源码里不出现完整的 PEM 头）。
    fn key(name: &str, domain: &str) -> pm_vault::Entry {
        entry(name, &format!("-----BEGIN {k}-----\nAAAA\n-----END {k}-----", k = "OPENSSH PRIVATE KEY"), domain)
    }

    /// 有口令：单值口令有；私钥、空值、没有 password 字段的多字段条目都没有。
    #[test]
    fn only_entries_with_a_password_can_feed_sudo() {
        assert!(has_sudo_password(&entry("pw", "s3cret", "203.0.113.9")));
        assert!(!has_sudo_password(&entry("empty", "", "203.0.113.9")));
        assert!(!has_sudo_password(&key("k", "203.0.113.9")));
        let mut f = entry("f", "", "203.0.113.9");
        f.fields = vec![pm_vault::Field { name: "username".into(), value: Zeroizing::new("u".into()) }];
        assert!(!has_sudo_password(&f));
        f.fields.push(pm_vault::Field { name: "password".into(), value: Zeroizing::new("p".into()) });
        assert!(has_sudo_password(&f));
    }

    /// 开关：on / only 要有口令；限定了用途又没有 ssh 时加上；off 删掉记录；不认识的条目报错。
    #[test]
    fn switch_sets_mode_and_adds_the_ssh_op() {
        let mut http_only = entry("hci-sudo", "s3cret", "203.0.113.9");
        http_only.ops = vec!["http".into()];
        let mut p = pm_vault::Payload { entries: vec![http_only, key("k", "203.0.113.9")], ..Default::default() };
        let v = sudo_switch_apply(&mut p, "hci-sudo", pm_vault::SudoMode::Only).unwrap();
        assert_eq!((v.entry.as_str(), v.mode.as_str()), ("hci-sudo", "only"));
        assert!(p.entries[0].allows(pm_vault::OP_SSH) && p.entries[0].allows("http"));
        assert_eq!(sudo_switch_apply(&mut p, "hci-sudo", pm_vault::SudoMode::On).unwrap().mode, "on");
        assert_eq!(p.sudo_switch.len(), 1);
        assert_eq!(sudo_switch_apply(&mut p, "hci-sudo", pm_vault::SudoMode::Off).unwrap().mode, "off");
        assert!(p.sudo_switch.is_empty());
        assert_eq!(sudo_switch_apply(&mut p, "k", pm_vault::SudoMode::On).unwrap_err().code, "BAD_REQUEST");
        assert_eq!(sudo_switch_apply(&mut p, "k", pm_vault::SudoMode::Off).unwrap().mode, "off", "关闭总是可以");
        assert_eq!(sudo_switch_apply(&mut p, "nope", pm_vault::SudoMode::On).unwrap_err().code, "UNKNOWN_CREDENTIAL");
    }

    /// sudo 口令的来源：默认不代入；登录条目打开时代入它自己的；只作 sudo 的条目优先；
    /// 只作 sudo 的条目不参与登录选择，两个只作 sudo 的同样具体时报 AMBIGUOUS。
    #[test]
    fn sudo_source_prefers_the_sudo_only_entry() {
        let mut p = pm_vault::Payload {
            entries: vec![entry("login", "LOGINPW", "203.0.113.9"), entry("hci-sudo", "SUDOPW", "203.0.113.9")],
            ..Default::default()
        };
        // 两个口令条目同样具体：登录选择 AMBIGUOUS
        assert_eq!(http::ssh_credentials(&p, None, "203.0.113.9", 22).unwrap_err().code, "AMBIGUOUS");
        assert_eq!(http::sudo_source(&p, Some("login"), "203.0.113.9", 22).unwrap(), http::SudoSource::None, "默认关闭");
        p.set_sudo_mode("login", pm_vault::SudoMode::On);
        assert_eq!(http::sudo_source(&p, Some("login"), "203.0.113.9", 22).unwrap(), http::SudoSource::Login);
        p.set_sudo_mode("hci-sudo", pm_vault::SudoMode::Only);
        let (k, pw) = http::ssh_credentials(&p, None, "203.0.113.9", 22).unwrap();
        assert_eq!((k.is_none(), pw.map(|e| e.name)), (true, Some("login".to_string())), "只作 sudo 的不参与登录");
        match http::sudo_source(&p, None, "203.0.113.9", 22).unwrap() {
            http::SudoSource::Only(s) => assert_eq!(s.as_str(), "SUDOPW", "只作 sudo 的优先于登录条目自己的口令"),
            other => panic!("{other:?}"),
        }
        assert_eq!(http::ssh_credentials(&p, Some("hci-sudo"), "203.0.113.9", 22).unwrap_err().code, "BAD_REQUEST");
        // 私钥登录 + 只作 sudo：登录用私钥，sudo 用口令
        p.entries.retain(|e| e.name != "login");
        p.entries.push(key("k", "203.0.113.9"));
        let (k, pw) = http::ssh_credentials(&p, None, "203.0.113.9", 22).unwrap();
        assert_eq!((k.map(|e| e.name), pw.is_none()), (Some("k".to_string()), true));
        assert!(matches!(http::sudo_source(&p, None, "203.0.113.9", 22).unwrap(), http::SudoSource::Only(_)));
        assert!(http::sudo_available(&p, None, "203.0.113.9", 22) && !http::sudo_available(&p, None, "198.51.100.1", 22));
        // 第二个只作 sudo 的条目同样具体：只有要用 sudo 时才报 AMBIGUOUS，登录不受影响
        p.entries.push(entry("hci-sudo2", "SUDOPW2", "203.0.113.9"));
        p.set_sudo_mode("hci-sudo2", pm_vault::SudoMode::Only);
        assert_eq!(http::sudo_source(&p, None, "203.0.113.9", 22).unwrap_err().code, "AMBIGUOUS");
        assert!(http::ssh_credentials(&p, None, "203.0.113.9", 22).is_ok());
        // Debug 不显示口令
        assert_eq!(format!("{:?}", http::SudoSource::Only(Zeroizing::new("SUDOPW".into()))), "Only(…)");
    }
}
