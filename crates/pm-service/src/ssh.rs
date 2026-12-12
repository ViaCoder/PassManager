//! SSH 执行器（内置 russh，取代 sshpass）。
//!
//! - 首次连接记录主机密钥；之后主机密钥变化时**在认证之前**中止，不发送任何认证数据。
//! - 认证：同一主机同时匹配私钥条目与口令条目时，先用私钥（公钥认证，ecdsa-sha2-nistp384 / ed25519 / rsa 等）；
//!   失败且服务器仍提供 password / keyboard-interactive 时，才用口令条目（先 password，再 keyboard-interactive）。
//!   多字段条目使用名为 `password` 的字段。
//! - sudo：命令以 `sudo ` 开头、条目打开了 sudo 开关（或主机有"只作 sudo 口令"的条目）时，口令只交给 sudo 自己
//!   （`sudo -k -S` 从 stdin 读一行后直接执行命令），命令的 stdin 是 /dev/null：免口令的 sudo 或 root 账号不读口令时，
//!   口令也不会落进命令的输入。开头可以带 `-u`、`-g`、`-E`、`-H`、`--preserve-env`；整条只有 `-v` / `-l` 时只检查口令。
//!   其他选项和不带命令的写法直接拒绝。没有可用的口令时 `sudo` 命令原样执行。见 `parse_sudo`、`SUDO_WRAP`。
//! - 算法偏好：密钥交换优先 mlkem768x25519-sha256（后量子混合），其次 ecdh-sha2-nistp384，再兼容 curve25519；
//!   加密优先 aes256-gcm@openssh.com；主机密钥优先 ssh-mldsa44-ed25519（ML-DSA-44 + Ed25519 后量子混合签名，
//!   OpenSSH 10.6 起），其次 ecdsa-sha2-nistp384 等；公钥认证同样支持 ssh-mldsa44-ed25519 私钥。
//!   （russh 默认不编入 sntrup761x25519-sha512，对只提供它与 nistp384 的旧主机会协商 ecdh-sha2-nistp384。）
//! - 输出与下载内容全部脱敏。
//! - 跳板：目标写成 `跳板>目标`（各自是 `[<引用名>/]user@host[:port]`，只支持一级）。先用跳板自己的凭据登录跳板，
//!   再经跳板的 direct-tcpip 通道与目标做完整的 SSH 握手与认证：目标的主机密钥照常核对，跳板只转发密文。
//! - 经客户端网络（只在 Agent 显式要求时，`Request::ViaClient`，见 `dial.rs`）：发起请求的客户端替服务器建立 TCP 连接，
//!   SSH 握手、主机密钥核对与认证仍在这里端到端完成；主机密钥和直连时一样首次记录、变化时拒绝。

use std::sync::{Arc, Mutex};
use std::time::Duration;

use pm_proto::SshResult;
use pm_vault::Entry;
use russh::ChannelMsg;
use russh::client::{self, Handle, KeyboardInteractiveAuthResponse};
use russh::keys::PublicKeyOrCertificate;
use russh::keys::{HashAlg, PrivateKeyWithHashAlg, PublicKey};
use zeroize::Zeroizing;

use crate::redact::Redactor;
use crate::{ApiErr, err};

const MAX_OUTPUT: usize = 8 * 1024 * 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);
const EXEC_TIMEOUT: Duration = Duration::from_secs(600);

/// 解析后的 SSH 目标。
#[derive(Debug, PartialEq, Eq)]
pub struct Dest {
    /// 可选的凭据引用名（同一主机有多个凭据时使用）。
    pub name: Option<String>,
    pub user: String,
    pub host: String,
    pub port: u16,
}

/// 解析 `[<引用名>/]user@host[:port]`；IPv6 写成 `user@[::1]:22`。省略 user 时为 root，省略端口时为 22。
pub fn parse_target(t: &str) -> Result<Dest, ApiErr> {
    let bad = || err("BAD_REQUEST", format!("invalid target \"{t}\"; use user@host or user@host:port"));
    let t = t.trim();
    let (name, rest) = match t.split_once('/') {
        Some((n, r)) if !n.is_empty() && !n.contains('@') => (Some(n.to_string()), r),
        Some(_) => return Err(bad()),
        None => (None, t),
    };
    let (user, hostport) = match rest.rsplit_once('@') {
        Some((u, h)) if !u.is_empty() => (u.to_string(), h),
        Some(_) => return Err(bad()),
        None => ("root".to_string(), rest),
    };
    let (host, port) = if let Some(v6) = hostport.strip_prefix('[') {
        let (h, after) = v6.split_once(']').ok_or_else(bad)?;
        let port = match after.strip_prefix(':') {
            Some(p) => p.parse().map_err(|_| bad())?,
            None if after.is_empty() => 22,
            None => return Err(bad()),
        };
        (h.to_string(), port)
    } else if hostport.matches(':').count() == 1 {
        let (h, p) = hostport.split_once(':').unwrap();
        (h.to_string(), p.parse().map_err(|_| bad())?)
    } else {
        (hostport.to_string(), 22)
    };
    let host = pm_vault::domain::normalize_host(&host);
    if !pm_vault::domain::valid_target_host(&host) || !valid_user(&user) {
        return Err(bad());
    }
    Ok(Dest { name, user, host, port })
}

/// 用户名只是数据：只接受常见字符，不能以 `-` 开头（OpenSSH 10.3、10.6 也开始校验 -J 与命令行上的用户名，
/// 防止 `$`、`\`、换行之类进入 shell 或配置展开；这里经 `passmanager run` 会交给真实的 ssh）。
fn valid_user(user: &str) -> bool {
    !user.is_empty()
        && user.len() <= 64
        && !user.starts_with('-')
        && user.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+' | b'@'))
}

/// 解析 `[跳板>]目标`：返回（跳板, 目标）。只支持一级跳板。
pub fn parse_route(t: &str) -> Result<(Option<Dest>, Dest), ApiErr> {
    match t.trim().split_once('>') {
        None => Ok((None, parse_target(t)?)),
        Some((_, d)) if d.contains('>') => Err(err("BAD_REQUEST", "only one jump host is supported: write jumpuser@jumphost>user@host")),
        Some((j, d)) => Ok((Some(parse_target(j)?), parse_target(d)?)),
    }
}

pub struct Target {
    pub host: String,
    pub port: u16,
    pub user: String,
    /// 私钥条目的私钥 PEM（先用它认证）。
    pub key: Option<Zeroizing<String>>,
    /// 口令条目的口令（多字段条目为 `password` 字段）；没有口令条目时为空。用于口令认证与 sudo。
    pub secret: Zeroizing<String>,
    pub auto_accept: bool,
}

impl Target {
    /// `key`：私钥条目；`pw`：口令条目（两者可以都有：先私钥，后口令）。
    pub fn from_entries(key: Option<&Entry>, pw: Option<&Entry>, host: &str, port: u16, user: &str) -> Self {
        Self {
            host: host.to_string(),
            port,
            user: user.to_string(),
            key: key.map(|k| k.secret.clone()),
            // 多行的口令每次随机取一行（同一次连接里登录与 sudo 用同一行）
            secret: pw.and_then(|e| e.password()).map(pm_vault::pick_value).unwrap_or_default(),
            auto_accept: key.is_some_and(|k| k.auto_accept_host_key),
        }
    }

    pub fn host_port(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }
}

pub struct Checker {
    expected: Option<String>,
    accept_change: bool,
    observed: Arc<Mutex<Option<(String, String)>>>,
}

/// 主机密钥能否继续：没有记录时首次信任；已记录时必须一致，或条目允许自动接受变化。
fn key_ok(expected: Option<&str>, fp: &str, accept_change: bool) -> bool {
    match expected {
        // 首次见到：记下
        None => true,
        // 已记录：一致，或允许自动接受变化
        Some(e) => e == fp || accept_change,
    }
}

/// 连接失败后，如果是因为主机密钥和记录不一致（并且不自动接受），返回观察到的指纹；否则 None（普通的连接错误）。
fn rejected_key(expected: Option<&str>, observed: Option<(String, String)>, auto_accept: bool) -> Option<String> {
    // 握手没走到主机密钥那一步：不是密钥的问题
    let (_, fp) = observed?;
    match expected {
        Some(exp) if exp != fp && !auto_accept => Some(fp),
        _ => None,
    }
}

/// 经哪里连到目标。
pub enum Via<'a> {
    /// 服务器直接连。
    Direct,
    /// 经已认证的跳板会话；名称（`host:port`）用于错误信息。
    Jump(&'a Handle<Checker>, &'a str),
    /// 一条已经建立好的连接，和写进错误信息的路径说明：服务器先试过、已经连上的 TCP 连接（说明为空），
    /// 或客户端送来的转发连接（" via the client's network"，只承载 SSH 自己加密的字节）。
    Stream(crate::dial::DialStream, &'static str),
}

fn fingerprint(k: &PublicKey) -> (String, String) {
    (k.algorithm().to_string(), k.fingerprint(HashAlg::Sha256).to_string())
}

impl client::Handler for Checker {
    type Error = russh::Error;

    async fn check_server_key(&mut self, key: &PublicKeyOrCertificate) -> Result<bool, Self::Error> {
        let (algo, fp) = match key {
            PublicKeyOrCertificate::PublicKey { key, .. } => fingerprint(key),
            PublicKeyOrCertificate::Certificate(c) => fingerprint(&PublicKey::from(c.public_key().clone())),
        };
        let ok = key_ok(self.expected.as_deref(), &fp, self.accept_change);
        *self.observed.lock().unwrap() = Some((algo, fp));
        Ok(ok)
    }
}

pub enum Connected {
    Session {
        handle: Handle<Checker>,
        observed: Option<(String, String)>,
    },
    /// 主机密钥和记录不一致（没有发送任何认证数据）。
    PinMismatch {
        observed: String,
    },
}

/// 一次 SSH 会话：目标会话，以及经跳板时仍需保持的跳板会话。
pub struct Session {
    pub handle: Handle<Checker>,
    jump: Option<Handle<Checker>>,
}

impl Session {
    pub fn new(handle: Handle<Checker>, jump: Option<Handle<Checker>>) -> Self {
        Self { handle, jump }
    }
}

/// 连接并认证。`expected_pin` 为已记录的主机密钥指纹；`via` 见 [`Via`]：经跳板时走跳板的 direct-tcpip 通道，
/// 给了已建立的连接时直接在它上面握手。
pub async fn connect_on(t: &Target, expected_pin: Option<String>, via: Via<'_>) -> Result<Connected, ApiErr> {
    let observed = Arc::new(Mutex::new(None));
    let checker = Checker { expected: expected_pin.clone(), accept_change: t.auto_accept, observed: observed.clone() };
    let config = Arc::new(client_config());
    // 错误信息里说明走的是哪条路
    let through = match &via {
        Via::Direct => String::new(),
        Via::Jump(_, name) => format!(" via {name}"),
        Via::Stream(_, label) => label.to_string(),
    };
    let open = async move {
        match via {
            Via::Direct => client::connect(config, (t.host.as_str(), t.port), checker).await,
            Via::Jump(jump, _) => {
                // 跳板替我们连到目标的 TCP 端口；之后的 SSH 握手、主机密钥核对与认证都在这条通道里端到端完成。
                let ch = jump.channel_open_direct_tcpip(t.host.clone(), u32::from(t.port), "127.0.0.1", 0).await?;
                client::connect_stream(config, ch.into_stream(), checker).await
            }
            // 已经连上目标的 TCP 端口（服务器自己的，或客户端转发的）：SSH 握手同样在这里端到端完成。
            Via::Stream(stream, _) => client::connect_stream(config, stream, checker).await,
        }
    };
    let conn = tokio::time::timeout(CONNECT_TIMEOUT, open).await;
    let mut handle = match conn {
        Err(_) => return Err(err("UPSTREAM_ERROR", format!("SSH connection to {}{through} timed out", t.host_port()))),
        Ok(Err(e)) => {
            let obs = observed.lock().unwrap().clone();
            // 因为主机密钥和记录不一致：交给调用方记进"待确认"；否则是普通的连接错误
            if let Some(observed) = rejected_key(expected_pin.as_deref(), obs, t.auto_accept) {
                return Ok(Connected::PinMismatch { observed });
            }
            return Err(err("UPSTREAM_ERROR", format!("SSH connection to {}{through} failed: {e}", t.host_port())));
        }
        Ok(Ok(h)) => h,
    };
    // 先私钥；失败后只有服务器仍提供口令方式时才回退到口令条目。
    let mut authed = false;
    let mut password_offered = true;
    if let Some(pem) = &t.key {
        let key = russh::keys::decode_secret_key(pem, None)
            .map_err(|_| err("BAD_CREDENTIAL", "the stored private key could not be parsed (encrypted keys are not supported)"))?;
        // RSA 签名的哈希：照服务器宣告的选，但从不用 SHA-1（见 rsa_hash）。其他类型的密钥忽略这个值。
        let hash = rsa_hash(handle.best_supported_rsa_hash().await.ok().flatten());
        match handle.authenticate_publickey(t.user.clone(), PrivateKeyWithHashAlg::new(Arc::new(key), Some(hash))).await {
            Ok(client::AuthResult::Success) => authed = true,
            Ok(client::AuthResult::Failure { remaining_methods, .. }) => {
                password_offered =
                    remaining_methods.iter().any(|m| matches!(m, russh::MethodKind::Password | russh::MethodKind::KeyboardInteractive));
            }
            Err(_) => password_offered = false,
        }
    }
    if !authed && password_offered && !t.secret.is_empty() {
        let pw_ok = handle.authenticate_password(t.user.clone(), t.secret.to_string()).await.map(|r| r.success()).unwrap_or(false);
        authed = pw_ok || keyboard_interactive(&mut handle, &t.user, &t.secret).await;
    }
    if !authed {
        let _ = handle.disconnect(russh::Disconnect::ByApplication, "", "").await;
        return Err(err("AUTH_REJECTED", format!("SSH authentication as {} on {} was rejected", t.user, t.host_port())));
    }
    let obs = observed.lock().unwrap().clone();
    Ok(Connected::Session { handle, observed: obs })
}

/// RSA 私钥登录用的签名哈希。`advertised` 是 russh 从服务器的 server-sig-algs 里选出的结果：
/// `Some(Some(h))` 表示服务器宣告了 rsa-sha2-512 或 rsa-sha2-256，照它选；
/// `Some(None)`（只宣告了 SHA-1 的 ssh-rsa）和 `None`（没有宣告）都改用 rsa-sha2-512（RFC 8332，OpenSSH 7.2 起支持），
/// 不签 SHA-1：SHA-1 已能构造选择前缀碰撞，OpenSSH 8.8 起默认拒绝 ssh-rsa。
fn rsa_hash(advertised: Option<Option<HashAlg>>) -> HashAlg {
    match advertised {
        // 服务器明确宣告的 SHA-2 算法。
        Some(Some(h)) => h,
        // 其余情况一律 SHA-512。
        _ => HashAlg::Sha512,
    }
}

/// 客户端算法偏好（见模块说明）。
pub fn client_config() -> client::Config {
    use std::borrow::Cow;
    let mut preferred = russh::Preferred::DEFAULT.clone();
    preferred.kex = Cow::Owned(vec![
        russh::kex::MLKEM768X25519_SHA256,
        russh::kex::ECDH_SHA2_NISTP384,
        russh::kex::CURVE25519,
        russh::kex::CURVE25519_PRE_RFC_8731,
        russh::kex::ECDH_SHA2_NISTP521,
        russh::kex::ECDH_SHA2_NISTP256,
        russh::kex::DH_G16_SHA512,
        russh::kex::DH_G14_SHA256,
        russh::kex::EXTENSION_SUPPORT_AS_CLIENT,
        russh::kex::EXTENSION_OPENSSH_STRICT_KEX_AS_CLIENT,
    ]);
    let mut ciphers = vec![russh::cipher::AES_256_GCM];
    ciphers.extend(preferred.cipher.iter().filter(|c| **c != russh::cipher::AES_256_GCM).cloned());
    preferred.cipher = Cow::Owned(ciphers);
    let mut macs = vec![russh::mac::HMAC_SHA512_ETM];
    macs.extend(preferred.mac.iter().filter(|m| **m != russh::mac::HMAC_SHA512_ETM).cloned());
    preferred.mac = Cow::Owned(macs);
    // 主机密钥：后量子混合签名排第一（按客户端顺序协商；服务器同时有旧主机密钥时也选它）
    let pq = russh::keys::Algorithm::MlDsa44Ed25519;
    let mut keys = vec![pq.clone()];
    keys.extend(preferred.key.iter().filter(|k| **k != pq).cloned());
    preferred.key = Cow::Owned(keys);
    client::Config { inactivity_timeout: Some(Duration::from_secs(120)), preferred, ..Default::default() }
}

/// 解析 OpenSSH 私钥并返回公钥指纹（`算法 SHA256:…`）。加密的私钥不接受。错误信息不包含私钥内容。
pub fn key_fingerprint(pem: &str) -> Result<String, String> {
    let key = russh::keys::decode_secret_key(pem, None)
        .map_err(|_| "无法解析 SSH 私钥（需要未加密的 OpenSSH / PEM 私钥；加密私钥请先用 ssh-keygen -p 去掉口令）".to_string())?;
    let pubk = key.public_key();
    Ok(format!("{} {}", pubk.algorithm(), pubk.fingerprint(HashAlg::Sha256)))
}

async fn keyboard_interactive(handle: &mut Handle<Checker>, user: &str, secret: &str) -> bool {
    let Ok(mut resp) = handle.authenticate_keyboard_interactive_start(user.to_string(), None).await else { return false };
    for _ in 0..4 {
        match resp {
            KeyboardInteractiveAuthResponse::Success => return true,
            KeyboardInteractiveAuthResponse::Failure { .. } => return false,
            KeyboardInteractiveAuthResponse::InfoRequest { prompts, .. } => {
                let answers = prompts.iter().map(|_| secret.to_string()).collect();
                match handle.authenticate_keyboard_interactive_respond(answers).await {
                    Ok(r) => resp = r,
                    Err(_) => return false,
                }
            }
        }
    }
    false
}

pub(crate) fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}

/// sudo 的包装脚本（经 `sh -c 脚本 pm-sudo 命令 [选项…]` 执行，`$1` 是命令，其余是 `parse_sudo` 认可的选项）：
/// 1. 读出第一行（口令），经管道交给 `sudo -k -S -p '' 选项…`，sudo 验证后直接执行命令。只调用一次 sudo，不靠认证缓存：
///    `-k` 让 sudo 不用也不更新缓存（`man sudo`："will not update the user's cached credentials"），
///    所以执行完不留可复用的认证，`timestamp_timeout=0` 的主机也照常工作。
///    rc.34 先 `sudo -k -S -v` 再 `sudo -n` 执行：`-k` 让第一步不写缓存，第二步总是报 "a password is required"。
/// 2. sudo 执行的 sh 先把自己的 stdin 换成 /dev/null，再执行命令：sudo 不需要口令时（NOPASSWD 或本来就是 root）
///    口令留在管道里，命令也读不到。
/// 3. 退出码与命令相同；口令错误时是 sudo 的退出码，命令不执行。printf 是 sh 的内建命令，口令不会出现在进程参数里。
const SUDO_WRAP: &str = r#"IFS= read -r p; c=$1; shift; printf '%s\n' "$p" | sudo -k -S -p '' "$@" -- sh -c 'exec </dev/null; exec sh -c "$1"' pm-sudo "$c"; s=$?; unset p; exit "$s""#;

/// 只检查口令或列出权限（`sudo -v`、`sudo -l`、`sudo -ll`，`$@` 就是这个选项）：口令同样经管道交给 `sudo -k -S`，
/// 不执行任何命令，也不留认证缓存。口令正确时退出码 0，错误时非 0。
const SUDO_CHECK_WRAP: &str = r#"IFS= read -r p; printf '%s\n' "$p" | sudo -k -S -p '' "$@"; s=$?; unset p; exit "$s""#;

/// `sudo ` 后面那部分解析出来的用法：`opts` 是交给 sudo 的选项（逐个引用后放在 `-p ''` 之后）；
/// `command` 是以 root（或 `-u` 指定的账号）执行的命令，原样交给 `sh -c`；为 None 时只检查（`-v` / `-l` / `-ll`）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SudoPlan {
    pub opts: Vec<String>,
    pub command: Option<String>,
}

/// 命令里可能有敏感内容：用完清零（和原来的 `Zeroizing` 命令一样）。
impl Drop for SudoPlan {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.opts.zeroize();
        self.command.zeroize();
    }
}

/// sudo 支持的写法，出错时附在说明里。
const SUDO_USAGE: &str = "supported: sudo [-u USER] [-g GROUP] [-E] [-H] [--preserve-env[=VARS]] [--] COMMAND, or sudo -v / sudo -l / sudo -ll alone; for several commands use sudo sh -c '...'";

/// 解析 `sudo ` 后面的部分：只认开头的几个选项，命令原样保留。其余选项（`-i`、`-s`、`-e`、`-b` 等）与没有命令的写法
/// 一律拒绝：不带命令的 `-i` / `-s` 会开一个读 stdin 的 shell，遇到免口令的 sudo 时会把口令那一行当命令读走。
pub fn parse_sudo(rest: &str) -> Result<SudoPlan, ApiErr> {
    // 账号名、组名：字母数字和 . _ # -，不能以 - 开头（#数字 是 uid / gid）
    let name_ok = |v: &str| !v.is_empty() && !v.starts_with('-') && v.chars().all(|c| c.is_ascii_alphanumeric() || "._#-".contains(c));
    // 环境变量列表：字母数字、下划线和逗号
    let env_ok = |v: &str| !v.is_empty() && v.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == ',');
    // 出错时只显示选项的前 32 个字符
    let bad = |tok: &str, why: &str| err("BAD_REQUEST", format!("sudo {} {why}; {SUDO_USAGE}", tok.chars().take(32).collect::<String>()));
    let whole = rest.trim();
    // 整条只有 -v / -l / -ll：只检查，不执行命令
    if matches!(whole, "-v" | "--validate" | "-l" | "--list" | "-ll") {
        return Ok(SudoPlan { opts: vec![whole.to_string()], command: None });
    }
    let mut opts = Vec::new();
    let mut s = rest.trim_start();
    while s.starts_with('-') {
        // 取出一个以空白分隔的选项
        let end = s.find(char::is_whitespace).unwrap_or(s.len());
        let tok = &s[..end];
        let after = s[end..].trim_start();
        match tok {
            // -- 之后都是命令
            "--" => {
                s = after;
                break;
            }
            "-E" | "-H" | "--preserve-env" => {
                opts.push(tok.to_string());
                s = after;
            }
            // -u / -g 后面跟一个名字
            "-u" | "-g" => {
                let e = after.find(char::is_whitespace).unwrap_or(after.len());
                if !name_ok(&after[..e]) {
                    return Err(bad(tok, "needs a plain user or group name"));
                }
                opts.push(tok.to_string());
                opts.push(after[..e].to_string());
                s = after[e..].trim_start();
            }
            _ if tok.strip_prefix("--user=").or_else(|| tok.strip_prefix("--group=")).is_some_and(name_ok) => {
                opts.push(tok.to_string());
                s = after;
            }
            _ if tok.strip_prefix("--preserve-env=").is_some_and(env_ok) => {
                opts.push(tok.to_string());
                s = after;
            }
            _ => return Err(bad(tok, "is not supported here")),
        }
    }
    if s.trim().is_empty() {
        return Err(bad(whole, "needs a command (an interactive shell is not supported)"));
    }
    Ok(SudoPlan { opts, command: Some(s.to_string()) })
}

/// 远端要执行的命令行：按 `SudoPlan` 套上 `SUDO_WRAP`（执行命令）或 `SUDO_CHECK_WRAP`（只检查）。口令另经 stdin 交给它。
pub fn sudo_line(plan: &SudoPlan) -> String {
    let mut line = match &plan.command {
        Some(c) => format!("sh -c {} pm-sudo {}", shell_quote(SUDO_WRAP), shell_quote(c)),
        None => format!("sh -c {} pm-sudo", shell_quote(SUDO_CHECK_WRAP)),
    };
    for o in &plan.opts {
        line.push(' ');
        line.push_str(&shell_quote(o));
    }
    line
}

/// 执行命令行 `command`（经 sudo 时是 `sudo_line` 的结果）。`sudo` 是要交给 sudo 的口令：有值时一行写进 stdin。
pub async fn exec(handle: &Handle<Checker>, command: &str, sudo: Option<&str>, redactor: &Redactor) -> Result<SshResult, ApiErr> {
    let mut ch = handle.channel_open_session().await.map_err(|e| err("UPSTREAM_ERROR", format!("open channel: {e}")))?;
    ch.exec(true, command.as_bytes()).await.map_err(|e| err("UPSTREAM_ERROR", format!("exec: {e}")))?;
    if let Some(pw) = sudo {
        let line = Zeroizing::new(format!("{pw}\n"));
        let _ = ch.data_bytes(line.as_bytes().to_vec()).await;
    }
    let _ = ch.eof().await;
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut code = None;
    let mut truncated = false;
    let read = async {
        while let Some(msg) = ch.wait().await {
            match msg {
                ChannelMsg::Data { data } => append(&mut stdout, &data, &mut truncated),
                ChannelMsg::ExtendedData { data, ext: 1 } => append(&mut stderr, &data, &mut truncated),
                ChannelMsg::ExitStatus { exit_status } => code = Some(exit_status as i32),
                ChannelMsg::Close => break,
                _ => {}
            }
        }
    };
    if tokio::time::timeout(EXEC_TIMEOUT, read).await.is_err() {
        truncated = true;
    }
    let (o, _) = redactor.redact(&stdout);
    let (e, _) = redactor.redact(&stderr);
    Ok(SshResult { exit_code: code, stdout: String::from_utf8_lossy(&o).into(), stderr: String::from_utf8_lossy(&e).into(), truncated })
}

fn append(buf: &mut Vec<u8>, data: &[u8], truncated: &mut bool) {
    if buf.len() + data.len() > MAX_OUTPUT {
        let room = MAX_OUTPUT.saturating_sub(buf.len());
        buf.extend_from_slice(&data[..room]);
        *truncated = true;
    } else {
        buf.extend_from_slice(data);
    }
}

async fn sftp(handle: &Handle<Checker>) -> Result<russh_sftp::client::SftpSession, ApiErr> {
    let ch = handle.channel_open_session().await.map_err(|e| err("UPSTREAM_ERROR", format!("open channel: {e}")))?;
    ch.request_subsystem(true, "sftp").await.map_err(|e| err("UPSTREAM_ERROR", format!("sftp subsystem: {e}")))?;
    russh_sftp::client::SftpSession::new(ch.into_stream()).await.map_err(|e| err("UPSTREAM_ERROR", format!("sftp: {e}")))
}

pub async fn upload(handle: &Handle<Checker>, remote_path: &str, data: &[u8]) -> Result<(), ApiErr> {
    use russh_sftp::protocol::OpenFlags;
    use tokio::io::AsyncWriteExt;
    let s = sftp(handle).await?;
    let e = |x: russh_sftp::client::error::Error| err("UPSTREAM_ERROR", format!("upload {remote_path}: {x}"));
    // 创建或截断目标文件（SftpSession::write 只用 WRITE 标志，不会创建/截断）。
    let mut f = s.open_with_flags(remote_path, OpenFlags::CREATE | OpenFlags::TRUNCATE | OpenFlags::WRITE).await.map_err(e)?;
    f.write_all(data).await.map_err(|x| err("UPSTREAM_ERROR", format!("upload {remote_path}: {x}")))?;
    f.shutdown().await.map_err(|x| err("UPSTREAM_ERROR", format!("upload {remote_path}: {x}")))?;
    let _ = s.close().await;
    Ok(())
}

/// 上传并指定权限（托管证书的私钥用 0600）：创建时就带上权限，不会先以默认权限落盘。
pub async fn upload_mode(handle: &Handle<Checker>, remote_path: &str, data: &[u8], mode: u32) -> Result<(), ApiErr> {
    use russh_sftp::protocol::{FileAttributes, OpenFlags};
    use tokio::io::AsyncWriteExt;
    let s = sftp(handle).await?;
    let e = |x: russh_sftp::client::error::Error| err("UPSTREAM_ERROR", format!("upload {remote_path}: {x}"));
    let attrs = FileAttributes { permissions: Some(mode), ..FileAttributes::empty() };
    let mut f = s
        .open_with_flags_and_attributes(remote_path, OpenFlags::CREATE | OpenFlags::TRUNCATE | OpenFlags::WRITE, attrs)
        .await
        .map_err(e)?;
    f.write_all(data).await.map_err(|x| err("UPSTREAM_ERROR", format!("upload {remote_path}: {x}")))?;
    f.shutdown().await.map_err(|x| err("UPSTREAM_ERROR", format!("upload {remote_path}: {x}")))?;
    // 已存在的文件不会因 CREATE 改权限：再设一次，保证结果是 mode
    let _ = s.set_metadata(remote_path, FileAttributes { permissions: Some(mode), ..FileAttributes::empty() }).await;
    let _ = s.close().await;
    Ok(())
}

/// 删除远端文件（不存在也算成功）。
pub async fn remove(handle: &Handle<Checker>, remote_path: &str) -> Result<(), ApiErr> {
    let s = sftp(handle).await?;
    let r = match s.remove_file(remote_path).await {
        Ok(()) => Ok(()),
        Err(russh_sftp::client::error::Error::Status(st)) if st.status_code == russh_sftp::protocol::StatusCode::NoSuchFile => Ok(()),
        Err(e) => Err(err("UPSTREAM_ERROR", format!("remove {remote_path}: {e}"))),
    };
    let _ = s.close().await;
    r
}

pub async fn download(handle: &Handle<Checker>, remote_path: &str) -> Result<Vec<u8>, ApiErr> {
    let s = sftp(handle).await?;
    // 先检查大小，避免读入超大文件。
    if let Ok(m) = s.metadata(remote_path).await
        && m.size.unwrap_or(0) > pm_proto::MAX_FILE as u64
    {
        return Err(err("TOO_LARGE", "remote file exceeds 64 MiB"));
    }
    let data = s.read(remote_path).await.map_err(|e| err("UPSTREAM_ERROR", format!("download {remote_path}: {e}")))?;
    let _ = s.close().await;
    if data.len() > pm_proto::MAX_FILE {
        return Err(err("TOO_LARGE", "remote file exceeds 64 MiB"));
    }
    Ok(data)
}

/// 断开会话：先断目标，再断跳板。
pub async fn close(s: Session) {
    disconnect(s.handle).await;
    if let Some(j) = s.jump {
        disconnect(j).await;
    }
}

pub async fn disconnect(handle: Handle<Checker>) {
    let _ = handle.disconnect(russh::Disconnect::ByApplication, "", "").await;
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RSA 签名哈希：服务器宣告什么 SHA-2 就用什么；只宣告 ssh-rsa 或什么都没宣告时用 SHA-512，从不返回 SHA-1。
    #[test]
    fn rsa_hash_never_sha1() {
        assert_eq!(rsa_hash(Some(Some(HashAlg::Sha512))), HashAlg::Sha512);
        assert_eq!(rsa_hash(Some(Some(HashAlg::Sha256))), HashAlg::Sha256);
        assert_eq!(rsa_hash(Some(None)), HashAlg::Sha512, "只宣告 ssh-rsa");
        assert_eq!(rsa_hash(None), HashAlg::Sha512, "没有 server-sig-algs");
    }

    /// 口令条目有多行时，一次连接取其中一行（登录与 sudo 共用）；私钥整个保留。
    #[test]
    fn target_takes_one_password_line() {
        let ent = |secret: &str| pm_vault::Entry {
            name: "h".into(),
            secret: Zeroizing::new(secret.into()),
            domains: vec!["host.example.com".into()],
            note: String::new(),
            self_signed: false,
            auto_accept_host_key: false,
            created: 0,
            updated: 0,
            fields: vec![],
            host_keys: vec![],
            ops: vec!["ssh".into()],
        };
        let pw = ent("pw-one\npw-two");
        let key = ent("-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\n");
        let mut seen = std::collections::BTreeSet::new();
        for _ in 0..40 {
            let t = Target::from_entries(Some(&key), Some(&pw), "host.example.com", 22, "root");
            assert!(t.secret.as_str() == "pw-one" || t.secret.as_str() == "pw-two");
            assert_eq!(t.key.as_deref().map(|k| k.as_str()), Some(key.secret.as_str()));
            seen.insert(t.secret.to_string());
        }
        assert_eq!(seen.len(), 2);
        // 没有口令条目：空
        assert!(Target::from_entries(Some(&key), None, "host.example.com", 22, "root").secret.is_empty());
    }

    /// sudo 的口令只交给 sudo：用一个假的 sudo 跑真正的包装脚本。假 sudo 照真 sudo 的规则：`-S` 从 stdin 读一行口令，
    /// 带 `-k` 时不记认证缓存，所以 `-n` 永远拿不到缓存（MODE=pw 时报 "a password is required"）；MODE=nopw 时不读口令。
    /// 不管 sudo 读不读口令，命令自己读 stdin 都只能读到空；口令错误时命令不执行；退出码原样返回。
    /// rc.34 的包装（先 -v 再 -n）在这个假 sudo 上失败，说明测试抓得到那个错误。
    #[cfg(unix)]
    #[test]
    fn sudo_wrap_keeps_password_from_command() {
        use std::io::Write;
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let fake = dir.path().join("sudo");
        std::fs::write(
            &fake,
            concat!(
                "#!/bin/sh\n",
                "S=; N=; V=\n",
                "U=; L=\n",
                "while [ $# -gt 0 ]; do case \"$1\" in -k|-E|-H|--preserve-env*) ;; -S) S=1;; -n) N=1;; -v) V=1;; -l|-ll) L=1;; -u|-g) shift; U=\"$U $1\";; -p) shift;; --) shift; break;; *) break;; esac; shift; done\n",
                "if [ \"$MODE\" = pw ]; then\n",
                "  if [ -n \"$N\" ]; then echo 'sudo: a password is required' >&2; exit 1; fi\n",
                "  [ -n \"$S\" ] || { echo 'sudo: a terminal is required' >&2; exit 1; }\n",
                "  IFS= read -r x || x=\n",
                "  [ \"$x\" = right ] || { echo 'Sorry, try again.' >&2; exit 1; }\n",
                "fi\n",
                "[ -n \"$U\" ] && echo \"as:$U\" >&2\n",
                "[ -n \"$V\" ] && exit 0\n",
                "[ -n \"$L\" ] && { echo listed; exit 0; }\n",
                "[ $# -gt 0 ] || exit 0\n",
                "exec \"$@\"\n",
            ),
        )
        .unwrap();
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
        let path = format!("{}:{}", dir.path().display(), std::env::var("PATH").unwrap_or_default());
        // 像 exec 一样：命令行交给 sh，口令一行写进 stdin，然后关闭
        let run_line = |line: &str, mode: &str, pw: &str| {
            let mut c = std::process::Command::new("sh")
                .args(["-c", line])
                .env("PATH", &path)
                .env("MODE", mode)
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            let _ = c.stdin.take().unwrap().write_all(format!("{pw}\n").as_bytes());
            let o = c.wait_with_output().unwrap();
            (o.status.code(), String::from_utf8_lossy(&o.stdout).to_string(), String::from_utf8_lossy(&o.stderr).to_string())
        };
        let run = |mode: &str, pw: &str, cmd: &str| {
            let (code, out, _) = run_line(&sudo_line(&parse_sudo(cmd).unwrap()), mode, pw);
            (code, out)
        };
        // 免口令（NOPASSWD 或 root）与要口令：命令都执行，且读不到口令
        for mode in ["nopw", "pw"] {
            assert_eq!(run(mode, "right", "cat; echo end"), (Some(0), "end\n".into()), "{mode}");
            assert_eq!(run(mode, "right", "rev"), (Some(0), String::new()), "{mode}");
            assert_eq!(run(mode, "right", "id >/dev/null && echo ok"), (Some(0), "ok\n".into()), "{mode}");
        }
        // 口令错误：命令不执行，返回 sudo 的退出码，sudo 的提示照常出现在 stderr
        let (code, out, errs) = run_line(&sudo_line(&parse_sudo("echo ran").unwrap()), "pw", "wrong");
        assert_eq!((code, out.as_str()), (Some(1), ""));
        assert!(errs.contains("Sorry, try again."), "{errs}");
        // 退出码与命令相同；命令里的引号原样保留
        assert_eq!(run("nopw", "right", "echo 'a b'; exit 7"), (Some(7), "a b\n".into()));
        assert_eq!(run("pw", "right", "echo 'a b'; exit 7"), (Some(7), "a b\n".into()));
        // 对照：rc.34 的包装（-k -v 之后 -n）在要口令时报 "a password is required"，命令不执行
        let rc34 = r#"IFS= read -r p; printf '%s\n' "$p" | sudo -k -S -p '' -v; s=$?; unset p; [ "$s" -eq 0 ] || exit "$s"; sudo -n -- sh -c "$1" </dev/null; s=$?; sudo -k; exit "$s""#;
        let old = format!("sh -c {} pm-sudo {}", shell_quote(rc34), shell_quote("echo ran"));
        let (code, out, errs) = run_line(&old, "pw", "right");
        assert_eq!((code, out.as_str()), (Some(1), ""));
        assert!(errs.contains("a password is required"), "{errs}");
        // 新包装只调用一次 sudo，不用 -n 或 -v（不靠认证缓存）
        assert_eq!(SUDO_WRAP.matches("| sudo ").count(), 1, "只调用一次 sudo（pm-sudo 只是 $0 的名字）");
        assert!(!SUDO_WRAP.contains(" -n") && !SUDO_WRAP.contains(" -v"));
        // 带选项：选项交给 sudo，命令照样读不到口令
        let (code, out, errs) = run_line(&sudo_line(&parse_sudo("-u bob -E -- cat; echo end").unwrap()), "nopw", "right");
        assert_eq!((code, out.as_str()), (Some(0), "end\n"));
        assert!(errs.contains("as: bob"), "{errs}");
        let (code, _, errs) = run_line(&sudo_line(&parse_sudo("-u bob -g staff echo ran").unwrap()), "pw", "wrong");
        assert_eq!(code, Some(1));
        assert!(errs.contains("Sorry, try again."), "{errs}");
        // 只检查：-v 口令正确 0、错误 1；-l 列出
        let v = sudo_line(&parse_sudo("-v").unwrap());
        assert_eq!(run_line(&v, "pw", "right").0, Some(0));
        let (code, _, errs) = run_line(&v, "pw", "wrong");
        assert_eq!(code, Some(1));
        assert!(errs.contains("Sorry, try again."), "{errs}");
        assert_eq!(run_line(&sudo_line(&parse_sudo("-l").unwrap()), "pw", "right").1, "listed\n");
        assert_eq!(SUDO_CHECK_WRAP.matches("| sudo ").count(), 1);
    }

    #[test]
    fn parse_sudo_accepts_only_safe_options() {
        let plan =
            |o: &[&str], c: Option<&str>| SudoPlan { opts: o.iter().map(|s| s.to_string()).collect(), command: c.map(str::to_string) };
        // 没有选项：命令原样（引号、管道都保留）
        assert_eq!(parse_sudo("systemctl restart x").unwrap(), plan(&[], Some("systemctl restart x")));
        assert_eq!(parse_sudo("  sh -c 'cd /x && y' ").unwrap(), plan(&[], Some("sh -c 'cd /x && y' ")));
        // 认可的选项
        assert_eq!(parse_sudo("-u bob id -u").unwrap(), plan(&["-u", "bob"], Some("id -u")));
        assert_eq!(parse_sudo("-u #1000 -g www-data -E -H id").unwrap(), plan(&["-u", "#1000", "-g", "www-data", "-E", "-H"], Some("id")));
        assert_eq!(
            parse_sudo("--user=bob --group=adm --preserve-env=PATH,HOME env").unwrap(),
            plan(&["--user=bob", "--group=adm", "--preserve-env=PATH,HOME"], Some("env"))
        );
        assert_eq!(parse_sudo("--preserve-env -- -weird-name arg").unwrap(), plan(&["--preserve-env"], Some("-weird-name arg")));
        // 只检查
        for m in ["-v", "--validate", "-l", "--list", "-ll", " -v "] {
            assert_eq!(parse_sudo(m).unwrap(), plan(&[m.trim()], None), "{m}");
        }
        // 拒绝：交互 shell、编辑、后台、其他选项、没有命令、名字不规矩、-v 再带命令
        for bad in [
            "-i",
            "-s",
            "-i id",
            "-s id",
            "-e /etc/x",
            "-b id",
            "-n id",
            "-k id",
            "-S id",
            "-p x id",
            "-h host id",
            "-C 3 id",
            "-D /tmp id",
            "-R /x id",
            "-T 5 id",
            "-U bob -l",
            "-A id",
            "-K",
            "-iu bob",
            "-EH id",
            "-u",
            "-u bob",
            "-u 'bob' id",
            "-u -E id",
            "-u $(x) id",
            "--user=a;b id",
            "--preserve-env=A=B id",
            "-E",
            "--",
            "",
            "-v id",
            "-l id",
            "-u bob -v",
        ] {
            let e = parse_sudo(bad).unwrap_err();
            assert_eq!(e.code, "BAD_REQUEST", "{bad}");
            assert!(e.message.contains("supported:"), "{bad}: {}", e.message);
        }
        // 出错说明只带选项的前 32 个字符
        let long = format!("-x{} id", "a".repeat(100));
        assert!(!parse_sudo(&long).unwrap_err().message.contains(&"a".repeat(40)));
        // 命令行：选项逐个引用放在后面，命令只出现一次
        let l = sudo_line(&parse_sudo("-u bob echo 'hi'").unwrap());
        assert!(l.ends_with(&format!("pm-sudo {} '-u' 'bob'", shell_quote("echo 'hi'"))), "{l}");
        assert!(sudo_line(&parse_sudo("-v").unwrap()).ends_with("pm-sudo '-v'"));
    }

    #[test]
    fn targets_are_data_not_patterns() {
        for ok in [
            "root@db1.example.com",
            "deploy.bot@198.51.100.7:2222",
            "a-b_c+d@db1.example.com",
            "x/root@[2001:db8::1]:22",
            "db1.example.com",
        ] {
            assert!(parse_target(ok).is_ok(), "{ok}");
        }
        for bad in [
            "root@*.example.com",
            "root@a,b.example.com",
            "root@$(id).example.com",
            "root@-oProxyCommand=x",
            "-oProxyCommand=x@db1.example.com",
            "$USER@db1.example.com",
            "a\\b@db1.example.com",
            "a\nb@db1.example.com",
            "`id`@db1.example.com",
            "a;b@db1.example.com",
        ] {
            assert!(parse_target(bad).is_err(), "{bad}");
        }
        assert!(valid_user("git") && valid_user("a@b") && !valid_user("") && !valid_user("-x") && !valid_user(&"a".repeat(65)));
    }

    #[test]
    fn targets() {
        let d = |n: Option<&str>, u: &str, h: &str, p: u16| Dest { name: n.map(str::to_string), user: u.into(), host: h.into(), port: p };
        assert_eq!(parse_target("deploy@db1.example.com").unwrap(), d(None, "deploy", "db1.example.com", 22));
        assert_eq!(parse_target("deploy@db1.example.com:2222").unwrap(), d(None, "deploy", "db1.example.com", 2222));
        assert_eq!(parse_target("db1.example.com").unwrap(), d(None, "root", "db1.example.com", 22));
        assert_eq!(parse_target("ops/deploy@DB1.example.com").unwrap(), d(Some("ops"), "deploy", "db1.example.com", 22));
        assert_eq!(parse_target("u@[::1]:2200").unwrap(), d(None, "u", "::1", 2200));
        assert_eq!(parse_target("u@::1").unwrap(), d(None, "u", "::1", 22));
        assert!(parse_target("@host").is_err());
        assert!(parse_target("u@host:abc").is_err());
        assert!(parse_target("u@").is_err());
        assert!(parse_target("u@a>b").is_err());
    }

    #[test]
    fn host_keys_are_trusted_on_first_use_and_changes_refused() {
        // 首次信任；一致可以；不一致只有条目允许时才接受
        assert!(key_ok(None, "SHA256:a", false));
        assert!(key_ok(Some("SHA256:a"), "SHA256:a", false));
        assert!(!key_ok(Some("SHA256:a"), "SHA256:b", false));
        assert!(key_ok(Some("SHA256:a"), "SHA256:b", true));
    }

    #[test]
    fn rejected_keys_report_the_new_fingerprint() {
        let seen = || Some(("ecdsa-sha2-nistp384".to_string(), "SHA256:b".to_string()));
        // 不一致、不自动接受：给出新指纹
        assert_eq!(rejected_key(Some("SHA256:a"), seen(), false).as_deref(), Some("SHA256:b"));
        // 允许自动接受、首次、一致、或握手没走到主机密钥：都不是密钥的问题
        assert!(rejected_key(Some("SHA256:a"), seen(), true).is_none());
        assert!(rejected_key(None, seen(), false).is_none());
        assert!(rejected_key(Some("SHA256:b"), seen(), false).is_none());
        assert!(rejected_key(Some("SHA256:a"), None, false).is_none());
    }

    #[test]
    fn routes() {
        let d = |n: Option<&str>, u: &str, h: &str, p: u16| Dest { name: n.map(str::to_string), user: u.into(), host: h.into(), port: p };
        assert_eq!(parse_route("deploy@db1.example.com").unwrap(), (None, d(None, "deploy", "db1.example.com", 22)));
        assert_eq!(
            parse_route("root@198.51.100.1>deploy@db1.example.com:2222").unwrap(),
            (Some(d(None, "root", "198.51.100.1", 22)), d(None, "deploy", "db1.example.com", 2222))
        );
        assert_eq!(
            parse_route("jumppw/root@[2001:db8::1]:2200>ops/u@db2.example.com").unwrap(),
            (Some(d(Some("jumppw"), "root", "2001:db8::1", 2200)), d(Some("ops"), "u", "db2.example.com", 22))
        );
        assert!(parse_route("a@j1>b@j2>c@db").is_err(), "只支持一级跳板");
        assert!(parse_route(">u@db").is_err());
        assert!(parse_route("u@j>").is_err());
    }
}
