//! 服务器模式（局域网在线版）的 root 命令：`init`、`login`、`show --label`、`token`、`status`、`lock`/`unlock`、`reseal`、
//! 以及 systemd 的 `ExecStartPre=+… service-prepare` 中服务器模式的部分。只支持 Linux。

use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::time::Duration;

use pm_platform::seal::linux::{self as sl, CredKind, METHOD_HOST, METHOD_TPM};
use pm_platform::seal::{self, Sealer};
use pm_platform::service_files::{
    EXIT_CONFIG, EXIT_TRANSIENT, LINUX_TMPFILES_PATH, LINUX_UNIT_PATH, linux_server_tmpfiles, linux_server_unit,
};
use pm_platform::{InstallInfo, Layout, Mode, ServerConfig};
use pm_proto::{Client, EnrollView, Hello, PROTO_V, PendingEnrollView, Request, ServerStatusView, TokenView};
use pm_service::server_files as sf;
use pm_vault::Vault;
use zeroize::Zeroizing;

use crate::install::fail;

pub const BIN: &str = "/usr/local/bin/PassManager";
pub const SVC: &str = "passmanager";
/// 开机时等待 TPM（swtpm 套接字或 /dev/tpmrm0）出现的上限。
pub const TPM_WAIT: Duration = Duration::from_secs(60);

const GREEN: &str = "\x1b[32m";
const YELLOW: &str = "\x1b[33m";
const RED: &str = "\x1b[1;31m";
const RESET: &str = "\x1b[0m";

/// 服务器命令使用的布局：`PASSMANAGER_HOME`（测试）时为用户模式，否则系统模式。
pub fn layout() -> Layout {
    if std::env::var_os("PASSMANAGER_HOME").is_some() { Layout::user() } else { Layout::system() }
}

fn need_root(l: &Layout) -> Result<(), String> {
    if l.mode == Mode::System && !pm_platform::process::is_elevated() {
        return Err("需要 root 权限（在服务器上以 root 运行，例如经 SSH 密钥登录后执行）。".into());
    }
    Ok(())
}

fn run(cmd: &str, args: &[&str]) -> Result<String, String> {
    let out = Command::new(cmd).args(args).output().map_err(|e| format!("{cmd}: {e}"))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into())
    } else {
        Err(format!("{cmd} {}: {}", args.join(" "), String::from_utf8_lossy(&out.stderr).trim()))
    }
}

fn chown_mode(p: &Path, uid: u32, gid: u32, mode: u32) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    nix::unistd::chown(p, Some(nix::unistd::Uid::from_raw(uid)), Some(nix::unistd::Gid::from_raw(gid)))
        .map_err(|e| format!("chown {}: {e}", p.display()))?;
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).map_err(|e| format!("chmod {}: {e}", p.display()))
}

fn service_ids() -> Option<(u32, u32)> {
    nix::unistd::User::from_name(SVC).ok().flatten().map(|u| (u.uid.as_raw(), u.gid.as_raw()))
}

/// 把服务账户读写的文件交还给服务账户（root 创建或修改之后）。
fn give_back(l: &Layout) -> Result<(), String> {
    if l.mode != Mode::System {
        return Ok(());
    }
    let (uid, gid) = service_ids().ok_or("服务账户 passmanager 不存在")?;
    chown_mode(&l.data_dir, uid, gid, 0o700)?;
    for p in sf::owned_paths(l) {
        if p.is_dir() {
            chown_mode(&p, uid, gid, 0o700)?;
        } else if p.exists() {
            chown_mode(&p, uid, gid, 0o600)?;
        }
    }
    Ok(())
}

// ---------------- init ----------------

pub use crate::server_opts::{InitOpts, merge_config};

/// 选择封存方式：沿用已有的；否则 TPM 可用时 L3（host+tpm2），有 systemd-creds 时 L2，都没有时 L1（文件）。
fn choose_sealer(l: &Layout, prev: Option<&InstallInfo>) -> (Box<dyn Sealer>, Option<String>) {
    if let Some(p) = prev
        && let Some(s) = seal::by_method(&p.seal_method, l)
        && s.is_provisioned()
    {
        return (s, None);
    }
    if l.mode == Mode::User {
        return (Box::new(seal::file::FileSealer::new(l)), Some("测试/用户模式：设备密钥只受文件权限保护。".into()));
    }
    seal::best_available(l)
}

pub fn init(o: InitOpts) -> ExitCode {
    match init_inner(&o) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => fail(e),
    }
}

fn init_inner(o: &InitOpts) -> Result<(), String> {
    let l = layout();
    need_root(&l)?;
    pm_crypto::selftest::run_all().map_err(|e| format!("密码学自检失败：{e}"))?;
    let prev = InstallInfo::load(&l).ok();
    let cfg = merge_config(prev.as_ref().and_then(|p| p.server.clone()), o);
    cfg.validate()?;
    sl::set_tpm_socket(cfg.tpm_socket.clone().map(Into::into));
    let ports = if cfg.single_port() {
        format!("单端口 {}", cfg.web_port)
    } else {
        format!("网页 {} / Agent {}", cfg.web_port, cfg.agent_port)
    };
    let allow = if cfg.allow.is_empty() { String::new() } else { format!("，以及 {}", cfg.allow.join(", ")) };
    println!("== 初始化 PassManager 服务器（{}，{ports}，只允许局域网 {}{allow}）==", cfg.domain, cfg.lan.join(", "));
    if let Some(t) = &cfg.tang {
        println!("Tang：网页端口的 /tang/ 转发到本机 tangd {t}");
    }
    if let Some(a) = &cfg.admin_allow {
        println!("管理界面只允许：{}（/tang/ 与 /a/ 不受影响）", a.join(", "));
    }
    // 防火墙（inet passmanager 表）由 install-server.sh 生成，init 只改应用内的来源检查。
    if o.allow.is_some() && l.mode == Mode::System {
        println!("注意：允许列表只在应用内生效；防火墙请用同样的 --allow 重新运行 install-server.sh（它整体替换 inet passmanager 表）");
    }

    std::fs::create_dir_all(&l.data_dir).map_err(|e| e.to_string())?;
    if l.mode == Mode::System {
        if service_ids().is_none() {
            run(
                "useradd",
                &["--system", "--user-group", "--home-dir", "/nonexistent", "--no-create-home", "--shell", "/usr/sbin/nologin", SVC],
            )?;
        }
        let (uid, gid) = service_ids().ok_or("创建服务账户失败")?;
        chown_mode(&l.data_dir, uid, gid, 0o700)?;
        println!("  · 服务账户：{SVC}");
    }

    let (sealer, l1_reason) = choose_sealer(&l, prev.as_ref());
    if !sealer.is_provisioned() {
        let key = Zeroizing::new(pm_crypto::rng::random_array::<32>().map_err(|e| e.to_string())?);
        let mut rand = |b: &mut [u8]| pm_crypto::rng::fill(b).map_err(std::io::Error::other);
        sealer.seal(&key, &mut rand).map_err(|e| format!("封存设备密钥失败：{e}"))?;
    }
    if sealer.method() == seal::file::METHOD && l.mode == Mode::System {
        let (uid, gid) = service_ids().ok_or("服务账户不存在")?;
        chown_mode(&l.data_dir.join("device.key"), uid, gid, 0o600)?;
    }
    let dk = sealer.unseal().map_err(|e| format!("无法解封设备密钥：{e}"))?;
    println!("  · 设备密钥：{}（{}）", seal::level_label(sealer.level()), sealer.describe());
    if let Some(r) = &l1_reason {
        println!("  {RED}{}{RESET} {r}", seal::L1_WARNING);
    }

    let keys = sf::ensure_server_keys(&l, &dk)?;
    println!("  · 内层通道密钥（ML-KEM-1024 + Classic McEliece 6688128），指纹 {}", pm_net::enroll::fpr_text(&keys.fingerprint()));

    if o.cf_token_stdin {
        let mut line = Zeroizing::new(String::new());
        std::io::stdin().read_line(&mut line).map_err(|e| format!("读取 Cloudflare token 失败：{e}"))?;
        sf::store_cf_token(&l, &dk, &line)?;
        println!("  · Cloudflare token 已用设备密钥封存");
    }

    let vault = l.vault_path();
    if vault.exists() || pm_vault::store::backup_path(&vault).exists() {
        Vault::open_device_only(&vault, &dk, sealer.level()).map_err(|e| format!("已有的密码库无法以无口令模式打开：{e}"))?;
        println!("  · 密码库已存在（无口令模式），保持不变");
    } else {
        Vault::create_device_only(&vault, &dk, sealer.level()).map_err(|e| format!("创建密码库失败：{e}"))?;
        println!("  · 已创建无口令密码库（ML-KEM-1024 + McEliece 双层加密，IKM = 设备密钥）");
    }

    let info = InstallInfo {
        mode: l.mode,
        client_user: "root".into(),
        client_uid: Some(0),
        client_gid: None,
        client_sid: None,
        service_user: if l.mode == Mode::System {
            SVC.into()
        } else {
            prev.as_ref().map(|p| p.service_user.clone()).unwrap_or_else(|| "user".into())
        },
        seal_method: sealer.method().into(),
        seal_level: sealer.level(),
        binary: if l.mode == Mode::System {
            BIN.into()
        } else {
            std::env::current_exe().map(|p| p.display().to_string()).unwrap_or_default()
        },
        server: Some(cfg.clone()),
    };
    info.store(&l).map_err(|e| e.to_string())?;

    if !o.skip_acme && !cfg.acme_directory.is_empty() {
        println!("  · 申请 / 检查 TLS 证书（Let's Encrypt DNS-01）……");
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().map_err(|e| e.to_string())?;
        let certs = pm_net::tls::CertStore::new();
        match rt.block_on(pm_service::online::renew_if_needed(&l, &cfg, &dk, &certs, false)) {
            Ok(true) => println!("    {GREEN}证书已签发{RESET}"),
            Ok(false) => println!("    证书仍在有效期内"),
            Err(e) => println!("    {YELLOW}证书申请失败（服务启动后会按退避自动重试）：{e}{RESET}"),
        }
    }
    give_back(&l)?;

    if l.mode == Mode::System && Path::new("/run/systemd/system").exists() {
        let mut out = std::fs::File::create(LINUX_TMPFILES_PATH).map_err(|e| e.to_string())?;
        std::io::Write::write_all(&mut out, linux_server_tmpfiles(&info, &l).as_bytes()).map_err(|e| e.to_string())?;
        // 与安装脚本相同：tss，以及只对组开放的 swtpm 套接字及其目录的组（不能只写 tss，否则会覆盖安装脚本的设置）。
        let groups = sl::service_tpm_groups().join(" ");
        std::fs::write(LINUX_UNIT_PATH, linux_server_unit(&info, &l, Some(groups.as_str()).filter(|g| !g.is_empty())))
            .map_err(|e| e.to_string())?;
        chown_mode(Path::new(LINUX_TMPFILES_PATH), 0, 0, 0o644)?;
        chown_mode(Path::new(LINUX_UNIT_PATH), 0, 0, 0o644)?;
        run("systemd-tmpfiles", &["--create", LINUX_TMPFILES_PATH])?;
        let _ = crate::install::run_harden(&l, &info, crate::install::HardenMode::Fix);
        run("systemctl", &["daemon-reload"])?;
        run("systemctl", &["enable", "passmanager.service"])?;
        if !o.no_start {
            run("systemctl", &["restart", "passmanager.service"])?;
            println!("  · 已启动 passmanager.service");
        }
    }
    println!("\n{GREEN}完成。{RESET}接下来：");
    println!("  passmanager login              # 输出网页的一次性登录链接（2 分钟有效）");
    println!("  passmanager show --label <名称> # 为一台 Agent 机器生成接入说明与一次性注册码（10 分钟有效）");
    println!("  passmanager status             # 查看状态（封存等级、证书、令牌）");
    if sealer.level() < 3 {
        println!(
            "当前为 {}。有可用的 TPM（/dev/tpmrm0，或用 --tpm-socket 配置的 swtpm 套接字）后运行 passmanager reseal 升级到 L3。",
            seal::level_label(sealer.level())
        );
    }
    Ok(())
}

// ---------------- 与运行中服务的 root 会话 ----------------

fn root_client() -> Result<Client, pm_proto::ApiError> {
    let l = layout();
    if let Err(e) = need_root(&l) {
        return Err(pm_proto::ApiError::new("FORBIDDEN", e));
    }
    Client::connect_at(&pm_platform::Layout::detect_client().socket, &Hello::Root { v: PROTO_V })
}

fn root_call<T: serde::de::DeserializeOwned>(req: Request) -> Result<T, String> {
    let mut c = root_client().map_err(|e| e.message)?;
    c.call_as(&req).map_err(|e| format!("{}: {}", e.code, e.message))
}

pub fn login(auto: bool) -> ExitCode {
    match root_call::<String>(if auto { Request::AutoLoginLink } else { Request::LoginLink }) {
        Ok(url) => {
            println!("{url}");
            eprintln!("（2 分钟内有效，只能使用一次{}）", if auto { "；打开即登录" } else { "；打开后点击\"登录\"。" });
            ExitCode::SUCCESS
        }
        Err(e) => fail(e),
    }
}

/// 是否可以作为服务器上的 root 管理（`show --label` 据此决定是否生成注册码）。
pub fn is_admin() -> bool {
    need_root(&layout()).is_ok()
}

/// `passmanager show --label`：新建一次性注册码并打印给 AI Agent 的接入说明（标准输出只有这段文字）。
pub fn show_code(label: &str, lang: &str) -> ExitCode {
    match root_call::<pm_proto::AgentSetupView>(Request::AgentSetup { label: label.into(), lang: lang.into() }) {
        Ok(v) => {
            print!("{}", v.text);
            eprintln!(
                "（注册码 {} 分钟内有效、只能使用一次；可用 passmanager token revoke {} 或在网页\"Agent 令牌\"页作废。）",
                v.expires_in_secs / 60,
                v.id
            );
            ExitCode::SUCCESS
        }
        Err(e) => fail(e),
    }
}

/// `passmanager show --label --url`：只打印 `pm-enroll://…` 注册码（从源码构建的客户端用 `enroll` 注册）。
pub fn show_url(label: &str) -> ExitCode {
    match root_call::<EnrollView>(Request::EnrollCreate { label: label.into() }) {
        Ok(v) => {
            println!("{}", v.url);
            eprintln!(
                "（一次性注册码，{} 分钟内有效、只能使用一次；在 Agent 机器上运行：passmanager enroll '<注册码>'。可用 passmanager token revoke {} 作废。）",
                v.expires_in_secs / 60,
                v.id
            );
            ExitCode::SUCCESS
        }
        Err(e) => fail(e),
    }
}

/// `passmanager import`：从标准输入导入密钥，经本地 root 会话交给运行中的服务。
pub fn import(o: crate::import::ImportOpts) -> ExitCode {
    use std::io::IsTerminal;
    let l = layout();
    if let Err(e) = need_root(&l) {
        return fail(e);
    }
    let data = if std::io::stdin().is_terminal() {
        if !o.interactive {
            return fail(
                "标准输入是终端：请用管道或重定向传入密钥（例如 passmanager import --name x < 文件），或加 --interactive 以不回显方式输入。",
            );
        }
        match crate::import::prompt_interactive(&o) {
            Ok(d) => d,
            Err(e) => return fail(e),
        }
    } else {
        match crate::import::read_limited(std::io::stdin().lock()) {
            Ok(d) => d,
            Err(e) => return fail(e),
        }
    };
    let (input, bytes) = match crate::import::build_entry(&o, &data) {
        Ok(x) => x,
        Err(e) => return fail(e),
    };
    drop(data);
    let k = input.domains.len();
    let name = input.name.clone();
    let mut c = match root_client() {
        Ok(c) => c,
        Err(e) => return fail(e.message),
    };
    let exists = match c.call_as::<Vec<pm_proto::EntryView>>(&Request::Entries) {
        Ok(list) => list.iter().any(|e| e.name == name),
        Err(e) => return fail(import_err(&e)),
    };
    if exists && !o.replace {
        return fail(format!("条目 {name} 已存在（要替换请加 --replace）"));
    }
    let req = if exists { Request::UpdateEntry { original: name.clone(), entry: input } } else { Request::AddEntry { entry: input } };
    match c.call(&req) {
        Ok(v) => {
            println!("已导入 {name}（{bytes} 字节，{k} 个域名）");
            if let Some(w) = crate::import::note_warning(&o.note) {
                eprintln!("警告：{w}");
            }
            if let Some(fp) = v.get("public_key").and_then(|x| x.as_str()) {
                println!("公钥指纹：{fp}");
            }
            if k == 0 {
                println!("提示：没有绑定域名，在网页里添加域名之前 Agent 无法使用这个条目。");
            }
            ExitCode::SUCCESS
        }
        Err(e) => fail(import_err(&e)),
    }
}

/// `passmanager update`（服务器上的 root）：只改绑定、用途与备注，不涉及密钥。
/// `passmanager alias list`：只给服务器上的 root，会显示真实地址。
pub fn alias_list() -> ExitCode {
    if let Err(e) = need_root(&layout()) {
        return fail(e);
    }
    match root_call::<Vec<pm_proto::AliasView>>(Request::Aliases) {
        Ok(list) => {
            for a in &list {
                // 真实地址只在网页管理里看（服务端对 root 已经换成 alias://），这里只列别名与备注
                println!("alias://{}\t{}", a.name, a.note);
            }
            println!("共 {} 个别名", list.len());
            ExitCode::SUCCESS
        }
        Err(e) => fail(e),
    }
}

/// `passmanager alias add`：新增或替换。
pub fn alias_add(name: String, url: String, note: String) -> ExitCode {
    if let Err(e) = need_root(&layout()) {
        return fail(e);
    }
    match root_call::<pm_proto::AliasView>(Request::PutAlias { name, url, note }) {
        Ok(a) => {
            println!("已保存：alias://{}（这台主机不能再被 Agent 直接访问；真实地址只在网页管理里显示）", a.name);
            ExitCode::SUCCESS
        }
        Err(e) => fail(e),
    }
}

/// `passmanager alias remove`：删除后这台主机恢复直接访问。
pub fn alias_remove(name: String) -> ExitCode {
    if let Err(e) = need_root(&layout()) {
        return fail(e);
    }
    match root_call::<serde_json::Value>(Request::DeleteAlias { name: name.clone() }) {
        Ok(_) => {
            println!("已删除：{name}");
            ExitCode::SUCCESS
        }
        Err(e) => fail(e),
    }
}

/// 一份策略的文字形式（`relay list` 与 `relay set` 的输出；不含任何密钥）。
pub fn relay_text(p: &pm_proto::RelayPolicyView) -> String {
    let lim = |n: u64| if n == 0 { "不限".to_string() } else { n.to_string() };
    let state = match (p.off, p.open) {
        (true, _) => "已关闭",
        (false, true) => "已开启，不限制路径",
        (false, false) => "已开启，按规则放行",
    };
    let mut out = format!("{}（{state}）\n  认证头：{}\n", p.entry, p.auth);
    for a in &p.allow {
        out.push_str(&format!("  允许：{a}\n"));
    }
    for r in &p.require {
        out.push_str(&format!("  请求体：{r}\n"));
    }
    if !p.response_headers.is_empty() {
        out.push_str(&format!("  额外响应头：{}\n", p.response_headers.join(", ")));
    }
    out.push_str(&format!(
        "  每次运行：{} 个请求、{} 字节；每 24 小时：{} 个请求、{} 字节",
        lim(p.max_requests_run),
        lim(p.max_bytes_run),
        lim(p.max_requests_day),
        lim(p.max_bytes_day)
    ));
    out
}

/// `passmanager relay list`
pub fn relay_list() -> ExitCode {
    if let Err(e) = need_root(&layout()) {
        return fail(e);
    }
    match root_call::<Vec<pm_proto::RelayPolicyView>>(Request::RelayPolicies) {
        Ok(list) => {
            for p in &list {
                println!("{}", relay_text(p));
            }
            println!("共 {} 份中继策略", list.len());
            ExitCode::SUCCESS
        }
        Err(e) => fail(e),
    }
}

/// `passmanager relay set`：新增或替换。
pub fn relay_set(policy: pm_proto::RelayPolicyView) -> ExitCode {
    if let Err(e) = need_root(&layout()) {
        return fail(e);
    }
    match root_call::<pm_proto::RelayPolicyView>(Request::PutRelayPolicy { policy }) {
        Ok(p) => {
            println!("已保存：\n{}", relay_text(&p));
            ExitCode::SUCCESS
        }
        Err(e) => fail(e),
    }
}

/// `passmanager relay on|off`：打开或关闭中继（名字可以写 alias://别名）。
pub fn relay_switch(name: String, on: bool) -> ExitCode {
    if let Err(e) = need_root(&layout()) {
        return fail(e);
    }
    match root_call::<pm_proto::RelayPolicyView>(Request::RelaySwitch { entry: name, on }) {
        Ok(p) if p.off && p.allow.is_empty() && !p.open => {
            println!("{} 没有中继策略，本来就是关闭的", p.entry);
            ExitCode::SUCCESS
        }
        Ok(p) => {
            println!("{}\n{}", if on { "已打开：" } else { "已关闭：" }, relay_text(&p));
            ExitCode::SUCCESS
        }
        Err(e) => fail(e),
    }
}

/// sudo 口令开关的文字形式（`passmanager sudo` 的输出）。
pub fn sudo_text(v: &pm_proto::SudoSwitchView) -> String {
    let how = match v.mode.as_str() {
        "on" => "已打开：用这个条目登录时，以 sudo 开头的命令自动代入它的口令",
        "only" => "只作 sudo 口令：不用于登录；连到它绑定的主机时，以 sudo 开头的命令自动代入它的口令",
        _ => "已关闭：以 sudo 开头的命令原样执行",
    };
    format!("{}：{how}", v.entry)
}

/// `passmanager sudo on|only|off <条目>`
pub fn sudo_switch(name: String, mode: String) -> ExitCode {
    if let Err(e) = need_root(&layout()) {
        return fail(e);
    }
    match root_call::<pm_proto::SudoSwitchView>(Request::SudoSwitch { entry: name, mode }) {
        Ok(v) => {
            println!("{}", sudo_text(&v));
            ExitCode::SUCCESS
        }
        Err(e) => fail(e),
    }
}

/// `passmanager relay remove`
pub fn relay_remove(name: String) -> ExitCode {
    if let Err(e) = need_root(&layout()) {
        return fail(e);
    }
    match root_call::<serde_json::Value>(Request::DeleteRelayPolicy { entry: name.clone() }) {
        Ok(_) => {
            println!("已删除 {name} 的中继策略");
            ExitCode::SUCCESS
        }
        Err(e) => fail(e),
    }
}

/// 一张托管证书的显示文本（不含任何密钥）。
fn cert_text(c: &pm_proto::ManagedCertView) -> String {
    let mut s = format!("{}\n  目标：{}\n  目录：{}\n  命令：{}\n", c.domain, c.target, c.dir, c.after);
    match c.not_after {
        Some(t) => s.push_str(&format!("  证书：到期 {}", fmt_ts(t))),
        None => s.push_str("  证书：还没有签出"),
    }
    match (c.not_after, c.delivered_not_after) {
        (Some(a), Some(b)) if a == b => s.push_str("，已投递\n"),
        (Some(_), _) => s.push_str("，未投递\n"),
        _ => s.push('\n'),
    }
    if c.last_attempt > 0 {
        s.push_str(&format!("  上次尝试：{}（连续失败 {} 次）\n", fmt_ts(c.last_attempt), c.failures));
    }
    if c.pending {
        s.push_str("  已排队立即续期\n");
    }
    if let Some(e) = &c.last_error {
        s.push_str(&format!("  {YELLOW}{e}{RESET}\n"));
    }
    s
}

/// `passmanager cert add`：保存配置，服务随即签发并投递。
pub fn cert_add(cert: pm_proto::ManagedCertView) -> ExitCode {
    if let Err(e) = need_root(&layout()) {
        return fail(e);
    }
    match root_call::<pm_proto::ManagedCertView>(Request::PutManagedCert { cert }) {
        Ok(c) => {
            print!("已保存，正在签发并投递（passmanager cert renew {} --wait 可等待结果）：\n{}", c.domain, cert_text(&c));
            ExitCode::SUCCESS
        }
        Err(e) => fail(e),
    }
}

/// `passmanager cert list`
pub fn cert_list() -> ExitCode {
    if let Err(e) = need_root(&layout()) {
        return fail(e);
    }
    match root_call::<Vec<pm_proto::ManagedCertView>>(Request::ManagedCerts) {
        Ok(list) => {
            for c in &list {
                print!("{}", cert_text(c));
            }
            println!("共 {} 张托管证书", list.len());
            ExitCode::SUCCESS
        }
        Err(e) => fail(e),
    }
}

/// `passmanager cert remove`
pub fn cert_remove(domain: String) -> ExitCode {
    if let Err(e) = need_root(&layout()) {
        return fail(e);
    }
    match root_call::<serde_json::Value>(Request::DeleteManagedCert { domain: domain.clone() }) {
        Ok(_) => {
            println!("已删除 {domain} 的托管证书配置与服务器上的证书文件");
            ExitCode::SUCCESS
        }
        Err(e) => fail(e),
    }
}

/// `passmanager cert renew`：排队立即续期；`--wait` 时每 3 秒查一次，直到这次处理结束（最多 5 分钟）。
pub fn cert_renew(domain: String, wait: bool) -> ExitCode {
    if let Err(e) = need_root(&layout()) {
        return fail(e);
    }
    let find = |list: Vec<pm_proto::ManagedCertView>| list.into_iter().find(|c| c.domain == domain.trim().to_ascii_lowercase());
    let before = match root_call::<Vec<pm_proto::ManagedCertView>>(Request::ManagedCerts).map(find) {
        Ok(Some(c)) => c.attempts,
        Ok(None) => return fail(format!("没有 {domain} 的托管证书")),
        Err(e) => return fail(e),
    };
    if let Err(e) = root_call::<serde_json::Value>(Request::RenewManagedCert { domain: domain.clone() }) {
        return fail(e);
    }
    if !wait {
        println!("已排队：{domain}（结果：passmanager cert list）");
        return ExitCode::SUCCESS;
    }
    let deadline = std::time::Instant::now() + Duration::from_secs(300);
    loop {
        std::thread::sleep(Duration::from_secs(3));
        match root_call::<Vec<pm_proto::ManagedCertView>>(Request::ManagedCerts).map(find) {
            Ok(Some(c)) if !c.pending && c.attempts > before => {
                print!("{}", cert_text(&c));
                return if c.last_error.is_none() { ExitCode::SUCCESS } else { ExitCode::from(1) };
            }
            Ok(Some(_)) => {}
            Ok(None) => return fail(format!("{domain} 的托管证书已被删除")),
            Err(e) => return fail(e),
        }
        if std::time::Instant::now() >= deadline {
            return fail("5 分钟内没有完成，稍后用 passmanager cert list 查看");
        }
    }
}

pub fn update(o: crate::import::UpdateOpts) -> ExitCode {
    let l = layout();
    if let Err(e) = need_root(&l) {
        return fail(e);
    }
    if o.add_domains.is_empty() && o.remove_domains.is_empty() && o.add_ops.is_empty() && o.remove_ops.is_empty() && o.note.is_none() {
        return fail("没有要修改的内容（--domain、--remove-domain、--add-op、--remove-op、--note）");
    }
    let mut c = match root_client() {
        Ok(c) => c,
        Err(e) => return fail(e.message),
    };
    let cur = match c.call_as::<Vec<pm_proto::EntryView>>(&Request::Entries) {
        Ok(list) => match list.into_iter().find(|e| e.name == o.name) {
            Some(e) => e,
            None => return fail(format!("条目 {} 不存在", o.name)),
        },
        Err(e) => return fail(import_err(&e)),
    };
    let (input, msgs) = match crate::import::apply_update(&o, &cur) {
        Ok(x) => x,
        Err(e) => return fail(e),
    };
    for m in msgs {
        println!("提示：{m}");
    }
    if let Some(w) = o.note.as_deref().and_then(crate::import::note_warning) {
        eprintln!("警告：{w}");
    }
    let k = input.domains.len();
    match c.call(&Request::UpdateEntry { original: o.name.clone(), entry: input }) {
        Ok(_) => {
            println!("已更新 {}（{k} 个域名；密钥未改动）", o.name);
            ExitCode::SUCCESS
        }
        Err(e) => fail(import_err(&e)),
    }
}

fn import_err(e: &pm_proto::ApiError) -> String {
    match e.code.as_str() {
        "LOCKED" => "密码库已锁定：先运行 passmanager unlock（或在网页解锁）".into(),
        "NOT_READY" => "安全检查未通过，密码库保持锁定：运行 passmanager status 查看".into(),
        "NOT_INITIALIZED" => "密码库尚未初始化：先运行 passmanager init".into(),
        _ => format!("{}: {}", e.code, e.message),
    }
}

pub fn token_list() -> ExitCode {
    let tokens: Result<Vec<TokenView>, _> = root_call(Request::Tokens);
    let pending: Result<Vec<PendingEnrollView>, _> = root_call(Request::Enrollments);
    match (tokens, pending) {
        (Ok(t), Ok(p)) => {
            println!("{:<10} {:<24} {:<20} 最后使用", "ID", "标签", "创建");
            for x in t {
                println!(
                    "{:<10} {:<24} {:<20} {}",
                    x.id,
                    x.label,
                    fmt_ts(x.created as i64),
                    x.last_used.map(|u| fmt_ts(u as i64)).unwrap_or_else(|| "从未".into())
                );
            }
            if !p.is_empty() {
                println!("\n未使用的注册码：");
                for x in p {
                    println!("{:<10} {:<24} 剩余 {} 秒", x.id, x.label, x.expires_in_secs);
                }
            }
            ExitCode::SUCCESS
        }
        (Err(e), _) | (_, Err(e)) => fail(e),
    }
}

pub fn token_revoke(id: &str) -> ExitCode {
    match root_call::<serde_json::Value>(Request::RevokeToken { id: id.into() })
        .or_else(|_| root_call(Request::EnrollCancel { id: id.into() }))
    {
        Ok(_) => {
            println!("已吊销 {id}（立即失效）");
            ExitCode::SUCCESS
        }
        Err(e) => fail(e),
    }
}

pub fn lock(unlock: bool) -> ExitCode {
    match root_call::<serde_json::Value>(if unlock { Request::Unlock } else { Request::Lock }) {
        Ok(_) => {
            println!(
                "{}",
                if unlock {
                    "已解锁"
                } else {
                    "已锁定（Agent 请求将得到 LOCKED，直到在网页或用 passmanager unlock 解锁）"
                }
            );
            ExitCode::SUCCESS
        }
        Err(e) => fail(e),
    }
}

/// 时间戳 → `YYYY-MM-DD HH:MM UTC`。
pub fn fmt_ts(ts: i64) -> String {
    let (y, m, d) = pm_web::civil(ts.div_euclid(86400));
    let s = ts.rem_euclid(86400);
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02} UTC", s / 3600, s % 3600 / 60)
}

pub fn status() -> ExitCode {
    let l = layout();
    let info = InstallInfo::load(&l).ok();
    if info.as_ref().and_then(|i| i.server.as_ref()).is_none() {
        // 不是服务器：Agent 端显示远程配置。
        return crate::remote::status();
    }
    match root_call::<ServerStatusView>(Request::ServerStatus) {
        Ok(s) => {
            print_status(&s);
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("{RED}无法连接服务：{e}{RESET}");
            eprintln!("查看日志：journalctl -u passmanager -n 50");
            ExitCode::from(1)
        }
    }
}

fn print_status(s: &ServerStatusView) {
    let yes = |b: bool, t: &str, f: &str| if b { format!("{GREEN}{t}{RESET}") } else { format!("{RED}{f}{RESET}") };
    if s.web_port == s.agent_port {
        println!("域名           {}（网页与 Agent 共用端口 :{}）", s.domain, s.web_port);
    } else {
        println!("域名           {}（网页 :{}，Agent :{}）", s.domain, s.web_port, s.agent_port);
    }
    println!("允许的网段     {}", s.lan.join(", "));
    if !s.allow.is_empty() {
        println!("允许列表       {}（只开放服务端口）", s.allow.join(", "));
    }
    if let Some(a) = &s.admin_allow {
        println!("管理界面来源   {}", a.join(", "));
    }
    println!(
        "密码库         {}，{}",
        if s.initialized { yes(!s.locked, "已解锁", "已锁定") } else { format!("{RED}未初始化{RESET}") },
        s.vault_mode
    );
    println!("设备密钥封存   {}（{}）", seal::level_label(s.level), s.seal_method);
    println!("TPM            {}；随机数源：{}", if s.tpm_device { "已发现" } else { "没有" }, s.tpm_rng);
    match s.cert_not_after {
        Some(t) => println!("TLS 证书       到期 {}", fmt_ts(t)),
        None => println!("TLS 证书       {RED}没有可用的证书{RESET}"),
    }
    if let Some(e) = &s.cert_error {
        println!("               {YELLOW}{e}{RESET}");
    }
    for c in &s.managed_certs {
        let state = match (c.not_after, c.delivered_not_after) {
            (Some(a), Some(b)) if a == b => format!("到期 {}，已投递", fmt_ts(a)),
            (Some(a), _) => format!("到期 {}，{RED}未投递{RESET}", fmt_ts(a)),
            (None, _) => format!("{RED}还没有签出{RESET}"),
        };
        println!("托管证书       {} → {}：{}", c.domain, c.target, state);
        if let Some(e) = &c.last_error {
            println!("               {YELLOW}{e}{RESET}");
        }
    }
    println!("Agent 令牌     {}（未使用的注册码 {}）", s.tokens, s.pending_enrollments);
    println!("内层公钥指纹   {}", s.server_key_fingerprint);
    if let Ok(sec) = root_call::<pm_proto::SecurityView>(Request::Security) {
        for w in &sec.warnings {
            println!("建议复查     {w}");
        }
    }
    println!("安全检查     {}", yes(s.ready, "全部通过", "未通过（库保持锁定，Agent 得到 NOT_READY）"));
    for i in &s.issues {
        println!("               {RED}✘{RESET} {i}");
    }
    if s.vault_recovered_from_backup {
        println!("{YELLOW}注意：主库文件损坏，已从 vault.pmv.bak 恢复（下次保存时修复）。{RESET}");
    }
}

// ---------------- reseal ----------------

/// L2 → L3：用 TPM（swtpm 套接字或 /dev/tpmrm0）+ 主机密钥重新封存设备密钥。
/// 步骤（每一步都可重复执行，断电后重新运行即可）：解密现有密文 → 用 host+tpm2 加密到 `.new` →
/// 检查文件头并解密比对 → 停止服务 → rename 替换 → 更新 install.json → 库文件头记为 L3 → 启动服务。
pub fn reseal() -> ExitCode {
    let l = layout();
    if let Err(e) = need_root(&l) {
        return fail(e);
    }
    let systemctl = |args: &[&str]| -> Result<(), String> {
        if l.mode == Mode::System && Path::new("/run/systemd/system").exists() { run("systemctl", args).map(|_| ()) } else { Ok(()) }
    };
    match reseal_with(&l, &systemctl) {
        Ok(msg) => {
            println!("{GREEN}{msg}{RESET}");
            ExitCode::SUCCESS
        }
        Err(e) => fail(e),
    }
}

pub fn reseal_with(l: &Layout, systemctl: &dyn Fn(&[&str]) -> Result<(), String>) -> Result<String, String> {
    let mut info = InstallInfo::load(l).map_err(|e| format!("读取安装信息失败：{e}"))?;
    if let Some(s) = &info.server {
        sl::set_tpm_socket(s.tpm_socket.clone().map(Into::into));
    }
    if info.seal_method != METHOD_HOST && info.seal_method != METHOD_TPM {
        return Err(format!("当前封存方式 {} 不支持 reseal（需要 systemd-creds）", info.seal_method));
    }
    let cred = l.data_dir.join("device-key.cred");
    let kind = sl::cred_file_kind(&cred).map_err(|e| format!("读取 {} 失败：{e}", cred.display()))?;
    if info.seal_method == METHOD_TPM && kind == CredKind::HostTpm2 {
        return Ok("已经是 L3（TPM + 主机密钥），无需操作。".into());
    }
    let tpm = sl::wait_for_tpm(Duration::ZERO, Duration::ZERO).map_err(|m| {
        format!("没有发现 TPM（{}）：需要 /dev/tpmrm0，或用 passmanager init --tpm-socket <路径> 配置 swtpm 套接字。", m.describe())
    })?;
    let dk = sl::decrypt_from(&cred).map_err(|e| format!("无法解开现有的设备密钥：{e}"))?;
    let mut new = cred.as_os_str().to_owned();
    new.push(".new");
    let new = PathBuf::from(new);
    sl::encrypt_to(&new, &dk, true).map_err(|e| format!("用 TPM 封存失败（{}）：{e}", tpm.describe()))?;
    let check = sl::decrypt_from(&new).map_err(|e| format!("新密文无法解开：{e}"))?;
    if sl::cred_file_kind(&new).ok() != Some(CredKind::HostTpm2) || *check != *dk {
        let _ = std::fs::remove_file(&new);
        return Err("新密文校验失败，未做任何修改。".into());
    }
    systemctl(&["stop", "passmanager.service"])?;
    std::fs::rename(&new, &cred).map_err(|e| e.to_string())?;
    info.seal_method = METHOD_TPM.into();
    info.seal_level = 3;
    info.store(l).map_err(|e| e.to_string())?;
    // 库文件头记为 L3：此后这个库在只有 L2 的环境里打不开（防降级）。
    let vault = l.vault_path();
    if vault.exists() {
        let mut v = Vault::open_device_only(&vault, &dk, 3).map_err(|e| format!("打开密码库失败：{e}"))?;
        v.upgrade_seal_level(3).map_err(|e| e.to_string())?;
        give_back(l)?;
    }
    systemctl(&["start", "passmanager.service"])?;
    Ok(format!(
        "已升级到 L3（{}）。注意：此后只有这块 TPM 能解开设备密钥；TPM 状态丢失或容器迁移到别的节点后库将永久无法打开。",
        tpm.describe()
    ))
}

// ---------------- service-prepare（服务器模式部分） ----------------

/// 以 root 在服务启动前运行：创建运行目录与密钥交接目录；L3 时有限次等待 TPM；
/// 解密设备密钥交给服务（服务账户 0400，读后即删）。
/// 返回 Err(退出码)：TPM 未出现、L3 解密失败按暂时性故障（75，systemd 重试）；
/// 主机密钥解密失败时不在这里失败，交给服务以 78 报告配置错误。
pub fn prepare(l: &Layout, info: &InstallInfo) -> Result<(), u8> {
    prepare_with(l, info, TPM_WAIT)
}

/// service-prepare 等不到 TPM 时的说明：区分权限问题（EACCES）、不存在（ENOENT）与拒绝连接（ECONNREFUSED）。
pub fn tpm_wait_message(m: &sl::TpmMissing, waited: Duration) -> String {
    if m.permission_denied() {
        format!("{} 秒内无法访问 TPM：{}。这是权限问题，不是 TPM 没有出现；稍后重试", waited.as_secs(), m.describe())
    } else {
        format!("TPM 在 {} 秒内不可用：{}，稍后重试", waited.as_secs(), m.describe())
    }
}

pub fn prepare_with(l: &Layout, info: &InstallInfo, tpm_wait: Duration) -> Result<(), u8> {
    let cfg = info.server.as_ref().ok_or(EXIT_CONFIG)?;
    sl::set_tpm_socket(cfg.tpm_socket.clone().map(Into::into));
    let ids = if l.mode == Mode::System { service_ids() } else { None };
    for (dir, mode) in [(&l.run_dir, 0o750), (&l.key_handoff_dir(), 0o700)] {
        let _ = std::fs::create_dir_all(dir);
        if let Some((uid, gid)) = ids {
            let _ = chown_mode(dir, uid, gid, mode);
        }
    }
    if !info.seal_method.starts_with("systemd-creds") {
        return Ok(());
    }
    let cred = l.data_dir.join("device-key.cred");
    let tpm = info.seal_method == METHOD_TPM;
    if tpm {
        match sl::wait_for_tpm(tpm_wait, Duration::from_millis(100)) {
            Ok(t) => eprintln!("[PassManager] TPM: {}", t.describe()),
            Err(m) => {
                eprintln!("[PassManager] {}", tpm_wait_message(&m, tpm_wait));
                return Err(EXIT_TRANSIENT);
            }
        }
        // 防降级：install.json 说 L3，密文却只用主机密钥封存 → 不交出密钥（服务随后以 78 退出）。
        if sl::cred_file_kind(&cred).ok() != Some(CredKind::HostTpm2) {
            eprintln!("[PassManager] 设备密钥密文不是 host+tpm2 类型（可能被替换为较低等级），拒绝使用");
            return Ok(());
        }
    }
    match sl::decrypt_from(&cred) {
        Ok(k) => {
            let p = l.key_handoff_path();
            let tmp = p.with_extension("tmp");
            let r = pm_platform::paths::write_atomic(&tmp, k.as_ref(), 0o400).and_then(|_| {
                if let Some((uid, gid)) = ids {
                    nix::unistd::chown(&tmp, Some(nix::unistd::Uid::from_raw(uid)), Some(nix::unistd::Gid::from_raw(gid)))
                        .map_err(std::io::Error::from)?;
                }
                std::fs::rename(&tmp, &p)
            });
            if let Err(e) = r {
                eprintln!("[PassManager] 写入密钥交接文件失败：{e}");
                return Err(EXIT_TRANSIENT);
            }
            Ok(())
        }
        Err(e) if tpm => {
            eprintln!("[PassManager] 用 TPM 解封设备密钥失败（{e}），稍后重试");
            Err(EXIT_TRANSIENT)
        }
        Err(e) => {
            eprintln!("[PassManager] 解封设备密钥失败：{e}");
            Ok(())
        }
    }
}

/// 空格分隔的组名列表（每个名字：字母或下划线开头，只含字母、数字、`_`、`-`，最长 32）。
pub fn valid_group_list(s: &str) -> bool {
    let names: Vec<&str> = s.split(' ').collect();
    !names.is_empty()
        && names.iter().all(|n| {
            !n.is_empty()
                && n.len() <= 32
                && n.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
                && n.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        })
}

/// 输出服务器模式的 systemd 单元 / tmpfiles.d（系统布局；有 install.json 时使用其中的配置）。
pub fn print_unit(tpm_group: Option<&str>, tmpfiles: bool) -> ExitCode {
    // 可以是空格分隔的多个组名（例如 "tss swtpm"）；只接受合法的组名，防止向单元文件注入其他配置。
    if let Some(g) = tpm_group
        && !valid_group_list(g)
    {
        return fail(format!("无效的组名：{g}"));
    }
    let l = Layout::system();
    let info = InstallInfo::load(&l).ok().filter(|i| i.server.is_some()).unwrap_or_else(|| InstallInfo {
        mode: Mode::System,
        client_user: "root".into(),
        client_uid: Some(0),
        client_gid: None,
        client_sid: None,
        service_user: SVC.into(),
        seal_method: METHOD_HOST.into(),
        seal_level: 2,
        binary: BIN.into(),
        server: Some(ServerConfig::default()),
    });
    print!("{}", if tmpfiles { linux_server_tmpfiles(&info, &l) } else { linux_server_unit(&info, &l, tpm_group) });
    ExitCode::SUCCESS
}

/// 导入证书（不使用 ACME 时，或测试）：私钥用设备密钥封存。
pub fn import_cert(chain: &Path, key: &Path) -> ExitCode {
    let l = layout();
    let r = (|| -> Result<(), String> {
        need_root(&l)?;
        let info = InstallInfo::load(&l).map_err(|e| e.to_string())?;
        let s = seal::by_method(&info.seal_method, &l).ok_or("未知的封存方式")?;
        let dk = s.unseal().map_err(|e| e.to_string())?;
        let c = std::fs::read_to_string(chain).map_err(|e| e.to_string())?;
        let k = Zeroizing::new(std::fs::read_to_string(key).map_err(|e| e.to_string())?);
        pm_net::tls::CertStore::new().set_pem(&c, &k)?;
        sf::store_cert(&l, &dk, &c, &k)?;
        give_back(&l)
    })();
    match r {
        Ok(()) => {
            println!("证书已导入（重启服务后生效：systemctl restart passmanager）");
            ExitCode::SUCCESS
        }
        Err(e) => fail(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pm_platform::seal::linux::SystemdCredsSealer;

    #[test]
    fn sudo_text_names_each_mode() {
        let t = |m: &str| sudo_text(&pm_proto::SudoSwitchView { entry: "hci-sudo".into(), mode: m.into() });
        assert!(t("on").starts_with("hci-sudo：已打开"));
        assert!(t("only").contains("只作 sudo 口令") && t("only").contains("不用于登录"));
        assert!(t("off").contains("已关闭") && t("").contains("已关闭"));
    }

    #[test]
    fn relay_text_shows_the_switch_state() {
        let mut p = pm_proto::RelayPolicyView {
            entry: "or".into(),
            allow: vec!["GET /v1/x".into()],
            auth: "authorization: Bearer {{secret}}".into(),
            max_requests_day: 7,
            ..Default::default()
        };
        let t = relay_text(&p);
        assert!(t.starts_with("or（已开启，按规则放行）\n") && t.contains("允许：GET /v1/x") && t.contains("7 个请求"), "{t}");
        p.open = true;
        assert!(relay_text(&p).starts_with("or（已开启，不限制路径）"));
        p.off = true;
        assert!(relay_text(&p).starts_with("or（已关闭）"));
    }

    #[test]
    fn unit_group_names_are_validated() {
        assert!(valid_group_list("tss") && valid_group_list("tss swtpm") && valid_group_list("_x-1"));
        for bad in ["", "tss  x", "tss\nExecStart=/bin/sh", "1abc", "a;b", "tss ", &"g".repeat(33)] {
            assert!(!valid_group_list(bad), "{bad:?}");
        }
    }

    #[test]
    fn exit_codes_and_wait_bound() {
        assert_eq!(EXIT_CONFIG, 78);
        assert_ne!(EXIT_TRANSIENT, EXIT_CONFIG);
        assert!(TPM_WAIT <= Duration::from_secs(90), "开机等待必须有上限");
        assert_eq!(fmt_ts(0), "1970-01-01 00:00 UTC");
    }

    /// reseal 与 service-prepare：用假的 systemd-creds 与假的 swtpm 套接字走一遍
    /// L2 初始化 → 没有 TPM 时拒绝（不改任何东西）→ 有 TPM 时升级到 L3 → 库文件头升级、L2 下打不开 →
    /// service-prepare 交出密钥 → TPM 迟迟不出现时以 75 退出 → 密文被换成低等级时拒绝交出。
    #[test]
    fn reseal_and_prepare_with_fake_tpm() {
        let dir = tempfile::tempdir().unwrap();
        let fake = pm_platform::seal::linux::testing::fake_creds(dir.path());
        let sock = dir.path().join("tpm.sock");
        // SAFETY: 本测试独占这些环境变量（同一测试二进制里没有别的测试使用它们）。
        unsafe {
            std::env::set_var("PASSMANAGER_SYSTEMD_CREDS", &fake);
            std::env::set_var("PASSMANAGER_TPM_SOCKET", &sock);
            std::env::set_var("PASSMANAGER_TPM_DEVICE", dir.path().join("no-tpmrm0"));
        }
        let l = Layout {
            mode: Mode::User,
            data_dir: dir.path().join("data"),
            run_dir: dir.path().join("run"),
            socket: dir.path().join("run/s"),
        };
        std::fs::create_dir_all(&l.data_dir).unwrap();
        let sealer = SystemdCredsSealer::new(false, &l);
        let key = [9u8; 32];
        let mut rand = |b: &mut [u8]| {
            b.fill(1);
            Ok(())
        };
        sealer.seal(&key, &mut rand).unwrap();
        let mut v = Vault::create_device_only(&l.vault_path(), &key, 2).unwrap();
        v.payload.settings.auto_lock_hours = 5;
        v.save().unwrap();
        let info = InstallInfo {
            mode: Mode::User,
            client_user: "root".into(),
            client_uid: Some(0),
            client_gid: None,
            client_sid: None,
            service_user: "x".into(),
            seal_method: METHOD_HOST.into(),
            seal_level: 2,
            binary: "/x".into(),
            server: Some(ServerConfig { tpm_socket: Some(sock.display().to_string()), ..Default::default() }),
        };
        info.store(&l).unwrap();
        let calls = std::sync::Mutex::new(Vec::<String>::new());
        let sysctl = |a: &[&str]| -> Result<(), String> {
            calls.lock().unwrap().push(a.join(" "));
            Ok(())
        };
        // L2 时 service-prepare 交出密钥。
        prepare(&l, &info).unwrap();
        assert_eq!(std::fs::read(l.key_handoff_path()).unwrap(), key);
        std::fs::remove_file(l.key_handoff_path()).unwrap();

        // 没有 TPM：拒绝，什么都不改。
        let before = std::fs::read(l.data_dir.join("device-key.cred")).unwrap();
        assert!(reseal_with(&l, &sysctl).unwrap_err().contains("没有发现 TPM"));
        assert_eq!(std::fs::read(l.data_dir.join("device-key.cred")).unwrap(), before);
        assert!(calls.lock().unwrap().is_empty(), "失败时不停服务");

        // 出现 swtpm 套接字：升级。
        let _listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        unsafe { std::env::set_var("FAKE_EXPECT_TPM2_DEVICE", format!("swtpm:path={}", sock.display())) };
        let msg = reseal_with(&l, &sysctl).unwrap();
        assert!(msg.contains("L3"), "{msg}");
        assert_eq!(*calls.lock().unwrap(), vec!["stop passmanager.service".to_string(), "start passmanager.service".to_string()]);
        let info3 = InstallInfo::load(&l).unwrap();
        assert_eq!((info3.seal_method.as_str(), info3.seal_level), (METHOD_TPM, 3));
        assert_eq!(sl::cred_file_kind(&l.data_dir.join("device-key.cred")).unwrap(), CredKind::HostTpm2);
        assert!(!l.data_dir.join("device-key.cred.new").exists());
        assert_eq!(Vault::read_header(&l.vault_path()).unwrap().seal_level, 3);
        assert!(Vault::open_device_only(&l.vault_path(), &key, 2).is_err(), "L3 的库在 L2 环境里打不开");
        assert_eq!(Vault::open_device_only(&l.vault_path(), &key, 3).unwrap().payload.settings.auto_lock_hours, 5);
        // 再次运行：已经是 L3。
        assert!(reseal_with(&l, &sysctl).unwrap().contains("无需操作"));

        // L3 时 service-prepare 带着 SYSTEMD_TPM2_DEVICE 解密并交出密钥。
        prepare(&l, &info3).unwrap();
        assert_eq!(std::fs::read(l.key_handoff_path()).unwrap(), key);
        std::fs::remove_file(l.key_handoff_path()).unwrap();

        // 密文被换成只用主机密钥封存的版本（降级）：不交出密钥。
        sl::encrypt_to(&l.data_dir.join("device-key.cred"), &key, false).unwrap();
        prepare(&l, &info3).unwrap();
        assert!(!l.key_handoff_path().exists());
        sl::encrypt_to(&l.data_dir.join("device-key.cred"), &key, true).unwrap();

        // TPM 解密失败（例如 swtpm 未就绪）：暂时性故障。
        unsafe { std::env::set_var("FAKE_FAIL_TPM", "1") };
        assert_eq!(prepare(&l, &info3), Err(EXIT_TRANSIENT));
        unsafe { std::env::remove_var("FAKE_FAIL_TPM") };
        drop(_listener);
        std::fs::remove_file(&sock).unwrap();
        // TPM 迟迟不出现（宿主机的 swtpm 还没就绪）：等待有上限，以 75（暂时性故障，systemd 重试）退出，而不是 78。
        let t0 = std::time::Instant::now();
        assert_eq!(prepare_with(&l, &info3, Duration::from_millis(300)), Err(EXIT_TRANSIENT));
        assert!(t0.elapsed() >= Duration::from_millis(300) && t0.elapsed() < Duration::from_secs(5));
        assert!(!l.key_handoff_path().exists());
        let m = sl::wait_for_tpm(Duration::from_millis(50), Duration::from_millis(10)).unwrap_err();
        let msg = tpm_wait_message(&m, Duration::from_secs(60));
        assert!(msg.contains("ENOENT") && msg.contains("不可用") && !msg.contains("权限问题"), "{msg}");
        // 套接字在，但所在目录只对某个组开放、本进程不在组里（模拟没有附加组的 root）：报告权限问题而不是"没有出现"。
        if !nix::unistd::geteuid().is_root() {
            use std::os::unix::fs::PermissionsExt;
            let locked = dir.path().join("locked");
            std::fs::create_dir(&locked).unwrap();
            let s2 = locked.join("tpm.sock");
            let _l2 = std::os::unix::net::UnixListener::bind(&s2).unwrap();
            std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
            unsafe { std::env::set_var("PASSMANAGER_TPM_SOCKET", &s2) };
            assert_eq!(prepare_with(&l, &info3, Duration::from_millis(200)), Err(EXIT_TRANSIENT));
            let m = sl::wait_for_tpm(Duration::from_millis(50), Duration::from_millis(10)).unwrap_err();
            let msg = tpm_wait_message(&m, Duration::from_secs(60));
            assert!(m.permission_denied() && msg.contains("EACCES") && msg.contains("权限问题"), "{msg}");
            // 连接被拒绝（swtpm 没有在监听）也单独说明。
            std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).unwrap();
            drop(_l2);
            pm_platform::seal::linux::testing::stale_socket(&s2);
            let m = sl::wait_for_tpm(Duration::from_millis(50), Duration::from_millis(10)).unwrap_err();
            assert!(tpm_wait_message(&m, Duration::from_secs(60)).contains("ECONNREFUSED"));
        }
        unsafe {
            for k in ["PASSMANAGER_SYSTEMD_CREDS", "PASSMANAGER_TPM_SOCKET", "PASSMANAGER_TPM_DEVICE", "FAKE_EXPECT_TPM2_DEVICE"] {
                std::env::remove_var(k);
            }
        }
    }
}
