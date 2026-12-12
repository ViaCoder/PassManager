//! 端到端测试：以用户模式启动真实的服务进程，通过本地协议（与 MCP/CLI 相同的客户端）验证：
//! 口令设置与解锁、令牌鉴权、防探测、条目管理、HTTPS 代填与脱敏、域名限制、只允许 HTTPS、
//! 不跟随跨主机重定向、自签证书指纹固定与变更、SSH 执行与主机密钥变更、锁定。

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use pm_proto::*;
use serde_json::{Value, json};

const PW: &str = "correct-horse-battery";
const GH_SECRET: &str = "ghp_TestSecret+/=0123456789";
const SSH_PW: &str = "ssh-Passw0rd!";

struct Service {
    child: Child,
    home: PathBuf,
    socket: PathBuf,
}

impl Drop for Service {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.home);
    }
}

impl Service {
    fn start(home: &Path) -> Self {
        let child = Command::new(env!("CARGO_BIN_EXE_PassManager"))
            .args(["service", "--user"])
            .env("PASSMANAGER_HOME", home)
            .env("PASSMANAGER_INSECURE_TEST_KDF", "1")
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("spawn service");
        // 由程序自己给出地址（Unix socket 路径或 Windows 命名管道名）。
        let out = Command::new(env!("CARGO_BIN_EXE_PassManager")).arg("socket-path").env("PASSMANAGER_HOME", home).output().unwrap();
        let socket = PathBuf::from(String::from_utf8(out.stdout).unwrap().trim());
        let s = Self { child, home: home.to_path_buf(), socket };
        let start = Instant::now();
        while !s.listening() {
            assert!(start.elapsed() < Duration::from_secs(30), "service did not start");
            std::thread::sleep(Duration::from_millis(100));
        }
        s
    }

    fn listening(&self) -> bool {
        if cfg!(windows) {
            let name = self.socket.file_name().unwrap().to_owned();
            std::fs::read_dir(r"\\.\pipe\").is_ok_and(|rd| rd.flatten().any(|e| e.file_name().eq_ignore_ascii_case(&name)))
        } else {
            self.socket.exists()
        }
    }

    fn socket(&self) -> PathBuf {
        self.socket.clone()
    }

    /// 原始连接（用于防探测测试）。
    fn raw(&self) -> Box<dyn ReadWrite> {
        #[cfg(unix)]
        {
            let s = std::os::unix::net::UnixStream::connect(&self.socket).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            Box::new(s)
        }
        #[cfg(windows)]
        {
            Box::new(std::fs::OpenOptions::new().read(true).write(true).open(&self.socket).unwrap())
        }
    }

    fn admin(&self) -> Client {
        Client::connect_at(&self.socket(), &Hello::Password { v: PROTO_V, password: PW.into() }).expect("admin login")
    }

    fn agent(&self, token: &str) -> Result<Client, ApiError> {
        Client::connect_at(&self.socket(), &Hello::Token { v: PROTO_V, token: token.into(), dial: false })
    }
}

trait ReadWrite: Read + Write {}
impl<T: Read + Write> ReadWrite for T {}

fn code(r: Result<Value, ApiError>) -> String {
    r.err().map(|e| e.code).unwrap_or_else(|| "OK".into())
}

// ---------- 本地 HTTPS 回显服务（自签证书） ----------

struct Tls {
    port: u16,
    stop: Arc<AtomicBool>,
    /// 收到的 `/hang` 请求数（永不回复）。只有 unix 上的断开测试用到。
    #[cfg_attr(not(unix), allow(dead_code))]
    hung: Arc<AtomicUsize>,
    /// 其中被 PassManager 关闭了连接的个数。
    #[cfg_attr(not(unix), allow(dead_code))]
    freed: Arc<AtomicUsize>,
}

impl Drop for Tls {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = std::net::TcpStream::connect(("127.0.0.1", self.port));
    }
}

fn tls_server(port: u16) -> Tls {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into(), "localhost".into()]).unwrap();
    let der = cert.cert.der().clone();
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(cert.signing_key.serialize_der().into());
    let cfg = Arc::new(
        rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![der], key)
            .unwrap(),
    );
    let listener = TcpListener::bind(("127.0.0.1", port)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let stop = Arc::new(AtomicBool::new(false));
    let stop2 = stop.clone();
    let (hung, freed) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let (hung2, freed2) = (hung.clone(), freed.clone());
    std::thread::spawn(move || {
        for s in listener.incoming() {
            if stop2.load(Ordering::SeqCst) {
                break;
            }
            let Ok(s) = s else { continue };
            let cfg = cfg.clone();
            let (hung, freed) = (hung2.clone(), freed2.clone());
            std::thread::spawn(move || {
                let conn = rustls::ServerConnection::new(cfg).unwrap();
                let mut tls = rustls::StreamOwned::new(conn, s);
                let mut reader = BufReader::new(&mut tls);
                let mut head = String::new();
                let mut len = 0usize;
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 {
                        return;
                    }
                    if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                        len = v.trim().parse().unwrap_or(0);
                    }
                    head.push_str(&line);
                    if line == "\r\n" {
                        break;
                    }
                }
                let mut body = vec![0u8; len];
                let _ = reader.read_exact(&mut body);
                let req = format!("{head}{}", String::from_utf8_lossy(&body));
                let path = head.split_whitespace().nth(1).unwrap_or("/").to_string();
                if path.starts_with("/hang") {
                    // 永不回复，一直读到对方关闭连接
                    hung.fetch_add(1, Ordering::SeqCst);
                    let mut b = [0u8; 64];
                    while reader.read(&mut b).is_ok_and(|n| n > 0) {}
                    freed.fetch_add(1, Ordering::SeqCst);
                    return;
                }
                if let Some(secs) = path.strip_prefix("/slow/") {
                    // 过这么多秒再回复（慢的上游）
                    std::thread::sleep(Duration::from_secs(secs.parse().unwrap_or(0)));
                }
                let resp = if path.starts_with("/redirect") {
                    "HTTP/1.1 302 Found\r\nLocation: https://example.invalid/steal\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .to_string()
                } else if path.starts_with("/moved") {
                    // 同一主机内跳到管理凭据的路径
                    "HTTP/1.1 307 Temporary Redirect\r\nLocation: /api/v1/keys\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .to_string()
                } else {
                    // 回显完整请求，并附上 base64 与 hex 编码，用来验证脱敏。
                    let echo = format!("{req}\nB64:{}\nHEX:{}\n", STANDARD.encode(req.as_bytes()), hex_of(req.as_bytes()));
                    // Authorization 行；它的长度单独回显（不是密钥内容），用来看出填入的是哪一把 key
                    let auth = req.lines().find(|l| l.to_ascii_lowercase().starts_with("authorization:")).unwrap_or("").replace("\r", "");
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nSet-Cookie: session=abc\r\nX-Echo-Auth: {auth}\r\nX-Auth-Len: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{echo}",
                        auth.len(),
                        echo.len()
                    )
                };
                let _ = tls.write_all(resp.as_bytes());
                let _ = tls.flush();
                tls.conn.send_close_notify();
                let _ = tls.flush();
            });
        }
    });
    Tls { port, stop, hung, freed }
}

/// 等到条件成立（最多 `max`）。只有 unix 上的断开测试用到。
#[cfg_attr(not(unix), allow(dead_code))]
fn wait_until(max: Duration, f: impl Fn() -> bool) -> bool {
    let t0 = Instant::now();
    while t0.elapsed() < max {
        if f() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    f()
}

fn hex_of(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

// ---------- 本地 SSH 测试服务器（russh） ----------

mod sftpd {
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    use russh_sftp::protocol::{Attrs, Data, FileAttributes, Handle, OpenFlags, Status, StatusCode};

    pub type Files = Arc<Mutex<HashMap<String, Vec<u8>>>>;

    pub struct S(pub Files);

    fn ok(id: u32) -> Status {
        Status { id, status_code: StatusCode::Ok, error_message: "Ok".into(), language_tag: "en-US".into() }
    }

    impl russh_sftp::server::Handler for S {
        type Error = StatusCode;

        fn unimplemented(&self) -> Self::Error {
            StatusCode::OpUnsupported
        }

        async fn open(&mut self, id: u32, filename: String, pflags: OpenFlags, _attrs: FileAttributes) -> Result<Handle, Self::Error> {
            let mut f = self.0.lock().unwrap();
            if pflags.contains(OpenFlags::CREATE) && (pflags.contains(OpenFlags::TRUNCATE) || !f.contains_key(&filename)) {
                f.insert(filename.clone(), Vec::new());
            }
            if !f.contains_key(&filename) {
                return Err(StatusCode::NoSuchFile);
            }
            Ok(Handle { id, handle: filename })
        }

        async fn close(&mut self, id: u32, _handle: String) -> Result<Status, Self::Error> {
            Ok(ok(id))
        }

        async fn read(&mut self, id: u32, handle: String, offset: u64, len: u32) -> Result<Data, Self::Error> {
            let f = self.0.lock().unwrap();
            let d = f.get(&handle).ok_or(StatusCode::NoSuchFile)?;
            let off = offset as usize;
            if off >= d.len() {
                return Err(StatusCode::Eof);
            }
            Ok(Data { id, data: d[off..(off + len as usize).min(d.len())].to_vec() })
        }

        async fn write(&mut self, id: u32, handle: String, offset: u64, data: Vec<u8>) -> Result<Status, Self::Error> {
            let mut f = self.0.lock().unwrap();
            let d = f.get_mut(&handle).ok_or(StatusCode::NoSuchFile)?;
            let off = offset as usize;
            if d.len() < off + data.len() {
                d.resize(off + data.len(), 0);
            }
            d[off..off + data.len()].copy_from_slice(&data);
            Ok(ok(id))
        }

        async fn stat(&mut self, id: u32, path: String) -> Result<Attrs, Self::Error> {
            let f = self.0.lock().unwrap();
            let d = f.get(&path).ok_or(StatusCode::NoSuchFile)?;
            Ok(Attrs { id, attrs: FileAttributes { size: Some(d.len() as u64), ..Default::default() } })
        }

        async fn lstat(&mut self, id: u32, path: String) -> Result<Attrs, Self::Error> {
            self.stat(id, path).await
        }

        async fn fstat(&mut self, id: u32, handle: String) -> Result<Attrs, Self::Error> {
            self.stat(id, handle).await
        }
    }
}

mod sshd {
    use std::collections::HashMap;
    use std::sync::Arc;

    use russh::keys::PrivateKey;
    use russh::keys::ssh_key::private::{Ed25519Keypair, KeypairData};
    use russh::server::{Auth, Handler, Msg, Session};
    use russh::{Channel, ChannelId, MethodKind, MethodSet};

    pub struct H {
        pub files: super::sftpd::Files,
        pub channels: HashMap<ChannelId, Channel<Msg>>,
    }

    impl Handler for H {
        type Error = russh::Error;

        async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
            if user == "deploy" && password == super::SSH_PW { Ok(Auth::Accept) } else { Ok(Auth::reject()) }
        }

        async fn channel_open_session(
            &mut self,
            channel: Channel<Msg>,
            reply: russh::server::ChannelOpenHandle,
            _session: &mut Session,
        ) -> Result<(), Self::Error> {
            self.channels.insert(channel.id(), channel);
            reply.accept().await;
            Ok(())
        }

        async fn subsystem_request(&mut self, channel: ChannelId, name: &str, session: &mut Session) -> Result<(), Self::Error> {
            if name == "sftp"
                && let Some(ch) = self.channels.remove(&channel)
            {
                session.channel_success(channel)?;
                let files = self.files.clone();
                tokio::spawn(russh_sftp::server::run(ch.into_stream(), super::sftpd::S(files)));
                return Ok(());
            }
            session.channel_failure(channel)?;
            Ok(())
        }

        async fn exec_request(&mut self, channel: ChannelId, data: &[u8], session: &mut Session) -> Result<(), Self::Error> {
            session.channel_success(channel)?;
            let cmd = String::from_utf8_lossy(data).to_string();
            // 模拟一个把密码打印出来的命令，验证输出脱敏。
            let out = format!("ran: {cmd}\nleak: {}\n", super::SSH_PW);
            session.data(channel, out.into_bytes())?;
            session.exit_status_request(channel, 7)?;
            session.eof(channel)?;
            session.close(channel)?;
            Ok(())
        }
    }

    pub fn config(seed: u8) -> Arc<russh::server::Config> {
        let kp = Ed25519Keypair::from_seed(&[seed; 32]);
        let key = PrivateKey::new(KeypairData::Ed25519(kp), "test").unwrap();
        Arc::new(russh::server::Config {
            keys: vec![key],
            methods: MethodSet::from(&[MethodKind::Password][..]),
            auth_rejection_time: std::time::Duration::from_millis(10),
            auth_rejection_time_initial: Some(std::time::Duration::from_millis(0)),
            ..Default::default()
        })
    }
}

fn ssh_server(rt: &tokio::runtime::Runtime, seed: u8, port: u16, files: sftpd::Files) -> (u16, tokio::task::JoinHandle<()>) {
    let listener = rt.block_on(tokio::net::TcpListener::bind(("127.0.0.1", port))).unwrap();
    let port = listener.local_addr().unwrap().port();
    let cfg = sshd::config(seed);
    let h = rt.spawn(async move {
        loop {
            let Ok((s, _)) = listener.accept().await else { break };
            let cfg = cfg.clone();
            let h = sshd::H { files: files.clone(), channels: Default::default() };
            tokio::spawn(async move {
                if let Ok(running) = russh::server::run_stream(cfg, s, h).await {
                    let _ = running.await;
                }
            });
        }
    });
    (port, h)
}

#[test]
fn end_to_end() {
    // macOS 的临时目录路径很长，Unix socket 路径有 104 字节上限，因此 Unix 上固定使用 /tmp。
    let base = if cfg!(windows) { std::env::temp_dir() } else { PathBuf::from("/tmp") };
    let home = base.join(format!("pm-e2e-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&home);
    std::fs::create_dir_all(&home).unwrap();
    let svc = Service::start(&home);

    // 未初始化：口令登录失败（静默断开）。
    assert!(Client::connect_at(&svc.socket(), &Hello::Password { v: PROTO_V, password: PW.into() }).is_err());
    // 防探测：随机字节 / 错误令牌都被静默断开。
    {
        let mut s = svc.raw();
        let _ = s.write_all(b"\x00\x00\x00\x05hello");
        let mut buf = [0u8; 16];
        assert_eq!(s.read(&mut buf).unwrap_or(0), 0, "server must not answer probes");
    }
    assert_eq!(svc.agent("pm_wrong").err().unwrap().code, "AUTH_FAILED");

    // 设置口令（用户模式允许同一用户）。
    Client::connect_at(&svc.socket(), &Hello::Setup { v: PROTO_V, password: PW.into() }).expect("setup");
    assert!(Client::connect_at(&svc.socket(), &Hello::Setup { v: PROTO_V, password: PW.into() }).is_err(), "second setup must fail");
    assert!(Client::connect_at(&svc.socket(), &Hello::Password { v: PROTO_V, password: "wrong-password".into() }).is_err());

    let mut admin = svc.admin();
    let st: StatusView = admin.call_as(&Request::Status).unwrap();
    assert!(st.initialized && !st.locked && st.ready);
    assert_eq!(st.level, 1);

    // 令牌与条目。
    let tok: NewToken = admin.call_as(&Request::CreateToken { label: "test-agent".into() }).unwrap();
    assert!(tok.token.starts_with(TOKEN_PREFIX));
    let add = |c: &mut Client, name: &str, secret: &str, domains: &[&str], self_signed: bool| {
        c.call(&Request::AddEntry {
            entry: EntryInput {
                name: name.into(),
                secret: Some(secret.into()),
                domains: domains.iter().map(|s| s.to_string()).collect(),
                note: format!("{name} note"),
                self_signed,
                auto_accept_host_key: false,
                ops: Some(vec!["http".into(), "ssh".into()]),
                ..Default::default()
            },
        })
    };
    add(&mut admin, "gh", GH_SECRET, &["127.0.0.1"], true).unwrap();
    add(&mut admin, "srv", SSH_PW, &["localhost"], false).unwrap();
    add(&mut admin, "public", "pub-secret-xyz", &["*.example.com"], false).unwrap();
    assert_eq!(code(add(&mut admin, "bad", "x", &["*.com"], false)), "BAD_REQUEST");
    assert_eq!(code(add(&mut admin, "gh", "x", &["a.example.com"], false)), "BAD_REQUEST");

    let mut agent = svc.agent(&tok.token).unwrap();
    // Agent 不能执行管理操作。
    assert_eq!(code(agent.call(&Request::Entries)), "FORBIDDEN");
    assert_eq!(code(agent.call(&Request::Reveal { name: "gh".into(), password: PW.into() })), "FORBIDDEN");
    // 两步验证只属于网页管理：Agent 与本机 TUI 的管理会话都拿不到验证码，也不能导入。
    for req in [
        Request::OtpList,
        Request::OtpDetail { name: "x".into(), reveal: true },
        Request::OtpImport { texts: vec![Sensitive::new("otpauth://totp/x?secret=GEZDGNBVGY3TQOJQ")], twofas: None, password: None },
        Request::OtpDelete { name: "x".into() },
    ] {
        assert_eq!(code(agent.call(&req)), "FORBIDDEN", "agent {req:?}");
        assert_eq!(code(admin.call(&req)), "FORBIDDEN", "admin {req:?}");
    }
    // 自动更新请求属于 Agent 能用的一类；本机模式没有 agent-bin，回复 null。
    let r = agent.call(&Request::ClientUpdate { targets: vec!["x86_64-unknown-linux-gnu".into()], have: "0.0.1".into() }).unwrap();
    assert!(r.is_null(), "{r}");
    // 不填名称：按第一个域名自动生成引用名。
    add(&mut admin, "", "auto-secret-value", &["*.auto.example.com"], false).unwrap();
    // Agent 按目标查询：只看到这一个目标的条目名与写法，不看到其他条目、备注或秘密。
    let found = agent.call(&Request::Lookup { target: "https://x.auto.example.com/api".into(), use_: None }).unwrap();
    assert_eq!(found["credentials"], serde_json::json!(["auto.example.com"]), "{found}");
    assert!(found["how"].as_str().unwrap().contains("{{secret}}"), "{found}");
    for leak in ["note", "gh", "srv", "public", "auto-secret-value", "*.auto"] {
        assert!(!found.to_string().contains(leak), "{leak}: {found}");
    }
    admin.call(&Request::DeleteEntry { name: "auto.example.com".into() }).unwrap();
    // 删除后由次具体的 *.example.com 接手；没有任何条目的主机得到 NO_CREDENTIAL。
    let found = agent.call(&Request::Lookup { target: "x.auto.example.com".into(), use_: None }).unwrap();
    assert_eq!(found["credentials"], serde_json::json!(["public"]), "{found}");
    // 条目表单的别名输入框：填了就只能经别名访问，清空恢复，删除条目时别名一起删。
    {
        let input = |alias: Option<&str>, domains: &[&str]| EntryInput {
            name: "aliased".into(),
            secret: Some("aliased-secret-value".into()),
            domains: domains.iter().map(|s| s.to_string()).collect(),
            ops: Some(vec!["http".into()]),
            alias: alias.map(String::from),
            ..Default::default()
        };
        let direct = "https://api.aliased.example.org/x";
        let look = |c: &mut Client, t: &str| c.call(&Request::Lookup { target: t.into(), use_: None });
        admin.call(&Request::AddEntry { entry: input(Some("billing"), &["api.aliased.example.org"]) }).unwrap();
        let list: Vec<EntryView> = admin.call_as(&Request::Entries).unwrap();
        assert_eq!(list.iter().find(|e| e.name == "aliased").unwrap().alias, "billing");
        assert_eq!(code(look(&mut agent, direct)), "ALIAS_ONLY");
        assert!(look(&mut agent, "alias://billing").is_ok());
        // 改别的内容、不传别名：保留。
        let mut keep = input(None, &["api.aliased.example.org"]);
        keep.note = "changed".into();
        admin.call(&Request::UpdateEntry { original: "aliased".into(), entry: keep }).unwrap();
        assert_eq!(code(look(&mut agent, direct)), "ALIAS_ONLY");
        // 清空：恢复直接访问，别名失效。
        admin.call(&Request::UpdateEntry { original: "aliased".into(), entry: input(Some(""), &["api.aliased.example.org"]) }).unwrap();
        assert!(look(&mut agent, direct).is_ok());
        assert_eq!(code(look(&mut agent, "alias://billing")), "UNKNOWN_ALIAS");
        // 不是一个具体主机：拒绝，什么都不改。
        assert_eq!(
            code(
                admin.call(&Request::UpdateEntry { original: "aliased".into(), entry: input(Some("billing"), &["*.aliased.example.org"]) })
            ),
            "BAD_REQUEST"
        );
        assert!(look(&mut agent, direct).is_ok(), "失败的修改没有留下痕迹");
        // 再设上，删除条目：别名一起删，主机不会被永久封住。
        admin
            .call(&Request::UpdateEntry { original: "aliased".into(), entry: input(Some("billing"), &["api.aliased.example.org"]) })
            .unwrap();
        assert_eq!(code(look(&mut agent, direct)), "ALIAS_ONLY");
        admin.call(&Request::DeleteEntry { name: "aliased".into() }).unwrap();
        assert_eq!(code(look(&mut agent, "alias://billing")), "UNKNOWN_ALIAS");
        assert_eq!(code(look(&mut agent, direct)), "NO_CREDENTIAL");
    }
    assert_eq!(code(agent.call(&Request::Lookup { target: "nothing.invalid".into(), use_: None })), "NO_CREDENTIAL");
    // 旧的 list 不再返回任何条目。
    let e = agent.call(&Request::List).err().unwrap();
    assert_eq!(e.code, "USE_LOOKUP");
    assert!(!e.message.contains("gh") && !e.message.contains("example.com"));
    // git 主机发现只返回有 git 用途条目的域名（这里没有）。
    assert_eq!(agent.call(&Request::GitHosts).unwrap(), serde_json::json!([]));

    // ---- HTTPS ----
    let tls = tls_server(0);
    let url = format!("https://127.0.0.1:{}/echo?key={{{{secret}}}}", tls.port);
    let r: HttpResult = agent
        .call_as(&Request::Http {
            method: "POST".into(),
            url: url.clone(),
            headers: vec![("Authorization".into(), "Bearer {{secret}}".into())],
            body: Some(json!({"token": "{{secret}}"}).to_string()),
        })
        .unwrap();
    assert_eq!(r.status, 200);
    // 服务端确实收到了密钥（回显的请求头被脱敏，说明原文出现过）。
    assert!(r.body.to_ascii_lowercase().contains("authorization: bearer [redacted:gh]"), "{}", r.body);
    assert!(r.body.contains("key=[REDACTED:gh]"), "query must be redacted: {}", r.body);
    assert!(!r.body.contains(GH_SECRET));
    assert!(!r.body.contains(&STANDARD.encode(GH_SECRET)));
    assert!(r.body.contains("[REDACTED:gh]"));
    // base64 与 hex 编码的整个请求也不能泄露密钥的任何编码形式。
    let b64_line = r.body.lines().find(|l| l.starts_with("B64:")).unwrap();
    assert!(b64_line.contains("[REDACTED:gh]"), "base64 echo not redacted");
    let hex_line = r.body.lines().find(|l| l.starts_with("HEX:")).unwrap();
    assert!(hex_line.contains("[REDACTED:gh]") && !hex_line.contains(&hex_of(GH_SECRET.as_bytes())));
    assert!(r.headers.iter().all(|(k, _)| k != "set-cookie"), "Set-Cookie must be stripped");
    assert!(r.headers.iter().any(|(k, v)| k == "x-echo-auth" && v.contains("[REDACTED:gh]")));

    // 多行的密钥（以两行保存的两把可互换的 key）：每个请求只填入其中一行，两行都会用到；回显出来的那一行被脱敏。
    add(&mut admin, "multi", "multi-key-aaaaaaaa\nmulti-key-bbbbbbbbbbbb", &["127.0.0.1"], true).unwrap();
    let mut lens = std::collections::BTreeSet::new();
    for _ in 0..30 {
        let r: HttpResult = agent
            .call_as(&Request::Http {
                method: "GET".into(),
                url: format!("https://127.0.0.1:{}/echo", tls.port),
                headers: vec![("Authorization".into(), "Bearer {{multi}}".into())],
                body: None,
            })
            .unwrap();
        // "authorization: Bearer " 22 个字符 + 一行 key（18 或 22 个字符）；两行一起填入的话请求根本发不出去
        let len = r.headers.iter().find(|(k, _)| k == "x-auth-len").map(|(_, v)| v.clone()).unwrap_or_default();
        assert!(len == "40" || len == "44", "auth line length {len}");
        assert!(!r.body.contains("multi-key-") && r.body.contains("[REDACTED:multi]"), "{}", r.body);
        lens.insert(len);
    }
    // 30 次都落在同一行的概率是 2^-29
    assert_eq!(lens.len(), 2, "both lines are used");
    admin.call(&Request::DeleteEntry { name: "multi".into() }).unwrap();

    // 上游 HTTP 不限时；Agent 断开时服务器丢弃请求，关闭到上游的连接（不留下没人等的请求）。
    #[cfg(unix)]
    {
        let us = std::os::unix::net::UnixStream::connect(svc.socket()).unwrap();
        let ctl = us.try_clone().unwrap();
        let mut waiting = Client::connect_stream(us, &Hello::Token { v: PROTO_V, token: tok.token.clone(), dial: false }).unwrap();
        let url = format!("https://127.0.0.1:{}/hang", tls.port);
        let call = std::thread::spawn(move || {
            let headers = vec![("Authorization".into(), "Bearer {{secret}}".into())];
            waiting.call(&Request::Http { method: "GET".into(), url, headers, body: None }).map(|_| ())
        });
        assert!(wait_until(Duration::from_secs(10), || tls.hung.load(Ordering::SeqCst) == 1), "request reached the upstream");
        // 上游不回复时请求一直等着，服务器不会自己放弃
        std::thread::sleep(Duration::from_secs(1));
        assert_eq!(tls.freed.load(Ordering::SeqCst), 0, "still waiting for the upstream");
        // Agent 断开 → 服务器关闭到上游的连接
        ctl.shutdown(std::net::Shutdown::Both).unwrap();
        assert!(wait_until(Duration::from_secs(10), || tls.freed.load(Ordering::SeqCst) == 1), "upstream connection closed");
        assert_eq!(call.join().unwrap().unwrap_err().code, "DISCONNECTED");
        // 服务照常工作
        assert_eq!(
            agent
                .call_as::<HttpResult>(&Request::Http {
                    method: "GET".into(),
                    url: format!("https://127.0.0.1:{}/echo", tls.port),
                    headers: vec![("Authorization".into(), "Bearer {{secret}}".into())],
                    body: None,
                })
                .unwrap()
                .status,
            200
        );
    }

    // 首次连接后记录了证书指纹。
    let pins: Vec<PinView> = admin.call_as(&Request::Pins).unwrap();
    assert!(pins.iter().any(|p| p.kind == "https" && p.host_port == format!("127.0.0.1:{}", tls.port)));

    // 域名限制 / 只允许 HTTPS / 未知凭据 / 必须使用占位符 / 不跟随跨主机重定向。
    let http = |a: &mut Client, url: &str| {
        a.call(&Request::Http { method: "GET".into(), url: url.into(), headers: vec![("X-Key".into(), "{{gh}}".into())], body: None })
    };
    assert_eq!(code(http(&mut agent, "https://evil.example.org/")), "DOMAIN_MISMATCH");
    assert_eq!(code(http(&mut agent, &format!("http://127.0.0.1:{}/", tls.port))), "USE_HTTPS");
    assert_eq!(
        code(agent.call(&Request::Http {
            method: "GET".into(),
            url: format!("https://127.0.0.1:{}/{{{{nope}}}}", tls.port),
            headers: vec![],
            body: None
        })),
        "UNKNOWN_CREDENTIAL"
    );
    assert_eq!(
        code(agent.call(&Request::Http {
            method: "GET".into(),
            url: format!("https://127.0.0.1:{}/", tls.port),
            headers: vec![],
            body: None
        })),
        "BAD_REQUEST"
    );
    let red: HttpResult = serde_json::from_value(http(&mut agent, &format!("https://127.0.0.1:{}/redirect", tls.port)).unwrap()).unwrap();
    assert_eq!(red.status, 302, "cross-host redirect must not be followed");
    // 占位符只能在凭据的位置：放进聊天内容（上游可以把它改个样子写进回答，脱敏认不出）一律拒绝。
    let chat = json!({"messages": [{"role": "user", "content": "reverse {{gh}}"}]}).to_string();
    let e = agent
        .call(&Request::Http {
            method: "POST".into(),
            url: format!("https://127.0.0.1:{}/echo", tls.port),
            headers: vec![("Authorization".into(), "Bearer {{gh}}".into())],
            body: Some(chat),
        })
        .err()
        .unwrap();
    assert_eq!(e.code, "PLACEMENT", "{}", e.message);
    // 管理凭据的路径（新建的密钥不在库里，脱敏认不出）：带着凭据一律不调用。
    assert_eq!(code(http(&mut agent, &format!("https://127.0.0.1:{}/api/v1/keys", tls.port))), "FORBIDDEN");
    // 上游在同一主机内重定向到这类路径：不跟随，原样返回 307。
    let red: HttpResult = serde_json::from_value(http(&mut agent, &format!("https://127.0.0.1:{}/moved", tls.port)).unwrap()).unwrap();
    assert_eq!(red.status, 307, "redirect to a credential path must not be followed");
    // 公共 CA 校验：自签证书主机在非 self_signed 条目上必须失败（这里用 public 条目指向 *.example.com 之外，先触发域名错误）。
    assert_eq!(
        code(agent.call(&Request::Http {
            method: "GET".into(),
            url: format!("https://127.0.0.1:{}/", tls.port),
            headers: vec![("X".into(), "{{public}}".into())],
            body: None
        })),
        "DOMAIN_MISMATCH"
    );

    // 证书更换：同一端口换一张自签证书 → HOST_KEY_CHANGED，并且不发送任何数据。
    let port = tls.port;
    drop(tls);
    std::thread::sleep(Duration::from_millis(300));
    let tls2 = tls_server(port);
    let e = http(&mut agent, &format!("https://127.0.0.1:{port}/echo")).err().unwrap();
    assert_eq!(e.code, "HOST_KEY_CHANGED");
    assert!(e.message.contains("PassManager trust 127.0.0.1"), "{}", e.message);
    let pending: Vec<PendingPinView> = admin.call_as(&Request::PendingPins).unwrap();
    assert_eq!(pending.len(), 1);
    admin.call(&Request::TrustPins { pattern: format!("127.0.0.1:{port}") }).unwrap();
    assert_eq!(code(http(&mut agent, &format!("https://127.0.0.1:{port}/echo"))), "OK");
    drop(tls2);

    // ---- SSH ----
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
    let files: sftpd::Files = Default::default();
    files.lock().unwrap().insert("/etc/app.conf".into(), format!("user=deploy\npassword={SSH_PW}\n").into_bytes());
    let (sport, sh) = ssh_server(&rt, 1, 0, files.clone());
    let ssh = |a: &mut Client, target: String, cmd: &str| a.call(&Request::Ssh { target, command: cmd.into() });
    let me = |user: &str| format!("{user}@localhost:{sport}");
    // 不指定凭据：按主机自动选择。
    let r: SshResult = serde_json::from_value(ssh(&mut agent, me("deploy"), "uptime").unwrap()).unwrap();
    assert_eq!(r.exit_code, Some(7));
    assert!(r.stdout.contains("ran: uptime"));
    assert!(r.stdout.contains("leak: [REDACTED:srv]") && !r.stdout.contains(SSH_PW), "{}", r.stdout);
    // 以 sudo 开头的命令：sudo 口令开关默认关闭，命令原样执行。
    let r: SshResult = serde_json::from_value(ssh(&mut agent, me("deploy"), "sudo systemctl restart x").unwrap()).unwrap();
    assert!(r.stdout.contains("ran: sudo systemctl restart x"), "{}", r.stdout);
    // Agent 不能改开关；网页 / 本机管理打开后，口令只交给 sudo（sudo -k -S），命令的 stdin 是 /dev/null（ssh::SUDO_WRAP）。
    assert_eq!(code(agent.call(&Request::SudoSwitch { entry: "srv".into(), mode: "on".into() })), "FORBIDDEN");
    assert_eq!(code(admin.call(&Request::SudoSwitch { entry: "srv".into(), mode: "maybe".into() })), "BAD_REQUEST");
    let sw: SudoSwitchView = admin.call_as(&Request::SudoSwitch { entry: "srv".into(), mode: "on".into() }).unwrap();
    assert_eq!((sw.entry.as_str(), sw.mode.as_str()), ("srv", "on"));
    let r: SshResult = serde_json::from_value(ssh(&mut agent, me("deploy"), "sudo systemctl restart x").unwrap()).unwrap();
    assert!(r.stdout.contains("ran: sh -c 'IFS= read -r p;") && r.stdout.contains("pm-sudo 'systemctl restart x'"), "{}", r.stdout);
    assert!(r.stdout.contains("sudo -k -S -p") && !r.stdout.contains("sudo -n"), "{}", r.stdout);
    // 带选项：-u 等逐个引用后交给 sudo；整条只有 -v 时只检查口令；-i 等不支持的写法直接拒绝
    let r: SshResult = serde_json::from_value(ssh(&mut agent, me("deploy"), "sudo -u www-data id").unwrap()).unwrap();
    assert!(r.stdout.contains("pm-sudo 'id' '-u' 'www-data'"), "{}", r.stdout);
    let r: SshResult = serde_json::from_value(ssh(&mut agent, me("deploy"), "sudo -v").unwrap()).unwrap();
    assert!(
        r.stdout.contains("sudo -k -S -p") && r.stdout.contains("pm-sudo '-v'") && !r.stdout.contains("exec </dev/null"),
        "{}",
        r.stdout
    );
    for bad in ["sudo -i", "sudo -s", "sudo -e /etc/hosts", "sudo -u bob"] {
        assert_eq!(code(ssh(&mut agent, me("deploy"), bad)), "BAD_REQUEST", "{bad}");
    }
    // 同一主机再加一个口令条目：两条同样具体，不指定时 AMBIGUOUS；标成"只作 sudo 口令"后不参与登录，
    // 登录仍用 srv，sudo 改用它的口令；指名用它登录被拒绝。
    add(&mut admin, "srv-sudo", "sudo-only-pw-31", &["localhost"], false).unwrap();
    assert_eq!(code(ssh(&mut agent, me("deploy"), "uptime")), "AMBIGUOUS");
    let sw: SudoSwitchView = admin.call_as(&Request::SudoSwitch { entry: "srv-sudo".into(), mode: "only".into() }).unwrap();
    assert_eq!(sw.mode, "only");
    assert_eq!(code(ssh(&mut agent, me("deploy"), "uptime")), "OK");
    let r: SshResult = serde_json::from_value(ssh(&mut agent, me("deploy"), "sudo id").unwrap()).unwrap();
    assert!(r.stdout.contains("pm-sudo 'id'") && !r.stdout.contains("sudo-only-pw-31"), "{}", r.stdout);
    assert_eq!(code(ssh(&mut agent, format!("srv-sudo/{}", me("deploy")), "uptime")), "BAD_REQUEST");
    let list: Vec<EntryView> = admin.call_as(&Request::Entries).unwrap();
    let mode = |n: &str| list.iter().find(|e| e.name == n).map(|e| e.sudo.clone()).unwrap_or_default();
    assert_eq!((mode("srv"), mode("srv-sudo"), mode("gh")), ("on".to_string(), "only".to_string(), "off".to_string()));
    // 删除条目时开关一起删除；srv 关回默认
    admin.call(&Request::DeleteEntry { name: "srv-sudo".into() }).unwrap();
    admin.call(&Request::SudoSwitch { entry: "srv".into(), mode: "off".into() }).unwrap();
    let r: SshResult = serde_json::from_value(ssh(&mut agent, me("deploy"), "sudo id").unwrap()).unwrap();
    assert!(r.stdout.contains("ran: sudo id"), "{}", r.stdout);
    // 命令里不代入凭据（远端可以把它倒过来打印）；不是凭据的 {{…}} 原样交给远端。
    assert_eq!(code(ssh(&mut agent, me("deploy"), "echo {{srv}} | rev")), "PLACEMENT");
    assert_eq!(code(ssh(&mut agent, me("deploy"), "echo {{secret}} | rev")), "PLACEMENT");
    let r: SshResult = serde_json::from_value(ssh(&mut agent, me("deploy"), "docker ps --format '{{.Names}}'").unwrap()).unwrap();
    assert!(r.stdout.contains("ran: docker ps --format '{{.Names}}'"), "{}", r.stdout);
    // 显式指定凭据（同一主机有多个凭据时使用）。
    assert_eq!(code(ssh(&mut agent, format!("srv/{}", me("deploy")), "uptime")), "OK");
    assert_eq!(code(ssh(&mut agent, me("nobody"), "uptime")), "AUTH_REJECTED");
    assert_eq!(code(ssh(&mut agent, format!("gh/{}", me("deploy")), "x")), "DOMAIN_MISMATCH");
    assert_eq!(code(ssh(&mut agent, format!("deploy@10.9.9.9:{sport}"), "x")), "NO_CREDENTIAL");
    // 主机重装（换主机密钥）→ HOST_KEY_CHANGED；信任（只写主机名）后恢复。
    sh.abort();
    std::thread::sleep(Duration::from_millis(200));
    let (_p2, sh2) = ssh_server(&rt, 2, sport, files.clone());
    let e = ssh(&mut agent, me("deploy"), "uptime").err().unwrap();
    assert_eq!(e.code, "HOST_KEY_CHANGED", "{}", e.message);
    assert!(e.message.contains("PassManager trust localhost"), "{}", e.message);
    admin.call(&Request::TrustPins { pattern: "localhost".into() }).unwrap();
    assert_eq!(code(ssh(&mut agent, me("deploy"), "uptime")), "OK");

    // SFTP：上传（创建/截断）与下载（内容脱敏）。
    let up = |a: &mut Client, data: &[u8]| {
        a.call(&Request::Upload { target: me("deploy"), path: "/tmp/new.txt".into(), data_base64: STANDARD.encode(data) })
    };
    up(&mut agent, b"first version, quite long").unwrap();
    up(&mut agent, b"second").unwrap();
    assert_eq!(files.lock().unwrap().get("/tmp/new.txt").unwrap().as_slice(), b"second", "upload must truncate");
    let d: DownloadResult = agent.call_as(&Request::Download { target: me("deploy"), path: "/etc/app.conf".into() }).unwrap();
    let content = String::from_utf8(STANDARD.decode(d.data_base64).unwrap()).unwrap();
    assert_eq!(d.redactions, 1);
    assert!(content.contains("password=[REDACTED:srv]") && !content.contains(SSH_PW), "{content}");
    sh2.abort();

    // 同一主机有两个凭据：{{secret}} 报 AMBIGUOUS，并列出可选的引用名。
    add(&mut admin, "gh2", "other-token-value", &["127.0.0.1"], false).unwrap();
    let e = http(&mut agent, &format!("https://127.0.0.1:{}/echo?k={{{{secret}}}}", 1)).err().unwrap();
    assert_eq!(e.code, "AMBIGUOUS", "{}", e.message);
    assert!(e.message.contains("gh") && e.message.contains("gh2"));
    admin.call(&Request::DeleteEntry { name: "gh2".into() }).unwrap();

    // "显示"只属于网页管理：Agent 与本机管理会话都拿不到。
    assert_eq!(code(agent.call(&Request::ShowEntry { name: "gh".into() })), "FORBIDDEN");
    assert_eq!(code(admin.call(&Request::ShowEntry { name: "gh".into() })), "FORBIDDEN");
    // 查看明文需要口令。
    assert_eq!(code(admin.call(&Request::Reveal { name: "gh".into(), password: "nope-nope".into() })), "WRONG_PASSWORD");
    let s = admin.call(&Request::Reveal { name: "gh".into(), password: PW.into() }).unwrap();
    assert_eq!(s.as_str().unwrap(), GH_SECRET);

    // 吊销令牌后立即失效。
    let tok2: NewToken = admin.call_as(&Request::CreateToken { label: "tmp".into() }).unwrap();
    assert!(svc.agent(&tok2.token).is_ok());
    admin.call(&Request::RevokeToken { id: tok2.id }).unwrap();
    assert!(svc.agent(&tok2.token).is_err());

    // 锁定后 Agent 得到 LOCKED 及解锁命令；口令登录后重新解锁。
    agent.call(&Request::Lock).unwrap();
    let e = agent.call(&Request::GitHosts).err().unwrap();
    assert_eq!(e.code, "LOCKED");
    assert!(e.message.contains("PassManager unlock"));
    let _ = svc.admin();
    assert_eq!(code(agent.call(&Request::GitHosts)), "OK");

    // 库文件中没有明文，令牌文件中只有哈希。
    let vault = std::fs::read(home.join("data/vault.pmv")).unwrap();
    assert!(!vault.windows(GH_SECRET.len()).any(|w| w == GH_SECRET.as_bytes()));
    let tokens = std::fs::read_to_string(home.join("data/tokens.json")).unwrap();
    assert!(!tokens.contains(&tok.token));

    // MCP 进程：通过 stdio 调用 list_credentials。
    let mut mcp = Command::new(env!("CARGO_BIN_EXE_PassManager"))
        .arg("mcp")
        .env("PASSMANAGER_HOME", &home)
        .env("PASSMANAGER_TOKEN", &tok.token)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let stdin = mcp.stdin.as_mut().unwrap();
        writeln!(stdin, "{}", json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}})).unwrap();
        writeln!(stdin, "{}", json!({"jsonrpc":"2.0","method":"notifications/initialized"})).unwrap();
        writeln!(
            stdin,
            "{}",
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"lookup","arguments":{"target":"https://127.0.0.1/x"}}})
        )
        .unwrap();
        writeln!(stdin, "{}", json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"list","arguments":{}}})).unwrap();
        writeln!(stdin, "{}", json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"http_request","arguments":{"method":"GET","url":"http://x.example.com/{{public}}"}}})).unwrap();
    }
    drop(mcp.stdin.take());
    let mut out = String::new();
    mcp.stdout.take().unwrap().read_to_string(&mut out).unwrap();
    let _ = mcp.wait();
    let lines: Vec<Value> = out.lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    assert_eq!(lines.len(), 4);
    assert_eq!(lines[1]["result"]["isError"], false);
    let found = lines[1]["result"]["content"][0]["text"].as_str().unwrap();
    assert!(found.contains("\"gh\"") && found.contains("{{secret}}") && !found.contains("srv") && !found.contains("note"), "{found}");
    assert_eq!(lines[3]["result"]["isError"], true);
    let t = lines[3]["result"]["content"][0]["text"].as_str().unwrap();
    assert!(t.starts_with("USE_HTTPS") && t.contains("\nNext: use an https:// URL"), "{t}");
    // 旧的 list（第 2 行）：错误 + 下一步，不列出任何条目。
    assert_eq!(lines[2]["result"]["isError"], true);
    let t = lines[2]["result"]["content"][0]["text"].as_str().unwrap();
    assert!(t.starts_with("USE_LOOKUP") && t.contains("Next: call lookup") && !t.contains("gh"), "{t}");

    // CLI：输出 JSON。
    let cli = |args: &[&str], token: &str| {
        Command::new(env!("CARGO_BIN_EXE_PassManager"))
            .args(args)
            .env("PASSMANAGER_HOME", &home)
            .env("PASSMANAGER_TOKEN", token)
            .output()
            .unwrap()
    };
    let out = cli(&["lookup", "deploy@localhost:2222"], &tok.token);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stdout));
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["credentials"], json!(["srv"]));
    assert!(v["how"].as_str().unwrap().contains("\"target\":\"deploy@localhost:2222\""), "{v}");
    // 旧的 list：退出码 1，JSON 里有 next。
    let out = cli(&["list"], &tok.token);
    assert!(!out.status.success());
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["error"], "USE_LOOKUP");
    assert!(v["next"].as_str().unwrap().starts_with("call lookup"), "{v}");
    let out = Command::new(env!("CARGO_BIN_EXE_PassManager"))
        .args(["lookup", "localhost"])
        .env("PASSMANAGER_HOME", &home)
        .env("PASSMANAGER_TOKEN", "pm_bad")
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("AUTH_FAILED"));

    // TUI 在非 TTY / Agent 会话中拒绝运行。
    let out = Command::new(env!("CARGO_BIN_EXE_PassManager"))
        .arg("unlock")
        .env("PASSMANAGER_HOME", &home)
        .env("CLAUDECODE", "1")
        .output()
        .unwrap();
    assert!(!out.status.success());
    drop(svc);
}

/// 很慢的上游（默认 200 秒，超过以前 180 秒的上限）：请求一直等到回复。耗时长，手动运行：
/// `PM_SLOW_SECS=200 cargo test -p passmanager --test e2e slow_upstream -- --ignored`
#[test]
#[ignore]
fn slow_upstream_is_not_cut_off() {
    // 上游等多少秒再回复
    let secs: u64 = std::env::var("PM_SLOW_SECS").ok().and_then(|v| v.parse().ok()).unwrap_or(200);
    // 独立的服务目录（Unix socket 路径有长度上限，Unix 上用 /tmp）
    let base = if cfg!(windows) { std::env::temp_dir() } else { PathBuf::from("/tmp") };
    let home = base.join(format!("pm-e2e-slow-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&home);
    std::fs::create_dir_all(&home).unwrap();
    let svc = Service::start(&home);
    // 初始化、管理员登录、给 Agent 发令牌
    Client::connect_at(&svc.socket(), &Hello::Setup { v: PROTO_V, password: PW.into() }).expect("setup");
    let mut admin = svc.admin();
    let tok: NewToken = admin.call_as(&Request::CreateToken { label: "slow-agent".into() }).unwrap();
    // 绑定到本地自签名 HTTPS 服务的条目
    let entry = EntryInput {
        name: "gh".into(),
        secret: Some(GH_SECRET.into()),
        domains: vec!["127.0.0.1".into()],
        self_signed: true,
        ops: Some(vec!["http".into()]),
        ..Default::default()
    };
    admin.call(&Request::AddEntry { entry }).unwrap();
    let mut agent = svc.agent(&tok.token).unwrap();
    let tls = tls_server(0);
    // 发出请求并计时
    let t0 = Instant::now();
    let r: HttpResult = agent
        .call_as(&Request::Http {
            method: "GET".into(),
            url: format!("https://127.0.0.1:{}/slow/{secs}", tls.port),
            headers: vec![("Authorization".into(), "Bearer {{gh}}".into())],
            body: None,
        })
        .unwrap();
    // 等满了时间，并且拿到了正常的回复（密钥已脱敏）
    assert_eq!(r.status, 200);
    assert!(t0.elapsed() >= Duration::from_secs(secs), "{:?}", t0.elapsed());
    assert!(r.body.contains("[REDACTED:gh]") && !r.body.contains(GH_SECRET));
}
