//! 网页层测试：入口检查、cookie、一次性链接、会话过期、限速、CSRF、密钥不出现在任何响应里、
//! 每个模板的 XSS 注入。服务用内存替身代替。

use super::*;
use axum::body::Body;
use axum::http::{Method, Uri};
use http_body_util::BodyExt;
use pm_proto::{EntryView, Report};
use tower::ServiceExt;

const SECRET: &str = "ghp_SuperSecretValue_0123456789";

/// (视图, 单值密钥, 字段 (名, 值))
type MockEntry = (EntryView, String, Vec<(String, String)>);

#[derive(Default)]
struct Mock {
    /// (视图, 单值密钥, 字段 (名, 值))
    entries: Mutex<Vec<MockEntry>>,
    locked: Mutex<bool>,
    log: Mutex<Vec<String>>,
    /// 两步验证账户（替身里只有公开信息；验证码固定为 287082）。
    otp: Mutex<Vec<pm_proto::OtpView>>,
    /// 收到的导入请求：(文本, 2FAS 文件, 口令)。
    otp_imports: Mutex<OtpImports>,
    /// 收到几次"显示密钥"。
    otp_reveals: Mutex<u32>,
    /// 中继策略（与服务端一样按条目名整条替换）。
    relays: Mutex<Vec<pm_proto::RelayPolicyView>>,
}

type OtpImports = Vec<(Vec<String>, Option<String>, Option<String>)>;

impl Backend for Mock {
    fn call(&self, req: Req) -> BoxFut<'_, Resp> {
        Box::pin(async move {
            self.log.lock().unwrap().push(format!("{req:?}").chars().take(40).collect());
            let locked = *self.locked.lock().unwrap();
            let need_unlocked = matches!(req, Req::Entries | Req::AddEntry { .. } | Req::UpdateEntry { .. } | Req::DeleteEntry { .. });
            if locked && need_unlocked {
                return Resp::err("LOCKED", "locked");
            }
            match req {
                // 摘要在返回时现算（与服务端一样只露一小段），更新之后也是对的
                // 口令条目的行数按真实值计算（页面按行画遮罩）
                Req::Entries => Resp::ok(
                    self.entries
                        .lock()
                        .unwrap()
                        .iter()
                        .map(|(e, sec, _)| EntryView {
                            secret_lines: if e.kind == "password" { sec.lines().count() } else { 0 },
                            ..e.clone()
                        })
                        .collect::<Vec<_>>(),
                ),
                Req::ShowEntry { name } => match self.entries.lock().unwrap().iter().find(|(e, _, _)| e.name == name) {
                    Some((e, sec, fs)) => {
                        Resp::ok(pm_proto::ShownEntry { secret: (e.kind != "fields").then(|| sec.clone()), fields: fs.clone() })
                    }
                    None => Resp::err("UNKNOWN_CREDENTIAL", "条目不存在"),
                },
                Req::AddEntry { entry } => {
                    if entry.domains.iter().any(|d| d == "*.com") {
                        return Resp::err("BAD_REQUEST", "通配符的基础域名不能是公共后缀");
                    }
                    let name = if entry.name.is_empty() {
                        entry.domains.first().map(|d| d.trim_start_matches("*.").to_string()).unwrap_or_else(|| "credential".into())
                    } else {
                        entry.name.clone()
                    };
                    let fields: Vec<(String, String)> =
                        entry.fields.clone().unwrap_or_default().into_iter().map(|f| (f.name, f.value.unwrap_or_default())).collect();
                    if fields.iter().any(|(_, v)| v.is_empty()) {
                        return Resp::err("BAD_REQUEST", "字段没有值");
                    }
                    let kind = if !fields.is_empty() { "fields" } else { entry.kind.as_deref().unwrap_or("password") };
                    let v = EntryView {
                        name,
                        domains: entry.domains,
                        note: entry.note,
                        self_signed: entry.self_signed,
                        auto_accept_host_key: entry.auto_accept_host_key,
                        private_key: kind == "ssh-key",
                        created: 1,
                        updated: 1_700_000_000,
                        kind: kind.into(),
                        fields: fields.iter().map(|(n, _)| n.clone()).collect(),
                        public_key: (kind == "ssh-key").then(|| "ecdsa-sha2-nistp384 SHA256:FAKEFINGERPRINT".to_string()),
                        host_keys: entry.host_keys.clone().unwrap_or_default(),
                        ops: entry.ops.clone().unwrap_or_default(),
                        alias: entry.alias.clone().unwrap_or_default(),
                        secret_lines: 0,
                        sudo: String::new(),
                    };
                    self.entries.lock().unwrap().push((v, entry.secret.unwrap_or_default(), fields));
                    Resp::ok("added")
                }
                Req::UpdateEntry { original, entry } => {
                    let mut l = self.entries.lock().unwrap();
                    let Some(e) = l.iter_mut().find(|(e, _, _)| e.name == original) else {
                        return Resp::err("UNKNOWN_CREDENTIAL", "条目不存在");
                    };
                    e.0.domains = entry.domains;
                    e.0.note = entry.note;
                    if let Some(o) = entry.ops {
                        e.0.ops = o;
                    }
                    if let Some(s) = entry.secret {
                        e.1 = s;
                    }
                    // 按行编辑：与服务端相同的语义（行数要对得上，至少留一行）
                    if let Some(sl) = entry.secret_lines {
                        let lines: Vec<String> = e.1.lines().map(str::to_string).collect();
                        if lines.len() != sl.expect {
                            return Resp::err("BAD_REQUEST", "这个条目刚被改过，请重新打开编辑页");
                        }
                        let mut kept: Vec<String> =
                            lines.into_iter().enumerate().filter(|(i, _)| !sl.remove.contains(i)).map(|(_, l)| l).collect();
                        kept.extend(sl.append);
                        if kept.is_empty() {
                            return Resp::err("BAD_REQUEST", "至少要保留一行");
                        }
                        e.1 = kept.join("\n");
                    }
                    if let Some(fs) = entry.fields {
                        // 与服务端相同的语义：按给出的顺序设置，值为空时保留同名旧值，未列出的删除。
                        let mut new = Vec::new();
                        for f in fs {
                            let v = match f.value {
                                Some(v) if !v.is_empty() => v,
                                _ => match e.2.iter().find(|(n, _)| *n == f.name) {
                                    Some((_, old)) => old.clone(),
                                    None => return Resp::err("BAD_REQUEST", format!("字段 {} 没有值", f.name)),
                                },
                            };
                            new.push((f.name, v));
                        }
                        e.0.fields = new.iter().map(|(n, _)| n.clone()).collect();
                        e.2 = new;
                    }
                    Resp::ok("updated")
                }
                Req::DeleteEntry { name } => {
                    self.entries.lock().unwrap().retain(|(e, _, _)| e.name != name);
                    Resp::ok("deleted")
                }
                Req::Tokens => Resp::ok(vec![TokenView { id: "ab12cd34".into(), label: "laptop".into(), created: 0, last_used: None }]),
                Req::RevokeToken { id } => {
                    if id == "ab12cd34" {
                        Resp::ok("revoked")
                    } else {
                        Resp::err("BAD_REQUEST", "令牌不存在")
                    }
                }
                Req::AgentSetup { label, lang } => {
                    let lang = pm_proto::agent_text::Lang::parse(&lang).unwrap();
                    let b = pm_proto::agent_text::BuildInfo { version: "0.3.0".into(), ..Default::default() };
                    let url = format!("pm-enroll://pm.test:8443/{BOOT_CODE}#FPR");
                    let text = pm_proto::agent_text::setup_text(lang, "https://pm.test", BOOT_CODE, &url, &b, &[], 10);
                    Resp::ok(pm_proto::AgentSetupView { id: "e1".into(), label, text, expires_in_secs: 600 })
                }
                Req::EnrollPeek { code, .. } => {
                    if code == BOOT_CODE {
                        Resp::ok(pm_proto::EnrollPeekView { url: format!("pm-enroll://pm.test:8443/{BOOT_CODE}#FPR") })
                    } else {
                        Resp::err("NOT_FOUND", "not found")
                    }
                }
                Req::EnrollCreate { label } => Resp::ok(pm_proto::EnrollView {
                    id: "e1".into(),
                    label,
                    url: "pm-enroll://pm.test:8443/CODE#FPR".into(),
                    expires_in_secs: 600,
                }),
                Req::Enrollments => Resp::ok(vec![PendingEnrollView { id: "e1".into(), label: "x".into(), expires_in_secs: 500 }]),
                Req::EnrollCancel { .. } => Resp::ok("cancelled"),
                Req::Pins => Resp::ok(Vec::<PinView>::new()),
                Req::PendingPins => Resp::ok(Vec::<PendingPinView>::new()),
                Req::TrustPins { .. } => Resp::ok(Vec::<PinView>::new()),
                Req::GetSettings => Resp::ok(SettingsView { auto_lock_hours: 0 }),
                Req::SetSettings { .. } => Resp::ok("saved"),
                Req::Lock => {
                    *self.locked.lock().unwrap() = true;
                    Resp::ok("locked")
                }
                Req::Unlock => {
                    *self.locked.lock().unwrap() = false;
                    Resp::ok("unlocked")
                }
                Req::ServerStatus => Resp::ok(ServerStatusView {
                    domain: "pm.test".into(),
                    web_port: 443,
                    agent_port: 8443,
                    lan: vec!["198.51.100.0/24".into()],
                    locked,
                    initialized: true,
                    vault_mode: "device-only".into(),
                    level: 2,
                    seal_method: "systemd-creds-host".into(),
                    tokens: 1,
                    ..Default::default()
                }),
                Req::Security => Resp::ok(SecurityView {
                    level: 2,
                    method: "systemd-creds-host".into(),
                    description: "host".into(),
                    l1_reason: None,
                    mode: "system".into(),
                    report: Report::default(),
                    runtime_issues: vec![],
                    warnings: vec!["wide：网段绑定 198.0.0.0/8 很宽，建议缩小".into()],
                }),
                Req::OtpList => Resp::ok(self.otp.lock().unwrap().clone()),
                Req::OtpDetail { name, reveal } => match self.otp.lock().unwrap().iter().find(|v| v.name == name) {
                    _ if reveal && {
                        *self.otp_reveals.lock().unwrap() += 1;
                        false
                    } =>
                    {
                        unreachable!()
                    }
                    // 替身：验证码固定 287082；显示密钥时返回 RFC 4226 测试种子
                    Some(v) => Resp::ok(pm_proto::OtpDetailView {
                        view: v.clone(),
                        code: "287082".into(),
                        remaining: 12,
                        now: 1_700_000_000,
                        secret: reveal.then(|| OTP_B32.to_string()),
                        uri: reveal.then(|| OTP_LINK.to_string()),
                    }),
                    None => Resp::err("UNKNOWN_CREDENTIAL", "账户不存在"),
                },
                Req::OtpImport { texts, twofas, password } => {
                    let texts: Vec<String> = texts.iter().map(|t| t.as_str().to_string()).collect();
                    // 替身：每个 otpauth:// 行算一个新账户
                    let mut added = vec![];
                    let mut list = self.otp.lock().unwrap();
                    for _ in texts.iter().flat_map(|t| t.lines()).filter(|l| l.starts_with("otpauth://")) {
                        let name = format!("acct{}", list.len() + 1);
                        list.push(pm_proto::OtpView {
                            name: name.clone(),
                            issuer: "Example".into(),
                            account: "alice".into(),
                            kind: "TOTP".into(),
                            alg: "SHA1".into(),
                            digits: 6,
                            period: 30,
                            created: 0,
                        });
                        added.push(name);
                    }
                    self.otp_imports.lock().unwrap().push((
                        texts,
                        twofas.map(|t| t.as_str().to_string()),
                        password.map(|p| p.as_str().to_string()),
                    ));
                    Resp::ok(pm_proto::OtpImportReport {
                        added,
                        duplicates: vec![],
                        skipped: vec![("服务端".into(), "替身的跳过项".into())],
                    })
                }
                Req::OtpRename { name, new_name } => match self.otp.lock().unwrap().iter_mut().find(|v| v.name == name) {
                    Some(v) => {
                        v.name = new_name;
                        Resp::ok("renamed")
                    }
                    None => Resp::err("BAD_REQUEST", "账户不存在"),
                },
                Req::OtpDelete { name } => {
                    self.otp.lock().unwrap().retain(|v| v.name != name);
                    Resp::ok("deleted")
                }
                Req::RelayPolicies => Resp::ok(self.relays.lock().unwrap().clone()),
                Req::PutRelayPolicy { policy } => {
                    // 服务端 validate_relay 的一条代表性检查：管理凭据的路径永远不放行
                    if policy.allow.iter().any(|a| a.contains("/keys")) {
                        return Resp::err("BAD_REQUEST", "不能放行管理凭据或账号的路径");
                    }
                    if !self.entries.lock().unwrap().iter().any(|(e, _, _)| e.name == policy.entry) {
                        return Resp::err("UNKNOWN_CREDENTIAL", "条目不存在");
                    }
                    let mut l = self.relays.lock().unwrap();
                    // 与服务端一样：保存策略不改开关
                    let off = l.iter().find(|p| p.entry == policy.entry).is_some_and(|p| p.off);
                    let policy = pm_proto::RelayPolicyView { off, ..policy };
                    l.retain(|p| p.entry != policy.entry);
                    l.push(policy.clone());
                    Resp::ok(policy)
                }
                Req::SudoSwitch { entry, mode } => {
                    // 与服务端一样：on / only 要有口令（私钥不行），条目限定了用途又没有 ssh 时加上；off 清掉
                    if !["on", "only", "off"].contains(&mode.as_str()) {
                        return Resp::err("BAD_REQUEST", "mode 只能是 off、on 或 only");
                    }
                    let mut es = self.entries.lock().unwrap();
                    let Some((e, _, _)) = es.iter_mut().find(|(e, _, _)| e.name == entry) else {
                        return Resp::err("UNKNOWN_CREDENTIAL", "条目不存在");
                    };
                    if mode != "off" {
                        if e.private_key {
                            return Resp::err("BAD_REQUEST", "这个条目没有口令");
                        }
                        if !e.ops.iter().any(|o| o == "ssh") {
                            e.ops.push("ssh".into());
                        }
                    }
                    e.sudo = if mode == "off" { String::new() } else { mode.clone() };
                    Resp::ok(pm_proto::SudoSwitchView { entry, mode })
                }
                Req::RelaySwitch { entry, on } => {
                    // 与服务端一样：打开时加上 http 用途、没有策略就建一份不限制路径的；关闭时策略保留
                    let mut es = self.entries.lock().unwrap();
                    let Some((e, _, _)) = es.iter_mut().find(|(e, _, _)| e.name == entry) else {
                        return Resp::err("UNKNOWN_CREDENTIAL", "条目不存在");
                    };
                    let mut l = self.relays.lock().unwrap();
                    let pos = l.iter().position(|p| p.entry == entry);
                    if on {
                        if !e.ops.iter().any(|o| o == "http") {
                            e.ops.push("http".into());
                        }
                        match pos {
                            Some(i) => l[i].off = false,
                            None => l.push(pm_proto::RelayPolicyView {
                                entry: entry.clone(),
                                auth: "Authorization: Bearer {{secret}}".into(),
                                open: true,
                                ..Default::default()
                            }),
                        }
                    } else if let Some(i) = pos {
                        l[i].off = true;
                    }
                    let v = l.iter().find(|p| p.entry == entry).cloned().unwrap_or_default();
                    Resp::ok(v)
                }
                Req::DeleteRelayPolicy { entry } => {
                    let mut l = self.relays.lock().unwrap();
                    let before = l.len();
                    l.retain(|p| p.entry != entry);
                    if l.len() == before { Resp::err("UNKNOWN_CREDENTIAL", "没有中继策略") } else { Resp::ok("deleted") }
                }
                other => Resp::err("FORBIDDEN", format!("unexpected {other:?}")),
            }
        })
    }
}

/// 测试用的有效注册码（43 个 base64url 字符）。
const BOOT_CODE: &str = "Abcdefghijklmnopqrstuvwxyz0123456789-_ABCDE";

/// 测试用的 Agent 程序目录（两个假程序）。
fn agent_bin_dir() -> std::path::PathBuf {
    static D: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();
    D.get_or_init(|| {
        let d = std::env::temp_dir().join(format!("pm-web-bins-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("PassManager-x86_64-unknown-linux-gnu"), b"fake-linux-client").unwrap();
        std::fs::write(d.join("PassManager-universal-apple-darwin"), b"fake-mac-client").unwrap();
        d
    })
    .clone()
}

fn state() -> (St, Arc<Mock>) {
    let mock = Arc::new(Mock::default());
    let st = AppState::new(
        mock.clone(),
        LoginLinks::new(),
        WebConfig { domain: "pm.test".into(), port: 443, agent_bin_dir: Some(agent_bin_dir()), tang: None, admin_allow: None, qr: None },
    );
    (st, mock)
}

struct Resp2 {
    status: StatusCode,
    headers: HeaderMap,
    body: String,
}

async fn send(st: &St, method: Method, uri: &str, cookie: Option<&str>, form: Option<&str>, extra: &[(&str, &str)]) -> Resp2 {
    // extra 里可以用 ("host", …) 替换默认的 Host。
    let host = extra.iter().find(|(k, _)| *k == "host").map_or("pm.test", |(_, v)| *v);
    let mut b = axum::http::Request::builder().method(method).uri(uri).header("host", host);
    if let Some(c) = cookie {
        b = b.header("cookie", format!("{COOKIE}={c}"));
    }
    for (k, v) in extra.iter().filter(|(k, _)| *k != "host") {
        b = b.header(*k, *v);
    }
    let body = match form {
        Some(f) => {
            b = b.header("content-type", "application/x-www-form-urlencoded");
            Body::from(f.to_string())
        }
        None => Body::empty(),
    };
    let r = router(st.clone()).oneshot(b.body(body).unwrap()).await.unwrap();
    let status = r.status();
    let headers = r.headers().clone();
    let bytes = r.into_body().collect().await.unwrap().to_bytes();
    Resp2 { status, headers, body: String::from_utf8_lossy(&bytes).into_owned() }
}

fn enc(s: &str) -> String {
    s.bytes()
        .map(|b| if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") })
        .collect()
}

/// 用一次性链接登录，返回 (cookie, csrf)。
async fn login(st: &St) -> (String, String) {
    let t = st.links.create();
    let r = send(st, Method::POST, &format!("/l/{t}"), None, Some(""), &[]).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    let sc = r.headers.get(header::SET_COOKIE).unwrap().to_str().unwrap().to_string();
    let cookie = sc.split(';').next().unwrap().strip_prefix(&format!("{COOKIE}=")).unwrap().to_string();
    let page = send(st, Method::GET, "/settings", Some(&cookie), None, &[]).await;
    let i = page.body.find("name=\"csrf\" value=\"").unwrap() + 19;
    let csrf = page.body[i..].split('"').next().unwrap().to_string();
    (cookie, csrf)
}

#[test]
fn host_header_must_match_service() {
    assert!(host_ok("pm.example.com", 443, "pm.example.com"));
    assert!(host_ok("pm.example.com", 443, "PM.EXAMPLE.COM:443"));
    assert!(host_ok("pm.example.com", 443, "pm.example.com."));
    assert!(host_ok("pm.test", 8443, "pm.test:8443"));
    for bad in [
        "pm.example.com:8443",
        "evil.example",
        "pm.example.com.evil.example",
        "203.0.113.55",
        "203.0.113.55:443",
        "[::1]:443",
        "",
        ":443",
        "pm.example.com:443:443",
    ] {
        assert!(!host_ok("pm.example.com", 443, bad), "{bad}");
    }
}

/// 非 443 端口（例如单端口模式的 8121）：Host 必须带这个端口，Origin 也必须是带端口的 https 地址；
/// 生成的地址（origin、一键接入脚本里的下载地址）都带端口。
#[tokio::test]
async fn non_default_port_in_host_origin_and_urls() {
    assert!(host_ok("pm.example.com", 8121, "pm.example.com:8121"));
    assert!(host_ok("pm.example.com", 8121, "PM.example.com.:8121"));
    for bad in ["pm.example.com", "pm.example.com:443", "pm.example.com:8443", "pm.example.com:81210", "evil.example:8121"] {
        assert!(!host_ok("pm.example.com", 8121, bad), "{bad}");
    }
    let cfg = WebConfig { domain: "pm.example.com".into(), port: 8121, agent_bin_dir: None, tang: None, admin_allow: None, qr: None };
    assert_eq!(cfg.origin(), "https://pm.example.com:8121");
    assert_eq!(WebConfig { port: 443, ..cfg }.origin(), "https://pm.example.com");
    let o = "https://pm.example.com:8121".to_string();
    let mk = |host: &str, origin: Option<&str>| {
        let mut h = HeaderMap::new();
        h.insert(header::HOST, HeaderValue::from_str(host).unwrap());
        if let Some(v) = origin {
            h.insert(header::ORIGIN, HeaderValue::from_str(v).unwrap());
        }
        h
    };
    let g = |m: &Method, h: &HeaderMap| guard_check("pm.example.com", 8121, &o, m, &"/".parse::<Uri>().unwrap(), h);
    assert!(g(&Method::GET, &mk("pm.example.com:8121", None)).is_ok());
    assert!(g(&Method::GET, &mk("pm.example.com", None)).is_err(), "缺少端口");
    assert!(g(&Method::POST, &mk("pm.example.com:8121", Some("https://pm.example.com:8121"))).is_ok());
    for bad in ["https://pm.example.com", "https://pm.example.com:443", "http://pm.example.com:8121"] {
        assert!(g(&Method::POST, &mk("pm.example.com:8121", Some(bad))).is_err(), "{bad}");
    }
    // 一键接入脚本：下载地址带端口。
    let mock = Arc::new(Mock::default());
    let st = AppState::new(
        mock,
        LoginLinks::new(),
        WebConfig { domain: "pm.test".into(), port: 8121, agent_bin_dir: Some(agent_bin_dir()), tang: None, admin_allow: None, qr: None },
    );
    let b = axum::http::Request::builder().method(Method::GET).uri(format!("/a/{BOOT_CODE}")).header("host", "pm.test:8121");
    let r = router(st.clone()).oneshot(b.body(Body::empty()).unwrap()).await.unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let body = String::from_utf8(r.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
    assert!(body.contains(&format!("PM_BASE='https://pm.test:8121/a/{BOOT_CODE}'")), "{body}");
    let b = axum::http::Request::builder().method(Method::GET).uri(format!("/a/{BOOT_CODE}")).header("host", "pm.test");
    assert_eq!(router(st).oneshot(b.body(Body::empty()).unwrap()).await.unwrap().status(), StatusCode::FORBIDDEN, "错误的端口");
}

#[test]
fn cross_site_requests_are_rejected() {
    let o = "https://pm.test".to_string();
    let g = |m: &Method, h: &HeaderMap| guard_check("pm.test", 443, &o, m, &"/".parse::<Uri>().unwrap(), h);
    let mk = |pairs: &[(&str, &str)]| {
        let mut h = HeaderMap::new();
        h.insert(header::HOST, HeaderValue::from_static("pm.test"));
        for (k, v) in pairs {
            h.insert(axum::http::HeaderName::from_bytes(k.as_bytes()).unwrap(), HeaderValue::from_str(v).unwrap());
        }
        h
    };
    let nav = [("sec-fetch-site", "cross-site"), ("sec-fetch-mode", "navigate"), ("sec-fetch-dest", "document")];
    assert!(g(&Method::GET, &mk(&nav)).is_ok(), "点链接打开页面");
    assert!(g(&Method::POST, &mk(&nav)).is_err(), "跨站表单");
    for (k, v) in [("sec-fetch-dest", "iframe"), ("sec-fetch-dest", "script"), ("sec-fetch-mode", "cors"), ("sec-fetch-mode", "no-cors")] {
        let mut p = nav.to_vec();
        p.retain(|(kk, _)| *kk != k);
        p.push((k, v));
        assert!(g(&Method::GET, &mk(&p)).is_err(), "{k}={v}");
    }
    assert!(g(&Method::GET, &mk(&[("sec-fetch-site", "same-site"), ("sec-fetch-mode", "cors")])).is_err());
    for ok in [&[("sec-fetch-site", "same-origin")][..], &[("sec-fetch-site", "none")], &[]] {
        assert!(g(&Method::POST, &mk(ok)).is_ok());
    }
    assert!(g(&Method::POST, &mk(&[("origin", "https://pm.test")])).is_ok());
    for bad in ["null", "https://evil.example", "https://pm.test.evil.example", "http://pm.test", "https://pm.test:8443"] {
        assert!(g(&Method::POST, &mk(&[("origin", bad)])).is_err(), "{bad}");
    }
    assert!(g(&Method::GET, &HeaderMap::new()).is_err(), "没有 Host");
}

#[test]
fn cookie_parsing_and_attributes() {
    let mut h = HeaderMap::new();
    h.insert(header::COOKIE, HeaderValue::from_static("a=1; __Host-pm=tok123; b=2"));
    assert_eq!(cookie_token(&h).as_deref(), Some("tok123"));
    h.insert(header::COOKIE, HeaderValue::from_static("pm=nope"));
    assert!(cookie_token(&h).is_none());
    let c = session_cookie("x", 10);
    let s = c.to_str().unwrap();
    for part in ["__Host-pm=x", "Secure", "HttpOnly", "SameSite=Strict", "Path=/", "Max-Age=10"] {
        assert!(s.contains(part), "{part}");
    }
    assert!(!s.contains("Domain="), "__Host- cookie 不能带 Domain");
}

#[test]
fn login_links_are_single_use_and_expire() {
    let l = LoginLinks::default();
    let t0 = Instant::now();
    let a = l.create_at(t0, false);
    assert!(l.valid_at(&a, t0));
    assert!(l.valid_at(&a, t0 + Duration::from_secs(119)), "GET 确认页不消耗");
    assert!(!l.valid_at(&a, t0 + Duration::from_secs(120)), "2 分钟后过期");
    assert!(!l.consume_at(&a, t0 + Duration::from_secs(121)), "过期的不能用");
    assert!(!l.consume_at(&a, t0), "过期检查时已被取出");
    let b = l.create_at(t0, false);
    assert!(l.consume_at(&b, t0 + Duration::from_secs(5)));
    assert!(!l.consume_at(&b, t0 + Duration::from_secs(6)), "只能用一次");
    assert!(!l.valid("not-a-token") && !l.consume(""));
    // 同时有效的链接最多 8 个，最早的被淘汰。
    let first = l.create_at(t0, false);
    for _ in 0..8 {
        l.create_at(t0 + Duration::from_secs(1), false);
    }
    assert!(!l.valid_at(&first, t0 + Duration::from_secs(2)));
}

#[test]
fn sessions_expire_after_idle_and_absolute_limits() {
    let s = Sessions::default();
    let t0 = Instant::now();
    let (tok, csrf) = s.create_at(t0);
    assert_eq!(s.touch_at(&tok, t0 + Duration::from_secs(60)).as_deref(), Some(csrf.as_str()));
    // 空闲 2 小时内持续使用：一直有效，直到登录满 12 小时。
    let mut t = t0;
    for _ in 0..11 {
        t += Duration::from_secs(3600);
        assert!(s.touch_at(&tok, t).is_some());
    }
    assert!(s.touch_at(&tok, t0 + SESSION_ABSOLUTE).is_none(), "绝对过期");
    assert!(s.touch_at(&tok, t0).is_none(), "过期的会话已删除");
    let (tok2, _) = s.create_at(t0);
    assert!(s.touch_at(&tok2, t0 + SESSION_IDLE - Duration::from_secs(1)).is_some());
    let (tok3, _) = s.create_at(t0);
    assert!(s.touch_at(&tok3, t0 + SESSION_IDLE).is_none(), "空闲过期");
    // 会话数量上限：最早的被淘汰。
    let s = Sessions::default();
    let (oldest, _) = s.create_at(t0);
    for i in 0..MAX_SESSIONS {
        s.create_at(t0 + Duration::from_secs(1 + i as u64));
    }
    assert!(s.touch_at(&oldest, t0 + Duration::from_secs(100)).is_none());
}

#[test]
fn rate_limiter() {
    let r = RateLimiter::new(3, Duration::from_secs(60), Duration::from_secs(300));
    let t0 = Instant::now();
    assert!(!r.fail_at("ip:1", t0));
    assert!(!r.fail_at("ip:1", t0));
    assert!(r.fail_at("ip:1", t0), "第 3 次失败锁定");
    assert!(r.blocked_at("ip:1", t0 + Duration::from_secs(299)));
    assert!(!r.blocked_at("ip:1", t0 + Duration::from_secs(301)));
    assert!(!r.blocked_at("ip:2", t0));
    r.fail_at("ip:3", t0);
    r.fail_at("ip:3", t0);
    assert!(!r.fail_at("ip:3", t0 + Duration::from_secs(61)), "窗口过期后重新计数");
}

#[tokio::test]
async fn one_time_link_login_flow() {
    let (st, _) = state();
    // 没有会话：跳转到说明页（没有任何密码表单）。
    let r = send(&st, Method::GET, "/", None, None, &[]).await;
    assert_eq!((r.status, r.headers.get("location").unwrap().to_str().unwrap()), (StatusCode::SEE_OTHER, "/login"));
    let r = send(&st, Method::GET, "/login", None, None, &[]).await;
    assert!(r.body.contains("passmanager login") && !r.body.contains("type=\"password\""));
    // 无效链接。
    assert_eq!(send(&st, Method::GET, "/l/nope", None, None, &[]).await.status, StatusCode::NOT_FOUND);
    // GET 只显示确认页，不消耗；POST 消耗并设置 __Host- cookie；再次 POST 失败。
    let t = st.links.create();
    let g = send(&st, Method::GET, &format!("/l/{t}"), None, None, &[]).await;
    assert_eq!(g.status, StatusCode::OK);
    assert!(g.body.contains(&format!("action=\"/l/{t}\"")));
    assert!(st.links.valid(&t));
    let p = send(&st, Method::POST, &format!("/l/{t}"), None, Some(""), &[]).await;
    assert_eq!(p.status, StatusCode::SEE_OTHER);
    let sc = p.headers.get(header::SET_COOKIE).unwrap().to_str().unwrap();
    assert!(sc.starts_with("__Host-pm=") && sc.contains("HttpOnly") && sc.contains("Secure") && sc.contains("SameSite=Strict"));
    assert_eq!(send(&st, Method::POST, &format!("/l/{t}"), None, Some(""), &[]).await.status, StatusCode::NOT_FOUND, "只能用一次");
    // 跨站提交一次性链接（例如别的网站诱导浏览器 POST）：被入口检查拒绝。
    let t2 = st.links.create();
    let x = send(&st, Method::POST, &format!("/l/{t2}"), None, Some(""), &[("origin", "https://evil.example")]).await;
    assert_eq!(x.status, StatusCode::FORBIDDEN);
    assert!(st.links.valid(&t2), "被拒绝的请求不消耗链接");
    // 登录后可以访问；退出后 cookie 失效。
    let (cookie, csrf) = login(&st).await;
    assert_eq!(send(&st, Method::GET, "/", Some(&cookie), None, &[]).await.status, StatusCode::OK);
    assert_eq!(send(&st, Method::POST, "/logout", Some(&cookie), Some("csrf=wrong"), &[]).await.status, StatusCode::FORBIDDEN);
    let out = send(&st, Method::POST, "/logout", Some(&cookie), Some(&format!("csrf={csrf}")), &[]).await;
    assert_eq!(out.status, StatusCode::SEE_OTHER);
    assert!(out.headers.get(header::SET_COOKIE).unwrap().to_str().unwrap().contains("Max-Age=0"));
    assert_eq!(send(&st, Method::GET, "/", Some(&cookie), None, &[]).await.status, StatusCode::SEE_OTHER);
    // 伪造的 cookie。
    assert_eq!(send(&st, Method::GET, "/entries", Some("forged"), None, &[]).await.status, StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn invalid_link_attempts_are_rate_limited() {
    let (st, _) = state();
    for _ in 0..10 {
        send(&st, Method::GET, "/l/guess", None, None, &[]).await;
    }
    let t = st.links.create();
    let r = send(&st, Method::GET, &format!("/l/{t}"), None, None, &[]).await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS, "猜测次数过多后连有效链接也暂时拒绝");
}

#[tokio::test]
async fn security_headers_host_check_and_body_limit() {
    let (st, _) = state();
    let r = send(&st, Method::GET, "/login", None, None, &[]).await;
    let csp = r.headers.get("content-security-policy").unwrap().to_str().unwrap();
    assert!(csp.starts_with("default-src 'none'"));
    for h in [
        "strict-transport-security",
        "x-frame-options",
        "x-content-type-options",
        "referrer-policy",
        "cache-control",
        "cross-origin-opener-policy",
    ] {
        assert!(r.headers.contains_key(h), "{h}");
    }
    assert_eq!(r.body.matches("<script").count(), 1, "登录页只有轮询脚本");
    assert!(r.body.contains(&format!("<script>{POLL_JS}</script>")));
    // Host 不对（DNS 重绑定）。
    let req = axum::http::Request::builder().uri("/login").header("host", "evil.example").body(Body::empty()).unwrap();
    assert_eq!(router(st.clone()).oneshot(req).await.unwrap().status(), StatusCode::FORBIDDEN);
    // 请求体超过 64 KiB。
    let (cookie, csrf) = login(&st).await;
    let big = format!("csrf={csrf}&note={}", "a".repeat(FORM_LIMIT + 10));
    assert_eq!(send(&st, Method::POST, "/entries", Some(&cookie), Some(&big), &[]).await.status, StatusCode::PAYLOAD_TOO_LARGE);
    // 静态样式表可以缓存，其他页面不缓存。
    let css = send(&st, Method::GET, "/static/style.css", None, None, &[]).await;
    assert_eq!(css.headers.get("cache-control").unwrap(), "max-age=3600");
}

/// 条目增删改：CSRF 必须正确；密钥写入后不会出现在任何页面或响应中（包括校验失败时重新显示的表单）。
#[tokio::test]
async fn entries_crud_and_secrets_are_write_only() {
    let (st, mock) = state();
    let (cookie, csrf) = login(&st).await;
    let form = format!("csrf={csrf}&name=gh&domains={}&secret={}&note=ci", enc("*.github.com\napi.example.com"), enc(SECRET));
    // 没有 / 错误的 CSRF 令牌。
    let no = form.replace(&format!("csrf={csrf}&"), "");
    assert_eq!(send(&st, Method::POST, "/entries", Some(&cookie), Some(&no), &[]).await.status, StatusCode::FORBIDDEN);
    let bad = form.replace(&csrf, "x");
    assert_eq!(send(&st, Method::POST, "/entries", Some(&cookie), Some(&bad), &[]).await.status, StatusCode::FORBIDDEN);
    assert!(mock.entries.lock().unwrap().is_empty());
    // 没有会话的 POST。
    assert_eq!(send(&st, Method::POST, "/entries", None, Some(&form), &[]).await.status, StatusCode::SEE_OTHER);
    // 新增。
    let r = send(&st, Method::POST, "/entries", Some(&cookie), Some(&form), &[]).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert!(!r.body.contains(SECRET));
    {
        let l = mock.entries.lock().unwrap();
        assert_eq!(l[0].1, SECRET);
        assert_eq!(l[0].0.domains, vec!["*.github.com".to_string(), "api.example.com".to_string()]);
    }
    // 校验失败：表单重新显示，其他字段保留，密钥不回显。
    let badf = format!("csrf={csrf}&domains={}&secret={}&note=keep-me", enc("*.com"), enc(SECRET));
    let r = send(&st, Method::POST, "/entries", Some(&cookie), Some(&badf), &[]).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(r.body.contains("keep-me") && r.body.contains("公共后缀") && r.body.contains("重新输入"));
    assert!(!r.body.contains(SECRET));
    // 密钥为空。
    let empty = format!("csrf={csrf}&domains=a.example.com&secret=+");
    assert_eq!(send(&st, Method::POST, "/entries", Some(&cookie), Some(&empty), &[]).await.status, StatusCode::BAD_REQUEST);
    // 编辑：表单不含密钥；留空表示不修改。
    let e = send(&st, Method::GET, "/entries/gh/edit", Some(&cookie), None, &[]).await;
    assert_eq!(e.status, StatusCode::OK);
    assert!(e.body.contains("*.github.com") && e.body.contains("新增：每行一个"));
    let up = format!("csrf={csrf}&name=gh&domains=new.example.com&secret=&note=n2");
    assert_eq!(send(&st, Method::POST, "/entries/gh", Some(&cookie), Some(&up), &[]).await.status, StatusCode::SEE_OTHER);
    assert_eq!(mock.entries.lock().unwrap()[0].1, SECRET, "留空不改密钥");
    assert_eq!(send(&st, Method::GET, "/entries/nope/edit", Some(&cookie), None, &[]).await.status, StatusCode::NOT_FOUND);
    // 所有页面都不包含密钥。
    for p in ["/", "/entries", "/entries/new", "/entries/gh/edit", "/tokens", "/pins", "/settings", "/security", "/entries?done=saved"] {
        let r = send(&st, Method::GET, p, Some(&cookie), None, &[]).await;
        assert_eq!(r.status, StatusCode::OK, "{p}");
        assert!(!r.body.contains(SECRET), "{p} 泄露了密钥");
        assert!(!r.body.contains("SuperSecret"), "{p}");
    }
    // 删除。
    let d = send(&st, Method::POST, "/entries/gh/delete", Some(&cookie), Some(&format!("csrf={csrf}")), &[]).await;
    assert_eq!(d.status, StatusCode::SEE_OTHER);
    assert!(mock.entries.lock().unwrap().is_empty());
    // 锁定后条目页给出提示；解锁后恢复。
    send(&st, Method::POST, "/lock", Some(&cookie), Some(&format!("csrf={csrf}")), &[]).await;
    let r = send(&st, Method::GET, "/entries", Some(&cookie), None, &[]).await;
    assert!(r.body.contains("已锁定"));
    let r = send(&st, Method::GET, "/", Some(&cookie), None, &[]).await;
    assert!(r.body.contains("action=\"/unlock\""));
    send(&st, Method::POST, "/unlock", Some(&cookie), Some(&format!("csrf={csrf}")), &[]).await;
    assert!(!*mock.locked.lock().unwrap());
}

#[tokio::test]
async fn tokens_show_enroll_command_and_revoke() {
    let (st, mock) = state();
    let (cookie, csrf) = login(&st).await;
    let r = send(&st, Method::POST, "/tokens", Some(&cookie), Some(&format!("csrf={csrf}&label=laptop")), &[]).await;
    assert_eq!(r.status, StatusCode::OK);
    // 接入说明：一行命令（HTML 转义后浏览器显示为原文），最后一步是重启 Agent（用法只来自 MCP，没有规则块）；没有其他安装方式。
    assert!(r.body.contains("curl --proto &#x27;=https&#x27; --tlsv1.3 -fsSL https:&#x2f;&#x2f;pm.test&#x2f;a&#x2f;"), "{}", r.body);
    assert!(r.body.contains("PassManager agent setup") && r.body.contains("MCP server") && r.body.contains("its tools describe"));
    assert!(!r.body.contains("passmanager:begin") && !r.body.contains("follow these rules"));
    assert_eq!(r.body.matches(BOOT_CODE).count(), 1, "开发构建：只有一行命令里有注册码");
    assert!(!r.body.contains("install-agent.sh") && !r.body.contains("irm "));
    let r = send(&st, Method::POST, "/tokens", Some(&cookie), Some(&format!("csrf={csrf}&label=laptop&lang=zh")), &[]).await;
    assert!(r.body.contains("PassManager 接入说明") && r.body.contains("MCP 服务") && r.body.contains("工具说明"));
    let r = send(&st, Method::POST, "/tokens/ab12cd34/revoke", Some(&cookie), Some(&format!("csrf={csrf}")), &[]).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    let r = send(&st, Method::POST, "/tokens/nope/revoke", Some(&cookie), Some(&format!("csrf={csrf}")), &[]).await;
    assert!(r.body.contains("令牌不存在"));
    let r = send(&st, Method::POST, "/enrollments/e1/cancel", Some(&cookie), Some(&format!("csrf={csrf}")), &[]).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    let r = send(&st, Method::POST, "/settings", Some(&cookie), Some(&format!("csrf={csrf}&auto_lock_hours=99999")), &[]).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    let r = send(&st, Method::POST, "/settings", Some(&cookie), Some(&format!("csrf={csrf}&auto_lock_hours=6")), &[]).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    let r = send(&st, Method::POST, "/pins/trust", Some(&cookie), Some(&format!("csrf={csrf}&pattern=db1.example.com")), &[]).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    let log = mock.log.lock().unwrap().join("\n");
    assert!(log.contains("AgentSetup") && log.contains("RevokeToken") && log.contains("SetSettings { auto_lock_hours: 6 }"));
    // done 参数只映射到固定文字，不反射输入。
    let r = send(&st, Method::GET, "/tokens?done=%3Cscript%3E", Some(&cookie), None, &[]).await;
    assert!(!r.body.contains("<script") && !r.body.contains("&lt;script"));
}

#[test]
fn templates_compile_and_civil_date() {
    let env = templates();
    for (n, _) in TEMPLATES {
        assert!(env.get_template(n).is_ok(), "{n}");
    }
    assert_eq!(civil(0), (1970, 1, 1));
    assert_eq!(civil(19_723), (2024, 1, 1));
    assert_eq!(env.render_str("{{ 1700000000 | datetime }}", ()).unwrap(), "2023-11-14 22:13 UTC");
}

/// 多字段条目：网页新建（字段名可见、值不可见）、只改一个字段时其他字段保持不变、删除字段、新增字段；
/// SSH 私钥条目只显示公钥指纹；没有域名的条目标为"未绑定域名"。
#[tokio::test]
async fn multi_field_entries_and_kinds() {
    let (st, mock) = state();
    let (cookie, csrf) = login(&st).await;
    let create = format!(
        "csrf={csrf}&name=mega&domains=mega.example.com&kind=fields&field_name_0=username&field_value_0={}&field_name_1=password&field_value_1={}&field_name_2=&field_value_2=",
        enc("user@example.com"),
        enc(SECRET)
    );
    assert_eq!(send(&st, Method::POST, "/entries", Some(&cookie), Some(&create), &[]).await.status, StatusCode::SEE_OTHER);
    {
        let l = mock.entries.lock().unwrap();
        assert_eq!(l[0].2, vec![("username".to_string(), "user@example.com".to_string()), ("password".to_string(), SECRET.to_string())]);
    }
    let list = send(&st, Method::GET, "/entries", Some(&cookie), None, &[]).await;
    // 列表只说有几个字段，不列字段名，也没有任何值
    assert!(list.body.contains("2 个字段") && !list.body.contains("<code>username</code>"));
    assert!(!list.body.contains(SECRET) && !list.body.contains("user@example.com"));
    let edit = send(&st, Method::GET, "/entries/mega/edit", Some(&cookie), None, &[]).await;
    assert!(edit.body.contains("value=\"username\"") && edit.body.contains("value=\"password\""));
    assert!(!edit.body.contains(SECRET) && !edit.body.contains("user@example.com"), "字段值从不显示");
    // 只改 password，username 留空（保留原值）；再加一个新字段 otp。
    let upd = format!(
        "csrf={csrf}&name=mega&domains=mega.example.com&kind=fields&field_name_0=username&field_value_0=&field_name_1=password&field_value_1=new-pass-123&field_name_2=otp&field_value_2=seed99"
    );
    assert_eq!(send(&st, Method::POST, "/entries/mega", Some(&cookie), Some(&upd), &[]).await.status, StatusCode::SEE_OTHER);
    {
        let l = mock.entries.lock().unwrap();
        assert_eq!(l[0].2[0], ("username".to_string(), "user@example.com".to_string()), "未修改的字段保持不变");
        assert_eq!(l[0].2[1].1, "new-pass-123");
        assert_eq!(l[0].2[2], ("otp".to_string(), "seed99".to_string()));
    }
    // 删除 otp 字段。
    let del = format!(
        "csrf={csrf}&name=mega&domains=mega.example.com&kind=fields&field_name_0=username&field_name_1=password&field_name_2=otp&field_remove_2=1"
    );
    assert_eq!(send(&st, Method::POST, "/entries/mega", Some(&cookie), Some(&del), &[]).await.status, StatusCode::SEE_OTHER);
    assert_eq!(mock.entries.lock().unwrap()[0].2.len(), 2);
    // SSH 私钥条目：只显示公钥指纹；没有域名：未绑定域名。
    let hk = "SHA256:abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ";
    let key = format!(
        "csrf={csrf}&name=adminkey&domains=&kind=ssh-key&host_keys={}&secret={}",
        enc(&format!("{hk}\njunk")),
        enc("-----BEGIN OPENSSH PRIVATE KEY-----\nAAAAfakekeymaterial\n-----END OPENSSH PRIVATE KEY-----")
    );
    assert_eq!(send(&st, Method::POST, "/entries", Some(&cookie), Some(&key), &[]).await.status, StatusCode::SEE_OTHER);
    let list = send(&st, Method::GET, "/entries", Some(&cookie), None, &[]).await;
    // 列表只有类型；公钥指纹在编辑页的密钥区（遮住的私钥旁边）
    assert!(list.body.contains("SSH 私钥") && list.body.contains("未绑定域名") && !list.body.contains("SHA256:FAKEFINGERPRINT"));
    assert!(!list.body.contains("fakekeymaterial"));
    let edit = send(&st, Method::GET, "/entries/adminkey/edit", Some(&cookie), None, &[]).await;
    assert!(edit.body.contains("SHA256:FAKEFINGERPRINT") && edit.body.contains("••••••••") && !edit.body.contains("fakekeymaterial"));
    assert!(edit.body.contains(hk), "主机密钥绑定回显（只有指纹）");
    assert!(mock.log.lock().unwrap().iter().any(|l| l.contains("AddEntry")));
}

/// 用途限定与通配符 / 网段域名：表单勾选 → EntryInput.ops；列表显示"仅 ssh"；编辑页回显勾选；全不选 = 不限。
#[tokio::test]
async fn entry_ops_and_network_domains() {
    let (st, mock) = state();
    let (cookie, csrf) = login(&st).await;
    let create =
        format!("csrf={csrf}&name=init-pw&domains={}&kind=password&secret={}&op_ssh=1", enc("*.example.com\n198.51.100.0/24"), enc(SECRET));
    assert_eq!(send(&st, Method::POST, "/entries", Some(&cookie), Some(&create), &[]).await.status, StatusCode::SEE_OTHER);
    {
        let l = mock.entries.lock().unwrap();
        assert_eq!(l[0].0.ops, vec!["ssh".to_string()]);
        assert_eq!(l[0].0.domains, vec!["*.example.com".to_string(), "198.51.100.0/24".to_string()]);
    }
    let list = send(&st, Method::GET, "/entries", Some(&cookie), None, &[]).await;
    assert!(list.body.contains("仅 ssh") && list.body.contains("198.51.100.0&#x2f;24") && !list.body.contains(SECRET));
    let edit = send(&st, Method::GET, "/entries/init-pw/edit", Some(&cookie), None, &[]).await;
    assert!(edit.body.contains("name=\"op_ssh\" value=\"1\" checked") && !edit.body.contains("name=\"op_http\" value=\"1\" checked"));
    let upd = format!("csrf={csrf}&name=init-pw&domains={}&kind=password", enc("*.example.com"));
    assert_eq!(send(&st, Method::POST, "/entries/init-pw", Some(&cookie), Some(&upd), &[]).await.status, StatusCode::SEE_OTHER);
    assert!(mock.entries.lock().unwrap()[0].0.ops.is_empty(), "全不选时原样交给服务端，由它的校验拒绝（空用途什么都不允许）");
}

/// XSS：每个模板里每个可能受用户或配置影响的字段都填成攻击载荷，渲染结果里不能出现未转义的片段，
/// 模板语法也不会被再次求值。
#[test]
fn every_template_escapes_injected_values() {
    let env = templates();
    const P: &str = "\"><script>a()</script><svg/onload=b()>' onfocus=c() x=\"javascript:d()\" {{7*7}}";
    let p = serde_json::Value::String(P.into());
    let entry = serde_json::json!({"name": P, "domains": [P, P], "note": P, "self_signed": true, "auto_accept_host_key": true, "private_key": false, "created": 0, "updated": 0, "kind": "fields", "fields": [P, P], "public_key": P, "ops": [P, P], "sudo": "only"});
    let key_entry = serde_json::json!({"name": P, "domains": [], "note": P, "self_signed": false, "auto_accept_host_key": false, "private_key": true, "created": 0, "updated": 0, "kind": "ssh-key", "fields": [], "public_key": P});
    let status = serde_json::json!({"domain": P, "web_port": 443, "agent_port": 8443, "lan": [P], "locked": false, "initialized": true,
        "vault_mode": P, "level": 2, "seal_method": P, "tpm_device": false, "tpm_rng": P, "cert_not_after": 0, "cert_error": P,
        "tokens": 1, "pending_enrollments": 1, "server_key_fingerprint": P, "vault_recovered_from_backup": true,
        "allow": [P, P], "ready": false, "issues": [P, P]});
    let finding = serde_json::json!({"id": P, "title": P, "ok": false, "auto_fix": false, "detail": P, "steps": P, "advisory": false});
    let mut base = serde_json::json!({
        "csrf": P, "nav": P, "conn": {"group": P, "suite": P, "peer": P}, "flash": P, "flash_kind": P, "heading": P, "message": P, "token": P,
        "st": status.clone(), "entries": [entry.clone(), key_entry], "form": {"name": P, "domains": P, "note": P, "self_signed": true, "auto_accept_host_key": true, "kind": P, "fields": [P, P], "new_rows": [2, 3], "host_keys": P, "ops": [P]}, "public_key": P,
        "original": P, "enroll": {"label": P, "url": P, "text": P, "minutes": 10},
        "relay": {"exists": true, "off": false, "open": true, "allow": P, "models": P, "require": P, "auth": P, "response_headers": P,
            "max_requests_run": P, "max_bytes_run": P, "max_requests_day": P, "max_bytes_day": P},
        "relay_shown": true, "relay_http": true, "relay_error": P, "relays": {P: {"models": [P, P], "off": false, "open": true}},
        "tokens": [{"id": P, "label": P, "created": 0, "last_used": 0}], "pending": [{"id": P, "label": P, "expires_in_secs": 70,
            "kind": P, "host_port": P, "old_fingerprint": P, "new_fingerprint": P, "seen_at": 0}],
        "pins": [{"kind": P, "host_port": P, "algo": P, "fingerprint": P, "first_seen": 0}],
        "settings": {"auto_lock_hours": P},
        "a": {"name": P, "issuer": P, "account": P, "kind": P, "alg": P, "digits": 6, "period": 30, "created": 0},
        "sec": {"level": 2, "method": P, "description": P, "l1_reason": P, "mode": P, "runtime_issues": [P], "warnings": [P],
            "report": {"generated": 0, "platform": P, "client_user": P, "findings": [finding], "skipped": P}},
    });
    // sudo 口令卡片的上下文单独加（整个 json! 太大会超过宏的递归上限）
    base["sudo_shown"] = true.into();
    base["sudo_mode"] = p.clone();
    base["sudo_ssh"] = false.into();
    let mut locked = base.clone();
    locked["st"]["locked"] = true.into();
    locked["st"]["initialized"] = false.into();
    // 证书有效 / 已过期、检查全部通过、各导航项高亮、空列表（空状态）与出错时的条目页。
    let with = |name: &'static str, f: &dyn Fn(&mut serde_json::Value)| {
        let mut b = base.clone();
        f(&mut b);
        (name, b)
    };
    let extra = [
        with("dashboard.html", &|b| {
            b["st"]["cert_not_after"] = 4_102_444_800i64.into();
            b["st"]["ready"] = true.into();
            b["nav"] = "home".into();
        }),
        with("dashboard.html", &|b| b["st"]["cert_not_after"] = 1.into()),
        with("security.html", &|b| {
            b["st"]["ready"] = true.into();
            b["st"]["tpm_device"] = true.into();
            b["sec"]["level"] = 3.into();
            b["nav"] = "security".into();
        }),
        with("entries.html", &|b| {
            b["entries"] = serde_json::json!([]);
            b["flash_kind"] = "err".into();
            b["nav"] = "entries".into();
        }),
        with("entries.html", &|b| b["entries"] = serde_json::json!([])),
        with("tokens.html", &|b| {
            b["tokens"] = serde_json::json!([]);
            b["pending"] = serde_json::json!([]);
            b["enroll"] = serde_json::Value::Null;
        }),
        with("pins.html", &|b| {
            b["pins"] = serde_json::json!([]);
            b["pending"] = serde_json::json!([]);
        }),
        // 两步验证：账户的每个字段、验证码、密钥与链接都是注入值；列表、详情（隐藏 / 显示密钥）、导入结果
        with("otp.html", &|b| {
            b["accounts"] = serde_json::json!([{"name": P, "issuer": P, "account": P, "kind": P, "alg": P, "digits": 6, "period": 60,
                "created": 0, "initial": P, "hue": P}]);
            b["nav"] = "otp".into();
        }),
        with("otp.html", &|b| {
            b["accounts"] = serde_json::json!([]);
            b["flash_kind"] = "err".into();
        }),
        with("otp_item.html", &|b| {
            b["a"] =
                serde_json::json!({"name": P, "issuer": P, "account": P, "kind": P, "alg": P, "digits": 6, "period": 30, "created": 0});
            for k in ["initial", "hue", "code", "shown", "remaining", "now", "round", "next_round", "max_rounds"] {
                b[k] = P.into();
            }
        }),
        with("otp_item.html", &|b| {
            b["a"] = serde_json::json!({"name": P, "issuer": "", "account": "", "kind": "Steam", "alg": P, "digits": 5, "period": 30, "created": 0});
            for k in ["initial", "code", "shown", "secret", "secret_shown", "uri"] {
                b[k] = P.into();
            }
            b["hue"] = 1.into();
            b["remaining"] = 5.into();
        }),
        with("otp_import.html", &|b| {
            b["report"] = serde_json::json!({"added": [P], "duplicates": [P], "skipped": [[P, P]]});
            b["has_qr"] = true.into();
            b["limit_mib"] = 4.into();
            b["max_images"] = 10.into();
        }),
        with("otp_import.html", &|b| b["report"] = serde_json::json!({"added": [], "duplicates": [], "skipped": []})),
    ];
    let cases: Vec<(&str, serde_json::Value)> = TEMPLATES
        .iter()
        .map(|(n, _)| (*n, base.clone()))
        .chain([
            ("dashboard.html", locked),
            ("entry_form.html", {
                let mut b = base.clone();
                b["original"] = serde_json::Value::Null;
                b
            }),
        ])
        .chain(extra)
        .collect();
    for (name, ctx) in cases {
        let out = env.get_template(name).unwrap().render(sv(&ctx)).unwrap_or_else(|e| panic!("{name}: {e:#}"));
        // 登录页与关闭页各自那一段固定脚本是允许的（测试上下文里没有传入时为空标签）
        let out = out.replacen("<script></script>", "", 1);
        for bad in ["<script>", "<svg/onload", "\"><script", "' onfocus", "\" onfocus", "x=\"javascript:", "href=\"javascript:"] {
            assert!(!out.contains(bad), "{name} 出现未转义的 {bad:?}");
        }
        if name != "base.html" && name != "login.html" {
            assert!(out.contains("&lt;script&gt;") || out.contains("%3Cscript%3E"), "{name} 应渲染到注入值（并已转义）");
        }
        assert!(!out.contains(">49<") && !out.contains(" 49 "), "{name}: 模板语法不能被求值");
        // 页面里的 <svg> / <use> 只能是自己的图标标记（注入值里的 <svg 已被转义）；没有任何外部地址。
        assert!(out.match_indices("<svg").all(|(i, _)| out[i..].starts_with("<svg class=\"")), "{name}: 未知的 <svg");
        assert!(out.match_indices("<use").all(|(i, _)| out[i..].starts_with("<use href=\"#i-")), "{name}: 未知的 <use");
        assert!(!out.contains("http://") && !out.contains("https://"), "{name}: 外部地址");
    }
    let _ = p;
}

async fn boot(st: &St, method: Method, uri: &str) -> (StatusCode, HeaderMap, Vec<u8>) {
    let b = axum::http::Request::builder().method(method).uri(uri).header("host", "pm.test");
    let r = router(st.clone()).oneshot(b.body(Body::empty()).unwrap()).await.unwrap();
    let (s, h) = (r.status(), r.headers().clone());
    (s, h, r.into_body().collect().await.unwrap().to_bytes().to_vec())
}

/// 一键接入：/a/<注册码> 返回脚本（内嵌服务器上已有程序的 SHA-256 与 pm-enroll URL），/a/<注册码>/bin/<目标> 返回程序；
/// 只接受 GET / HEAD；未知或格式错误的注册码、未知目标 → 404（不说明原因）；限速。
#[tokio::test]
async fn bootstrap_routes() {
    let (st, mock) = state();
    let (s, h, body) = boot(&st, Method::GET, &format!("/a/{BOOT_CODE}")).await;
    assert_eq!(s, StatusCode::OK);
    assert!(h.get("content-type").unwrap().to_str().unwrap().starts_with("text/plain"));
    let script = String::from_utf8(body).unwrap();
    assert!(script.contains(&format!("PM_BASE='https://pm.test/a/{BOOT_CODE}'")));
    assert!(script.contains(&format!("PM_ENROLL='pm-enroll://pm.test:8443/{BOOT_CODE}#FPR'")));
    assert!(script.contains(&format!("x86_64-unknown-linux-gnu) sum={} ;;", hex::encode(pm_crypto::sha256(b"fake-linux-client")))));
    assert!(script.contains(&format!("universal-apple-darwin) sum={} ;;", hex::encode(pm_crypto::sha256(b"fake-mac-client")))));
    assert!(!script.contains("aarch64-unknown-linux-gnu) sum="));
    if std::process::Command::new("shellcheck").arg("--version").output().is_ok_and(|o| o.status.success()) {
        let f = agent_bin_dir().join("bootstrap.sh");
        std::fs::write(&f, &script).unwrap();
        let o = std::process::Command::new("shellcheck").arg("-s").arg("sh").arg(&f).output().unwrap();
        assert!(o.status.success(), "shellcheck: {}", String::from_utf8_lossy(&o.stdout));
    }
    let (s, _, body) = boot(&st, Method::HEAD, &format!("/a/{BOOT_CODE}")).await;
    assert_eq!((s, body.len()), (StatusCode::OK, 0));
    assert_eq!(boot(&st, Method::POST, &format!("/a/{BOOT_CODE}")).await.0, StatusCode::METHOD_NOT_ALLOWED);
    let (s, h, body) = boot(&st, Method::GET, &format!("/a/{BOOT_CODE}/bin/x86_64-unknown-linux-gnu")).await;
    assert_eq!((s, body.as_slice()), (StatusCode::OK, &b"fake-linux-client"[..]));
    assert_eq!(h.get("content-length").unwrap(), "17");
    assert_eq!(boot(&st, Method::GET, &format!("/a/{BOOT_CODE}/bin/aarch64-unknown-linux-gnu")).await.0, StatusCode::NOT_FOUND);
    assert_eq!(boot(&st, Method::GET, &format!("/a/{BOOT_CODE}/bin/..%2f..%2fetc%2fpasswd")).await.0, StatusCode::NOT_FOUND);
    let unknown = "Z".repeat(43);
    let (s, _, body) = boot(&st, Method::GET, &format!("/a/{unknown}")).await;
    assert_eq!((s, body.as_slice()), (StatusCode::NOT_FOUND, &b"not found\n"[..]), "不说明原因");
    assert_eq!(boot(&st, Method::GET, &format!("/a/{unknown}/bin/x86_64-unknown-linux-gnu")).await.0, StatusCode::NOT_FOUND);
    assert_eq!(boot(&st, Method::GET, "/a/short").await.0, StatusCode::NOT_FOUND);
    let log = mock.log.lock().unwrap().join("\n");
    assert!(log.contains("EnrollPeek") && !log.contains("EnrollConsume"), "只查询，不消耗");
    // 无效注册码达到上限后，该来源被限速（有效注册码也一样）。
    for _ in 0..10 {
        boot(&st, Method::GET, &format!("/a/{unknown}")).await;
    }
    assert_eq!(boot(&st, Method::GET, &format!("/a/{BOOT_CODE}")).await.0, StatusCode::TOO_MANY_REQUESTS);
    // 访问次数上限。
    let (st2, _) = state();
    let mut last = StatusCode::OK;
    for _ in 0..31 {
        last = boot(&st2, Method::GET, &format!("/a/{BOOT_CODE}")).await.0;
    }
    assert_eq!(last, StatusCode::TOO_MANY_REQUESTS);
    // 没有配置程序目录：一律 404。
    let st3 = AppState::new(
        mock.clone(),
        LoginLinks::new(),
        WebConfig { domain: "pm.test".into(), port: 443, agent_bin_dir: None, tang: None, admin_allow: None, qr: None },
    );
    assert_eq!(boot(&st3, Method::GET, &format!("/a/{BOOT_CODE}")).await.0, StatusCode::NOT_FOUND);
}

/// 离线保证：模板、样式表与 favicon 不引用任何外部地址（http/https、协议相对地址、@import、外部字体），
/// 不含脚本、事件处理属性、`javascript:` URL 或可嵌入外部内容的元素；也不含会被 CSP 拦下的内联样式。
#[test]
fn assets_are_offline_and_script_free() {
    fn handler_attr(s: &str) -> Option<String> {
        let b = s.as_bytes();
        for i in 1..b.len().saturating_sub(2) {
            if !(b[i] == b'o' && b[i + 1] == b'n') || !(b[i - 1].is_ascii_whitespace() || b"/\"'".contains(&b[i - 1])) {
                continue;
            }
            let mut j = i + 2;
            while j < b.len() && b[j].is_ascii_lowercase() {
                j += 1;
            }
            let name_len = j - i - 2;
            while j < b.len() && b[j].is_ascii_whitespace() {
                j += 1;
            }
            if name_len >= 3 && j < b.len() && b[j] == b'=' {
                return Some(s[i..j].to_string());
            }
        }
        None
    }
    let mut files: Vec<(&str, &str)> = TEMPLATES.to_vec();
    files.extend(STATIC.iter().map(|(_, p, _, b)| (*p, *b)));
    assert!(files.iter().any(|(n, _)| *n == "/static/style.css") && files.iter().any(|(n, _)| *n == "/static/icon.svg"));
    for (name, src) in files {
        let l = src.to_ascii_lowercase();
        // 唯一的例外：登录页的轮询脚本与关闭页的关闭脚本，各一处、内容来自代码里的常量（CSP 按哈希放行）。
        let allowed = match name {
            "login.html" => Some("<script>{{ poll_js }}</script>"),
            "continued.html" => Some("<script>{{ close_js }}</script>"),
            "otp_item.html" => Some("<script>{{ otp_js }}</script>"),
            "otp_import.html" => Some("<script>{{ import_js }}</script>"),
            _ => None,
        };
        let l = match allowed {
            Some(tag) => {
                assert_eq!(l.matches("<script").count(), 1, "{name} 只能有一处脚本");
                assert_eq!(l.matches(tag).count(), 1, "{name} 的脚本只能是 {tag}");
                l.replacen(tag, "", 1)
            }
            None => l,
        };
        // 独立 SVG 文件必需的命名空间声明只是标识符，不会被请求；只允许在 favicon 里出现这一处。
        let l = if name == "/static/icon.svg" {
            assert_eq!(l.matches("xmlns=").count(), 1);
            l.replacen("xmlns=\"http://www.w3.org/2000/svg\"", "", 1)
        } else {
            l
        };
        for bad in [
            "http:",
            "https:",
            "ftp:",
            "ws:",
            "wss:",
            "javascript:",
            "vbscript:",
            "data:",
            "blob:",
            "file:",
            "<script",
            "<iframe",
            "<frame",
            "<object",
            "<embed",
            "<img",
            "<audio",
            "<video",
            "<source",
            "<base",
            "<meta http-equiv",
            "<style",
            "style=\"",
            "style='",
            "srcset",
            "@import",
            "@font-face",
            "src=\"//",
            "href=\"//",
            "url(//",
            "xlink:href",
            "<foreignobject",
            "<animate",
            "<set ",
            "<handler",
            "rel=\"preconnect",
            "rel=\"prefetch",
            "rel=\"preload",
            "rel=\"dns-prefetch",
            "rel=\"manifest",
        ] {
            assert!(!l.contains(bad), "{name} 含有 {bad:?}");
        }
        assert_eq!(handler_attr(&l), None, "{name} 含有事件处理属性");
        // CSS / SVG 里的 url() 只能引用同一文档内的片段。
        for (i, _) in l.match_indices("url(") {
            assert!(l[i..].starts_with("url(#"), "{name}: {}", &l[i..(i + 20).min(l.len())]);
        }
        // 模板里的链接、表单与资源地址只能是本站路径或页内片段（`{` 开头的是模板表达式，拼出来的也是本站路径）。
        for attr in ["href=\"", "src=\"", "action=\"", "formaction=\""] {
            for (i, _) in l.match_indices(attr) {
                let v = &l[i + attr.len()..];
                assert!(
                    v.starts_with('/') && !v.starts_with("//")
                        || v.starts_with('#')
                        || v.starts_with('{')
                        // 唯一的例外：登录页的一键登录按钮，由本机注册的协议接管。
                        || (name == "login.html" && attr == "href=\"" && v.starts_with("passmanager-web://login\"")),
                    "{name}: {attr}{}",
                    &v[..20.min(v.len())]
                );
            }
        }
    }
    // 自检：检查器确实能发现这些写法。
    assert!(handler_attr("<svg onload=x()>").is_some() && handler_attr("<a\nonclick = x>").is_some() && handler_attr("<button>").is_none());
}

/// favicon 与图标：同源 `/static/icon.svg`（CSP 的 `img-src 'self'` 允许，不需要放宽任何指令）；
/// CSP 与其他安全头保持原样；页面图标全部是内联 SVG，不发起额外请求。
#[tokio::test]
async fn favicon_is_same_origin_and_csp_is_unchanged() {
    // CSP 整体固定：没有 script-src、没有 'unsafe-*'、没有 data:/外部来源；图片只允许本站（favicon）。
    assert_eq!(
        CSP,
        "default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'; require-trusted-types-for 'script'; trusted-types 'none'"
    );
    for bad in ["unsafe", "script-src", "data:", "http", "*", "blob:"] {
        assert!(!CSP.contains(bad), "{bad}");
    }
    let (st, _) = state();
    let other = send(&st, Method::GET, "/l/no-such-link", None, None, &[]).await;
    assert_eq!(other.headers.get("content-security-policy").unwrap(), CSP, "普通页面的 CSP 不变");
    let page = send(&st, Method::GET, "/login", None, None, &[]).await;
    let csp = page.headers.get("content-security-policy").unwrap().to_str().unwrap().to_string();
    let extra = csp.strip_prefix(CSP).unwrap();
    assert_eq!(
        extra,
        format!("; script-src 'sha256-{}'; connect-src 'self'", {
            use base64::Engine;
            base64::engine::general_purpose::STANDARD.encode(pm_crypto::sha256(POLL_JS.as_bytes()))
        }),
        "登录页只按哈希放行那一段脚本"
    );
    assert!(
        page.body.contains(&format!(
            r#"<link rel="icon" href="/static/icon.svg?v={}" type="image/svg+xml">"#,
            asset_hash(FAVICON_SVG.as_bytes())
        ))
    );
    assert!(page.body.contains(r#"<symbol id="i-terminal""#) && page.body.contains(r##"<use href="#i-terminal">"##));
    let r = send(&st, Method::GET, "/static/icon.svg", None, None, &[]).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.body, FAVICON_SVG);
    for (k, v) in [
        ("content-type", "image/svg+xml"),
        ("x-content-type-options", "nosniff"),
        ("cross-origin-resource-policy", "same-origin"),
        ("content-security-policy", CSP),
        ("cache-control", "max-age=3600"),
    ] {
        assert_eq!(r.headers.get(k).unwrap(), v, "{k}");
    }
    assert!(r.body.starts_with("<svg xmlns=") && r.body.ends_with("</svg>"));
    // 静态资源也经过入口检查（Host 必须正确）。
    let req = axum::http::Request::builder().uri("/static/icon.svg").header("host", "evil.example").body(Body::empty()).unwrap();
    assert_eq!(router(st.clone()).oneshot(req).await.unwrap().status(), StatusCode::FORBIDDEN);
    // 导航高亮当前页面。
    let (cookie, _) = login(&st).await;
    for (p, href) in
        [("/", "/"), ("/entries", "/entries"), ("/entries/new", "/entries"), ("/tokens", "/tokens"), ("/security", "/security")]
    {
        let r = send(&st, Method::GET, p, Some(&cookie), None, &[]).await;
        assert!(r.body.contains(&format!(r#"<a href="{href}" aria-current="page">"#)), "{p}");
        assert_eq!(r.body.matches("aria-current").count(), 1, "{p}");
    }
}

/// 图标：模板里用到的名字都有定义，sprite 里的定义都在白名单里；未知名字（包括注入尝试）渲染为空。
#[test]
fn icons_are_defined_and_safe() {
    let base = TEMPLATES.iter().find(|(n, _)| *n == "base.html").unwrap().1;
    for n in ICONS {
        assert_eq!(base.matches(&format!(r#"<symbol id="i-{n}" viewBox="0 0 24 24">"#)).count(), 1, "{n}");
    }
    assert_eq!(base.matches("<symbol ").count(), ICONS.len());
    let mut used = std::collections::BTreeSet::new();
    for (name, src) in TEMPLATES {
        for (i, _) in src.match_indices("icon(\"") {
            let n = src[i + 6..].split('"').next().unwrap();
            assert!(ICONS.contains(&n), "{name}: 未定义的图标 {n}");
            used.insert(n);
        }
    }
    assert_eq!(used.len(), ICONS.len(), "没用到的图标：{:?}", ICONS.iter().filter(|n| !used.contains(*n)).collect::<Vec<_>>());
    let env = templates();
    assert_eq!(
        env.render_str(r#"{{ icon("key") }}"#, ()).unwrap(),
        r##"<svg class="i" aria-hidden="true" focusable="false"><use href="#i-key"></use></svg>"##
    );
    for bad in ["nope", "\"><script>", "key\"", "", "../key"] {
        assert_eq!(env.render_str("{{ icon(n) }}", context! { n => bad }).unwrap(), "", "{bad}");
    }
}

/// 浏览器表单提交：Referrer-Policy 必须是 same-origin（响应头与 <meta> 一致）。no-referrer 会让浏览器在
/// 表单 POST 里发送 "Origin: null"，入口检查（正确地）拒绝，网页上的所有表单都无法使用。
#[tokio::test]
async fn referrer_policy_is_same_origin_and_browser_posts_work() {
    assert_eq!(REFERRER_POLICY, "same-origin");
    let (st, _) = state();
    let page = send(&st, Method::GET, "/login", None, None, &[]).await;
    assert_eq!(page.headers.get("referrer-policy").unwrap(), "same-origin");
    assert!(page.body.contains(r#"<meta name="referrer" content="same-origin">"#));
    assert_eq!(page.body.matches("name=\"referrer\"").count(), 1);
    let base = TEMPLATES.iter().find(|(n, _)| *n == "base.html").unwrap().1;
    assert!(!base.contains("no-referrer"));

    // 入口检查仍然严格：Origin: null、外站、错误端口、缺少端口的 Host、跨站 Fetch Metadata 都拒绝。
    let o = "https://pm.test:8121".to_string();
    let hdr = |pairs: &[(&str, &str)]| {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.insert(axum::http::HeaderName::from_bytes(k.as_bytes()).unwrap(), HeaderValue::from_str(v).unwrap());
        }
        h
    };
    let g = |h: &HeaderMap| guard_check("pm.test", 8121, &o, &Method::POST, &"/lock".parse::<Uri>().unwrap(), h);
    let same =
        [("host", "pm.test:8121"), ("sec-fetch-site", "same-origin"), ("sec-fetch-mode", "navigate"), ("sec-fetch-dest", "document")];
    assert!(g(&hdr(&[&same[..], &[("origin", "https://pm.test:8121")]].concat())).is_ok());
    for bad in [
        "null",
        "https://evil.example",
        "https://pm.test",
        "https://pm.test:443",
        "http://pm.test:8121",
        "https://pm.test:8121.evil.example",
    ] {
        assert!(g(&hdr(&[&same[..], &[("origin", bad)]].concat())).is_err(), "{bad}");
    }
    assert!(g(&hdr(&[("host", "pm.test"), ("origin", "https://pm.test:8121")])).is_err(), "Host 缺少端口");
    assert!(g(&hdr(&[("host", "evil.example:8121"), ("origin", "https://pm.test:8121")])).is_err(), "Host 不对");
    let cross =
        [("host", "pm.test:8121"), ("sec-fetch-site", "cross-site"), ("sec-fetch-mode", "navigate"), ("sec-fetch-dest", "document")];
    assert!(g(&hdr(&[&cross[..], &[("origin", "https://pm.test:8121")]].concat())).is_err(), "跨站表单");

    // 真实浏览器在 same-origin 策略下发送的同源 POST（非 443 端口）：登录确认、保存条目、锁定都成功。
    let mock = Arc::new(Mock::default());
    let st = AppState::new(
        mock.clone(),
        LoginLinks::new(),
        WebConfig { domain: "pm.test".into(), port: 8121, agent_bin_dir: None, tang: None, admin_allow: None, qr: None },
    );
    let browser = [
        ("host", "pm.test:8121"),
        ("origin", "https://pm.test:8121"),
        ("sec-fetch-site", "same-origin"),
        ("sec-fetch-mode", "navigate"),
        ("sec-fetch-dest", "document"),
    ];
    let t = st.links.create();
    // 同样的请求带 Origin: null（no-referrer 时浏览器的行为）被拒绝，且不消耗链接。
    let mut null = browser;
    null[1] = ("origin", "null");
    assert_eq!(send(&st, Method::POST, &format!("/l/{t}"), None, Some(""), &null).await.status, StatusCode::FORBIDDEN);
    assert!(st.links.valid(&t));
    let r = send(&st, Method::POST, &format!("/l/{t}"), None, Some(""), &browser).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert!(!st.links.valid(&t), "POST 消耗链接");
    assert_eq!(send(&st, Method::POST, &format!("/l/{t}"), None, Some(""), &browser).await.status, StatusCode::NOT_FOUND, "只能用一次");
    let cookie = r
        .headers
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .strip_prefix(&format!("{COOKIE}="))
        .unwrap()
        .to_string();
    let page = send(&st, Method::GET, "/entries/new", Some(&cookie), None, &browser[..1]).await;
    assert_eq!(page.status, StatusCode::OK);
    let i = page.body.find("name=\"csrf\" value=\"").unwrap() + 19;
    let csrf = page.body[i..].split('"').next().unwrap().to_string();
    let form = format!("csrf={csrf}&name=gh&domains=api.example.com&kind=password&secret={}", enc(SECRET));
    let r = send(&st, Method::POST, "/entries", Some(&cookie), Some(&form), &browser).await;
    assert_eq!((r.status, r.headers.get("location").unwrap().to_str().unwrap()), (StatusCode::SEE_OTHER, "/entries?done=saved"));
    assert_eq!(mock.entries.lock().unwrap()[0].1, SECRET);
    let r = send(&st, Method::POST, "/lock", Some(&cookie), Some(&format!("csrf={csrf}")), &browser).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert!(*mock.locked.lock().unwrap());
    // 同样的保存请求带 Origin: null 或外站 Origin：拒绝（即使 CSRF 令牌正确）。
    for bad in ["null", "https://evil.example"] {
        let mut h = browser;
        h[1] = ("origin", bad);
        assert_eq!(
            send(&st, Method::POST, "/unlock", Some(&cookie), Some(&format!("csrf={csrf}")), &h).await.status,
            StatusCode::FORBIDDEN,
            "{bad}"
        );
    }
    assert!(*mock.locked.lock().unwrap());
}

/// 升级后浏览器不能继续用缓存里的旧样式表：静态资源地址带内容哈希 `?v=`。
#[test]
fn asset_hash_changes_with_content() {
    assert_eq!(asset_hash(b"abc"), "ba7816bf8f", "SHA-256(\"abc\") 的前 10 个十六进制字符");
    let css = STATIC[0].3;
    let h = asset_hash(css.as_bytes());
    assert_eq!(h.len(), 10);
    assert!(h.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));
    assert_eq!(asset_hash(css.as_bytes()), h, "确定性");
    let mut changed = css.as_bytes().to_vec();
    changed[0] ^= 1;
    assert_ne!(asset_hash(&changed), h, "改一个字节，地址就变");
    assert_ne!(asset_hash(format!("{css} ").as_bytes()), h);
    let v = asset_versions();
    assert_eq!(v.len(), STATIC.len());
    for (k, _, _, b) in STATIC {
        assert_eq!(v[k], asset_hash(b.as_bytes()), "{k}");
    }
    // Cache-Control：只有当前哈希才长期缓存。
    assert_eq!(static_cache_control(Some(&format!("v={h}")), &h), CACHE_IMMUTABLE);
    assert_eq!(static_cache_control(Some(&format!("x=1&v={h}")), &h), CACHE_IMMUTABLE);
    for q in [None, Some(""), Some("v="), Some("v=0000000000"), Some("v=ba7816bf8f"), Some(&format!("v={h}x")), Some(&format!("vv={h}"))] {
        assert_eq!(static_cache_control(q, &h), CACHE_UNVERSIONED, "{q:?}");
    }
}

#[tokio::test]
async fn static_assets_are_versioned_by_content_hash() {
    let css_v = asset_hash(include_str!("../static/style.css").as_bytes());
    let icon_v = asset_hash(FAVICON_SVG.as_bytes());
    // 渲染出的页面（登录前后）都引用当前哈希。
    let base = templates().get_template("login.html").unwrap().render(context! {}).unwrap();
    assert!(base.contains(&format!(r#"<link rel="stylesheet" href="/static/style.css?v={css_v}">"#)), "{base}");
    assert!(base.contains(&format!(r#"<link rel="icon" href="/static/icon.svg?v={icon_v}" type="image/svg+xml">"#)));
    let (st, _) = state();
    let (cookie, _) = login(&st).await;
    for (p, c) in [("/login", None), ("/", Some(cookie.as_str())), ("/entries", Some(cookie.as_str()))] {
        let r = send(&st, Method::GET, p, c, None, &[]).await;
        assert!(
            r.body.contains(&format!("/static/style.css?v={css_v}\"")) && r.body.contains(&format!("/static/icon.svg?v={icon_v}\"")),
            "{p}"
        );
        assert_eq!(r.headers.get("cache-control").unwrap(), "no-store", "页面本身不缓存，所以总是引用当前哈希");
    }
    // 静态路由：带或不带 v、旧的或乱写的 v 都返回当前文件（旧页面不会 404）；安全头不变。
    for (path, ctype, body, cur) in [
        ("/static/style.css", "text/css; charset=utf-8", include_str!("../static/style.css"), css_v.as_str()),
        ("/static/icon.svg", "image/svg+xml", FAVICON_SVG, icon_v.as_str()),
    ] {
        for (q, cache) in [
            (String::new(), CACHE_UNVERSIONED),
            (format!("?v={cur}"), CACHE_IMMUTABLE),
            ("?v=0000000000".to_string(), CACHE_UNVERSIONED),
            ("?v=%3Cscript%3E&x=%ZZ".to_string(), CACHE_UNVERSIONED),
            ("?v".to_string(), CACHE_UNVERSIONED),
        ] {
            let r = send(&st, Method::GET, &format!("{path}{q}"), None, None, &[]).await;
            assert_eq!(r.status, StatusCode::OK, "{path}{q}");
            assert_eq!(r.body, body, "{path}{q}");
            for (k, v) in [
                ("content-type", ctype),
                ("cache-control", cache),
                ("x-content-type-options", "nosniff"),
                ("cross-origin-resource-policy", "same-origin"),
                ("content-security-policy", CSP),
                ("referrer-policy", "same-origin"),
            ] {
                assert_eq!(r.headers.get(k).unwrap(), v, "{path}{q} {k}");
            }
        }
        let req = axum::http::Request::builder().uri(format!("{path}?v={cur}")).header("host", "evil.example").body(Body::empty()).unwrap();
        assert_eq!(router(st.clone()).oneshot(req).await.unwrap().status(), StatusCode::FORBIDDEN, "Host 校验");
    }
}

/// 替身 tangd：每个连接读到 EOF（与真的 tangd 一样）、记下请求、回答 `reply`。
async fn fake_tangd(reply: &'static [u8]) -> (std::net::SocketAddr, Arc<Mutex<Vec<String>>>) {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let s2 = seen.clone();
    tokio::spawn(async move {
        while let Ok((mut c, _)) = l.accept().await {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let mut buf = Vec::new();
            let _ = c.read_to_end(&mut buf).await;
            s2.lock().unwrap().push(String::from_utf8_lossy(&buf).into_owned());
            let _ = c.write_all(reply).await;
        }
    });
    (addr, seen)
}

fn tang_state(up: Option<std::net::SocketAddr>) -> St {
    AppState::new(
        Arc::new(Mock::default()),
        LoginLinks::new(),
        WebConfig { domain: "pm.test".into(), port: 8120, agent_bin_dir: None, tang: up, admin_allow: None, qr: None },
    )
}

async fn tang_call(st: &St, m: Method, uri: &str, host: &str, ct: Option<&str>, body: &[u8]) -> (StatusCode, String, String) {
    let mut b = axum::http::Request::builder().method(m).uri(uri).header("host", host);
    if let Some(ct) = ct {
        b = b.header("content-type", ct);
    }
    let r = router(st.clone()).oneshot(b.body(Body::from(body.to_vec())).unwrap()).await.unwrap();
    let ct = r.headers().get("content-type").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    let st = r.status();
    (st, ct, String::from_utf8_lossy(&r.into_body().collect().await.unwrap().to_bytes()).into_owned())
}

#[tokio::test]
async fn tang_forwards_adv_and_rec_only() {
    let (up, seen) = fake_tangd(b"HTTP/1.1 200 OK\r\nContent-Type: application/jose+json\r\nContent-Length: 7\r\n\r\n{\"a\":1}").await;
    let st = tang_state(Some(up));
    // 广告：/tang/adv、/tang/adv/、/tang/adv/{thp}，路径去掉 /tang 前缀后原样转给 tangd。
    for (uri, want) in [("/tang/adv", "GET /adv "), ("/tang/adv/", "GET /adv "), ("/tang/adv/Thp_-1", "GET /adv/Thp_-1 ")] {
        let (s, ct, b) = tang_call(&st, Method::GET, uri, "pm.test:8120", None, b"").await;
        assert_eq!((s, ct.as_str(), b.as_str()), (StatusCode::OK, "application/jose+json", "{\"a\":1}"), "{uri}");
        assert!(seen.lock().unwrap().last().unwrap().starts_with(want), "{uri}");
    }
    // 交换：正文与类型原样转发。
    let (s, _, _) = tang_call(&st, Method::POST, "/tang/rec/kid1", "pm.test:8120", Some("application/jwk+json"), b"{\"kty\":\"EC\"}").await;
    assert_eq!(s, StatusCode::OK);
    let last = seen.lock().unwrap().last().unwrap().clone();
    assert!(last.starts_with("POST /rec/kid1 HTTP/1.1\r\n") && last.ends_with("\r\n\r\n{\"kty\":\"EC\"}"), "{last}");
    let n = seen.lock().unwrap().len();
    // 本站先拒绝的请求不到达 tangd：类型不对、正文过大、坏的 ID、错误的 Host、其他方法与路径。
    let big = vec![b'x'; 9 << 10];
    for (m, uri, host, ct, body, want) in [
        (Method::POST, "/tang/rec/kid1", "pm.test:8120", Some("text/plain"), &b"{}"[..], StatusCode::UNSUPPORTED_MEDIA_TYPE),
        (Method::POST, "/tang/rec/kid1", "pm.test:8120", Some("application/jwk+json"), &big[..], StatusCode::PAYLOAD_TOO_LARGE),
        (Method::POST, "/tang/rec/a.b", "pm.test:8120", Some("application/jwk+json"), b"{}", StatusCode::NOT_FOUND),
        (Method::GET, "/tang/adv/a%2Fb", "pm.test:8120", None, b"", StatusCode::NOT_FOUND),
        (Method::GET, "/tang/adv", "evil.test:8120", None, b"", StatusCode::FORBIDDEN),
        (Method::GET, "/tang/rec/kid1", "pm.test:8120", None, b"", StatusCode::METHOD_NOT_ALLOWED),
        (Method::GET, "/tang/other", "pm.test:8120", None, b"", StatusCode::NOT_FOUND),
    ] {
        let (s, _, _) = tang_call(&st, m.clone(), uri, host, ct, body).await;
        assert_eq!(s, want, "{m} {uri} {host}");
    }
    assert_eq!(seen.lock().unwrap().len(), n, "被拒绝的请求没有转给 tangd");
}

#[tokio::test]
async fn tang_bad_upstream_is_502_and_unconfigured_is_404() {
    // tangd 回了别的类型、坏的回答、或者不可达：502，不转发正文。
    for reply in [&b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<x>"[..], b"garbage"] {
        let (up, _) = fake_tangd(reply).await;
        let (s, _, b) = tang_call(&tang_state(Some(up)), Method::GET, "/tang/adv", "pm.test:8120", None, b"").await;
        assert_eq!((s, b.as_str()), (StatusCode::BAD_GATEWAY, "tang unavailable"));
    }
    let closed = { tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap() };
    assert_eq!(tang_call(&tang_state(Some(closed)), Method::GET, "/tang/adv", "pm.test:8120", None, b"").await.0, StatusCode::BAD_GATEWAY);
    // tangd 的拒绝只转发状态码。
    let (up, _) = fake_tangd(b"HTTP/1.1 404 Not Found\r\n\r\n").await;
    assert_eq!(tang_call(&tang_state(Some(up)), Method::GET, "/tang/adv/x", "pm.test:8120", None, b"").await.0, StatusCode::NOT_FOUND);
    // 没有配置 tangd：没有 /tang/ 路由。
    assert_eq!(tang_call(&tang_state(None), Method::GET, "/tang/adv", "pm.test:8120", None, b"").await.0, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn tang_thumbprints_from_tangd() {
    use base64::Engine;
    // 广告里一个签名密钥（RFC 7638 3.1 的 RSA 例子）和一个交换密钥：只返回签名密钥的指纹。
    let n = "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw";
    let keys = serde_json::json!({"keys": [
        {"kty": "EC", "crv": "P-521", "x": "eA", "y": "eQ", "key_ops": ["deriveKey"]},
        {"kty": "RSA", "e": "AQAB", "n": n, "key_ops": ["verify"]},
    ]});
    let p = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(keys.to_string());
    let body = serde_json::json!({"payload": p, "protected": "e30", "signature": "AA"}).to_string();
    let reply = format!("HTTP/1.1 200 OK\r\nContent-Type: application/jose+json\r\nContent-Length: {}\r\n\r\n{body}", body.len());
    let (up, seen) = fake_tangd(Box::leak(reply.into_bytes().into_boxed_slice())).await;
    assert_eq!(tang::thumbprints(up).await.unwrap(), vec!["NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"]);
    assert!(seen.lock().unwrap()[0].starts_with("GET /adv HTTP/1.1\r\n"), "向 tangd 取的是 /adv");
    // 别的类型、tangd 的拒绝、不可达：都是错误。
    for bad in [&b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<x>"[..], b"HTTP/1.1 404 Not Found\r\n\r\n"] {
        let (up, _) = fake_tangd(bad).await;
        assert!(tang::thumbprints(up).await.is_err());
    }
    let closed = { tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap() };
    assert!(tang::thumbprints(closed).await.unwrap_err().starts_with("tangd unavailable"));
}

#[tokio::test]
async fn entry_form_has_the_alias_box() {
    let (st, mock) = state();
    let (cookie, csrf) = login(&st).await;
    let form = send(&st, Method::GET, "/entries/new", Some(&cookie), None, &[]).await;
    assert!(form.body.contains("name=\"alias\"") && form.body.contains("做不到的"), "限制写在输入框下面");
    // 没有单独的别名页。
    assert_eq!(send(&st, Method::GET, "/aliases", Some(&cookie), None, &[]).await.status, StatusCode::NOT_FOUND);
    assert!(!form.body.contains("href=\"/aliases\""));
    // 填了就交给服务端；列表与编辑页显示它。
    let add = format!("csrf={csrf}&name=api&domains=api.example.com&kind=password&op_http=1&alias=billing&secret={}", enc("s3cret"));
    assert_eq!(send(&st, Method::POST, "/entries", Some(&cookie), Some(&add), &[]).await.status, StatusCode::SEE_OTHER);
    assert_eq!(mock.entries.lock().unwrap()[0].0.alias, "billing");
    assert!(send(&st, Method::GET, "/entries", Some(&cookie), None, &[]).await.body.contains("alias://billing"));
    assert!(send(&st, Method::GET, "/entries/api/edit", Some(&cookie), None, &[]).await.body.contains("value=\"billing\""));
}

#[test]
fn admin_paths() {
    for p in ["/", "/login", "/l/abc", "/entries", "/aliases", "/static/style.css", "/tangx", "/ab"] {
        assert!(is_admin_path(p), "{p}");
    }
    for p in ["/tang", "/tang/adv", "/tang/rec/k", "/a/code", "/a/code/bin/x"] {
        assert!(!is_admin_path(p), "{p}");
    }
}

/// 只有列表里的来源能打开管理界面；/tang/ 与 /a/ 不受影响；取不到来源时拒绝。
#[tokio::test]
async fn admin_allow_limits_only_the_admin_ui() {
    let allow: front::Allow = Arc::new(|ip| ip.to_string() == "198.51.100.10");
    let (up, _) = fake_tangd(b"HTTP/1.1 200 OK\r\nContent-Type: application/jose+json\r\nContent-Length: 2\r\n\r\n{}").await;
    let st = AppState::new(
        Arc::new(Mock::default()),
        LoginLinks::new(),
        WebConfig { domain: "pm.test".into(), port: 8120, agent_bin_dir: None, tang: Some(up), admin_allow: Some(allow), qr: None },
    );
    let call = |uri: &'static str, peer: Option<&'static str>| {
        let st = st.clone();
        async move {
            let mut req = axum::http::Request::builder().uri(uri).header("host", "pm.test:8120").body(Body::empty()).unwrap();
            if let Some(p) = peer {
                req.extensions_mut().insert(ConnInfo { peer: format!("{p}:5000").parse().unwrap(), group: "g".into(), suite: "s".into() });
            }
            router(st).oneshot(req).await.unwrap().status()
        }
    };
    assert_ne!(call("/login", Some("198.51.100.10")).await, StatusCode::NOT_FOUND);
    for peer in [Some("198.51.100.11"), Some("203.0.113.7"), Some("127.0.0.1"), None] {
        for uri in ["/", "/login", "/entries", "/l/abc", "/static/style.css"] {
            assert_eq!(call(uri, peer).await, StatusCode::NOT_FOUND, "{uri} from {peer:?}");
        }
    }
    // 舰队主机不在列表里，开机解密不能受影响。
    assert_eq!(call("/tang/adv", Some("203.0.113.7")).await, StatusCode::OK);
}

#[tokio::test]
async fn security_page_shows_warnings_and_entry_form_needs_a_use() {
    let (st, _) = state();
    let (cookie, _) = login(&st).await;
    let sec = send(&st, Method::GET, "/security", Some(&cookie), None, &[]).await;
    assert!(sec.body.contains("建议复查的宽绑定") && sec.body.contains("198.0.0.0&#x2f;8"), "{}", sec.body);
    let form = send(&st, Method::GET, "/entries/new", Some(&cookie), None, &[]).await;
    assert!(form.body.contains("至少选一种") && !form.body.contains("全不选表示不限"));
    assert!(form.body.contains("name=\"op_http\" value=\"1\" checked"), "新条目默认勾选 HTTP");
}

#[tokio::test]
async fn one_click_link_logs_in_on_get_only_once() {
    let (st, _) = state();
    let t = st.links.create_auto();
    assert!(st.links.is_auto(&t));
    let r = send(&st, Method::GET, &format!("/l/{t}"), None, None, &[]).await;
    assert_eq!(r.status, StatusCode::OK);
    // 不是 302：Cookie 是 SameSite=Strict，要先回到本站的页面再跳转。
    assert_eq!(r.headers.get(header::REFRESH).map(|v| v.to_str().unwrap().to_string()).as_deref(), Some("0; url=/continue"));
    assert!(r.body.contains("href=\"/continue\""), "没有自动跳转时也能点进去：{}", r.body);
    let cookie = r.headers.get(header::SET_COOKIE).unwrap().to_str().unwrap().to_string();
    assert!(cookie.contains("HttpOnly") && cookie.contains("SameSite=Strict"), "{cookie}");
    let c = cookie.split(';').next().unwrap().split_once('=').unwrap().1.to_string();
    assert_eq!(send(&st, Method::GET, "/entries", Some(&c), None, &[]).await.status, StatusCode::OK, "已登录");
    // 同一链接不能再用。
    assert_eq!(send(&st, Method::GET, &format!("/l/{t}"), None, None, &[]).await.status, StatusCode::NOT_FOUND);
    assert!(!st.links.is_auto(&t));
    // 普通链接：GET 只显示确认按钮，不消耗（防止链接预览把它用掉）。
    let p = st.links.create();
    assert!(!st.links.is_auto(&p));
    let r = send(&st, Method::GET, &format!("/l/{p}"), None, None, &[]).await;
    assert!(r.body.contains("确认登录") && r.headers.get(header::SET_COOKIE).is_none());
    assert!(st.links.valid(&p));
}

/// 一键登录点下去之后：登录页不会还是同一张页面（2026-11-28）。页面里有"开始""等待""成功"三块，后两块先藏着，
/// 帮助在三块之外（等待时也看得到）；脚本拦不住、也不拦"一键登录"本身（没有 preventDefault），只切换显示与标题，
/// 等待时加快轮询，回到标签页或收到新页面的通知时马上去问；新页面先通知再关闭。
#[tokio::test]
async fn login_page_switches_to_waiting_and_done() {
    let (st, _) = state();
    let r = send(&st, Method::GET, "/login", None, None, &[]).await;
    assert_eq!(r.status, StatusCode::OK);
    let b = &r.body;
    // 三块：开始显示，等待与成功先藏着
    for (id, extra) in [("login-start", ""), ("login-wait", " role=\"status\" hidden"), ("login-done", " hidden")] {
        let tag = format!("<div id=\"{id}\"{extra}>");
        assert_eq!(b.matches(&tag).count(), 1, "{tag}: {b}");
    }
    // 帮助在三块之后，不属于任何一块
    let (help, done) = (b.find("<details id=\"login-help\">").unwrap(), b.find("<div id=\"login-done\" hidden>").unwrap());
    assert!(help > done, "帮助在三块之外");
    // 等待块：再试一次（同一个协议链接）与返回
    let wait = &b[b.find("<div id=\"login-wait\" role=\"status\" hidden>").unwrap()..done];
    // 等待时的转圈：纯 CSS（不靠脚本），读屏软件跳过它，状态由 role="status" 念出
    assert!(wait.contains("<span class=\"spinner\" aria-hidden=\"true\"></span>"), "{wait}");
    let css = include_str!("../static/style.css");
    assert!(css.contains(".spinner{") && css.contains("animation:pm-spin") && css.contains("@keyframes pm-spin"));
    assert!(
        wait.contains("href=\"passmanager-web://login\"") && wait.contains("id=\"login-back\"") && wait.contains("type=\"button\""),
        "{wait}"
    );
    assert_eq!(b.matches("href=\"passmanager-web://login\"").count(), 2, "一键登录与再试一次");
    // 脚本：只监听点击、不拦截；等待时 0.5 秒一次；回到标签页与收到通知时马上问；只改 hidden 与标题
    for must in [
        "a[href^=\"passmanager-web:\"]",
        "addEventListener('click',wait)",
        "setInterval(check,500)",
        "setInterval(check,2000)",
        "'focus'",
        "visibilitychange",
        "BroadcastChannel('pm-login')",
        "location.replace(t)",
        "d.title=",
    ] {
        assert!(POLL_JS.contains(must), "{must}");
    }
    for bad in ["preventDefault", "innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval("] {
        assert!(!POLL_JS.contains(bad), "{bad}");
    }
    // 回答必须是本站路径（以 / 开头、不是 //）才跳转
    assert!(POLL_JS.contains("t.charAt(0)==='/'&&t.charAt(1)!=='/'"));
    // 新页面：先通知，再稍等关闭
    let (post, close) = (CLOSE_JS.find("postMessage").unwrap(), CLOSE_JS.find("window.close()").unwrap());
    assert!(post < close && CLOSE_JS.contains("setTimeout(") && CLOSE_JS.contains("BroadcastChannel('pm-login')"), "{CLOSE_JS}");
    // 页面里的脚本与 CSP 哈希对得上（改了脚本也一样）
    assert!(b.contains(&format!("<script>{POLL_JS}</script>")));
    let csp = r.headers.get(header::CONTENT_SECURITY_POLICY).unwrap().to_str().unwrap().to_string();
    use base64::Engine;
    let h = base64::engine::general_purpose::STANDARD.encode(pm_crypto::sha256(POLL_JS.as_bytes()));
    assert!(csp.contains(&format!("script-src 'sha256-{h}'")), "{csp}");
}

#[tokio::test]
async fn login_page_helps_when_not_logged_in() {
    let (st, _) = state();
    let r = send(&st, Method::GET, "/login", None, None, &[]).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.contains("href=\"passmanager-web://login\"") && r.body.contains("passmanager web --install"), "{}", r.body);
    assert!(!r.body.contains("登录已过期"), "第一次来不提过期");
    // 带着失效的 Cookie：提示过期。
    let r = send(&st, Method::GET, "/login", Some("stale-session"), None, &[]).await;
    assert!(r.body.contains("登录已过期"));
    // 已登录：回到首页。
    let (cookie, _) = login(&st).await;
    let r = send(&st, Method::GET, "/login", Some(&cookie), None, &[]).await;
    assert_eq!(
        (r.status, r.headers.get(header::LOCATION).map(|v| v.to_str().unwrap().to_string())),
        (StatusCode::SEE_OTHER, Some("/".to_string()))
    );
    // 失效链接的说明指向一键登录。
    assert!(send(&st, Method::GET, "/l/nope", None, None, &[]).await.body.contains("一键登录"));
}

/// 批量输入框的解析：= 与 : 都可以，值里可以再有分隔符；空行与注释忽略；错误只说第几行，不含值。
#[test]
fn batch_lines() {
    let ok = parse_batch("username=deploy\r\n\n# 注释\n base_url: https://api.example.com/v1?a=b \npassword = p=a:ss").unwrap();
    assert_eq!(
        ok,
        vec![
            ("username".to_string(), "deploy".to_string()),
            ("base_url".to_string(), "https://api.example.com/v1?a=b".to_string()),
            ("password".to_string(), "p=a:ss".to_string()),
        ]
    );
    assert!(parse_batch("").unwrap().is_empty());
    for (text, want) in [
        ("only-a-name", "第 1 行没有 = 或 :"),
        ("a=1\n=x", "第 2 行缺少字段名"),
        ("a=1\nb=", "第 2 行（b）没有值"),
        ("a=1\na=2", "第 2 行：字段 a 重复"),
    ] {
        let e = parse_batch(text).unwrap_err();
        assert!(e.starts_with(want), "{text}: {e}");
    }
    let e = parse_batch("token=sk-SECRET-VALUE\ntoken=sk-SECRET-VALUE").unwrap_err();
    assert!(!e.contains("SECRET"), "错误信息不含值：{e}");
    let many: String = (0..65).map(|i| format!("f{i}=v\n")).collect();
    assert!(parse_batch(&many).unwrap_err().contains("最多 64"));
}

/// 回到原来位置的路径只能是本站的普通页面；百分号编码只留非保留字符。
#[test]
fn next_paths_and_encoding() {
    for ok in ["/entries", "/entries/gh/edit", "/pins?done=saved"] {
        assert_eq!(valid_next(ok).as_deref(), Some(ok));
    }
    for bad in ["entries", "//evil.example", "/\\evil", "https://evil.example/", "/login", "/login?next=/x", "/l/tok", "/continue", "/a b"]
    {
        assert!(valid_next(bad).is_none(), "{bad}");
    }
    assert!(valid_next(&format!("/{}", "a".repeat(600))).is_none());
    assert_eq!(urlenc("/entries/gh/edit?x=1"), "%2Fentries%2Fgh%2Fedit%3Fx%3D1");
}

/// 密钥遮住显示：列表里没有任何密钥信息；编辑页已有的值是 ••••••••（只能删除），新加的可编辑；
/// "全部显示"（POST + CSRF）之后已有的值出现在可编辑的输入框里，原样保存不变，改了就保存新值。
#[tokio::test]
async fn masked_keys_and_show_all() {
    let (st, mock) = state();
    let (cookie, csrf) = login(&st).await;
    let form = format!("csrf={csrf}&name=gh&domains=api.example.com&kind=password&secret={}", enc(SECRET));
    assert_eq!(send(&st, Method::POST, "/entries", Some(&cookie), Some(&form), &[]).await.status, StatusCode::SEE_OTHER);
    let tail = &SECRET[SECRET.len() - 4..];
    let list = send(&st, Method::GET, "/entries", Some(&cookie), None, &[]).await;
    assert!(!list.body.contains(SECRET) && !list.body.contains(tail) && !list.body.contains("••••"), "列表里没有任何密钥信息");
    let edit = send(&st, Method::GET, "/entries/gh/edit", Some(&cookie), None, &[]).await;
    assert!(!edit.body.contains(SECRET) && !edit.body.contains(tail), "编辑页不露出任何一段");
    assert!(edit.body.contains("••••••••") && edit.body.contains("form=\"show-form\"") && edit.body.contains("id=\"show-form\""));
    assert!(edit.body.contains("全部显示") && !edit.body.contains("readonly"));
    // 编辑页里的按钮都是同一个尺寸（小号只留给表格行）
    assert!(!edit.body.contains(" small\""), "编辑页没有小号按钮");
    // 没有 CSRF、GET、未登录：都拿不到
    assert_eq!(send(&st, Method::POST, "/entries/gh/show", Some(&cookie), Some("csrf=nope"), &[]).await.status, StatusCode::FORBIDDEN);
    assert_eq!(send(&st, Method::GET, "/entries/gh/show", Some(&cookie), None, &[]).await.status, StatusCode::METHOD_NOT_ALLOWED);
    let anon = send(&st, Method::POST, "/entries/gh/show", None, Some(&format!("csrf={csrf}")), &[]).await;
    assert!(anon.status == StatusCode::SEE_OTHER && !anon.body.contains(SECRET));
    // 全部显示：值在可编辑的 secret 输入框里（不是只读），有"隐藏"，没有遮罩与第二个显示按钮；页面不缓存
    let shown = send(&st, Method::POST, "/entries/gh/show", Some(&cookie), Some(&format!("csrf={csrf}")), &[]).await;
    assert_eq!(shown.status, StatusCode::OK);
    let at = shown.body.find("name=\"secret\"").unwrap();
    let field = &shown.body[at..shown.body[at..].find("</textarea>").unwrap() + at];
    assert!(field.contains(SECRET) && !field.contains("readonly"), "值在可编辑的输入框里");
    assert!(shown.body.contains("隐藏") && !shown.body.contains("••••••••") && !shown.body.contains("id=\"show-form\""));
    assert_eq!(shown.headers.get(header::CACHE_CONTROL).unwrap(), "no-store");
    // 多字段：已有字段遮住、可删除，没有可编辑的值；全部显示后每个字段都是可编辑的值
    let fields = format!(
        "csrf={csrf}&name=mega&domains=mega.example.com&kind=fields&fields_batch={}",
        enc("username=user@example.com\npassword: p=a:ss-1234567890")
    );
    assert_eq!(send(&st, Method::POST, "/entries", Some(&cookie), Some(&fields), &[]).await.status, StatusCode::SEE_OTHER);
    let edit = send(&st, Method::GET, "/entries/mega/edit", Some(&cookie), None, &[]).await;
    assert!(!edit.body.contains("p=a:ss") && !edit.body.contains("user@example.com") && !edit.body.contains("name=\"field_value_"));
    assert!(
        edit.body.contains("name=\"field_remove_0\"")
            && edit.body.contains("name=\"field_remove_1\"")
            && edit.body.contains("name=\"fields_batch\"")
    );
    assert_eq!(edit.body.matches("••••••••").count(), 2, "每个已有字段一个遮罩");
    let shown = send(&st, Method::POST, "/entries/mega/show", Some(&cookie), Some(&format!("csrf={csrf}")), &[]).await;
    assert!(shown.body.contains("name=\"field_value_0\" value=\"user@example.com\""), "{}", shown.body);
    assert!(shown.body.contains("name=\"field_value_1\" value=\"p=a:ss-1234567890\""));
    // 显示后原样保存：值不变；改其中一个：只有它变
    let same = format!(
        "csrf={csrf}&name=mega&domains=mega.example.com&kind=fields&field_name_0=username&field_value_0={}&field_name_1=password&field_value_1={}",
        enc("user@example.com"),
        enc("p=a:ss-1234567890")
    );
    assert_eq!(send(&st, Method::POST, "/entries/mega", Some(&cookie), Some(&same), &[]).await.status, StatusCode::SEE_OTHER);
    let changed = same.replace(&enc("p=a:ss-1234567890"), "new-pass-1");
    assert_eq!(send(&st, Method::POST, "/entries/mega", Some(&cookie), Some(&changed), &[]).await.status, StatusCode::SEE_OTHER);
    assert_eq!(
        mock.entries.lock().unwrap()[1].2,
        vec![("username".to_string(), "user@example.com".to_string()), ("password".to_string(), "new-pass-1".to_string())]
    );
}

/// 批量输入只能新增：和保留着的已有字段同名时报错（不覆盖）；勾选删除后再新增同名的，就是换成新的值；
/// 格式错误或同名冲突时整批不保存，指出问题，从不回填值。
#[tokio::test]
async fn batch_box_adds_and_never_overwrites() {
    let (st, mock) = state();
    let (cookie, csrf) = login(&st).await;
    let create =
        format!("csrf={csrf}&name=db&domains=db.example.com&kind=fields&fields_batch={}", enc("user=app\npassword=old-pass\nhost=db1"));
    assert_eq!(send(&st, Method::POST, "/entries", Some(&cookie), Some(&create), &[]).await.status, StatusCode::SEE_OTHER);
    let start: Vec<(String, String)> =
        [("user", "app"), ("password", "old-pass"), ("host", "db1")].iter().map(|(a, b)| (a.to_string(), b.to_string())).collect();
    let rows = "field_name_0=user&field_name_1=password&field_name_2=host";
    // 同名没有勾选删除：400，说明怎么做，什么都不保存，值不回填
    let over = format!("csrf={csrf}&name=db&domains=db.example.com&kind=fields&{rows}&fields_batch={}", enc("password=SHOULD-NOT-SAVE"));
    let r = send(&st, Method::POST, "/entries/db", Some(&cookie), Some(&over), &[]).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(r.body.contains("password 已经有了") && r.body.contains("勾选删除") && !r.body.contains("SHOULD-NOT-SAVE"), "{}", r.body);
    assert_eq!(mock.entries.lock().unwrap()[0].2, start, "整批不保存");
    // 勾选删除 password 与 host，再新增 password（换成新值）和两个新字段
    let upd = format!(
        "csrf={csrf}&name=db&domains=db.example.com&kind=fields&{rows}&field_remove_1=1&field_remove_2=1&fields_batch={}",
        enc("password=new-pass\nport=5432\nsslmode: require")
    );
    assert_eq!(send(&st, Method::POST, "/entries/db", Some(&cookie), Some(&upd), &[]).await.status, StatusCode::SEE_OTHER);
    let want: Vec<(String, String)> = [("user", "app"), ("password", "new-pass"), ("port", "5432"), ("sslmode", "require")]
        .iter()
        .map(|(a, b)| (a.to_string(), b.to_string()))
        .collect();
    assert_eq!(mock.entries.lock().unwrap()[0].2, want);
    // 格式错误：400，指出第几行
    let bad = format!("csrf={csrf}&name=db&domains=db.example.com&kind=fields&fields_batch={}", enc("extra=SHOULD-NOT-SAVE\nbroken-line"));
    let r = send(&st, Method::POST, "/entries/db", Some(&cookie), Some(&bad), &[]).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(r.body.contains("第 2 行") && !r.body.contains("SHOULD-NOT-SAVE"), "{}", r.body);
    assert_eq!(mock.entries.lock().unwrap()[0].2, want, "整批不保存");
}

/// 口令 / 令牌按行：两行的值显示两个遮罩（不露任何内容）；新增的行追加，不覆盖；勾选删除某一行；不能删光。
/// SSH 私钥只有一把：没勾选删除就新增会报错，删除旧的再新增就是换成新的。
#[tokio::test]
async fn single_values_add_lines_and_delete_lines() {
    let (st, mock) = state();
    let (cookie, csrf) = login(&st).await;
    let form = format!("csrf={csrf}&name=keys&domains=api.example.com&kind=password&secret={}", enc("sk-first-0001\nsk-second-0002"));
    assert_eq!(send(&st, Method::POST, "/entries", Some(&cookie), Some(&form), &[]).await.status, StatusCode::SEE_OTHER);
    let edit = send(&st, Method::GET, "/entries/keys/edit", Some(&cookie), None, &[]).await;
    assert_eq!(edit.body.matches("••••••••").count(), 2, "两行的值显示两个遮罩");
    assert!(edit.body.contains("第 1 行") && edit.body.contains("第 2 行") && edit.body.contains("name=\"line_remove_1\""));
    assert!(!edit.body.contains("sk-first") && !edit.body.contains("sk-second") && edit.body.contains("name=\"line_count\" value=\"2\""));
    // 新增一行：追加在后面，原来两行不变
    let base = format!("csrf={csrf}&name=keys&domains=api.example.com&kind=password&line_count=2");
    let add = format!("{base}&secret={}", enc("sk-third-0003"));
    assert_eq!(send(&st, Method::POST, "/entries/keys", Some(&cookie), Some(&add), &[]).await.status, StatusCode::SEE_OTHER);
    assert_eq!(mock.entries.lock().unwrap()[0].1, "sk-first-0001\nsk-second-0002\nsk-third-0003");
    // 删除第 1 行
    let del = format!("csrf={csrf}&name=keys&domains=api.example.com&kind=password&line_count=3&line_remove_0=1&secret=");
    assert_eq!(send(&st, Method::POST, "/entries/keys", Some(&cookie), Some(&del), &[]).await.status, StatusCode::SEE_OTHER);
    assert_eq!(mock.entries.lock().unwrap()[0].1, "sk-second-0002\nsk-third-0003");
    // 删光：400，值不变
    let all = format!("csrf={csrf}&name=keys&domains=api.example.com&kind=password&line_count=2&line_remove_0=1&line_remove_1=1&secret=");
    assert_eq!(send(&st, Method::POST, "/entries/keys", Some(&cookie), Some(&all), &[]).await.status, StatusCode::BAD_REQUEST);
    assert_eq!(mock.entries.lock().unwrap()[0].1, "sk-second-0002\nsk-third-0003");
    // 只改说明（没有勾选、没有新增）：值一个字节都不动
    let note = format!("{base}&note=changed&secret=").replace("line_count=2", "line_count=2");
    assert_eq!(send(&st, Method::POST, "/entries/keys", Some(&cookie), Some(&note), &[]).await.status, StatusCode::SEE_OTHER);
    assert_eq!(mock.entries.lock().unwrap()[0].1, "sk-second-0002\nsk-third-0003");
    // 全部显示后直接修改：整个值按显示的内容保存
    let shown = format!("csrf={csrf}&name=keys&domains=api.example.com&kind=password&shown=1&secret={}", enc("sk-only-0009"));
    assert_eq!(send(&st, Method::POST, "/entries/keys", Some(&cookie), Some(&shown), &[]).await.status, StatusCode::SEE_OTHER);
    assert_eq!(mock.entries.lock().unwrap()[0].1, "sk-only-0009");
    // SSH 私钥：没勾选删除就新增 → 400；勾选删除旧的再新增 → 换成新的
    let pem = |m: &str| enc(&format!("-----BEGIN OPENSSH PRIVATE KEY-----\n{m}\n-----END OPENSSH PRIVATE KEY-----"));
    let key = format!("csrf={csrf}&name=dk&domains=b.example.com&kind=ssh-key&secret={}", pem("AAAAold"));
    assert_eq!(send(&st, Method::POST, "/entries", Some(&cookie), Some(&key), &[]).await.status, StatusCode::SEE_OTHER);
    let edit = send(&st, Method::GET, "/entries/dk/edit", Some(&cookie), None, &[]).await;
    assert_eq!(edit.body.matches("••••••••").count(), 1, "私钥是一整把，一个遮罩");
    let over = format!("csrf={csrf}&name=dk&domains=b.example.com&kind=ssh-key&had_secret=1&secret={}", pem("AAAAnew"));
    let r = send(&st, Method::POST, "/entries/dk", Some(&cookie), Some(&over), &[]).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(r.body.contains("先勾选删除旧的") && !r.body.contains("AAAA"), "{}", r.body);
    let swap = format!("{over}&secret_remove=1");
    assert_eq!(send(&st, Method::POST, "/entries/dk", Some(&cookie), Some(&swap), &[]).await.status, StatusCode::SEE_OTHER);
    assert!(mock.entries.lock().unwrap()[1].1.contains("AAAAnew"));
}

/// 登录后只留一个页面：过期页面记住原来的位置；旧页面轮询到登录后回到那里；新页面在旧页面还在时关闭自己。
#[tokio::test]
async fn login_returns_to_the_old_page_and_closes_the_new_one() {
    let (st, _mock) = state();
    // 会话失效时打开的页面：重定向到登录页，并带上原来的位置
    let r = send(&st, Method::GET, "/entries/gh/edit", None, None, &[]).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(r.headers.get(header::LOCATION).unwrap(), "/login?next=%2Fentries%2Fgh%2Fedit");
    assert_eq!(
        send(&st, Method::POST, "/entries", None, Some("csrf=x"), &[]).await.headers.get(header::LOCATION).unwrap(),
        "/login",
        "POST 不记位置"
    );
    assert_eq!(send(&st, Method::GET, "/", None, None, &[]).await.headers.get(header::LOCATION).unwrap(), "/login");
    // 旧页面：登录页设置等待 Cookie，带轮询脚本，CSP 只按哈希放行这一段
    let page = send(&st, Method::GET, "/login?next=%2Fentries%2Fgh%2Fedit", None, None, &[]).await;
    let set = page.headers.get(header::SET_COOKIE).unwrap().to_str().unwrap().to_string();
    assert!(
        set.starts_with(&format!("{WAIT_COOKIE}="))
            && set.contains("HttpOnly")
            && set.contains("SameSite=Strict")
            && set.contains("Secure")
    );
    let wait = set.split(';').next().unwrap().to_string();
    let csp = page.headers.get(header::CONTENT_SECURITY_POLICY).unwrap().to_str().unwrap().to_string();
    assert!(csp.starts_with(CSP) && csp.contains("script-src 'sha256-") && !csp.contains("unsafe"), "{csp}");
    assert!(page.body.contains(&format!("<script>{POLL_JS}</script>")), "脚本原样输出（哈希才对得上）");
    // 未登录时轮询回答空；带上等待 Cookie 也一样
    let poll = |cookie: Option<String>| {
        let st = st.clone();
        let wait = wait.clone();
        async move { send(&st, Method::GET, "/login/state", cookie.as_deref(), None, &[("cookie", wait.as_str())]).await.body }
    };
    assert_eq!(poll(None).await, "");
    // 新页面登录（一键链接）→ /continue；旧页面还在轮询，新页面得到关闭页
    let t = st.links.create_auto();
    let r = send(&st, Method::GET, &format!("/l/{t}"), None, None, &[]).await;
    assert_eq!(r.headers.get(header::REFRESH).unwrap(), "0; url=/continue");
    let sc = r.headers.get(header::SET_COOKIE).unwrap().to_str().unwrap().to_string();
    let session = sc.split(';').next().unwrap().strip_prefix(&format!("{COOKIE}=")).unwrap().to_string();
    let cont = send(&st, Method::GET, "/continue", Some(&session), None, &[("cookie", wait.as_str())]).await;
    assert_eq!(cont.status, StatusCode::OK);
    assert!(cont.body.contains(&format!("<script>{CLOSE_JS}</script>")), "{}", cont.body);
    assert!(cont.body.contains("href=\"&#x2f;entries&#x2f;gh&#x2f;edit\""), "{}", cont.body);
    assert!(cont.headers.get(header::CONTENT_SECURITY_POLICY).unwrap().to_str().unwrap().contains("script-src 'sha256-"));
    // 旧页面下一次轮询：已登录，回答原来的位置
    assert_eq!(poll(Some(session.clone())).await, "/entries/gh/edit");
    // 已登录时打开登录页：直接回到 next
    let again = send(&st, Method::GET, "/login?next=%2Fpins", Some(&session), None, &[]).await;
    assert_eq!(again.headers.get(header::LOCATION).unwrap(), "/pins");
    // 没有旧页面（没有等待 Cookie）：新页面进入首页；未登录访问 /continue 要先登录
    assert_eq!(send(&st, Method::GET, "/continue", Some(&session), None, &[]).await.headers.get(header::LOCATION).unwrap(), "/");
    assert_eq!(send(&st, Method::GET, "/continue", None, None, &[]).await.headers.get(header::LOCATION).unwrap(), "/login");
    // 普通链接（确认后 POST）同样先到 /continue
    let t = st.links.create();
    assert_eq!(send(&st, Method::POST, &format!("/l/{t}"), None, Some(""), &[]).await.headers.get(header::LOCATION).unwrap(), "/continue");
}

/// 旧页面不再轮询（已经关了）时：新页面自己回到旧页面记下的位置，不关闭。
#[test]
fn stale_waits_are_not_fresh() {
    let w = Waits::default();
    let t0 = Instant::now();
    w.seen("browser-a", Some("/entries"), t0);
    assert!(w.fresh("browser-a", t0 + Duration::from_secs(3)));
    assert!(!w.fresh("browser-a", t0 + WAIT_FRESH + Duration::from_secs(1)));
    w.seen("browser-a", None, t0 + Duration::from_secs(10));
    assert_eq!(w.next("browser-a").as_deref(), Some("/entries"), "轮询不改记下的位置");
    assert!(!w.fresh("browser-b", t0) && w.next("browser-b").is_none());
    // 过期的记录在下一次写入时清掉
    w.seen("browser-c", Some("/"), t0 + WAIT_KEEP + Duration::from_secs(20));
    assert!(w.next("browser-a").is_none());
}

// ---------------- 两步验证 ----------------

/// RFC 4226 测试种子的链接与它的 Base32。
const OTP_LINK: &str = "otpauth://totp/Example:alice?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Example";
const OTP_B32: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

/// 带进程内二维码解码器的网页状态（服务器上是子进程，这里直接调用 pm-otp）。
fn qr_state() -> (St, Arc<Mock>) {
    let mock = Arc::new(Mock::default());
    let qr: QrDecoder = Arc::new(|img| Box::pin(async move { pm_otp::qr::decode_image(&img).map_err(|e| e.to_string()) }));
    let st = AppState::new(
        mock.clone(),
        LoginLinks::new(),
        WebConfig { domain: "pm.test".into(), port: 443, agent_bin_dir: None, tang: None, admin_allow: None, qr: Some(qr) },
    );
    (st, mock)
}

/// 一张灰度二维码 PNG（每个模块 4 像素，四周 4 个模块的白边）。
fn qr_png(text: &str) -> Vec<u8> {
    let code = qrcode::QrCode::new(text.as_bytes()).unwrap();
    let (n, colors) = (code.width(), code.to_colors());
    let side = (n + 8) * 4;
    let mut px = vec![255u8; side * side];
    for y in 0..side {
        for x in 0..side {
            let (mx, my) = ((x / 4).wrapping_sub(4), (y / 4).wrapping_sub(4));
            if mx < n && my < n && colors[my * n + mx] == qrcode::Color::Dark {
                px[y * side + x] = 0;
            }
        }
    }
    let mut out = Vec::new();
    {
        let mut enc = png::Encoder::new(&mut out, side as u32, side as u32);
        enc.set_color(png::ColorType::Grayscale);
        enc.write_header().unwrap().write_image_data(&px).unwrap();
    }
    out
}

/// multipart/form-data 请求体：每项是 (字段名, 文件名, 内容)。返回 (Content-Type, 请求体)。
fn multipart(parts: &[(&str, Option<&str>, &[u8])]) -> (String, Vec<u8>) {
    let boundary = "pmtestboundary7f3a";
    let mut body = Vec::new();
    for (name, file, data) in parts {
        body.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
        match file {
            Some(f) => body.extend_from_slice(
                format!(
                    "Content-Disposition: form-data; name=\"{name}\"; filename=\"{f}\"\r\nContent-Type: application/octet-stream\r\n\r\n"
                )
                .as_bytes(),
            ),
            None => body.extend_from_slice(format!("Content-Disposition: form-data; name=\"{name}\"\r\n\r\n").as_bytes()),
        }
        body.extend_from_slice(data);
        body.extend_from_slice(b"\r\n");
    }
    body.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
    (format!("multipart/form-data; boundary={boundary}"), body)
}

/// 发一个任意请求体的 POST。
async fn post_body(st: &St, uri: &str, cookie: Option<&str>, ctype: &str, body: Vec<u8>) -> Resp2 {
    let mut b = axum::http::Request::builder().method(Method::POST).uri(uri).header("host", "pm.test").header("content-type", ctype);
    if let Some(c) = cookie {
        b = b.header("cookie", format!("{COOKIE}={c}"));
    }
    let r = router(st.clone()).oneshot(b.body(Body::from(body)).unwrap()).await.unwrap();
    let (status, headers) = (r.status(), r.headers().clone());
    let bytes = r.into_body().collect().await.unwrap().to_bytes();
    Resp2 { status, headers, body: String::from_utf8_lossy(&bytes).into_owned() }
}

/// 一个替身账户。
fn otp_view(name: &str) -> pm_proto::OtpView {
    pm_proto::OtpView {
        name: name.into(),
        issuer: "GitHub".into(),
        account: "alice".into(),
        kind: "TOTP".into(),
        alg: "SHA1".into(),
        digits: 6,
        period: 30,
        created: 0,
    }
}

/// 未登录跳到登录页；修改类请求要 CSRF；导入页在读表单前就检查会话。
#[tokio::test]
async fn otp_pages_need_session_and_csrf() {
    let (st, mock) = qr_state();
    mock.otp.lock().unwrap().push(otp_view("x"));
    for p in ["/otp", "/otp/import", "/otp/a/x"] {
        let r = send(&st, Method::GET, p, None, None, &[]).await;
        assert_eq!(r.status, StatusCode::SEE_OTHER, "{p}");
        assert!(r.headers.get(header::LOCATION).unwrap().to_str().unwrap().starts_with("/login"), "{p}");
    }
    let (ct, body) = multipart(&[("links", None, OTP_LINK.as_bytes())]);
    assert_eq!(post_body(&st, "/otp/import", None, &ct, body).await.status, StatusCode::SEE_OTHER);
    let (cookie, _csrf) = login(&st).await;
    // 没有或错误的 CSRF：403，服务端什么都没收到（显示密钥、删除、改名、导入）
    for (path, form) in [
        ("/otp/a/x/secret", "x=1"),
        ("/otp/a/x/secret", "csrf=wrong"),
        ("/otp/a/x/delete", "csrf=wrong"),
        ("/otp/a/x/rename", "new_name=y"),
    ] {
        assert_eq!(send(&st, Method::POST, path, Some(&cookie), Some(form), &[]).await.status, StatusCode::FORBIDDEN, "{path}");
    }
    let (ct, body) = multipart(&[("csrf", None, b"wrong"), ("links", None, OTP_LINK.as_bytes())]);
    assert_eq!(post_body(&st, "/otp/import", Some(&cookie), &ct, body).await.status, StatusCode::FORBIDDEN);
    assert!(mock.otp_imports.lock().unwrap().is_empty());
    assert_eq!(*mock.otp_reveals.lock().unwrap(), 0, "没有发出显示密钥的请求");
    assert_eq!(mock.otp.lock().unwrap().len(), 1);
    // 导航里有两步验证，当前页高亮
    let r = send(&st, Method::GET, "/otp", Some(&cookie), None, &[]).await;
    assert!(r.body.contains("<a href=\"/otp\" aria-current=\"page\">"));
}

/// 列表：整行链接到详情，不显示验证码；详情（GET）显示验证码、不含密钥；POST 显示密钥后才有 Base32、链接与二维码；
/// 脚本与 CSP 哈希一致；轮次有上限；不存在的账户 404。
#[tokio::test]
async fn otp_detail_shows_code_and_reveals_secret_only_on_post() {
    let (st, mock) = qr_state();
    mock.otp.lock().unwrap().push(otp_view("GitHub:alice"));
    let (cookie, csrf) = login(&st).await;
    let list = send(&st, Method::GET, "/otp", Some(&cookie), None, &[]).await;
    assert!(list.body.contains("href=\"/otp/a/GitHub%3Aalice\"") && list.body.contains("class=\"avatar av-"));
    assert!(!list.body.contains("287") && !list.body.contains("<script"), "列表页没有验证码，也没有脚本");
    // 详情：验证码分组显示，密钥不在页面里
    let r = send(&st, Method::GET, "/otp/a/GitHub%3Aalice?r=3", Some(&cookie), None, &[]).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.contains("data-copy=\"287082\"") && r.body.contains(">287 082<"));
    assert!(r.body.contains("data-now=\"1700000000\"") && r.body.contains("data-round=\"3\""));
    assert!(r.body.contains("data-next=\"/otp/a/GitHub%3Aalice?r=4\""), "下一轮");
    assert!(!r.body.contains(OTP_B32) && !r.body.contains("otpauth://totp/") && !r.body.contains("class=\"qr\""), "GET 不含密钥");
    assert!(r.body.contains("action=\"/otp/a/GitHub%3Aalice/secret\""), "有显示密钥按钮");
    // 页面里的脚本与常量逐字节相同，CSP 只放行它的哈希
    assert_eq!(r.body.matches("<script").count(), 1);
    assert!(r.body.contains(&format!("<script>{}</script>", otp::OTP_JS)));
    use base64::Engine;
    let h = base64::engine::general_purpose::STANDARD.encode(pm_crypto::sha256(otp::OTP_JS.as_bytes()));
    let csp = r.headers.get("content-security-policy").unwrap().to_str().unwrap();
    assert!(csp.starts_with("default-src 'none'") && csp.contains(&format!("script-src 'sha256-{h}'")), "{csp}");
    assert_eq!(r.headers.get("cache-control").unwrap(), "no-store");
    // 页面用 hidden 属性切换提示：样式表里必须有通用的 [hidden] 规则（否则 .callout 的 display:flex 会让它照样显示）
    assert!(include_str!("../static/style.css").contains("[hidden]{display:none!important}"));
    // 轮次超过上限时按上限处理（脚本不再自动刷新）
    let r = send(&st, Method::GET, "/otp/a/GitHub%3Aalice?r=999", Some(&cookie), None, &[]).await;
    assert!(r.body.contains(&format!("data-round=\"{}\"", otp::MAX_ROUNDS)));
    // 显示密钥：Base32 分组、可复制的原文、链接与二维码（SVG 里只有方块）
    let r = send(&st, Method::POST, "/otp/a/GitHub%3Aalice/secret", Some(&cookie), Some(&format!("csrf={csrf}")), &[]).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.contains(">GEZD GNBV GY3T QOJQ GEZD GNBV GY3T QOJQ<") && r.body.contains(&format!("data-copy=\"{OTP_B32}\"")));
    // 链接在页面上经过 HTML 转义（斜杠写成 &#x2f;），只比对不含斜杠的一段
    assert!(r.body.contains("class=\"secret-uri\">otpauth:") && r.body.contains("Example:alice?secret="), "链接");
    assert!(r.body.contains("<svg class=\"qr\"") && r.body.contains("id=\"otp-secret\""));
    assert_eq!(*mock.otp_reveals.lock().unwrap(), 1, "GET 不显示密钥，只有这一次 POST");
    // 不存在的账户
    let r = send(&st, Method::GET, "/otp/a/nope", Some(&cookie), None, &[]).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    assert!(r.body.contains("账户不存在"));
}

/// 导入：二维码图片在解码器里读出链接，与粘贴的链接、2FAS 文件和口令一起交给服务端；结果页列出结果；
/// 响应里没有种子；导入页的拖放脚本按哈希放行。
#[tokio::test]
async fn otp_import_reads_images_links_and_twofas() {
    let (st, mock) = qr_state();
    let (cookie, csrf) = login(&st).await;
    let page = send(&st, Method::GET, "/otp/import", Some(&cookie), None, &[]).await;
    assert!(page.body.contains("enctype=\"multipart/form-data\"") && page.body.contains("name=\"images\""));
    assert!(page.body.contains("id=\"drop\"") && page.body.contains(&format!("<script>{}</script>", otp::IMPORT_JS)));
    use base64::Engine;
    let h = base64::engine::general_purpose::STANDARD.encode(pm_crypto::sha256(otp::IMPORT_JS.as_bytes()));
    assert!(page.headers.get("content-security-policy").unwrap().to_str().unwrap().contains(&format!("script-src 'sha256-{h}'")));
    let png = qr_png(OTP_LINK);
    let twofas = br#"{"services": [], "schemaVersion": 4}"#;
    let (ct, body) = multipart(&[
        ("csrf", None, csrf.as_bytes()),
        ("images", Some("qr.png"), &png),
        ("images", Some(""), b""),
        ("links", None, format!("{OTP_LINK}\n").as_bytes()),
        ("twofas", Some("backup.2fas"), twofas),
        ("password", None, b"pw-123"),
        ("unknown", None, b"ignored"),
    ]);
    let r = post_body(&st, "/otp/import", Some(&cookie), &ct, body).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let imports = mock.otp_imports.lock().unwrap().clone();
    assert_eq!(imports.len(), 1);
    let (texts, tf, pw) = &imports[0];
    // 第一段来自图片（解码器读出的正是那条链接），第二段是粘贴的；空的文件字段被忽略
    assert_eq!(texts, &vec![OTP_LINK.to_string(), format!("{OTP_LINK}\n")]);
    assert_eq!(tf.as_deref(), Some(std::str::from_utf8(twofas).unwrap()));
    assert_eq!(pw.as_deref(), Some("pw-123"));
    assert!(r.body.contains("已导入 2 个") && r.body.contains("acct1") && r.body.contains("替身的跳过项"));
    assert!(!r.body.contains(OTP_B32), "结果页里没有种子");
    assert!(r.headers.get("content-security-policy").unwrap().to_str().unwrap().contains(&format!("script-src 'sha256-{h}'")));
    // 列表页也没有种子
    assert!(!send(&st, Method::GET, "/otp", Some(&cookie), None, &[]).await.body.contains(OTP_B32));
}

/// 导入的限制与错误：不是图片、没有解码器、太多图片、什么都没填、请求体超过 4 MiB。
#[tokio::test]
async fn otp_import_limits_and_errors() {
    let (st, mock) = qr_state();
    let (cookie, csrf) = login(&st).await;
    // 不是图片：网页这一侧记成跳过项，服务端不会收到请求（没有别的内容）
    let (ct, body) = multipart(&[("csrf", None, csrf.as_bytes()), ("images", Some("a.gif"), b"GIF89a")]);
    let r = post_body(&st, "/otp/import", Some(&cookie), &ct, body).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.contains("第 1 张图片") && r.body.contains("只支持 PNG 和 JPEG 图片"));
    assert!(mock.otp_imports.lock().unwrap().is_empty());
    // 超过 10 张图片
    let png = qr_png(OTP_LINK);
    let mut parts: Vec<(&str, Option<&str>, &[u8])> = vec![("csrf", None, csrf.as_bytes())];
    for _ in 0..otp::MAX_IMAGES + 2 {
        parts.push(("images", Some("q.png"), &png));
    }
    let (ct, body) = multipart(&parts);
    let r = post_body(&st, "/otp/import", Some(&cookie), &ct, body).await;
    assert!(r.body.contains("一次最多 10 张"));
    assert_eq!(mock.otp_imports.lock().unwrap()[0].0.len(), otp::MAX_IMAGES);
    // 什么都没填
    let (ct, body) = multipart(&[("csrf", None, csrf.as_bytes()), ("links", None, b"")]);
    let r = post_body(&st, "/otp/import", Some(&cookie), &ct, body).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(r.body.contains("没有选择图片"));
    // 2FAS 文件不是 UTF-8
    let (ct, body) = multipart(&[("csrf", None, csrf.as_bytes()), ("twofas", Some("b.2fas"), &[0xff, 0xfe, 0x00])]);
    assert!(post_body(&st, "/otp/import", Some(&cookie), &ct, body).await.body.contains("不是 2FAS 备份文件"));
    // 请求体超过 4 MiB：413
    let big = vec![b'a'; otp::IMPORT_LIMIT + 1024];
    let (ct, body) = multipart(&[("csrf", None, csrf.as_bytes()), ("images", Some("big.png"), &big)]);
    assert_eq!(post_body(&st, "/otp/import", Some(&cookie), &ct, body).await.status, StatusCode::PAYLOAD_TOO_LARGE);
    // 其他页面的上限仍是 64 KiB
    let big = format!("csrf={csrf}&new_name={}", "a".repeat(FORM_LIMIT + 10));
    assert_eq!(send(&st, Method::POST, "/otp/a/x/rename", Some(&cookie), Some(&big), &[]).await.status, StatusCode::PAYLOAD_TOO_LARGE);
    // 没有解码器的服务器：没有图片输入框，上传的图片记成跳过项
    let (st2, _) = state();
    let (cookie2, csrf2) = login(&st2).await;
    let p2 = send(&st2, Method::GET, "/otp/import", Some(&cookie2), None, &[]).await;
    assert!(!p2.body.contains("name=\"images\"") && p2.body.contains("不支持图片导入"));
    let (ct, body) = multipart(&[("csrf", None, csrf2.as_bytes()), ("images", Some("q.png"), &png)]);
    assert!(post_body(&st2, "/otp/import", Some(&cookie2), &ct, body).await.body.contains("这台服务器不支持图片导入"));
}

/// 改名与删除：成功后带固定提示跳回列表；名称里有特殊字符也能用（路径里是百分号编码）；
/// 名叫 import 的账户不会和导入页冲突。
#[tokio::test]
async fn otp_rename_and_delete() {
    let (st, mock) = qr_state();
    mock.otp.lock().unwrap().push(otp_view("A b/c:d"));
    mock.otp.lock().unwrap().push(otp_view("import"));
    let (cookie, csrf) = login(&st).await;
    assert!(send(&st, Method::GET, "/otp/a/import", Some(&cookie), None, &[]).await.body.contains("data-copy=\"287082\""));
    assert!(send(&st, Method::GET, "/otp/import", Some(&cookie), None, &[]).await.body.contains("id=\"drop\""));
    let path = format!("/otp/a/{}/rename", enc("A b/c:d"));
    let r = send(&st, Method::POST, &path, Some(&cookie), Some(&format!("csrf={csrf}&new_name=Work")), &[]).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(r.headers.get(header::LOCATION).unwrap(), "/otp?done=renamed");
    assert_eq!(mock.otp.lock().unwrap()[0].name, "Work");
    assert!(send(&st, Method::GET, "/otp?done=renamed", Some(&cookie), None, &[]).await.body.contains("已改名。"));
    // 改一个不存在的：错误页
    let r = send(&st, Method::POST, "/otp/a/nope/rename", Some(&cookie), Some(&format!("csrf={csrf}&new_name=x")), &[]).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    let r = send(&st, Method::POST, "/otp/a/Work/delete", Some(&cookie), Some(&format!("csrf={csrf}")), &[]).await;
    assert_eq!(r.headers.get(header::LOCATION).unwrap(), "/otp?done=deleted");
    assert_eq!(mock.otp.lock().unwrap().len(), 1);
}

/// relay_form_of / relay_policy_of / relay_form_from / form_lines：策略与表单互相转换，模型单独成一栏，写法错误给出说明。
#[test]
fn relay_form_round_trip_and_errors() {
    // 没有策略：空表单，带默认认证头。
    let empty = relay_form_of(None);
    assert!(!empty.exists && empty.models.is_empty());
    assert_eq!(empty.auth, RELAY_AUTH_DEFAULT);
    // 已有策略：两个模型拆到"允许的模型"，其他规则原样保留。
    let saved = pm_proto::RelayPolicyView {
        entry: "openrouter".into(),
        allow: vec!["POST /api/v1/chat/completions".into(), "GET /api/v1/models".into()],
        auth: "authorization: Bearer {{secret}}".into(),
        require: vec!["json:model=@preset/glm5-3flash".into(), "json:stream=false".into(), "json:model=openai/gpt-6-luna-pro".into()],
        response_headers: vec![],
        max_requests_run: 0,
        max_bytes_run: 0,
        max_requests_day: 2000,
        max_bytes_day: 0,
        ..Default::default()
    };
    let form = relay_form_of(Some(&saved));
    assert!(form.exists);
    assert_eq!(form.models, "@preset/glm5-3flash\nopenai/gpt-6-luna-pro");
    assert_eq!(form.require, "json:stream=false");
    assert_eq!(form.max_requests_day, "2000");
    // 再转回策略：内容不变（模型在前，其他规则在后）。
    let back = relay_policy_of("openrouter", &form).unwrap();
    assert_eq!(back.allow, saved.allow);
    assert_eq!(back.require, vec!["json:model=@preset/glm5-3flash", "json:model=openai/gpt-6-luna-pro", "json:stream=false"]);
    assert_eq!((back.max_requests_day, back.max_bytes_run), (2000, 0));
    // 空行和首尾空白去掉；认证头留空用默认值；上限留空为 0。
    let typed = RelayForm { allow: " POST /v1/x \n\n".into(), models: "\n m1 \n".into(), ..RelayForm::default() };
    let p = relay_policy_of("e", &typed).unwrap();
    assert_eq!(
        (p.allow, p.require, p.auth.as_str(), p.max_bytes_day),
        (vec!["POST /v1/x".to_string()], vec!["json:model=m1".to_string()], RELAY_AUTH_DEFAULT, 0)
    );
    assert_eq!(form_lines(" a \n\n b"), vec!["a", "b"]);
    // 允许的请求留空：不限制路径（open），其余照常；有规则时 open 为假。
    let open = relay_policy_of("e", &RelayForm { models: "m1".into(), ..RelayForm::default() }).unwrap();
    assert!(open.open && !open.off && open.allow.is_empty() && open.require == vec!["json:model=m1".to_string()]);
    assert!(!p.open);
    // 写法错误：规则不是 json:、上限不是非负整数。
    let bad_rule = RelayForm { allow: "GET /a".into(), require: "model=x".into(), ..RelayForm::default() };
    assert!(relay_policy_of("e", &bad_rule).unwrap_err().contains("json:键=值"));
    let bad_number = RelayForm { allow: "GET /a".into(), max_requests_day: "-3".into(), ..RelayForm::default() };
    assert!(relay_policy_of("e", &bad_number).unwrap_err().contains("每 24 小时的请求数"));
    // 提交的表单原样取出（出错回填用）。
    let f: HashMap<String, String> =
        [("exists", "1"), ("models", "a\nb"), ("max_bytes_run", "x")].iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
    let got = relay_form_from(&f);
    assert!(got.exists && got.models == "a\nb" && got.max_bytes_run == "x" && got.allow.is_empty());
    assert!(got.open && !got.off, "留空的规则回填为不限制路径；没有 off 字段时是开着的");
    // 已保存的状态带到表单里
    let shown = relay_form_of(Some(&pm_proto::RelayPolicyView { entry: "e".into(), off: true, open: true, ..Default::default() }));
    assert!(shown.exists && shown.off && shown.open);
}

/// 编辑页的中继策略卡片（relay_save / relay_delete / relay_switch / relay_error 与条目列表的标记）：策略表单只对 HTTP 条目显示；
/// 保存要 CSRF；模型限制写进策略；出错时回填并说明；列表标出模型；删除后卡片回到"未设置"；
/// 开关不管有没有配置过都能用：打开时加上 HTTP 用途并建不限制路径的策略，关闭时策略保留。
#[tokio::test]
async fn relay_policy_card_on_the_edit_page() {
    let (st, mock) = state();
    let (cookie, csrf) = login(&st).await;
    // 一个 HTTP 条目和一个只用 SSH 的条目。
    let http = format!("csrf={csrf}&name=openrouter&domains=openrouter.ai&secret=k&op_http=1");
    assert_eq!(send(&st, Method::POST, "/entries", Some(&cookie), Some(&http), &[]).await.status, StatusCode::SEE_OTHER);
    let ssh = format!("csrf={csrf}&name=box&domains=box.example.com&secret=k&op_ssh=1");
    assert_eq!(send(&st, Method::POST, "/entries", Some(&cookie), Some(&ssh), &[]).await.status, StatusCode::SEE_OTHER);
    // 卡片只出现在 HTTP 条目上，初始为"未设置"。
    let page = send(&st, Method::GET, "/entries/openrouter/edit", Some(&cookie), None, &[]).await;
    assert!(page.body.contains("中继策略") && page.body.contains("未设置") && page.body.contains("允许的模型"));
    assert!(!send(&st, Method::GET, "/entries/box/edit", Some(&cookie), None, &[]).await.body.contains("允许的模型"));
    // 没有 CSRF 的保存被拒。
    let form = format!(
        "allow={}&models={}&auth={}&max_requests_day=2000",
        enc("POST /api/v1/chat/completions\nGET /api/v1/models"),
        enc("@preset/glm5-3flash\nopenai/gpt-6-luna-pro"),
        enc("Authorization: Bearer {{secret}}")
    );
    assert_eq!(send(&st, Method::POST, "/entries/openrouter/relay", Some(&cookie), Some(&form), &[]).await.status, StatusCode::FORBIDDEN);
    assert!(mock.relays.lock().unwrap().is_empty());
    // 保存：两个模型成为两条 json:model 规则，回到编辑页并提示。
    let r = send(&st, Method::POST, "/entries/openrouter/relay", Some(&cookie), Some(&format!("csrf={csrf}&{form}")), &[]).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(r.headers.get(header::LOCATION).unwrap(), "/entries/openrouter/edit?done=relay-saved");
    {
        let l = mock.relays.lock().unwrap();
        assert_eq!(l[0].require, vec!["json:model=@preset/glm5-3flash", "json:model=openai/gpt-6-luna-pro"]);
        assert_eq!((l[0].max_requests_day, l[0].allow.len()), (2000, 2));
    }
    let page = send(&st, Method::GET, "/entries/openrouter/edit?done=relay-saved", Some(&cookie), None, &[]).await;
    assert!(page.body.contains("中继策略已保存") && page.body.contains("已启用") && page.body.contains("openai&#x2f;gpt-6-luna-pro"));
    // 列表里标出中继和允许的模型（页面里的 / 按 HTML 转义成 &#x2f;）。
    let list = send(&st, Method::GET, "/entries", Some(&cookie), None, &[]).await;
    assert!(list.body.contains("中继：@preset&#x2f;glm5-3flash、openai&#x2f;gpt-6-luna-pro"));
    // 写法错误：400，表单回填，说明写在卡片里，策略不变。
    let bad = format!("csrf={csrf}&allow={}&models=keep-model&max_bytes_run=abc", enc("POST /v1/x"));
    let r = send(&st, Method::POST, "/entries/openrouter/relay", Some(&cookie), Some(&bad), &[]).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(r.body.contains("每次运行的字节数") && r.body.contains("keep-model") && r.body.contains("value=\"abc\""));
    // 服务端拒绝（管理凭据的路径）：同样回填并显示服务端的说明。
    let refused = format!("csrf={csrf}&allow={}", enc("POST /api/v1/keys"));
    let r = send(&st, Method::POST, "/entries/openrouter/relay", Some(&cookie), Some(&refused), &[]).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(r.body.contains("不能放行管理凭据") && r.body.contains("POST &#x2f;api&#x2f;v1&#x2f;keys"));
    assert_eq!(mock.relays.lock().unwrap()[0].require.len(), 2, "失败的保存不改变已有策略");
    // 删除：回到编辑页，卡片回到"未设置"，列表不再标出。
    let d = send(&st, Method::POST, "/entries/openrouter/relay/delete", Some(&cookie), Some(&format!("csrf={csrf}")), &[]).await;
    assert_eq!(d.headers.get(header::LOCATION).unwrap(), "/entries/openrouter/edit?done=relay-deleted");
    assert!(mock.relays.lock().unwrap().is_empty());
    assert!(send(&st, Method::GET, "/entries/openrouter/edit", Some(&cookie), None, &[]).await.body.contains("未设置"));
    assert!(!send(&st, Method::GET, "/entries", Some(&cookie), None, &[]).await.body.contains("中继："));
    // 没有策略时再删：说明原因。
    let again = send(&st, Method::POST, "/entries/openrouter/relay/delete", Some(&cookie), Some(&format!("csrf={csrf}")), &[]).await;
    assert_eq!(again.status, StatusCode::BAD_REQUEST);

    // 开关（relay_switch）：不管有没有配置过都能打开。只用 SSH 的条目也显示卡片，只有开关、没有策略表单。
    let page = send(&st, Method::GET, "/entries/box/edit", Some(&cookie), None, &[]).await;
    assert!(page.body.contains("打开中继") && page.body.contains("加上 HTTP 用途") && !page.body.contains("允许的模型"));
    // 没有 CSRF 被拒，什么都不改
    let r = send(&st, Method::POST, "/entries/box/relay/switch", Some(&cookie), Some("on=1"), &[]).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert!(mock.relays.lock().unwrap().is_empty());
    // 打开：加上 http 用途，建一份不限制路径的策略
    let r = send(&st, Method::POST, "/entries/box/relay/switch", Some(&cookie), Some(&format!("csrf={csrf}&on=1")), &[]).await;
    assert_eq!(r.headers.get(header::LOCATION).unwrap(), "/entries/box/edit?done=relay-on");
    {
        let l = mock.relays.lock().unwrap();
        assert!(l.len() == 1 && l[0].entry == "box" && l[0].open && !l[0].off && l[0].allow.is_empty());
        let es = mock.entries.lock().unwrap();
        assert!(es.iter().any(|(e, _, _)| e.name == "box" && e.ops.iter().any(|o| o == "http")));
    }
    let page = send(&st, Method::GET, "/entries/box/edit?done=relay-on", Some(&cookie), None, &[]).await;
    assert!(page.body.contains("中继已打开") && page.body.contains("已启用") && page.body.contains("不限制路径"));
    assert!(page.body.contains("关闭中继") && page.body.contains("允许的模型"), "打开后显示策略表单");
    assert!(send(&st, Method::GET, "/entries", Some(&cookie), None, &[]).await.body.contains("中继：不限模型，不限制路径"));
    // 关闭：策略保留，卡片显示"已关闭"，列表标出关闭
    let r = send(&st, Method::POST, "/entries/box/relay/switch", Some(&cookie), Some(&format!("csrf={csrf}&on=0")), &[]).await;
    assert_eq!(r.headers.get(header::LOCATION).unwrap(), "/entries/box/edit?done=relay-off");
    assert!(mock.relays.lock().unwrap()[0].off);
    let page = send(&st, Method::GET, "/entries/box/edit?done=relay-off", Some(&cookie), None, &[]).await;
    assert!(page.body.contains("中继已关闭，策略保留") && page.body.contains("已关闭") && page.body.contains("打开中继"));
    assert!(page.body.contains("name=\"off\" value=\"1\""), "保存策略时带上关着的状态");
    assert!(send(&st, Method::GET, "/entries", Some(&cookie), None, &[]).await.body.contains("中继已关闭"));
    // 关着时保存规则：不会把中继打开
    let rules = format!("csrf={csrf}&allow={}&off=1", enc("GET /v1/models"));
    assert_eq!(send(&st, Method::POST, "/entries/box/relay", Some(&cookie), Some(&rules), &[]).await.status, StatusCode::SEE_OTHER);
    {
        let l = mock.relays.lock().unwrap();
        assert!(l[0].off && !l[0].open && l[0].allow == vec!["GET /v1/models".to_string()]);
    }
    // 再打开：按刚才的规则放行
    send(&st, Method::POST, "/entries/box/relay/switch", Some(&cookie), Some(&format!("csrf={csrf}&on=1")), &[]).await;
    let l = mock.relays.lock().unwrap();
    assert!(!l[0].off && !l[0].open && l[0].allow.len() == 1);
}

/// sudo 口令卡片：有口令的条目都显示，私钥条目不显示；默认关闭，三种状态随时切换；没有 CSRF 被拒；
/// 只用于 HTTP 的条目打开时加上 SSH 用途；列表上标出打开的条目。
#[tokio::test]
async fn sudo_card_on_the_edit_page() {
    let (st, mock) = state();
    let (cookie, csrf) = login(&st).await;
    let pw = format!("csrf={csrf}&name=hci-sudo&domains=203.0.113.9&secret=k&op_http=1");
    assert_eq!(send(&st, Method::POST, "/entries", Some(&cookie), Some(&pw), &[]).await.status, StatusCode::SEE_OTHER);
    let page = send(&st, Method::GET, "/entries/hci-sudo/edit", Some(&cookie), None, &[]).await;
    assert!(page.body.contains("sudo 口令") && page.body.contains("已关闭") && page.body.contains("只作 sudo"));
    assert!(page.body.contains("打开时会给条目加上 SSH 用途"));
    // 没有 CSRF：拒绝，什么都不改
    let r = send(&st, Method::POST, "/entries/hci-sudo/sudo", Some(&cookie), Some("mode=only"), &[]).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let mode = || mock.entries.lock().unwrap().iter().find(|(e, _, _)| e.name == "hci-sudo").map(|(e, _, _)| e.sudo.clone());
    assert_eq!(mode().as_deref(), Some(""));
    // 只作 sudo：回到编辑页并提示，加上 ssh 用途，列表标出
    let r = send(&st, Method::POST, "/entries/hci-sudo/sudo", Some(&cookie), Some(&format!("csrf={csrf}&mode=only")), &[]).await;
    assert_eq!(r.headers.get(header::LOCATION).unwrap(), "/entries/hci-sudo/edit?done=sudo-only");
    assert_eq!(mode().as_deref(), Some("only"));
    assert!(mock.entries.lock().unwrap().iter().any(|(e, _, _)| e.name == "hci-sudo" && e.ops.iter().any(|o| o == "ssh")));
    let page = send(&st, Method::GET, "/entries/hci-sudo/edit?done=sudo-only", Some(&cookie), None, &[]).await;
    assert!(page.body.contains("已设为只作 sudo 口令") && page.body.contains("不用于登录"));
    assert!(page.body.contains("value=\"on\"") && page.body.contains("value=\"off\"") && !page.body.contains("value=\"only\""));
    assert!(send(&st, Method::GET, "/entries", Some(&cookie), None, &[]).await.body.contains("只作 sudo 口令"));
    // 打开、关闭
    let r = send(&st, Method::POST, "/entries/hci-sudo/sudo", Some(&cookie), Some(&format!("csrf={csrf}&mode=on")), &[]).await;
    assert_eq!(r.headers.get(header::LOCATION).unwrap(), "/entries/hci-sudo/edit?done=sudo-on");
    assert!(send(&st, Method::GET, "/entries/hci-sudo/edit?done=sudo-on", Some(&cookie), None, &[]).await.body.contains("已打开"));
    let r = send(&st, Method::POST, "/entries/hci-sudo/sudo", Some(&cookie), Some(&format!("csrf={csrf}&mode=off")), &[]).await;
    assert_eq!(r.headers.get(header::LOCATION).unwrap(), "/entries/hci-sudo/edit?done=sudo-off");
    assert_eq!(mode().as_deref(), Some(""));
    assert!(!send(&st, Method::GET, "/entries", Some(&cookie), None, &[]).await.body.contains("sudo 口令"));
    // 不认识的用法：服务端拒绝，页面说明
    let r = send(&st, Method::POST, "/entries/hci-sudo/sudo", Some(&cookie), Some(&format!("csrf={csrf}&mode=maybe")), &[]).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    // 私钥条目不显示 sudo 卡片
    mock.entries.lock().unwrap().iter_mut().for_each(|(e, _, _)| e.private_key = true);
    assert!(!send(&st, Method::GET, "/entries/hci-sudo/edit", Some(&cookie), None, &[]).await.body.contains("id=\"sudo\""));
    assert_eq!(sudo_done_code("only"), "sudo-only");
    assert_eq!(sudo_done_code("whatever"), "sudo-off");
}

/// 条目编辑页（详细设置）的排版：表单与详情页里的按钮一个尺寸（小号只留给表格行）；
/// 宽屏两栏；"保存/取消"粘在窗口底部，但只在主表单里（中继策略卡片在表单外，单独保存）；说明框按内容长高。
#[test]
fn entry_form_layout_and_one_button_size() {
    // 两个详情类模板里都没有小号按钮
    for (name, src) in
        [("entry_form.html", include_str!("../templates/entry_form.html")), ("otp_item.html", include_str!("../templates/otp_item.html"))]
    {
        assert!(!src.contains(" small\""), "{name} 里没有小号按钮");
    }
    // 操作条在主表单里，中继策略卡片在主表单之后（不在同一个 form 里）
    let f = include_str!("../templates/entry_form.html");
    let actions = f.find("<div class=\"form-actions\">").unwrap();
    // 主表单的结束标签：中继卡片的条件块之前最近的 </form>（不比换行符，Windows 检出是 CRLF）
    let form_end = f[..f.find("{% if original and relay_shown %}").unwrap()].rfind("</form>").unwrap();
    let relay = f.find("<section class=\"card\" id=\"relay\">").unwrap();
    assert!(actions < form_end && form_end < relay, "操作条在主表单里，中继卡片在表单外");
    let sudo = f.find("<section class=\"card\" id=\"sudo\">").unwrap();
    assert!(form_end < sudo, "sudo 口令卡片也在表单外");
    // 说明框：不支持 field-sizing 的浏览器至少显示 3 行
    assert!(f.contains("rows=\"3\" class=\"short\""));
    // 样式：粘住的操作条（只限条目表单）、焦点不停在它下面、宽屏两栏、说明框自动长高
    let css = include_str!("../static/style.css");
    for must in [
        ".form:has(#f-kind)>.form-actions{position:sticky;bottom:",
        "html:has(.form #f-kind){scroll-padding-bottom:",
        "grid-template-columns:12rem minmax(0,1fr)",
        "textarea.short{field-sizing:content;",
        // 中继策略的四个上限在宽屏右栏里仍是 2×2
        "#relay details fieldset{grid-template-columns:repeat(2,minmax(0,1fr))}",
        // 中继与 sudo 口令卡片在表单外，宽屏时同样是左栏标题、右栏内容
        ".form:has(#f-kind)~:is(#relay,#sudo)>.card-head{grid-column:1",
    ] {
        assert!(css.contains(must), "{must}");
    }
}
