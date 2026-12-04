//! 网页管理界面（服务器模式，443 端口，只对局域网开放）。
//!
//! - 服务端渲染；只有登录页、继续页和两步验证的详情页、导入页带一段按 SHA-256 放行的内联脚本；
//!   CSP `default-src 'none'`（只允许本站样式表与本站图片，即 favicon）；
//!   图标是 base.html 里的内联 SVG sprite，不加载任何外部资源；
//! - 没有任何密码：只能用服务器上 root 运行 `passmanager login` 打印的一次性链接登录
//!   （2 分钟有效；GET 只显示确认页，POST 才消耗），会话空闲 2 小时、登录满 12 小时失效；
//! - 会话 cookie 为 `__Host-` 前缀、HttpOnly、Secure、SameSite=Strict；所有修改类请求校验 CSRF 令牌、
//!   Origin 与 Fetch Metadata；Host 头必须是本服务域名（防 DNS 重绑定）；请求体上限 64 KiB（两步验证导入页 4 MiB）；
//! - 密钥默认不出现在任何页面里：条目要点"全部显示"、两步验证的种子要在详情页点"显示密钥"（都是带 CSRF 的 POST，
//!   服务端每次记日志）。
// 处理函数统一用 `Result<_, Response>` 提前返回页面：Response 体积大，但每个请求只出现一次。
#![allow(clippy::result_large_err)]

pub mod bootstrap;
pub mod front;
mod otp;
pub mod tang;

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::Router;
use axum::extract::{Extension, Form, Path, Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use minijinja::value::Serde;
use minijinja::{Environment, Value, context};
use pm_proto::{EntryInput, EntryView, PendingEnrollView, PendingPinView, PinView, Request as Req, Response as Resp};
use pm_proto::{FieldInput, RelayPolicyView, SecurityView, ServerStatusView, SettingsView, TokenView};
use serde::de::DeserializeOwned;

pub use front::ConnInfo;

fn sv<T: serde::Serialize>(t: T) -> Value {
    Value::from(Serde(t))
}

pub const COOKIE: &str = "__Host-pm";
pub const LINK_TTL: Duration = Duration::from_secs(120);
pub const SESSION_IDLE: Duration = Duration::from_secs(2 * 3600);
pub const SESSION_ABSOLUTE: Duration = Duration::from_secs(12 * 3600);
/// 同时存在的网页会话上限（超过时淘汰最早的）。
pub const MAX_SESSIONS: usize = 16;
/// 链接失效时的说明。
const LINK_GONE: &str = "登录链接不存在、已使用或已过期（有效期 2 分钟）。回到登录页点“一键登录”，或在你的电脑上运行 passmanager web。";
/// 网页表单请求体上限。
pub const FORM_LIMIT: usize = 64 << 10;

pub type BoxFut<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// 解一张二维码图片：返回图里全部二维码的文本，或原因。服务器上由子进程实现（pm-service 的 `qr_child`），
/// 测试里在进程内解码。
pub type QrDecoder =
    Arc<dyn Fn(zeroize::Zeroizing<Vec<u8>>) -> BoxFut<'static, Result<Vec<zeroize::Zeroizing<String>>, String>> + Send + Sync>;

/// 网页调用服务的接口（管理会话）。由 pm-service 实现；测试中用内存替身。
pub trait Backend: Send + Sync + 'static {
    fn call(&self, req: Req) -> BoxFut<'_, Resp>;
}

// ---------------- 令牌工具 ----------------

fn new_token() -> String {
    use base64::Engine;
    let raw: [u8; 32] = pm_crypto::rng::random_array().expect("rng");
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw)
}

fn token_hash(t: &str) -> [u8; 32] {
    pm_crypto::sha256(t.as_bytes())
}

// ---------------- 一次性登录链接 ----------------

/// 一次性登录链接：只在内存中保存令牌的哈希，重启即全部失效。
#[derive(Default)]
pub struct LoginLinks {
    /// 令牌哈希 → （过期时间，是否打开即登录）。
    m: Mutex<HashMap<[u8; 32], (Instant, bool)>>,
}

impl LoginLinks {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// 生成新链接，返回令牌（调用方拼成 `{origin}/l/{token}`）。
    pub fn create(&self) -> String {
        self.create_at(Instant::now(), false)
    }

    /// 打开即登录的链接：只由 `passmanager login --auto` 生成，交给本机的 `passmanager web` 直接在浏览器里打开，
    /// 不经过聊天或邮件，所以不需要防止链接预览的确认按钮。
    pub fn create_auto(&self) -> String {
        self.create_at(Instant::now(), true)
    }

    fn create_at(&self, now: Instant, auto: bool) -> String {
        let token = new_token();
        let mut m = self.m.lock().unwrap();
        m.retain(|_, (exp, _)| *exp > now);
        // 同时有效的链接不超过 8 个。
        while m.len() >= 8 {
            let oldest = *m.iter().min_by_key(|(_, e)| e.0).unwrap().0;
            m.remove(&oldest);
        }
        m.insert(token_hash(&token), (now + LINK_TTL, auto));
        token
    }

    pub fn valid(&self, token: &str) -> bool {
        self.valid_at(token, Instant::now())
    }

    fn valid_at(&self, token: &str, now: Instant) -> bool {
        self.m.lock().unwrap().get(&token_hash(token)).is_some_and(|(exp, _)| *exp > now)
    }

    /// 这个有效的链接是否打开即登录。
    pub fn is_auto(&self, token: &str) -> bool {
        let now = Instant::now();
        self.m.lock().unwrap().get(&token_hash(token)).is_some_and(|(exp, auto)| *exp > now && *auto)
    }

    /// 消耗链接：先取出（删除）再检查是否过期，所以同一链接最多成功一次。
    pub fn consume(&self, token: &str) -> bool {
        self.consume_at(token, Instant::now())
    }

    fn consume_at(&self, token: &str, now: Instant) -> bool {
        self.m.lock().unwrap().remove(&token_hash(token)).is_some_and(|(exp, _)| exp > now)
    }
}

// ---------------- 限速 ----------------

/// (失败次数, 窗口起点, 锁定截止)。
type LimitEntry = (u32, Instant, Option<Instant>);

/// 失败计数限速：窗口内失败达到上限后锁定一段时间。
pub struct RateLimiter {
    max: u32,
    window: Duration,
    lockout: Duration,
    m: Mutex<HashMap<String, LimitEntry>>,
}

impl RateLimiter {
    pub fn new(max: u32, window: Duration, lockout: Duration) -> Self {
        Self { max, window, lockout, m: Mutex::new(HashMap::new()) }
    }

    pub fn blocked(&self, key: &str) -> bool {
        self.blocked_at(key, Instant::now())
    }

    pub fn blocked_at(&self, key: &str, now: Instant) -> bool {
        matches!(self.m.lock().unwrap().get(key), Some((_, _, Some(until))) if now < *until)
    }

    pub fn fail(&self, key: &str) -> bool {
        self.fail_at(key, Instant::now())
    }

    pub fn fail_at(&self, key: &str, now: Instant) -> bool {
        let mut m = self.m.lock().unwrap();
        if m.len() > 10_000 {
            m.retain(|_, v| now.duration_since(v.1) < self.window || v.2.is_some_and(|u| now < u));
        }
        let e = m.entry(key.to_string()).or_insert((0, now, None));
        if let Some(u) = e.2
            && now >= u
        {
            *e = (0, now, None);
        }
        if now.duration_since(e.1) >= self.window {
            e.0 = 0;
            e.1 = now;
        }
        e.0 += 1;
        if e.0 >= self.max {
            e.2 = Some(now + self.lockout);
            return true;
        }
        false
    }
}

// ---------------- 会话 ----------------

struct WebSession {
    csrf: String,
    created: Instant,
    last: Instant,
}

#[derive(Default)]
pub struct Sessions {
    m: Mutex<HashMap<[u8; 32], WebSession>>,
}

impl Sessions {
    /// 新建会话，返回 (cookie 令牌, CSRF 令牌)。
    fn create_at(&self, now: Instant) -> (String, String) {
        let tok = new_token();
        let csrf = new_token();
        let mut m = self.m.lock().unwrap();
        m.retain(|_, s| alive(s, now));
        while m.len() >= MAX_SESSIONS {
            let oldest = *m.iter().min_by_key(|(_, s)| s.created).unwrap().0;
            m.remove(&oldest);
        }
        m.insert(token_hash(&tok), WebSession { csrf: csrf.clone(), created: now, last: now });
        (tok, csrf)
    }

    /// 查找并续期（更新空闲计时）；过期的会话被删除。
    fn touch_at(&self, tok: &str, now: Instant) -> Option<String> {
        let mut m = self.m.lock().unwrap();
        let k = token_hash(tok);
        let s = m.get_mut(&k)?;
        if !alive(s, now) {
            m.remove(&k);
            return None;
        }
        s.last = now;
        Some(s.csrf.clone())
    }

    fn remove(&self, tok: &str) {
        self.m.lock().unwrap().remove(&token_hash(tok));
    }

    pub fn clear(&self) {
        self.m.lock().unwrap().clear();
    }
}

fn alive(s: &WebSession, now: Instant) -> bool {
    now.duration_since(s.last) < SESSION_IDLE && now.duration_since(s.created) < SESSION_ABSOLUTE
}

// ---------------- 状态与路由 ----------------

pub struct WebConfig {
    /// 例如 `pm.example.com`。
    pub domain: String,
    pub port: u16,
    /// 一键接入用的 Agent 程序目录（`PassManager-<目标>`）；None 表示不提供一键接入。
    pub agent_bin_dir: Option<std::path::PathBuf>,
    /// 本机 tangd 的回环地址；Some 时提供 `/tang/`（见 [`tang`]）。
    pub tang: Option<std::net::SocketAddr>,
    /// Some 时只有这些来源能打开管理界面（见 [`is_admin_path`]）；None 表示不额外限制。
    pub admin_allow: Option<front::Allow>,
    /// 两步验证导入页的二维码解码器；None 时导入页只接受粘贴的链接与 2FAS 备份。
    pub qr: Option<QrDecoder>,
}

/// 管理界面的路径：除了 Clevis 的 `/tang/` 和一次性接入 `/a/` 之外的一切（它们和管理界面共用端口）。
pub fn is_admin_path(path: &str) -> bool {
    !(path == "/tang" || path.starts_with("/tang/") || path.starts_with("/a/"))
}

impl WebConfig {
    pub fn origin(&self) -> String {
        if self.port == 443 { format!("https://{}", self.domain) } else { format!("https://{}:{}", self.domain, self.port) }
    }
}

pub struct AppState {
    pub backend: Arc<dyn Backend>,
    pub links: Arc<LoginLinks>,
    pub cfg: WebConfig,
    env: Environment<'static>,
    sessions: Sessions,
    link_limiter: RateLimiter,
    bins: bootstrap::BinCache,
    /// `/a/` 的访问次数（每个来源）。
    boot_limiter: RateLimiter,
    /// `/a/` 的无效注册码次数（每个来源）。
    boot_fail_limiter: RateLimiter,
    /// 正在等待登录的旧页面（登录后只留一个页面，见 `Waits`）。
    waits: Waits,
}

pub type St = Arc<AppState>;

impl AppState {
    pub fn new(backend: Arc<dyn Backend>, links: Arc<LoginLinks>, cfg: WebConfig) -> St {
        Arc::new(Self {
            backend,
            links,
            cfg,
            env: templates(),
            sessions: Sessions::default(),
            // 每个来源 10 分钟内 10 次无效链接 → 锁定 15 分钟。
            link_limiter: RateLimiter::new(10, Duration::from_secs(600), Duration::from_secs(900)),
            // 每个来源 10 分钟内最多 30 次 /a/ 请求、10 次无效注册码 → 锁定 15 分钟。
            bins: bootstrap::BinCache::default(),
            boot_limiter: RateLimiter::new(30, Duration::from_secs(600), Duration::from_secs(900)),
            boot_fail_limiter: RateLimiter::new(10, Duration::from_secs(600), Duration::from_secs(900)),
            waits: Waits::default(),
        })
    }
}

pub fn templates() -> Environment<'static> {
    let mut env = Environment::new();
    env.set_auto_escape_callback(|n| if n.ends_with(".html") { minijinja::AutoEscape::Html } else { minijinja::AutoEscape::None });
    for (n, s) in TEMPLATES {
        env.add_template(n, s).expect("模板语法");
    }
    // 距今还有多少天（向下取整；已过去为负数）。
    env.add_filter("days_left", |ts: i64| {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
        (ts - now).div_euclid(86400)
    });
    // 图标：只接受 ICONS 里的固定名字（模板里写死的常量），输出引用 base.html 内联 sprite 的 <svg>。
    env.add_function("icon", |name: &str| match ICONS.iter().find(|n| **n == name) {
        Some(n) => {
            Value::from_safe_string(format!(r##"<svg class="i" aria-hidden="true" focusable="false"><use href="#i-{n}"></use></svg>"##))
        }
        None => Value::from(""),
    });
    // 静态资源的版本（内容哈希），base.html 用来拼 `?v=`。
    env.add_global("assets", sv(asset_versions()));
    env.add_filter("datetime", |ts: i64| {
        let d = ts.div_euclid(86400);
        let s = ts.rem_euclid(86400);
        let (y, m, dd) = civil(d);
        format!("{y:04}-{m:02}-{dd:02} {:02}:{:02} UTC", s / 3600, s % 3600 / 60)
    });
    env
}

/// base.html 内联 sprite 里的图标（`<symbol id="i-名字">`）。
pub const ICONS: &[&str] = &[
    "shield", "key", "lock", "unlock", "server", "token", "link", "settings", "warning", "check", "copy", "trash", "activity", "plus",
    "edit", "logout", "info", "clock", "x", "terminal",
];

/// 网站图标（同源，`img-src 'self'`）：盾牌与锁孔。只有图形元素，没有脚本、样式或外部引用。
pub const FAVICON_SVG: &str = concat!(
    r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">"##,
    r##"<defs><linearGradient id="g" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#3149c4"/><stop offset="1" stop-color="#6d4ae8"/></linearGradient></defs>"##,
    r##"<rect width="64" height="64" rx="14" fill="url(#g)"/>"##,
    r##"<path d="M32 9 15 15.6v12.6c0 10.2 7.1 19.2 17 22.8 9.9-3.6 17-12.6 17-22.8V15.6z" fill="#fff"/>"##,
    r##"<path d="M32 21.5a5.2 5.2 0 0 0-2.6 9.7L27.8 40h8.4l-1.6-8.8a5.2 5.2 0 0 0-2.6-9.7z" fill="#3149c4"/>"##,
    "</svg>"
);

/// 静态资源：(模板里的键, 路径, Content-Type, 内容)。都只读、可缓存，不需要会话。
/// 页面用 `{{ assets.键 }}`（内容哈希）拼出 `路径?v=哈希`：升级后内容变了，地址也随之改变，
/// 浏览器不会继续用缓存里的旧文件。
pub const STATIC: &[(&str, &str, &str, &str)] = &[
    ("style", "/static/style.css", "text/css; charset=utf-8", include_str!("../static/style.css")),
    ("icon", "/static/icon.svg", "image/svg+xml", FAVICON_SVG),
];

/// 带当前版本参数的请求：内容永远不会在这个地址下改变。
pub const CACHE_IMMUTABLE: &str = "max-age=31536000, immutable";
/// 不带版本参数或版本不是当前的（例如旧页面）：照样返回当前文件，只缓存一小时。
pub const CACHE_UNVERSIONED: &str = "max-age=3600";

/// 内容哈希：SHA-256 的前 10 个十六进制字符，用作静态资源地址的 `?v=`。
pub fn asset_hash(body: &[u8]) -> String {
    hex::encode(&pm_crypto::sha256(body)[..5])
}

/// 每个静态资源当前的版本（键 → 内容哈希），进程内只计算一次。
pub fn asset_versions() -> &'static std::collections::BTreeMap<&'static str, String> {
    static V: std::sync::OnceLock<std::collections::BTreeMap<&'static str, String>> = std::sync::OnceLock::new();
    V.get_or_init(|| STATIC.iter().map(|(k, _, _, b)| (*k, asset_hash(b.as_bytes()))).collect())
}

/// 静态资源的 Cache-Control：查询串里的 `v` 等于当前哈希时长期缓存，否则一小时。
pub fn static_cache_control(query: Option<&str>, current: &str) -> &'static str {
    let v = query.into_iter().flat_map(|q| q.split('&')).find_map(|kv| kv.strip_prefix("v="));
    if v == Some(current) { CACHE_IMMUTABLE } else { CACHE_UNVERSIONED }
}

/// 模板对应的导航项（顶栏高亮当前页面，`aria-current="page"`）。
fn nav_of(template: &str) -> &'static str {
    match template {
        "dashboard.html" => "home",
        "entries.html" | "entry_form.html" => "entries",
        "otp.html" | "otp_import.html" | "otp_item.html" => "otp",
        "tokens.html" => "tokens",
        "pins.html" => "pins",
        "settings.html" => "settings",
        "security.html" => "security",
        _ => "",
    }
}

pub const TEMPLATES: &[(&str, &str)] = &[
    ("base.html", include_str!("../templates/base.html")),
    ("message.html", include_str!("../templates/message.html")),
    ("login.html", include_str!("../templates/login.html")),
    ("link.html", include_str!("../templates/link.html")),
    ("dashboard.html", include_str!("../templates/dashboard.html")),
    ("entries.html", include_str!("../templates/entries.html")),
    ("entering.html", include_str!("../templates/entering.html")),
    ("continued.html", include_str!("../templates/continued.html")),
    ("entry_form.html", include_str!("../templates/entry_form.html")),
    ("otp.html", include_str!("../templates/otp.html")),
    ("otp_import.html", include_str!("../templates/otp_import.html")),
    ("otp_item.html", include_str!("../templates/otp_item.html")),
    ("tokens.html", include_str!("../templates/tokens.html")),
    ("pins.html", include_str!("../templates/pins.html")),
    ("settings.html", include_str!("../templates/settings.html")),
    ("security.html", include_str!("../templates/security.html")),
];

/// 天数（自 1970-01-01）→ 公历日期。
pub fn civil(z: i64) -> (i64, u32, u32) {
    let z = z + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

pub fn router(st: St) -> Router {
    let mut r = Router::new();
    for (key, path, ctype, body) in STATIC {
        let current = asset_versions()[key].as_str();
        r = r.route(
            path,
            get(move |uri: axum::http::Uri| async move {
                ([(header::CONTENT_TYPE, *ctype), (header::CACHE_CONTROL, static_cache_control(uri.query(), current))], *body)
            }),
        );
    }
    r = r
        .route("/", get(dashboard))
        .route("/login", get(login_page))
        .route("/login/state", get(login_state))
        .route("/continue", get(continue_page))
        .route("/l/{token}", get(link_page).post(link_post))
        .route("/logout", post(logout))
        .route("/lock", post(lock))
        .route("/unlock", post(unlock))
        .route("/entries", get(entries).post(entry_create))
        .route("/entries/new", get(entry_new))
        .route("/entries/{name}/edit", get(entry_edit))
        .route("/entries/{name}", post(entry_update))
        .route("/entries/{name}/delete", post(entry_delete))
        .route("/entries/{name}/show", post(entry_show))
        .route("/entries/{name}/relay", post(relay_save))
        .route("/entries/{name}/relay/delete", post(relay_delete))
        .route("/entries/{name}/relay/switch", post(relay_switch))
        .route("/entries/{name}/sudo", post(sudo_switch))
        .route("/otp", get(otp::list))
        .route("/otp/import", get(otp::import_page).post(otp::import).layer(axum::extract::DefaultBodyLimit::max(otp::IMPORT_LIMIT)))
        // 账户放在 /otp/a/ 下：账户名叫 import 也不会和导入页冲突
        .route("/otp/a/{name}", get(otp::detail))
        .route("/otp/a/{name}/secret", post(otp::reveal))
        .route("/otp/a/{name}/rename", post(otp::rename))
        .route("/otp/a/{name}/delete", post(otp::delete))
        .route("/tokens", get(tokens).post(token_create))
        .route("/tokens/{id}/revoke", post(token_revoke))
        .route("/enrollments/{id}/cancel", post(enroll_cancel))
        .route("/pins", get(pins))
        .route("/pins/trust", post(pins_trust))
        .route("/settings", get(settings).post(settings_post))
        .route("/security", get(security))
        .route("/a/{code}", get(boot_script))
        .route("/a/{code}/bin/{target}", get(boot_bin));
    // Tang（Clevis 网络绑定加密）：只在配置了本机 tangd 时提供。
    if st.cfg.tang.is_some() {
        r = r
            .route("/tang/adv", get(tang::adv))
            .route("/tang/adv/", get(tang::adv))
            .route("/tang/adv/{thp}", get(tang::adv_thp))
            .route("/tang/rec/{kid}", post(tang::rec).layer(axum::extract::DefaultBodyLimit::max(tang::BODY_LIMIT)));
    }
    r.fallback(|| async { (StatusCode::NOT_FOUND, "not found") })
        .layer(axum::extract::DefaultBodyLimit::max(FORM_LIMIT))
        .layer(axum::middleware::from_fn_with_state(st.clone(), request_guard))
        .layer(axum::middleware::from_fn(login_next))
        .layer(axum::middleware::from_fn(security_headers))
        .with_state(st)
}

// ---------------- 请求入口检查 ----------------

/// - Host 必须是本服务的域名和端口（防 DNS 重绑定）；
/// - Fetch Metadata：浏览器标明"跨站"的请求只允许 GET 顶层导航（点链接），拒绝跨站表单、嵌入与 fetch；
/// - 修改类请求带 Origin 时必须是本站。
async fn request_guard(State(st): State<St>, req: Request, next: axum::middleware::Next) -> Response {
    if let Err(why) = guard_check(&st.cfg.domain, st.cfg.port, &st.cfg.origin(), req.method(), req.uri(), req.headers()) {
        return (StatusCode::FORBIDDEN, why).into_response();
    }
    // 管理界面的来源限制：不说明原因（404），取不到来源时同样拒绝。
    if let Some(allow) = &st.cfg.admin_allow
        && is_admin_path(req.uri().path())
        && !req.extensions().get::<ConnInfo>().is_some_and(|c| allow(c.peer.ip()))
    {
        return (StatusCode::NOT_FOUND, "not found").into_response();
    }
    next.run(req).await
}

pub fn guard_check(
    domain: &str,
    port: u16,
    origin: &str,
    method: &axum::http::Method,
    uri: &axum::http::Uri,
    h: &HeaderMap,
) -> Result<(), &'static str> {
    let host = h.get(header::HOST).and_then(|v| v.to_str().ok()).or_else(|| uri.authority().map(|a| a.as_str())).unwrap_or("");
    if !host_ok(domain, port, host) {
        return Err("unknown host");
    }
    let hv = |k: &str| h.get(k).and_then(|v| v.to_str().ok()).unwrap_or("");
    let safe = matches!(*method, axum::http::Method::GET | axum::http::Method::HEAD);
    match hv("sec-fetch-site") {
        "" | "same-origin" | "none" => {}
        _ => {
            let nav = hv("sec-fetch-mode") == "navigate" && matches!(hv("sec-fetch-dest"), "document" | "");
            if !(safe && nav) {
                return Err("cross-site request");
            }
        }
    }
    if !safe
        && let Some(o) = h.get(header::ORIGIN)
        && o.to_str().ok() != Some(origin)
    {
        return Err("cross-origin request");
    }
    Ok(())
}

/// Host 头只接受 `域名:端口`（端口 443 时也接受只写域名），域名不区分大小写，可带结尾的点。
pub fn host_ok(domain: &str, port: u16, host: &str) -> bool {
    let (name, p) = match host.rsplit_once(':') {
        Some((n, p)) if !n.ends_with(']') || n.starts_with('[') => (n, Some(p)),
        _ => (host, None),
    };
    let name = name.strip_suffix('.').unwrap_or(name);
    let port_ok = match p {
        Some(p) => p.parse::<u16>().ok() == Some(port),
        None => port == 443,
    };
    port_ok && name.eq_ignore_ascii_case(domain)
}

/// 与 base.html 的 `<meta name="referrer">` 一致。
pub const REFERRER_POLICY: &str = "same-origin";

pub const CSP: &str = "default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'; require-trusted-types-for 'script'; trusted-types 'none'";

async fn security_headers(req: Request, next: axum::middleware::Next) -> Response {
    let mut r = next.run(req).await;
    let h = r.headers_mut();
    for (k, v) in [
        ("content-security-policy", CSP),
        ("strict-transport-security", "max-age=31536000"),
        ("x-content-type-options", "nosniff"),
        // same-origin：发往本站的请求带完整来源（浏览器提交表单时 Origin 才是真实来源；no-referrer 会让
        // 浏览器发送 "Origin: null"，被入口检查拒绝），发往其他站点的请求不带 Referer。
        ("referrer-policy", REFERRER_POLICY),
        ("x-frame-options", "DENY"),
        ("cross-origin-opener-policy", "same-origin"),
        ("cross-origin-resource-policy", "same-origin"),
        ("cross-origin-embedder-policy", "require-corp"),
        ("x-permitted-cross-domain-policies", "none"),
        ("x-robots-tag", "noindex, nofollow"),
        ("cache-control", "no-store"),
        (
            "permissions-policy",
            "accelerometer=(), autoplay=(), camera=(), clipboard-read=(), display-capture=(), geolocation=(), gyroscope=(), hid=(), magnetometer=(), microphone=(), midi=(), payment=(), publickey-credentials-get=(), screen-wake-lock=(), serial=(), usb=(), xr-spatial-tracking=()",
        ),
    ] {
        h.entry(k).or_insert(HeaderValue::from_static(v));
    }
    r
}

// ---------------- 会话辅助 ----------------

fn cookie_token(h: &HeaderMap) -> Option<String> {
    cookie_named(h, COOKIE)
}

/// 取出名为 `name` 的 Cookie 的值。
fn cookie_named(h: &HeaderMap, name: &str) -> Option<String> {
    h.get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .find_map(|kv| kv.trim().strip_prefix(&format!("{name}=")).map(|s| s.to_string()))
}

// ---------------- 登录后只留一个页面 ----------------
//
// 旧页面（会话过期后的登录页）记住原来的位置，并且每 2 秒（点了一键登录后每 0.5 秒）问一次"这个浏览器登录了没有"；登录后回到原来的位置。
// 新页面（`passmanager web` 打开的那个）登录后先到 `/continue`：如果同一个浏览器里有旧页面还在等，新页面就关闭自己。
// 新页面一路都是 Refresh 跳转，历史记录只有一条，浏览器允许脚本关闭它（Chrome 157 实测）；旧页面有历史记录，关不掉，
// 所以由它留下来。"同一个浏览器"靠 `__Host-pm-wait` Cookie 认出：它不能登录，只决定新页面要不要关闭自己。

/// 旧页面（登录页）的脚本。点"一键登录"时那个链接照常交给本机的 PassManager（不拦截），同时卡片从"开始"换成"等待"：
/// 不会还是同一张登录页、让人以为没点上（2026-11-28）。登录完成后换成"成功"并回到原来的位置（不新增历史记录）。
/// - 平时每 2 秒问一次 `/login/state`；等待时每 0.5 秒（最多 3 分钟，比一次性链接的 2 分钟长）；
/// - 回到这个标签页（focus、visibilitychange）时马上问一次：后台标签页的定时器会被浏览器放慢；
/// - 新页面关闭前经 BroadcastChannel 通知一声，这里马上去问服务器（只把消息当作"去问一下"，不相信它的内容）；
/// - "返回"回到开始的样子；"按钮没有反应？"的帮助在开始与等待时都在，成功时收起。
///
/// 只改 `hidden`、`document.title`，不写 HTML（CSP 要求 Trusted Types）。
const POLL_JS: &str = "(function(){var d=document,g=function(i){return d.getElementById(i)},S=g('login-start'),W=g('login-wait'),K=g('login-done'),H=g('login-help'),t0=d.title,f=0,busy=0;\
function show(x){S.hidden=x!==S;W.hidden=x!==W;K.hidden=x!==K;H.hidden=x===K}\
function go(t){if(t.charAt(0)==='/'&&t.charAt(1)!=='/'){show(K);d.title='登录成功 · PassManager';location.replace(t)}}\
function check(){if(busy)return;busy=1;fetch('/login/state',{credentials:'same-origin',cache:'no-store'}).then(function(r){return r.text()}).then(go).catch(function(){}).then(function(){busy=0})}\
function wait(){show(W);d.title='等待登录 · PassManager';clearInterval(f);f=setInterval(check,500);setTimeout(function(){clearInterval(f)},180000)}\
var a=d.querySelectorAll('a[href^=\"passmanager-web:\"]');for(var i=0;i<a.length;i++)a[i].addEventListener('click',wait);\
g('login-back').addEventListener('click',function(){clearInterval(f);show(S);d.title=t0});\
setInterval(check,2000);addEventListener('focus',check);d.addEventListener('visibilitychange',function(){if(!d.hidden)check()});\
try{new BroadcastChannel('pm-login').onmessage=check}catch(e){}})();";
/// 新页面的关闭脚本：先通知旧页面马上去问（见 `POLL_JS`），稍等再关，免得消息还没发出页面就没了。
const CLOSE_JS: &str = "try{new BroadcastChannel('pm-login').postMessage(1)}catch(e){}setTimeout(function(){window.close()},200);";
/// 认出同一个浏览器的 Cookie。
const WAIT_COOKIE: &str = "__Host-pm-wait";
/// 旧页面多久没有轮询就当作已经关闭（轮询间隔是 2 秒）。
const WAIT_FRESH: Duration = Duration::from_secs(6);
/// 等待记录最多保留多久、最多多少条。
const WAIT_KEEP: Duration = Duration::from_secs(600);
const MAX_WAITS: usize = 1024;

/// 等待中的旧页面：Cookie 值的哈希 →（最近一次轮询的时间，要回到的路径）。只在内存里。
#[derive(Default)]
struct Waits {
    m: Mutex<HashMap<[u8; 32], (Instant, String)>>,
}

impl Waits {
    /// 旧页面出现或轮询了一次（`next` 为 None 时保留原来记下的路径）。
    fn seen(&self, id: &str, next: Option<&str>, now: Instant) {
        let mut m = self.m.lock().unwrap();
        // 先清掉过期的；太多时不再新增（不影响登录，只是新页面不会自动关闭）
        m.retain(|_, (t, _)| now.duration_since(*t) < WAIT_KEEP);
        let key = token_hash(id);
        if !m.contains_key(&key) && m.len() >= MAX_WAITS {
            return;
        }
        let e = m.entry(key).or_insert((now, "/".to_string()));
        e.0 = now;
        if let Some(n) = next {
            e.1 = n.to_string();
        }
    }

    /// 旧页面是否还开着（最近 `WAIT_FRESH` 内轮询过）。
    fn fresh(&self, id: &str, now: Instant) -> bool {
        self.m.lock().unwrap().get(&token_hash(id)).is_some_and(|(t, _)| now.duration_since(*t) < WAIT_FRESH)
    }

    /// 旧页面要回到的路径。
    fn next(&self, id: &str) -> Option<String> {
        self.m.lock().unwrap().get(&token_hash(id)).map(|(_, n)| n.clone())
    }
}

/// `next` 是否是本站内的一个页面路径（不是登录相关的页面，不能跳到别的站点）；否则 None。
fn valid_next(s: &str) -> Option<String> {
    let ok = s.starts_with('/')
        && !s.starts_with("//")
        && s.len() <= 512
        && s.bytes().all(|b| b.is_ascii_graphic() && b != b'\\')
        && !s.starts_with("/login")
        && !s.starts_with("/l/")
        && !s.starts_with("/continue");
    ok.then(|| s.to_string())
}

/// 百分号编码：只保留 RFC 3986 的非保留字符。
fn urlenc(s: &str) -> String {
    s.bytes()
        .map(|b| if b.is_ascii_alphanumeric() || b"-._~".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") })
        .collect()
}

/// 允许一段内联脚本（按 SHA-256 哈希）的 CSP；其余与全站 CSP 相同。
fn script_csp(js: &str) -> HeaderValue {
    use base64::Engine;
    let h = base64::engine::general_purpose::STANDARD.encode(pm_crypto::sha256(js.as_bytes()));
    HeaderValue::from_str(&format!("{CSP}; script-src 'sha256-{h}'; connect-src 'self'")).unwrap()
}

/// 会话失效时打开的 GET 页面会被重定向到 `/login`：在那里记下原来的位置（`?next=`），登录后回到这里。
async fn login_next(req: Request, next: axum::middleware::Next) -> Response {
    let back = (req.method() == axum::http::Method::GET)
        .then(|| req.uri().path_and_query().map(|p| p.as_str().to_string()))
        .flatten()
        .and_then(|p| valid_next(&p))
        .filter(|p| p != "/");
    let mut r = next.run(req).await;
    if let Some(p) = back
        && r.status() == StatusCode::SEE_OTHER
        && r.headers().get(header::LOCATION).is_some_and(|l| l == "/login")
        && let Ok(v) = HeaderValue::from_str(&format!("/login?next={}", urlenc(&p)))
    {
        r.headers_mut().insert(header::LOCATION, v);
    }
    r
}

fn session_cookie(token: &str, max_age: u64) -> HeaderValue {
    HeaderValue::from_str(&format!("{COOKIE}={token}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age={max_age}")).unwrap()
}

struct Ctx {
    csrf: String,
    conn: Option<ConnInfo>,
}

fn require(st: &AppState, h: &HeaderMap, conn: &Option<Extension<ConnInfo>>) -> Result<Ctx, Response> {
    let tok = cookie_token(h).ok_or_else(|| Redirect::to("/login").into_response())?;
    let csrf = st.sessions.touch_at(&tok, Instant::now()).ok_or_else(|| Redirect::to("/login").into_response())?;
    Ok(Ctx { csrf, conn: conn.as_ref().map(|c| c.0.clone()) })
}

/// 修改类请求：会话 + CSRF 令牌（Origin 已在入口检查）。
fn require_post(st: &AppState, h: &HeaderMap, conn: &Option<Extension<ConnInfo>>, form: &HashMap<String, String>) -> Result<Ctx, Response> {
    let c = require(st, h, conn)?;
    let ok = form.get("csrf").is_some_and(|v| pm_crypto::ct_eq(v.as_bytes(), c.csrf.as_bytes()));
    if !ok {
        return Err((StatusCode::FORBIDDEN, "CSRF token mismatch").into_response());
    }
    Ok(c)
}

fn render(st: &AppState, name: &str, ctx: Value) -> Response {
    match st.env.get_template(name).and_then(|t| t.render(ctx)) {
        Ok(s) => Html(s).into_response(),
        Err(e) => {
            eprintln!("[PassManager] template {name}: {e:#}");
            (StatusCode::INTERNAL_SERVER_ERROR, "template error").into_response()
        }
    }
}

fn page(st: &AppState, c: &Ctx, name: &str, extra: Value) -> Response {
    let base = context! { csrf => c.csrf.clone(), conn => sv(&c.conn), nav => nav_of(name) };
    render(st, name, context! { ..extra, ..base })
}

fn message(st: &AppState, c: Option<&Ctx>, code: StatusCode, heading: &str, msg: &str) -> Response {
    let ctx = match c {
        Some(c) => context! { csrf => c.csrf.clone(), conn => sv(&c.conn), heading, message => msg },
        None => context! { heading, message => msg },
    };
    let mut r = render(st, "message.html", ctx);
    *r.status_mut() = code;
    r
}

/// 调用服务；返回数据或 (错误码, 信息)。
async fn call<T: DeserializeOwned>(st: &AppState, req: Req) -> Result<T, (String, String)> {
    let r = st.backend.call(req).await;
    if r.ok {
        serde_json::from_value(r.data.unwrap_or(serde_json::Value::Null)).map_err(|e| ("INTERNAL".into(), e.to_string()))
    } else {
        Err((r.code.unwrap_or_else(|| "ERROR".into()), r.message.unwrap_or_default()))
    }
}

fn err_text(e: &(String, String)) -> String {
    match e.0.as_str() {
        "LOCKED" => "密码库已锁定，请先在\"状态\"页解锁。".into(),
        "NOT_READY" => "安全检查未通过，密码库保持锁定。请查看\"安全状态\"。".into(),
        "NOT_INITIALIZED" => "密码库尚未初始化：在服务器上以 root 运行 passmanager init。".into(),
        _ => e.1.clone(),
    }
}

/// POST 成功后跳转（303），提示文字由固定的代码决定，不反射任何输入。
fn done(path: &str, code: &str) -> Response {
    Redirect::to(&format!("{path}?done={code}")).into_response()
}

fn done_text(code: Option<&str>) -> Option<&'static str> {
    Some(match code? {
        "saved" => "已保存。",
        "deleted" => "已删除。",
        "relay-saved" => "中继策略已保存。",
        "relay-deleted" => "中继策略已删除，这个凭据不能再经 passmanager run --http 使用。",
        "relay-on" => "中继已打开。没有写允许的请求时不限制路径，管理凭据或账号的路径仍然拒绝。",
        "relay-off" => "中继已关闭，策略保留，再打开时照旧生效。",
        "sudo-on" => "sudo 口令已打开：用这个条目登录时，以 sudo 开头的命令自动代入它的口令。",
        "sudo-only" => "已设为只作 sudo 口令：它不再用于登录，连到它绑定的主机时，以 sudo 开头的命令自动代入它的口令。",
        "sudo-off" => "sudo 口令已关闭：以 sudo 开头的命令原样执行。",
        "renamed" => "已改名。",
        "revoked" => "令牌已吊销，立即失效。",
        "cancelled" => "注册码已作废。",
        "trusted" => "已清除记录，下次连接时重新记录指纹。",
        "locked" => "已锁定。",
        "unlocked" => "已解锁。",
        _ => return None,
    })
}

#[derive(serde::Deserialize, Default)]
struct DoneQ {
    done: Option<String>,
}

fn flash_ctx(q: &DoneQ) -> Value {
    match done_text(q.done.as_deref()) {
        Some(t) => context! { flash => t, flash_kind => "ok" },
        None => context! {},
    }
}

fn err_flash(e: &(String, String)) -> Value {
    context! { flash => err_text(e), flash_kind => "err" }
}

fn ip_of(conn: &Option<Extension<ConnInfo>>) -> String {
    conn.as_ref().map(|c| c.peer.ip().to_string()).unwrap_or_default()
}

// ---------------- 登录 ----------------

/// `?next=`：登录后要回到的位置。
#[derive(serde::Deserialize)]
struct NextQ {
    next: Option<String>,
}

async fn login_page(State(st): State<St>, h: HeaderMap, conn: Option<Extension<ConnInfo>>, Query(q): Query<NextQ>) -> Response {
    let next = q.next.as_deref().and_then(valid_next).unwrap_or_else(|| "/".into());
    // 已登录时直接回到原来的位置；带着失效的 Cookie 来，说明是会话过期了。
    let cookie = cookie_token(&h);
    if cookie.as_deref().is_some_and(|t| st.sessions.touch_at(t, Instant::now()).is_some()) {
        return Redirect::to(&next).into_response();
    }
    // 这个浏览器的等待 Cookie：没有（或形状不对）就新建一个；记下这个页面要回到的位置
    let old = cookie_named(&h, WAIT_COOKIE)
        .filter(|v| (32..=64).contains(&v.len()) && v.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'));
    let wid = old.clone().unwrap_or_else(new_token);
    st.waits.seen(&wid, Some(&next), Instant::now());
    let mut r = render(
        &st,
        "login.html",
        context! { conn => sv(conn.map(|c| c.0)), expired => cookie.is_some(), domain => st.cfg.domain.clone(), poll_js => Value::from_safe_string(POLL_JS.into()) },
    );
    if old.is_none() {
        let c = format!("{WAIT_COOKIE}={wid}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age={}", WAIT_KEEP.as_secs());
        r.headers_mut().insert(header::SET_COOKIE, HeaderValue::from_str(&c).unwrap());
    }
    r.headers_mut().insert(header::CONTENT_SECURITY_POLICY, script_csp(POLL_JS));
    r
}

/// 旧页面的轮询：这个浏览器已经登录时回答要回到的路径，否则回答空。不需要会话；只回答本浏览器自己的事。
async fn login_state(State(st): State<St>, h: HeaderMap) -> Response {
    let Some(wid) = cookie_named(&h, WAIT_COOKIE) else {
        return ([(header::CONTENT_TYPE, "text/plain; charset=utf-8")], "").into_response();
    };
    let now = Instant::now();
    st.waits.seen(&wid, None, now);
    let logged_in = cookie_token(&h).is_some_and(|t| st.sessions.touch_at(&t, now).is_some());
    let body = if logged_in { st.waits.next(&wid).unwrap_or_else(|| "/".into()) } else { String::new() };
    ([(header::CONTENT_TYPE, "text/plain; charset=utf-8")], body).into_response()
}

/// 登录之后的第一站：同一个浏览器里有旧页面还在等，就关闭这个新页面（旧页面会回到原来的位置）；
/// 旧页面已经不在了，就在这里回到它记下的位置；都没有时进入首页。
async fn continue_page(State(st): State<St>, h: HeaderMap, conn: Option<Extension<ConnInfo>>) -> Response {
    if let Err(r) = require(&st, &h, &conn) {
        return r;
    }
    let Some(wid) = cookie_named(&h, WAIT_COOKIE) else {
        return Redirect::to("/").into_response();
    };
    let back = st.waits.next(&wid).unwrap_or_else(|| "/".into());
    if !st.waits.fresh(&wid, Instant::now()) {
        return Redirect::to(&back).into_response();
    }
    let mut r = render(
        &st,
        "continued.html",
        context! { conn => sv(conn.map(|c| c.0)), back, close_js => Value::from_safe_string(CLOSE_JS.into()) },
    );
    r.headers_mut().insert(header::CONTENT_SECURITY_POLICY, script_csp(CLOSE_JS));
    r
}

/// GET 只显示确认按钮，不消耗令牌（防止链接预览、预取把它用掉）。
async fn link_page(State(st): State<St>, Path(token): Path<String>, conn: Option<Extension<ConnInfo>>) -> Response {
    let ip = ip_of(&conn);
    if st.link_limiter.blocked(&ip) {
        return message(&st, None, StatusCode::TOO_MANY_REQUESTS, "尝试次数过多", "请 15 分钟后再试。");
    }
    if !st.links.valid(&token) {
        st.link_limiter.fail(&ip);
        return message(&st, None, StatusCode::NOT_FOUND, "链接无效", LINK_GONE);
    }
    if st.links.is_auto(&token) {
        if !st.links.consume(&token) {
            return message(&st, None, StatusCode::NOT_FOUND, "链接无效", LINK_GONE);
        }
        let (tok, _csrf) = st.sessions.create_at(Instant::now());
        eprintln!("[PassManager] web login from {ip} (one click)");
        // Cookie 是 SameSite=Strict：这次导航从本地文件发起，算跨站，紧接着的 302 不会带上它。先回到本站的页面，再跳转。
        let mut r = render(&st, "entering.html", context! { conn => sv(conn.map(|c| c.0)) });
        r.headers_mut().insert(header::SET_COOKIE, session_cookie(&tok, SESSION_ABSOLUTE.as_secs()));
        r.headers_mut().insert(header::REFRESH, HeaderValue::from_static("0; url=/continue"));
        return r;
    }
    render(&st, "link.html", context! { token, conn => sv(conn.map(|c| c.0)) })
}

async fn link_post(State(st): State<St>, Path(token): Path<String>, conn: Option<Extension<ConnInfo>>) -> Response {
    let ip = ip_of(&conn);
    if st.link_limiter.blocked(&ip) {
        return message(&st, None, StatusCode::TOO_MANY_REQUESTS, "尝试次数过多", "请 15 分钟后再试。");
    }
    if !st.links.consume(&token) {
        st.link_limiter.fail(&ip);
        return message(&st, None, StatusCode::NOT_FOUND, "链接无效", LINK_GONE);
    }
    let (tok, _csrf) = st.sessions.create_at(Instant::now());
    eprintln!("[PassManager] web login from {ip}");
    let mut r = Redirect::to("/continue").into_response();
    r.headers_mut().insert(header::SET_COOKIE, session_cookie(&tok, SESSION_ABSOLUTE.as_secs()));
    r
}

async fn logout(State(st): State<St>, h: HeaderMap, conn: Option<Extension<ConnInfo>>, Form(f): Form<HashMap<String, String>>) -> Response {
    if let Err(r) = require_post(&st, &h, &conn, &f) {
        return r;
    }
    if let Some(t) = cookie_token(&h) {
        st.sessions.remove(&t);
    }
    let mut r = Redirect::to("/login").into_response();
    r.headers_mut().insert(header::SET_COOKIE, session_cookie("", 0));
    r.headers_mut().insert("clear-site-data", HeaderValue::from_static("\"cache\", \"cookies\""));
    r
}

// ---------------- 状态 / 锁定 ----------------

async fn dashboard(State(st): State<St>, h: HeaderMap, conn: Option<Extension<ConnInfo>>, Query(q): Query<DoneQ>) -> Response {
    let c = match require(&st, &h, &conn) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let status: ServerStatusView = match call(&st, Req::ServerStatus).await {
        Ok(s) => s,
        Err(e) => return message(&st, Some(&c), StatusCode::INTERNAL_SERVER_ERROR, "无法读取状态", &err_text(&e)),
    };
    let n = call::<Vec<EntryView>>(&st, Req::Entries).await.map(|v| v.len().to_string()).unwrap_or_else(|_| "—".into());
    page(&st, &c, "dashboard.html", context! { st => sv(&status), entries => n, ..flash_ctx(&q) })
}

async fn lock(State(st): State<St>, h: HeaderMap, conn: Option<Extension<ConnInfo>>, Form(f): Form<HashMap<String, String>>) -> Response {
    let c = match require_post(&st, &h, &conn, &f) {
        Ok(c) => c,
        Err(r) => return r,
    };
    match call::<serde_json::Value>(&st, Req::Lock).await {
        Ok(_) => done("/", "locked"),
        Err(e) => message(&st, Some(&c), StatusCode::BAD_REQUEST, "锁定失败", &err_text(&e)),
    }
}

async fn unlock(State(st): State<St>, h: HeaderMap, conn: Option<Extension<ConnInfo>>, Form(f): Form<HashMap<String, String>>) -> Response {
    let c = match require_post(&st, &h, &conn, &f) {
        Ok(c) => c,
        Err(r) => return r,
    };
    match call::<serde_json::Value>(&st, Req::Unlock).await {
        Ok(_) => done("/", "unlocked"),
        Err(e) => message(&st, Some(&c), StatusCode::BAD_REQUEST, "解锁失败", &err_text(&e)),
    }
}

// ---------------- 条目 ----------------

async fn entries(State(st): State<St>, h: HeaderMap, conn: Option<Extension<ConnInfo>>, Query(q): Query<DoneQ>) -> Response {
    let c = match require(&st, &h, &conn) {
        Ok(c) => c,
        Err(r) => return r,
    };
    match call::<Vec<EntryView>>(&st, Req::Entries).await {
        Ok(list) => {
            // 有中继策略的条目在列表里标出来，并列出允许的模型（没有模型限制时为空表）
            let relays = call::<Vec<RelayPolicyView>>(&st, Req::RelayPolicies).await.unwrap_or_default();
            // 列表里的中继标记：允许的模型、是否关闭、是否不限制路径
            let relays: std::collections::BTreeMap<String, Value> = relays
                .iter()
                .map(|p| {
                    let models: Vec<String> = relay_form_of(Some(p)).models.lines().map(String::from).collect();
                    (p.entry.clone(), context! { models, off => p.off, open => p.open })
                })
                .collect();
            page(&st, &c, "entries.html", context! { entries => sv(&list), relays => sv(relays), ..flash_ctx(&q) })
        }
        Err(e) => page(&st, &c, "entries.html", context! { entries => sv(Vec::<EntryView>::new()), ..err_flash(&e) }),
    }
}

/// 表单最多处理的字段行数（已有字段与批量输入的行各自计算）。
const MAX_FIELD_ROWS: usize = 64;

#[derive(serde::Serialize, Default)]
struct EntryForm {
    name: String,
    domains: String,
    note: String,
    self_signed: bool,
    auto_accept_host_key: bool,
    /// password / ssh-key / fields
    kind: String,
    /// 已有字段名（值遮住显示；"全部显示"之后才给出并允许修改）。
    fields: Vec<String>,
    /// 口令 / 令牌条目的行数：每行一个遮罩，可以单独删除。
    secret_lines: usize,
    /// SSH 私钥条目：允许 ssh-agent 桥签名的主机密钥指纹（每行一个）。
    host_keys: String,
    /// 限定的用途（`http` / `ssh` / `git`，至少一种）。
    ops: Vec<String>,
    /// URL 别名：留空表示没有。
    alias: String,
}

/// 批量输入框：每行一个 `字段名=值`（或 `字段名: 值`，以先出现的分隔符为准）。空行与以 `#` 开头的行忽略；
/// 名称与值两端的空白去掉；同一个名称只能出现一次。错误信息只说第几行、什么问题，从不包含值。
fn parse_batch(text: &str) -> Result<Vec<(String, String)>, String> {
    let mut out: Vec<(String, String)> = Vec::new();
    for (i, raw) in text.replace("\r\n", "\n").split('\n').enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        // 先出现的 = 或 : 是分隔符（值里可以再有 = 与 :，例如 URL）
        let Some(at) = line.find(['=', ':']) else {
            return Err(format!("第 {} 行没有 = 或 :，请写成 字段名=值", i + 1));
        };
        let (name, value) = (line[..at].trim(), line[at + 1..].trim());
        if name.is_empty() {
            return Err(format!("第 {} 行缺少字段名", i + 1));
        }
        if value.is_empty() {
            return Err(format!("第 {} 行（{name}）没有值", i + 1));
        }
        if out.iter().any(|(n, _)| n == name) {
            return Err(format!("第 {} 行：字段 {name} 重复", i + 1));
        }
        if out.len() >= MAX_FIELD_ROWS {
            return Err(format!("一次最多 {MAX_FIELD_ROWS} 个字段"));
        }
        out.push((name.to_string(), value.to_string()));
    }
    Ok(out)
}

/// 解析表单：返回（表单回显，单值密钥，字段列表，批量输入的错误）。
fn form_of(f: &HashMap<String, String>) -> (EntryForm, Option<String>, Option<Vec<FieldInput>>, Option<String>) {
    let g = |k: &str| f.get(k).map(|s| s.trim().to_string()).unwrap_or_default();
    let kind = match g("kind").as_str() {
        "ssh-key" => "ssh-key",
        "fields" => "fields",
        _ => "password",
    }
    .to_string();
    let secret = f.get("secret").filter(|s| !s.trim().is_empty()).map(|s| s.replace("\r\n", "\n"));
    let mut fields = Vec::new();
    let mut names = Vec::new();
    for i in 0..MAX_FIELD_ROWS {
        let name = g(&format!("field_name_{i}"));
        let value = f.get(&format!("field_value_{i}")).map(|v| v.replace("\r\n", "\n")).filter(|v| !v.is_empty());
        let remove = f.get(&format!("field_remove_{i}")).is_some_and(|v| v == "1");
        if name.is_empty() || remove {
            continue;
        }
        names.push(name.clone());
        fields.push(FieldInput { name, value });
    }
    // 批量输入：同名的已有字段更新值，其他的作为新字段追加
    // 批量输入只能新增：和保留着的已有字段同名时不覆盖，而是报错（已有的只能删除；勾选删除后再写同名的就是换成新的值）
    let batch = parse_batch(f.get("fields_batch").map(String::as_str).unwrap_or(""));
    let mut batch_err = batch.as_ref().err().cloned();
    for (name, value) in batch.unwrap_or_default() {
        if fields.iter().any(|x| x.name == name) {
            batch_err.get_or_insert(format!("字段 {name} 已经有了：要换成新的值，先勾选删除它再新增，或点\"全部显示\"后直接修改"));
            continue;
        }
        // 新字段不放进回显：保存失败时批量输入框不回填（值是密钥），已有字段列表里也不出现它
        fields.push(FieldInput { name, value: Some(value) });
    }
    let form = EntryForm {
        name: g("name"),
        domains: g("domains"),
        // 说明是一句话：文本框里的换行与连续空白合并成一个空格
        note: g("note").split_whitespace().collect::<Vec<_>>().join(" "),
        self_signed: f.get("self_signed").is_some_and(|v| v == "1"),
        auto_accept_host_key: f.get("auto_accept_host_key").is_some_and(|v| v == "1"),
        kind: kind.clone(),
        fields: names,
        secret_lines: 0,
        host_keys: g("host_keys"),
        ops: pm_vault_ops().iter().filter(|o| f.get(&format!("op_{o}")).is_some_and(|v| v == "1")).map(|o| o.to_string()).collect(),
        alias: g("alias"),
    };
    let batch_err = if kind == "fields" { batch_err } else { None };
    let fields = (kind == "fields").then_some(fields);
    let secret = if kind == "fields" { None } else { secret };
    (form, secret, fields, batch_err)
}

/// 可选的用途（与服务端 `pm_vault::OPS` 一致）。
fn pm_vault_ops() -> [&'static str; 3] {
    ["http", "ssh", "git"]
}

fn input_of(
    form: &EntryForm,
    secret: Option<String>,
    fields: Option<Vec<FieldInput>>,
    secret_lines: Option<pm_proto::SecretLines>,
) -> EntryInput {
    EntryInput {
        name: form.name.clone(),
        secret,
        secret_lines,
        domains: form
            .domains
            .split(|c: char| c == '\n' || c == ',' || c.is_whitespace())
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect(),
        note: form.note.clone(),
        self_signed: form.self_signed,
        auto_accept_host_key: form.auto_accept_host_key,
        kind: (form.kind != "fields").then(|| form.kind.clone()),
        fields,
        host_keys: (form.kind == "ssh-key")
            .then(|| form.host_keys.split_whitespace().filter(|s| s.starts_with("SHA256:")).map(str::to_string).collect()),
        ops: Some(form.ops.clone()),
        alias: Some(form.alias.clone()),
    }
}

async fn entry_new(State(st): State<St>, h: HeaderMap, conn: Option<Extension<ConnInfo>>) -> Response {
    let c = match require(&st, &h, &conn) {
        Ok(c) => c,
        Err(r) => return r,
    };
    page(
        &st,
        &c,
        "entry_form.html",
        context! { form => sv(EntryForm { kind: "password".into(), ops: vec!["http".into()], ..Default::default() }) },
    )
}

async fn entry_edit(
    State(st): State<St>,
    h: HeaderMap,
    conn: Option<Extension<ConnInfo>>,
    Path(name): Path<String>,
    Query(q): Query<DoneQ>,
) -> Response {
    let c = match require(&st, &h, &conn) {
        Ok(c) => c,
        Err(r) => return r,
    };
    edit_page(&st, &c, &name, None, None, flash_ctx(&q)).await
}

/// "全部显示"：编辑页上给出这个条目的全部值，放进可编辑的输入框（POST + CSRF；只有网页会话能取到，服务器记一行日志）。
async fn entry_show(
    State(st): State<St>,
    h: HeaderMap,
    conn: Option<Extension<ConnInfo>>,
    Path(name): Path<String>,
    Form(f): Form<HashMap<String, String>>,
) -> Response {
    let c = match require_post(&st, &h, &conn, &f) {
        Ok(c) => c,
        Err(r) => return r,
    };
    match call::<pm_proto::ShownEntry>(&st, Req::ShowEntry { name: name.clone() }).await {
        Ok(shown) => edit_page(&st, &c, &name, Some(shown), None, context! {}).await,
        Err(e) => message(&st, Some(&c), StatusCode::BAD_REQUEST, "无法显示", &err_text(&e)),
    }
}

/// 编辑页：`shown` 是"全部显示"取到的值（没有时已保存的值全部遮住）；`relay` 是提交失败后回填的中继策略表单和
/// 错误说明；`flash` 是页面顶部的提示（保存成功等）。
async fn edit_page(
    st: &AppState,
    c: &Ctx,
    name: &str,
    shown: Option<pm_proto::ShownEntry>,
    relay: Option<(RelayForm, String)>,
    flash: Value,
) -> Response {
    let list = match call::<Vec<EntryView>>(st, Req::Entries).await {
        Ok(l) => l,
        Err(e) => return message(st, Some(c), StatusCode::BAD_REQUEST, "无法读取条目", &err_text(&e)),
    };
    let Some(e) = list.into_iter().find(|e| e.name == name) else {
        return message(st, Some(c), StatusCode::NOT_FOUND, "条目不存在", "条目不存在或已被删除。");
    };
    let form = EntryForm {
        name: e.name.clone(),
        domains: e.domains.join("\n"),
        note: e.note,
        self_signed: e.self_signed,
        auto_accept_host_key: e.auto_accept_host_key,
        kind: if e.kind.is_empty() { "password".into() } else { e.kind.clone() },
        fields: e.fields.clone(),
        secret_lines: e.secret_lines,
        host_keys: e.host_keys.join("\n"),
        ops: e.ops.clone(),
        alias: e.alias.clone(),
    };
    // "全部显示"：单值条目的值，以及按字段名对齐到 form.fields 的各字段的值（模板里放进可编辑的输入框）
    let shown_secret = shown.as_ref().and_then(|s| s.secret.clone()).unwrap_or_default();
    let shown_values: Vec<String> = form
        .fields
        .iter()
        .map(|n| shown.as_ref().and_then(|s| s.fields.iter().find(|(k, _)| k == n)).map(|(_, v)| v.clone()).unwrap_or_default())
        .collect();
    // 中继卡片：SSH 私钥之外的条目都显示，开关不管有没有配置过都能用（打开时服务端会加上 HTTP 用途）；
    // 策略表单只在条目允许 HTTP 或已经有策略时显示
    let relay_shown = !e.private_key;
    let relay_http = e.ops.iter().any(|o| o == "http");
    // sudo 口令卡片：有口令的条目都显示（单值口令，或有 password 字段的多字段条目），开关随时可切换；默认关闭
    let sudo_shown = !e.private_key && (e.fields.is_empty() || e.fields.iter().any(|f| f == "password"));
    let sudo_mode = if e.sudo.is_empty() { "off".to_string() } else { e.sudo.clone() };
    let sudo_ssh = e.ops.iter().any(|o| o == "ssh");
    let (relay, relay_error) = match relay {
        Some((form, message)) => (form, Some(message)),
        None => {
            let list = if relay_shown { call::<Vec<RelayPolicyView>>(st, Req::RelayPolicies).await.unwrap_or_default() } else { vec![] };
            (relay_form_of(list.iter().find(|p| p.entry == e.name)), None)
        }
    };
    page(
        st,
        c,
        "entry_form.html",
        context! {
            form => sv(form), original => e.name, public_key => e.public_key, shown => shown.is_some(), shown_secret, shown_values,
            relay => sv(relay), relay_shown, relay_http, relay_error, sudo_shown, sudo_mode, sudo_ssh, ..flash
        },
    )
}

// ---------------- 中继策略（编辑页里的一张卡片） ----------------

/// 不写认证头时用的默认值（与 `passmanager relay set` 的默认值相同）。
const RELAY_AUTH_DEFAULT: &str = "Authorization: Bearer {{secret}}";
/// 模型限制就是请求体里 `model` 字段的规则；表单把它单独列成"允许的模型"。
const MODEL_RULE: &str = "json:model=";

/// 编辑页上中继策略表单的内容。多值的项每行一个；数字也按文本保存，提交出错时原样回填。
#[derive(serde::Serialize, Default, Clone, Debug, PartialEq)]
struct RelayForm {
    /// 这个条目已经有策略（显示"删除策略"）。
    exists: bool,
    /// 中继已关闭（策略保留）。
    off: bool,
    /// 不限制路径（"允许的请求"留空）。
    open: bool,
    /// 允许的请求，每行"方法 路径"。
    allow: String,
    /// 允许的模型，每行一个（对应 json:model=…）。
    models: String,
    /// 其他请求体规则，每行 json:键=值。
    require: String,
    /// 凭据怎样发出（头名: 值）。
    auth: String,
    /// 额外放行给本机程序的响应头，每行一个。
    response_headers: String,
    /// 四个上限，0 或留空表示不限。
    max_requests_run: String,
    max_bytes_run: String,
    max_requests_day: String,
    max_bytes_day: String,
}

/// 已保存的策略（没有策略时是空表单，带默认认证头）变成表单：模型规则拆到"允许的模型"，其余请求体规则原样保留。
fn relay_form_of(p: Option<&RelayPolicyView>) -> RelayForm {
    let Some(p) = p else {
        return RelayForm { auth: RELAY_AUTH_DEFAULT.into(), ..RelayForm::default() };
    };
    // 服务端把同一个键的多个值展开成多行 json:model=…，这里每个值一行
    let models: Vec<&str> = p.require.iter().filter_map(|r| r.strip_prefix(MODEL_RULE)).collect();
    let other: Vec<&str> = p.require.iter().filter(|r| !r.starts_with(MODEL_RULE)).map(String::as_str).collect();
    RelayForm {
        exists: true,
        off: p.off,
        open: p.open,
        allow: p.allow.join("\n"),
        models: models.join("\n"),
        require: other.join("\n"),
        auth: p.auth.clone(),
        response_headers: p.response_headers.join("\n"),
        max_requests_run: p.max_requests_run.to_string(),
        max_bytes_run: p.max_bytes_run.to_string(),
        max_requests_day: p.max_requests_day.to_string(),
        max_bytes_day: p.max_bytes_day.to_string(),
    }
}

/// 提交上来的表单，原样取出（出错时回填用）。
fn relay_form_from(f: &HashMap<String, String>) -> RelayForm {
    let field = |k: &str| f.get(k).cloned().unwrap_or_default();
    RelayForm {
        exists: field("exists") == "1",
        off: field("off") == "1",
        open: form_lines(&field("allow")).is_empty(),
        allow: field("allow"),
        models: field("models"),
        require: field("require"),
        auth: field("auth"),
        response_headers: field("response_headers"),
        max_requests_run: field("max_requests_run"),
        max_bytes_run: field("max_bytes_run"),
        max_requests_day: field("max_requests_day"),
        max_bytes_day: field("max_bytes_day"),
    }
}

/// 多行文本框里的非空行，去掉首尾空白。
fn form_lines(s: &str) -> Vec<String> {
    s.lines().map(str::trim).filter(|l| !l.is_empty()).map(String::from).collect()
}

/// 表单变成要保存的策略。这里只查表单写法（行的格式、数字）；路径、方法、认证头等的规则由服务端 validate_relay 检查。
fn relay_policy_of(entry: &str, form: &RelayForm) -> Result<RelayPolicyView, String> {
    // "允许的请求"留空表示不限制路径（服务端仍然拒绝管理凭据或账号的路径）
    let allow = form_lines(&form.allow);
    let open = allow.is_empty();
    // 每个模型一条 json:model 规则；服务端把同一个键的多个值合并成"其中之一即可"
    let mut require: Vec<String> = form_lines(&form.models).into_iter().map(|m| format!("{MODEL_RULE}{m}")).collect();
    for rule in form_lines(&form.require) {
        if !rule.starts_with("json:") {
            return Err(format!("其他请求体规则每行写成 json:键=值，例如 json:stream=false：{rule}"));
        }
        require.push(rule);
    }
    // 上限：留空按 0（不限），其余必须是非负整数
    let number = |label: &str, text: &str| -> Result<u64, String> {
        let text = text.trim();
        if text.is_empty() {
            return Ok(0);
        }
        text.parse::<u64>().map_err(|_| format!("{label}要写成不小于 0 的整数（0 表示不限）：{text}"))
    };
    let auth = form.auth.trim();
    Ok(RelayPolicyView {
        entry: entry.to_string(),
        allow,
        auth: if auth.is_empty() { RELAY_AUTH_DEFAULT.into() } else { auth.into() },
        require,
        response_headers: form_lines(&form.response_headers),
        max_requests_run: number("每次运行的请求数", &form.max_requests_run)?,
        max_bytes_run: number("每次运行的字节数", &form.max_bytes_run)?,
        max_requests_day: number("每 24 小时的请求数", &form.max_requests_day)?,
        max_bytes_day: number("每 24 小时的字节数", &form.max_bytes_day)?,
        off: false,
        open,
    })
}

/// 保存中继策略（新增或整条替换），回到编辑页。
async fn relay_save(
    State(st): State<St>,
    h: HeaderMap,
    conn: Option<Extension<ConnInfo>>,
    Path(name): Path<String>,
    Form(f): Form<HashMap<String, String>>,
) -> Response {
    let c = match require_post(&st, &h, &conn, &f) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let form = relay_form_from(&f);
    let policy = match relay_policy_of(&name, &form) {
        Ok(p) => p,
        Err(m) => return relay_error(&st, &c, &name, form, m).await,
    };
    match call::<RelayPolicyView>(&st, Req::PutRelayPolicy { policy }).await {
        Ok(_) => done(&format!("/entries/{}/edit", urlenc(&name)), "relay-saved"),
        Err(e) => relay_error(&st, &c, &name, form, err_text(&e)).await,
    }
}

/// 打开或关闭中继（不管有没有配置过策略），回到编辑页。打开时没有策略就由服务端建一份不限制路径的。
async fn relay_switch(
    State(st): State<St>,
    h: HeaderMap,
    conn: Option<Extension<ConnInfo>>,
    Path(name): Path<String>,
    Form(f): Form<HashMap<String, String>>,
) -> Response {
    let c = match require_post(&st, &h, &conn, &f) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let on = f.get("on").map(String::as_str) == Some("1");
    match call::<RelayPolicyView>(&st, Req::RelaySwitch { entry: name.clone(), on }).await {
        Ok(_) => done(&format!("/entries/{}/edit", urlenc(&name)), if on { "relay-on" } else { "relay-off" }),
        Err(e) => message(&st, Some(&c), StatusCode::BAD_REQUEST, "无法切换中继", &err_text(&e)),
    }
}

/// sudo 口令开关：`mode` 是 on、only 或 off，不管之前有没有设置过都能切换；回到编辑页的 sudo 卡片。
async fn sudo_switch(
    State(st): State<St>,
    h: HeaderMap,
    conn: Option<Extension<ConnInfo>>,
    Path(name): Path<String>,
    Form(f): Form<HashMap<String, String>>,
) -> Response {
    let c = match require_post(&st, &h, &conn, &f) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let mode = f.get("mode").cloned().unwrap_or_default();
    match call::<pm_proto::SudoSwitchView>(&st, Req::SudoSwitch { entry: name.clone(), mode }).await {
        Ok(v) => done(&format!("/entries/{}/edit", urlenc(&name)), sudo_done_code(&v.mode)),
        Err(e) => message(&st, Some(&c), StatusCode::BAD_REQUEST, "无法切换 sudo 口令", &err_text(&e)),
    }
}

/// 切换后页面顶部提示的代码。
fn sudo_done_code(mode: &str) -> &'static str {
    match mode {
        "on" => "sudo-on",
        "only" => "sudo-only",
        _ => "sudo-off",
    }
}

/// 删除中继策略，回到编辑页。
async fn relay_delete(
    State(st): State<St>,
    h: HeaderMap,
    conn: Option<Extension<ConnInfo>>,
    Path(name): Path<String>,
    Form(f): Form<HashMap<String, String>>,
) -> Response {
    let c = match require_post(&st, &h, &conn, &f) {
        Ok(c) => c,
        Err(r) => return r,
    };
    match call::<serde_json::Value>(&st, Req::DeleteRelayPolicy { entry: name.clone() }).await {
        Ok(_) => done(&format!("/entries/{}/edit", urlenc(&name)), "relay-deleted"),
        Err(e) => message(&st, Some(&c), StatusCode::BAD_REQUEST, "无法删除中继策略", &err_text(&e)),
    }
}

/// 保存失败：编辑页重新显示，中继表单回填刚才提交的内容，错误写在卡片里。
async fn relay_error(st: &AppState, c: &Ctx, name: &str, form: RelayForm, message: String) -> Response {
    let mut r = edit_page(st, c, name, None, Some((form, message)), context! {}).await;
    if r.status() == StatusCode::OK {
        *r.status_mut() = StatusCode::BAD_REQUEST;
    }
    r
}

/// 校验失败时重新显示表单：保留其他字段，但**不回显密钥**（需要重新输入）。
fn form_error(st: &AppState, c: &Ctx, form: EntryForm, original: Option<String>, e: &(String, String)) -> Response {
    let msg = format!("{}（为安全起见，密钥需要重新输入）", err_text(e));
    let mut r = page(st, c, "entry_form.html", context! { form => sv(form), original, flash => msg, flash_kind => "err" });
    *r.status_mut() = StatusCode::BAD_REQUEST;
    r
}

async fn entry_create(
    State(st): State<St>,
    h: HeaderMap,
    conn: Option<Extension<ConnInfo>>,
    Form(f): Form<HashMap<String, String>>,
) -> Response {
    let c = match require_post(&st, &h, &conn, &f) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let (form, secret, fields, batch_err) = form_of(&f);
    if let Some(m) = batch_err {
        return form_error(&st, &c, form, None, &("BAD_REQUEST".into(), m));
    }
    if secret.is_none() && fields.as_ref().is_none_or(|f| f.is_empty()) {
        return form_error(&st, &c, form, None, &("BAD_REQUEST".into(), "密钥不能为空".into()));
    }
    match call::<serde_json::Value>(&st, Req::AddEntry { entry: input_of(&form, secret, fields, None) }).await {
        Ok(_) => done("/entries", "saved"),
        Err(e) => form_error(&st, &c, form, None, &e),
    }
}

/// SSH 私钥是一整把，已保存的只能删除、不能被新的覆盖：要换成新的，勾选删除旧的再新增。"全部显示"之后可以直接修改。
/// 违反时返回错误信息（不含任何值）。口令 / 令牌按行编辑，见 `secret_lines_of`。
fn single_key_rule(f: &HashMap<String, String>, form: &EntryForm, new_secret: bool) -> Option<&'static str> {
    let flag = |k: &str| f.get(k).is_some_and(|v| v == "1");
    if form.kind != "ssh-key" || !flag("had_secret") || flag("shown") {
        return None;
    }
    match (flag("secret_remove"), new_secret) {
        (false, true) => Some("SSH 私钥只有一把：要换成新的，先勾选删除旧的再新增"),
        (true, false) => Some("勾选了删除旧私钥，但没有新增私钥：这个条目必须有一把私钥"),
        _ => None,
    }
}

/// 口令 / 令牌条目遮住时的按行编辑：页面给出的行数、勾选删除的行、新增框里的每一行。
/// 只在遮住状态（有 `line_count`、不是"全部显示"）且类型仍是口令时使用；什么都没改时返回 None（保留原值）。
fn secret_lines_of(f: &HashMap<String, String>, form: &EntryForm) -> Option<pm_proto::SecretLines> {
    let flag = |k: &str| f.get(k).is_some_and(|v| v == "1");
    if form.kind != "password" || flag("shown") {
        return None;
    }
    let expect: usize = f.get("line_count")?.parse().ok()?;
    let remove: Vec<usize> = (0..expect.min(MAX_FIELD_ROWS * 16)).filter(|i| flag(&format!("line_remove_{i}"))).collect();
    let append: Vec<String> = f
        .get("secret")
        .map(|s| s.replace("\r\n", "\n").split('\n').map(|l| l.trim_end().to_string()).filter(|l| !l.is_empty()).collect())
        .unwrap_or_default();
    (!remove.is_empty() || !append.is_empty()).then_some(pm_proto::SecretLines { expect, remove, append })
}

async fn entry_update(
    State(st): State<St>,
    h: HeaderMap,
    conn: Option<Extension<ConnInfo>>,
    Path(name): Path<String>,
    Form(f): Form<HashMap<String, String>>,
) -> Response {
    let c = match require_post(&st, &h, &conn, &f) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let (form, secret, fields, batch_err) = form_of(&f);
    if let Some(m) = batch_err {
        return form_error(&st, &c, form, Some(name), &("BAD_REQUEST".into(), m));
    }
    if let Some(m) = single_key_rule(&f, &form, secret.is_some()) {
        return form_error(&st, &c, form, Some(name), &("BAD_REQUEST".into(), m.into()));
    }
    // 口令 / 令牌遮住时按行编辑：删掉勾选的行、把新增框里的每一行追加在最后（服务端在原值上做，不发送整个值）
    let lines = secret_lines_of(&f, &form);
    let secret = if lines.is_some() { None } else { secret };
    let entry = input_of(&form, secret, fields, lines);
    match call::<serde_json::Value>(&st, Req::UpdateEntry { original: name.clone(), entry }).await {
        Ok(_) => done("/entries", "saved"),
        Err(e) => form_error(&st, &c, form, Some(name), &e),
    }
}

async fn entry_delete(
    State(st): State<St>,
    h: HeaderMap,
    conn: Option<Extension<ConnInfo>>,
    Path(name): Path<String>,
    Form(f): Form<HashMap<String, String>>,
) -> Response {
    let c = match require_post(&st, &h, &conn, &f) {
        Ok(c) => c,
        Err(r) => return r,
    };
    match call::<serde_json::Value>(&st, Req::DeleteEntry { name }).await {
        Ok(_) => done("/entries", "deleted"),
        Err(e) => message(&st, Some(&c), StatusCode::BAD_REQUEST, "删除失败", &err_text(&e)),
    }
}

// ---------------- 令牌与注册码 ----------------

async fn tokens_page(st: &AppState, c: &Ctx, extra: Value) -> Response {
    let list: Vec<TokenView> = call(st, Req::Tokens).await.unwrap_or_default();
    let pending: Vec<PendingEnrollView> = call(st, Req::Enrollments).await.unwrap_or_default();
    page(st, c, "tokens.html", context! { tokens => sv(&list), pending => sv(&pending), ..extra })
}

async fn tokens(State(st): State<St>, h: HeaderMap, conn: Option<Extension<ConnInfo>>, Query(q): Query<DoneQ>) -> Response {
    let c = match require(&st, &h, &conn) {
        Ok(c) => c,
        Err(r) => return r,
    };
    tokens_page(&st, &c, flash_ctx(&q)).await
}

// ---------------- 一键接入（/a/<注册码>） ----------------

fn not_found() -> Response {
    (StatusCode::NOT_FOUND, "not found\n").into_response()
}

/// 限速并查询注册码（不消耗）。成功时返回完整的 `pm-enroll://` URL。
async fn boot_check(st: &AppState, conn: &Option<Extension<ConnInfo>>, code: &str, what: &str) -> Result<String, Response> {
    let peer = conn.as_ref().map(|c| c.0.peer.ip().to_string()).unwrap_or_else(|| "unknown".into());
    if st.boot_limiter.blocked(&peer) || st.boot_fail_limiter.blocked(&peer) {
        return Err((StatusCode::TOO_MANY_REQUESTS, "too many requests\n").into_response());
    }
    st.boot_limiter.fail(&peer);
    if st.cfg.agent_bin_dir.is_none() || !bootstrap::code_ok(code) {
        st.boot_fail_limiter.fail(&peer);
        return Err(not_found());
    }
    match call::<pm_proto::EnrollPeekView>(st, Req::EnrollPeek { code: code.into(), what: what.into(), peer }).await {
        Ok(v) => Ok(v.url),
        Err(_) => {
            st.boot_fail_limiter.fail(&conn.as_ref().map(|c| c.0.peer.ip().to_string()).unwrap_or_else(|| "unknown".into()));
            Err(not_found())
        }
    }
}

async fn boot_script(State(st): State<St>, conn: Option<Extension<ConnInfo>>, Path(code): Path<String>) -> Response {
    let url = match boot_check(&st, &conn, &code, "script").await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let dir = st.cfg.agent_bin_dir.clone().unwrap_or_default();
    let bins = st.bins.scan(&dir);
    let base = format!("{}/a/{code}", st.cfg.origin());
    ([(header::CONTENT_TYPE, "text/plain; charset=utf-8")], bootstrap::sh_script(&base, &url, &bins)).into_response()
}

async fn boot_bin(State(st): State<St>, conn: Option<Extension<ConnInfo>>, Path((code, target)): Path<(String, String)>) -> Response {
    if !bootstrap::TARGETS.contains(&target.as_str()) {
        return not_found();
    }
    if let Err(r) = boot_check(&st, &conn, &code, &format!("binary {target}")).await {
        return r;
    }
    let dir = st.cfg.agent_bin_dir.clone().unwrap_or_default();
    let Some(b) = st.bins.scan(&dir).into_iter().find(|b| b.target == target) else { return not_found() };
    let Ok(f) = tokio::fs::File::open(&b.path).await else { return not_found() };
    let body = axum::body::Body::from_stream(tokio_util::io::ReaderStream::new(f));
    (
        [(header::CONTENT_TYPE, HeaderValue::from_static("application/octet-stream")), (header::CONTENT_LENGTH, HeaderValue::from(b.size))],
        body,
    )
        .into_response()
}

/// 网页上"新建令牌"实际生成的是一次性注册码：令牌本身只在 Agent 注册时生成并经双层加密通道送达，
/// 不会出现在网页上。
async fn token_create(
    State(st): State<St>,
    h: HeaderMap,
    conn: Option<Extension<ConnInfo>>,
    Form(f): Form<HashMap<String, String>>,
) -> Response {
    let c = match require_post(&st, &h, &conn, &f) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let label = f.get("label").map(|s| s.trim().to_string()).unwrap_or_default();
    let lang = if f.get("lang").is_some_and(|l| l == "zh") { "zh" } else { "en" };
    match call::<pm_proto::AgentSetupView>(&st, Req::AgentSetup { label, lang: lang.into() }).await {
        Ok(v) => {
            let enroll = context! { label => v.label, text => v.text, minutes => v.expires_in_secs / 60 };
            tokens_page(&st, &c, context! { enroll }).await
        }
        Err(e) => tokens_page(&st, &c, err_flash(&e)).await,
    }
}

async fn token_revoke(
    State(st): State<St>,
    h: HeaderMap,
    conn: Option<Extension<ConnInfo>>,
    Path(id): Path<String>,
    Form(f): Form<HashMap<String, String>>,
) -> Response {
    let c = match require_post(&st, &h, &conn, &f) {
        Ok(c) => c,
        Err(r) => return r,
    };
    match call::<serde_json::Value>(&st, Req::RevokeToken { id }).await {
        Ok(_) => done("/tokens", "revoked"),
        Err(e) => tokens_page(&st, &c, err_flash(&e)).await,
    }
}

async fn enroll_cancel(
    State(st): State<St>,
    h: HeaderMap,
    conn: Option<Extension<ConnInfo>>,
    Path(id): Path<String>,
    Form(f): Form<HashMap<String, String>>,
) -> Response {
    let c = match require_post(&st, &h, &conn, &f) {
        Ok(c) => c,
        Err(r) => return r,
    };
    match call::<serde_json::Value>(&st, Req::EnrollCancel { id }).await {
        Ok(_) => done("/tokens", "cancelled"),
        Err(e) => tokens_page(&st, &c, err_flash(&e)).await,
    }
}

// ---------------- 主机指纹 ----------------

async fn pins_page(st: &AppState, c: &Ctx, extra: Value) -> Response {
    let pins: Result<Vec<PinView>, _> = call(st, Req::Pins).await;
    let pending: Vec<PendingPinView> = call(st, Req::PendingPins).await.unwrap_or_default();
    match pins {
        Ok(p) => page(st, c, "pins.html", context! { pins => sv(&p), pending => sv(&pending), ..extra }),
        Err(e) => page(st, c, "pins.html", context! { pins => sv(Vec::<PinView>::new()), pending => sv(&pending), ..err_flash(&e) }),
    }
}

async fn pins(State(st): State<St>, h: HeaderMap, conn: Option<Extension<ConnInfo>>, Query(q): Query<DoneQ>) -> Response {
    let c = match require(&st, &h, &conn) {
        Ok(c) => c,
        Err(r) => return r,
    };
    pins_page(&st, &c, flash_ctx(&q)).await
}

async fn pins_trust(
    State(st): State<St>,
    h: HeaderMap,
    conn: Option<Extension<ConnInfo>>,
    Form(f): Form<HashMap<String, String>>,
) -> Response {
    let c = match require_post(&st, &h, &conn, &f) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let pattern = f.get("pattern").map(|s| s.trim().to_string()).unwrap_or_default();
    if pattern.is_empty() {
        return pins_page(&st, &c, context! { flash => "请输入主机名。", flash_kind => "err" }).await;
    }
    match call::<serde_json::Value>(&st, Req::TrustPins { pattern }).await {
        Ok(_) => done("/pins", "trusted"),
        Err(e) => pins_page(&st, &c, err_flash(&e)).await,
    }
}

// ---------------- 设置 / 安全状态 ----------------

async fn settings(State(st): State<St>, h: HeaderMap, conn: Option<Extension<ConnInfo>>, Query(q): Query<DoneQ>) -> Response {
    let c = match require(&st, &h, &conn) {
        Ok(c) => c,
        Err(r) => return r,
    };
    match call::<SettingsView>(&st, Req::GetSettings).await {
        Ok(s) => page(&st, &c, "settings.html", context! { settings => sv(&s), ..flash_ctx(&q) }),
        Err(e) => message(&st, Some(&c), StatusCode::BAD_REQUEST, "无法读取设置", &err_text(&e)),
    }
}

async fn settings_post(
    State(st): State<St>,
    h: HeaderMap,
    conn: Option<Extension<ConnInfo>>,
    Form(f): Form<HashMap<String, String>>,
) -> Response {
    let c = match require_post(&st, &h, &conn, &f) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let Some(hours) = f.get("auto_lock_hours").and_then(|v| v.trim().parse::<u32>().ok()).filter(|h| *h <= 720) else {
        return message(&st, Some(&c), StatusCode::BAD_REQUEST, "保存失败", "小时数必须是 0~720 的整数。");
    };
    match call::<serde_json::Value>(&st, Req::SetSettings { auto_lock_hours: hours }).await {
        Ok(_) => done("/settings", "saved"),
        Err(e) => message(&st, Some(&c), StatusCode::BAD_REQUEST, "保存失败", &err_text(&e)),
    }
}

async fn security(State(st): State<St>, h: HeaderMap, conn: Option<Extension<ConnInfo>>) -> Response {
    let c = match require(&st, &h, &conn) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let sec: SecurityView = match call(&st, Req::Security).await {
        Ok(s) => s,
        Err(e) => return message(&st, Some(&c), StatusCode::INTERNAL_SERVER_ERROR, "无法读取安全状态", &err_text(&e)),
    };
    let status: ServerStatusView = call(&st, Req::ServerStatus).await.unwrap_or_default();
    page(&st, &c, "security.html", context! { sec => sv(&sec), st => sv(&status) })
}

#[cfg(test)]
mod tests;
