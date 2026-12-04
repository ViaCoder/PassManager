//! HTTPS 执行器。
//!
//! - 只支持 HTTPS；不跟随跨主机重定向。
//! - 请求中必须至少引用一个 `{{name}}`，且 URL 主机必须匹配所有被引用条目的域名。
//! - 自签证书条目：不走公共 CA，改为固定服务器证书公钥（SPKI）的 SHA-256，首次连接时记录。
//! - 响应删除 Set-Cookie 与认证类头，正文与头部都经过脱敏。

use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use pm_proto::HttpResult;
use pm_vault::{AUTO_PLACEHOLDER, Entry, Payload, SudoMode, domain};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use url::{Host, Url};
use zeroize::Zeroizing;

use crate::redact::Redactor;
use crate::template;
use crate::{ApiErr, err};

const MAX_BODY: usize = 10 * 1024 * 1024;
const PIN_MARKER: &str = "PM_PIN_MISMATCH";
const STRIP_HEADERS: &[&str] =
    &["set-cookie", "set-cookie2", "authorization", "proxy-authorization", "authentication-info", "proxy-authentication-info"];
const ALLOWED_METHODS: &[&str] = &["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"];

/// URL 中替换密钥时使用的编码集（保留 RFC 3986 unreserved 字符）。
const URL_ENCODE: &percent_encoding::AsciiSet = &percent_encoding::NON_ALPHANUMERIC.remove(b'-').remove(b'.').remove(b'_').remove(b'~');

pub struct Prepared {
    method: reqwest::Method,
    url: Url,
    headers: Vec<(String, Zeroizing<String>)>,
    body: Option<Zeroizing<String>>,
    pub host: String,
    pub port: u16,
    pub self_signed: bool,
    pub names: Vec<String>,
    /// URL 以占位符开头（例如 `{{ai.base_url}}`）时，对 Agent 的消息与日志用这个占位符代替真实的主机。
    pub label: Option<String>,
}

impl Prepared {
    pub fn host_port(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }
}

pub(crate) fn host_string(u: &Url) -> Option<String> {
    Some(match u.host()? {
        Host::Domain(d) => domain::normalize_host(d),
        Host::Ipv4(ip) => ip.to_string(),
        Host::Ipv6(ip) => ip.to_string(),
    })
}

/// 匹配主机与端口、允许该用途、且满足 `filter` 的条目中最具体的那个（见 `domain::Spec`）。
/// 同样具体的有多个时报 AMBIGUOUS（只列出引用名，不含任何密钥内容）。
pub fn best_entry<'a>(
    payload: &'a Payload,
    host: &str,
    port: u16,
    op: &str,
    filter: impl Fn(&Entry) -> bool,
) -> Result<Option<&'a Entry>, ApiErr> {
    let mut best: Option<domain::Spec> = None;
    let mut tied: Vec<&Entry> = Vec::new();
    for e in payload.entries.iter().filter(|e| e.allows(op) && filter(e)) {
        let Some(s) = domain::best_match(&e.domains, host, Some(port)) else { continue };
        match best {
            Some(b) if s < b => {}
            Some(b) if s == b => tied.push(e),
            _ => {
                best = Some(s);
                tied = vec![e];
            }
        }
    }
    match tied.as_slice() {
        [] => Ok(None),
        [one] => Ok(Some(one)),
        many => Err(err(
            "AMBIGUOUS",
            format!(
                "several credentials match {host} equally well: {}",
                many.iter().map(|e| e.name.as_str()).collect::<Vec<_>>().join(", ")
            ),
        )),
    }
}

/// 没有可用条目时的错误：区分"没有"与"有，但不允许这种用途"。
fn none_err(payload: &Payload, host: &str, port: u16, op: &str) -> ApiErr {
    if payload.entries.iter().any(|e| !e.allows(op) && domain::matches_any_port(&e.domains, host, port)) {
        return err("OP_NOT_ALLOWED", format!("the stored credential for {host} may not be used for {op} requests"));
    }
    // 只陈述事实；下一步（导入或告诉用户）由客户端附加的 Next: 说明。
    err("NO_CREDENTIAL", format!("no stored credential for {host}"))
}

/// 按主机选出最具体的凭据。
pub fn select_by_host<'a>(payload: &'a Payload, host: &str, port: u16, op: &str) -> Result<&'a Entry, ApiErr> {
    best_entry(payload, host, port, op, |_| true)?.ok_or_else(|| none_err(payload, host, port, op))
}

fn check_domain(e: &Entry, host: &str, port: u16, op: &str) -> Result<(), ApiErr> {
    if e.domains.is_empty() {
        return Err(err("DOMAIN_MISMATCH", format!("\"{}\" is not bound to any domain yet", e.name)));
    }
    if !domain::matches_any_port(&e.domains, host, port) {
        // 不列出条目绑定的其他域名（Agent 只需要知道"不能用于这个主机"）。
        return Err(err("DOMAIN_MISMATCH", format!("\"{}\" is not bound to {host}", e.name)));
    }
    if !e.allows(op) {
        return Err(err("OP_NOT_ALLOWED", format!("\"{}\" may not be used for {op} requests", e.name)));
    }
    Ok(())
}

/// 按引用名或主机选择凭据，并确认它允许用于该主机、端口与用途。
pub fn select(payload: &Payload, name: Option<&str>, host: &str, port: u16, op: &str) -> Result<Entry, ApiErr> {
    let e = match name {
        None => select_by_host(payload, host, port, op)?,
        Some(n) if n == AUTO_PLACEHOLDER => select_by_host(payload, host, port, op)?,
        Some(n) => payload.entry(n).ok_or_else(|| err("UNKNOWN_CREDENTIAL", format!("no credential \"{n}\"")))?,
    };
    check_domain(e, host, port, op)?;
    Ok(e.clone())
}

/// SSH 登录用的凭据：（私钥条目，口令条目）。
/// 没有指定引用名时：私钥条目与口令条目各取最具体的一个；先用私钥认证，服务器仍提供口令方式时再用口令。
/// 有私钥条目时，口令条目的歧义不算错误（只是不再回退到口令）。
pub fn ssh_credentials(payload: &Payload, name: Option<&str>, host: &str, port: u16) -> Result<(Option<Entry>, Option<Entry>), ApiErr> {
    let op = pm_vault::OP_SSH;
    // 标成"只作 sudo 口令"的条目不用于登录
    let login = |e: &Entry| payload.sudo_mode(&e.name) != SudoMode::Only;
    if let Some(n) = name.filter(|n| *n != AUTO_PLACEHOLDER) {
        if payload.entry(n).is_some_and(|e| !login(e)) {
            return Err(sudo_only_err(n));
        }
        let e = select(payload, Some(n), host, port, op)?;
        return Ok(if e.is_private_key() { (Some(e), None) } else { (None, Some(e)) });
    }
    let key = best_entry(payload, host, port, op, |e| e.is_private_key() && login(e))?;
    let pw = best_entry(payload, host, port, op, |e| !e.is_private_key() && login(e) && e.password().is_some_and(|p| !p.is_empty()));
    let pw = if key.is_some() { pw.ok().flatten() } else { pw? };
    if key.is_none() && pw.is_none() {
        // 例如只有没有 password 字段的多字段条目：沿用原来的选择（之后认证会被拒绝）。
        let e = best_entry(payload, host, port, op, login)?.ok_or_else(|| none_err(payload, host, port, op))?;
        return Ok((None, Some(e.clone())));
    }
    Ok((key.cloned(), pw.cloned()))
}

/// 指名用"只作 sudo 口令"的条目登录时的错误。
fn sudo_only_err(name: &str) -> ApiErr {
    err(
        "BAD_REQUEST",
        format!(
            "\"{name}\" is only a sudo password and is not used to log in; leave out the name (or name the login credential) \
             - a command starting with \"sudo \" gets it automatically"
        ),
    )
}

/// 以 `sudo ` 开头的命令用哪个口令。`Debug` 不显示口令。
#[derive(PartialEq, Eq)]
pub enum SudoSource {
    /// 不代入：命令原样执行。
    None,
    /// 代入登录用的口令条目的口令（与登录同一行）。
    Login,
    /// 代入"只作 sudo 口令"条目的口令。
    Only(Zeroizing<String>),
}

impl std::fmt::Debug for SudoSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            SudoSource::None => "None",
            SudoSource::Login => "Login",
            SudoSource::Only(_) => "Only(…)",
        })
    }
}

/// 选出 sudo 的口令：先找这台主机上"只作 sudo 口令"的条目（同样具体的有多个时报 AMBIGUOUS），
/// 没有时，登录用的口令条目打开了 sudo 开关才代入它自己的口令；其余情况都不代入（默认关闭）。
pub fn sudo_source(payload: &Payload, name: Option<&str>, host: &str, port: u16) -> Result<SudoSource, ApiErr> {
    let has_pw = |e: &Entry| !e.is_private_key() && e.password().is_some_and(|p| !p.is_empty());
    let only = best_entry(payload, host, port, pm_vault::OP_SSH, |e| has_pw(e) && payload.sudo_mode(&e.name) == SudoMode::Only)?;
    if let Some(e) = only {
        return Ok(SudoSource::Only(e.password().map(pm_vault::pick_value).unwrap_or_default()));
    }
    let (_, pw) = ssh_credentials(payload, name, host, port)?;
    Ok(match pw {
        Some(e) if has_pw(&e) && payload.sudo_mode(&e.name) == SudoMode::On => SudoSource::Login,
        _ => SudoSource::None,
    })
}

/// 以 `sudo ` 开头的命令会不会自动得到口令（lookup 据此说明）。
pub fn sudo_available(payload: &Payload, name: Option<&str>, host: &str, port: u16) -> bool {
    matches!(sudo_source(payload, name, host, port), Ok(SudoSource::Login | SudoSource::Only(_)))
}

fn has_fields_error(e: &Entry) -> ApiErr {
    err(
        "BAD_REQUEST",
        format!(
            "\"{}\" has fields ({}); write {{{{{}.<field>}}}} (or {{{{<field>}}}} when only this credential matches the host)",
            e.name,
            e.fields.iter().map(|f| f.name.as_str()).collect::<Vec<_>>().join(", "),
            e.name
        ),
    )
}

/// 占位符解析结果：条目，以及字段名（None 表示整个单值密钥）。
pub struct Resolved {
    pub entry: Entry,
    pub field: Option<String>,
}

impl Resolved {
    /// 这次请求要填入的值：多行时随机取一行（几把可互换的 key 之间分摊），不会把几行一起填进去。
    pub fn value(&self) -> Zeroizing<String> {
        match &self.field {
            None => pm_vault::pick_value(&self.entry.secret),
            Some(f) => self.entry.field(f).map(|x| pm_vault::pick_value(&x.value)).unwrap_or_default(),
        }
    }
}

/// 解析占位符 `token`（目标主机与端口已知）：
/// - `secret`：按主机自动选择的单值凭据（多字段条目报错，提示写字段名）；
/// - `<引用名>`：指定的单值凭据；
/// - `<引用名>.<字段>`：指定条目的字段（引用名本身可以含点，取最长匹配）；
/// - `<字段>`：只有一个条目匹配该主机时，该条目的字段。
///
/// 错误信息不会列出其他条目的字段。
pub fn resolve(payload: &Payload, token: &str, host: &str, port: u16, op: &str) -> Result<Resolved, ApiErr> {
    if token == AUTO_PLACEHOLDER {
        let e = select_by_host(payload, host, port, op)?;
        if !e.fields.is_empty() {
            return Err(has_fields_error(e));
        }
        return Ok(Resolved { entry: e.clone(), field: None });
    }
    if let Some(e) = payload.entry(token) {
        check_domain(e, host, port, op)?;
        if !e.fields.is_empty() {
            return Err(has_fields_error(e));
        }
        return Ok(Resolved { entry: e.clone(), field: None });
    }
    let mut by_prefix: Vec<&Entry> =
        payload.entries.iter().filter(|e| token.len() > e.name.len() + 1 && token.starts_with(&format!("{}.", e.name))).collect();
    by_prefix.sort_by_key(|e| std::cmp::Reverse(e.name.len()));
    if let Some(e) = by_prefix.first() {
        let field = &token[e.name.len() + 1..];
        check_domain(e, host, port, op)?;
        return match e.field(field) {
            Some(_) => Ok(Resolved { entry: (*e).clone(), field: Some(field.to_string()) }),
            None => Err(err("UNKNOWN_FIELD", format!("\"{}\" has no field \"{field}\"", e.name))),
        };
    }
    // `{{字段}}`：匹配该主机的多字段条目中最具体的那个。
    match best_entry(payload, host, port, op, |e| !e.fields.is_empty()) {
        Ok(Some(one)) if one.field(token).is_some() => Ok(Resolved { entry: one.clone(), field: Some(token.to_string()) }),
        Ok(Some(one)) => Err(err("UNKNOWN_FIELD", format!("\"{}\" has no field \"{token}\"", one.name))),
        Ok(None) => Err(err("UNKNOWN_CREDENTIAL", format!("no credential or field \"{token}\" for {host}"))),
        Err(_) => Err(err("AMBIGUOUS", format!("several credentials with fields match {host}; write {{{{<name>.{token}}}}}"))),
    }
}

/// SSH 命令里不代入凭据：远端命令可以把值改个样子再打印出来（倒序、拆开、换编码），脱敏认不出来。
/// 能解析成凭据的占位符一律拒绝；解析不出的 `{{…}}`（例如 docker 的 `{{.Names}}`）原样留给远端。
/// sudo 的口令不需要占位符：命令以 `sudo ` 开头、条目打开了 sudo 开关时由服务器直接交给 sudo（见 `sudo_source`、`ssh::exec`）。
pub fn refuse_secrets_in_command(payload: &Payload, text: &str, host: &str, port: u16) -> Result<(), ApiErr> {
    for n in template::find_names(text) {
        // 指向凭据的名称都拒绝：{{secret}}、条目名、条目名.字段（字段不存在也算），以及按这台主机能解析成凭据的字段名
        let names_entry = payload.entries.iter().any(|e| n == e.name || n.starts_with(&format!("{}.", e.name)));
        if n == AUTO_PLACEHOLDER || names_entry || resolve(payload, &n, host, port, pm_vault::OP_SSH).is_ok() {
            return Err(err(
                "PLACEMENT",
                format!(
                    "{{{{{n}}}}} is a credential; credentials are never put into ssh commands (a command could print them in another form)"
                ),
            ));
        }
    }
    Ok(())
}

// ---- 占位符只能放在凭据的位置 ----
//
// 凭据只能出现在 API 把它当作凭据读取的地方。放在别的位置（聊天内容、文件名、标题、数组……）时，上游可能把它保存、
// 公开，或改个样子写进回答（例如请模型把它倒过来写），脱敏认不出来，客户端就拿到了密钥。

/// 名称（请求头、查询参数或请求体字段，写成小写、`-` 换成 `_`）是否表示凭据。
fn is_credential_name(name: &str) -> bool {
    // 精确匹配的名称
    const EXACT: &[&str] = &[
        "authorization",
        "cookie",
        "password",
        "passwd",
        "pass",
        "pwd",
        "pw",
        "passphrase",
        "secret",
        "client_secret",
        "token",
        "access_token",
        "refresh_token",
        "id_token",
        "auth",
        "auth_token",
        "api_key",
        "apikey",
        "key",
        "private_key",
        "otp",
        "totp",
        "pin",
        "username",
        "user",
        "email",
        "login",
        "client_id",
    ];
    // 以这些结尾的名称（例如 x-api-key、private-token、ocp-apim-subscription-key、x-auth-token）
    const SUFFIX: &[&str] = &["_key", "_token", "_secret", "_password", "_passwd", "apikey"];
    let n = name.trim().to_ascii_lowercase().replace('-', "_");
    EXACT.contains(&n.as_str()) || SUFFIX.iter().any(|x| n.ends_with(x))
}

/// 位置不对时的错误（`at` 说明是哪个位置；只含名称，不含任何值）。
fn misplaced(at: &str) -> ApiErr {
    err(
        "PLACEMENT",
        format!(
            "a placeholder is not allowed in {at}. Credentials go only where the API reads a credential: a credential header \
             (Authorization, X-Api-Key, ...), the whole value of a key/token/password query parameter or JSON/form field, or \
             the first URL path segment"
        ),
    )
}

/// 整个文本正好是一个占位符时返回它的名称。
fn whole_placeholder(s: &str) -> Option<String> {
    let inner = s.strip_prefix("{{")?.strip_suffix("}}")?;
    let names = template::find_names(s);
    (names.len() == 1 && !inner.contains("{{") && !inner.contains("}}") && names[0] == inner.trim()).then(|| names[0].clone())
}

/// 路径的第一段：可以是一个占位符，前面可以有一段字母数字（例如 Telegram 的 `bot{{secret}}`）。
fn first_segment_ok(seg: &str) -> bool {
    match seg.find("{{") {
        Some(i) => seg[..i].chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') && whole_placeholder(&seg[i..]).is_some(),
        None => true,
    }
}

/// 检查查询串或表单正文的每一对 `名=值`：名里不能有占位符；值里有占位符时，值必须正好是一个占位符，名必须是凭据名
/// （或是这个占位符的字段名）。`form` 为真时（正文）每一对都必须是规整的表单写法，不能借表单夹带别的文本。
fn pairs_ok(text: &str, form: bool, ok: &dyn Fn(&str, &str) -> bool, at: &str) -> Result<(), ApiErr> {
    // 表单里允许的字符（百分号编码之后的写法）
    let plain = |t: &str| t.chars().all(|c| c.is_ascii_alphanumeric() || "-._~%+*[]!$'(),;:@/".contains(c));
    for pair in text.split('&') {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        if !template::find_names(k).is_empty() {
            return Err(misplaced(&format!("a {at} name")));
        }
        let key = percent_encoding::percent_decode_str(k).decode_utf8_lossy().to_string();
        match (template::find_names(v).is_empty(), whole_placeholder(v)) {
            // 没有占位符：表单正文仍须是规整的写法
            (true, _) if form && !(plain(k) && plain(v)) => return Err(misplaced("a request body that is neither JSON nor a form")),
            (true, _) => {}
            (false, Some(n)) if (!form || plain(k)) && ok(&n, &key) => {}
            (false, _) => return Err(misplaced(&format!("the {at} \"{key}\""))),
        }
    }
    Ok(())
}

/// 检查 URL 里路径、查询串与片段部分（`pq`，从第一个 `/`、`?` 或 `#` 开始的文本）的占位符位置。
fn url_placement_ok(pq: &str, ok: &dyn Fn(&str, &str) -> bool) -> Result<(), ApiErr> {
    // 片段不会发给服务器，占位符放在那里没有意义
    let (pq, frag) = pq.split_once('#').unwrap_or((pq, ""));
    if !template::find_names(frag).is_empty() {
        return Err(misplaced("the URL fragment"));
    }
    let (path, query) = pq.split_once('?').unwrap_or((pq, ""));
    for (i, seg) in path.trim_start_matches('/').split('/').enumerate() {
        if !template::find_names(seg).is_empty() && (i > 0 || !first_segment_ok(seg)) {
            return Err(misplaced("a URL path segment other than the first"));
        }
    }
    if query.is_empty() { Ok(()) } else { pairs_ok(query, false, ok, "query parameter") }
}

/// 检查 JSON 正文：占位符只能是对象里某个凭据字段的完整字符串值；不能在键、数组或自由文本里。
fn json_placement_ok(v: &serde_json::Value, key: Option<&str>, ok: &dyn Fn(&str, &str) -> bool) -> Result<(), ApiErr> {
    // 这个值（含其中的键）里有没有占位符
    fn has(v: &serde_json::Value) -> bool {
        match v {
            serde_json::Value::String(s) => !template::find_names(s).is_empty(),
            serde_json::Value::Array(a) => a.iter().any(has),
            serde_json::Value::Object(m) => m.iter().any(|(k, x)| !template::find_names(k).is_empty() || has(x)),
            _ => false,
        }
    }
    match v {
        serde_json::Value::String(s) if !template::find_names(s).is_empty() => match (whole_placeholder(s), key) {
            (Some(n), Some(k)) if ok(&n, k) => Ok(()),
            (_, Some(k)) => Err(misplaced(&format!("the JSON field \"{k}\""))),
            (_, None) => Err(misplaced("a JSON value outside an object field")),
        },
        serde_json::Value::Array(a) if a.iter().any(has) => Err(misplaced("a JSON array")),
        serde_json::Value::Object(m) => {
            for (k, x) in m {
                if !template::find_names(k).is_empty() {
                    return Err(misplaced("a JSON key"));
                }
                json_placement_ok(x, Some(k), ok)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

/// 检查一个请求里所有占位符的位置（`pq` 见 `url_placement_ok`）。`resolved` 用来认出多字段条目的字段名：
/// `{"username":"{{c.username}}"}` 里字段名本身就是凭据的位置。
fn placement_ok(pq: &str, headers: &[(String, String)], body: Option<&str>, resolved: &[(String, Resolved)]) -> Result<(), ApiErr> {
    // 名称 n 的占位符能否放在名为 pos 的位置
    let norm = |s: &str| s.trim().to_ascii_lowercase().replace('-', "_");
    let ok = |n: &str, pos: &str| {
        is_credential_name(pos)
            || resolved.iter().find(|(p, _)| p == n).and_then(|(_, r)| r.field.as_deref()).is_some_and(|f| norm(f) == norm(pos))
    };
    url_placement_ok(pq, &ok)?;
    for (k, v) in headers {
        if !template::find_names(k).is_empty() {
            return Err(misplaced("a header name"));
        }
        if template::find_names(v).iter().any(|n| !ok(n, k)) {
            return Err(misplaced(&format!("the {k} header")));
        }
    }
    match body {
        Some(b) if !template::find_names(b).is_empty() => match serde_json::from_str::<serde_json::Value>(b) {
            Ok(v) => json_placement_ok(&v, None, &ok),
            Err(_) => pairs_ok(b.trim(), true, &ok, "form field"),
        },
        _ => Ok(()),
    }
}

/// 最终 URL 的路径里不能有管理凭据的段（按段百分号解码后比较；编码出来的 `/` 拆开再看）。
fn credential_path_ok(url: &Url) -> Result<(), ApiErr> {
    for raw in url.path().split('/') {
        let seg = percent_encoding::percent_decode_str(raw).decode_utf8_lossy().to_string();
        if seg.split(['/', '\\']).any(pm_vault::relay::is_credential_segment) {
            return Err(err(
                "FORBIDDEN",
                "paths that create or manage keys, tokens or credentials are never called with a stored credential",
            ));
        }
    }
    Ok(())
}

fn collect_names(url: &str, headers: &[(String, String)], body: Option<&str>) -> Vec<String> {
    let mut names = template::find_names(url);
    let more = headers
        .iter()
        .flat_map(|(k, v)| template::find_names(k).into_iter().chain(template::find_names(v)))
        .chain(body.map(template::find_names).unwrap_or_default());
    for n in more {
        if !names.contains(&n) {
            names.push(n);
        }
    }
    names
}

/// 校验请求并代入密钥（需要已解锁的载荷）。
/// `{{secret}}` 按 URL 主机自动选择凭据；`{{引用名}}` 指定凭据（同一主机有多个凭据时使用）。
pub fn prepare(payload: &Payload, method: &str, url: &str, headers: &[(String, String)], body: Option<&str>) -> Result<Prepared, ApiErr> {
    let method_up = method.trim().to_ascii_uppercase();
    if !ALLOWED_METHODS.contains(&method_up.as_str()) {
        return Err(err("BAD_REQUEST", format!("unsupported HTTP method {method}")));
    }
    // 别名：不需要占位符（地址本身就是要保护的东西），凭据按真实主机自动选择。
    if let Some(rest) = url.strip_prefix(ALIAS_SCHEME) {
        return prepare_alias(payload, &method_up, rest, headers, body);
    }
    let names = collect_names(url, headers, body);
    if names.is_empty() {
        return Err(err(
            "BAD_REQUEST",
            "No {{secret}} placeholder found. Put {{secret}} where the secret belongs (header, body or query). For requests that need no secret, use your normal HTTP tools.",
        ));
    }

    // URL 以占位符开头（{{条目}} 或 {{条目.字段}}，其值是完整的 https 基础地址）：原样代入后再解析。
    if let Some((lead, rest)) = leading_placeholder(url) {
        return prepare_with_base(payload, &method_up, &lead, rest, headers, body);
    }
    // 先用占位符的"哑值"解析 URL，确定协议、主机与端口（禁止在主机部分使用占位符）。
    let dummy = template::substitute(url, |_| Some("pmph".into())).unwrap_or_default();
    let parsed = Url::parse(&dummy).map_err(|e| err("BAD_REQUEST", format!("invalid URL: {e}")))?;
    if parsed.scheme() == "http" {
        return Err(err("USE_HTTPS", "plain HTTP is not supported; use an https:// URL"));
    }
    if parsed.scheme() != "https" {
        return Err(err("USE_HTTPS", format!("unsupported URL scheme {}; use https://", parsed.scheme())));
    }
    let host = host_string(&parsed).ok_or_else(|| err("BAD_REQUEST", "URL has no host"))?;
    let port = parsed.port_or_known_default().unwrap_or(443);
    alias_guard(payload, &host)?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(err("BAD_REQUEST", "credentials in the URL authority are not allowed; use a header or query placeholder"));
    }

    let mut resolved: Vec<(String, Resolved)> = Vec::new();
    for n in &names {
        resolved.push((n.clone(), resolve(payload, n, &host, port, pm_vault::OP_HTTP)?));
    }
    // 每个占位符都必须在凭据的位置（从主机之后的第一个 /、? 或 # 开始算路径）
    let after = url.split_once("://").map(|x| x.1).unwrap_or(url);
    placement_ok(&after[after.find(['/', '?', '#']).unwrap_or(after.len())..], headers, body, &resolved)?;
    let lookup = |n: &str| resolved.iter().find(|(p, _)| p == n).map(|(_, r)| r.value().to_string());
    let real_url = Zeroizing::new(
        template::substitute(url, |n| lookup(n).map(|s| percent_encoding::utf8_percent_encode(&s, URL_ENCODE).to_string()))
            .map_err(|n| err("UNKNOWN_CREDENTIAL", format!("no credential \"{n}\"")))?,
    );
    let real = Url::parse(&real_url).map_err(|_| err("BAD_REQUEST", "invalid URL after substitution"))?;
    if real.scheme() != "https" || host_string(&real).as_deref() != Some(host.as_str()) || real.port_or_known_default() != Some(port) {
        return Err(err("BAD_REQUEST", "placeholders are not allowed in the URL scheme, host or port"));
    }
    credential_path_ok(&real)?;
    let mut hs = Vec::new();
    for (k, v) in headers {
        let k2 = template::substitute(k, lookup).map_err(|n| err("UNKNOWN_CREDENTIAL", n))?;
        let v2 = Zeroizing::new(template::substitute(v, lookup).map_err(|n| err("UNKNOWN_CREDENTIAL", n))?);
        if k2.contains(['\r', '\n']) || v2.contains(['\r', '\n']) {
            return Err(err("BAD_REQUEST", "header names/values must not contain line breaks"));
        }
        hs.push((k2, v2));
    }
    let body = match body {
        Some(b) => Some(Zeroizing::new(template::substitute(b, lookup).map_err(|n| err("UNKNOWN_CREDENTIAL", n))?)),
        None => None,
    };
    Ok(Prepared {
        method: reqwest::Method::from_bytes(method_up.as_bytes()).map_err(|_| err("BAD_REQUEST", "bad method"))?,
        url: real,
        headers: hs,
        body,
        host,
        port,
        self_signed: resolved.iter().any(|(_, r)| r.entry.self_signed),
        names: resolved.iter().map(|(_, r)| r.entry.name.clone()).collect(),
        label: None,
    })
}

/// URL 开头的占位符：返回（名称，其后的文本）。只认紧接在开头的 `{{…}}`。
fn leading_placeholder(url: &str) -> Option<(String, &str)> {
    let u = url.trim_start();
    let inner = u.strip_prefix("{{")?;
    let end = inner.find("}}")?;
    let name = inner[..end].trim();
    if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.') {
        return None;
    }
    Some((name.to_string(), &inner[end + 2..]))
}

/// 按名称取得开头占位符的条目与值（不检查主机：主机正是由这个值决定的；之后再按最终的主机检查绑定）。
/// 只接受显式的 `{{条目}}` / `{{条目.字段}}`；`{{secret}}` 与裸字段名依赖主机选择，不能放在开头。
fn resolve_named(payload: &Payload, token: &str) -> Result<Resolved, ApiErr> {
    if token == AUTO_PLACEHOLDER {
        return Err(err("BAD_REQUEST", "a placeholder at the start of the URL must name the entry: {{entry}} or {{entry.field}}"));
    }
    if let Some(e) = payload.entry(token) {
        if !e.fields.is_empty() {
            return Err(has_fields_error(e));
        }
        return Ok(Resolved { entry: e.clone(), field: None });
    }
    let mut by_prefix: Vec<&Entry> =
        payload.entries.iter().filter(|e| token.len() > e.name.len() + 1 && token.starts_with(&format!("{}.", e.name))).collect();
    by_prefix.sort_by_key(|e| std::cmp::Reverse(e.name.len()));
    let Some(e) = by_prefix.first() else {
        return Err(err(
            "UNKNOWN_CREDENTIAL",
            format!("no credential \"{token}\" (a placeholder at the start of the URL must be {{{{entry}}}} or {{{{entry.field}}}})"),
        ));
    };
    let field = &token[e.name.len() + 1..];
    match e.field(field) {
        Some(_) => Ok(Resolved { entry: (*e).clone(), field: Some(field.to_string()) }),
        None => Err(err("UNKNOWN_FIELD", format!("\"{}\" has no field \"{field}\"", e.name))),
    }
}

/// URL 以占位符开头时的准备：值必须是不带用户信息的绝对 https URL；值原样代入（不做百分号编码），其后的文本照原样追加；
/// 代入后的主机与端口必须与值本身的一致（后缀不能改变主机），并满足提供该值的条目以及其他所有占位符的域名绑定。
/// 错误信息只提到占位符名称，从不包含值本身。
fn prepare_with_base(
    payload: &Payload,
    method_up: &str,
    lead: &str,
    rest: &str,
    headers: &[(String, String)],
    body: Option<&str>,
) -> Result<Prepared, ApiErr> {
    let label = format!("{{{{{lead}}}}}");
    let bad = |why: &str| err("BAD_URL", format!("the value of {label} {why}"));
    let base_r = resolve_named(payload, lead)?;
    if !base_r.entry.allows(pm_vault::OP_HTTP) {
        return Err(err("OP_NOT_ALLOWED", format!("\"{}\" may not be used for http requests", base_r.entry.name)));
    }
    let base = base_r.value();
    if base.is_empty() || base.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(bad("is not a URL (it contains whitespace or control characters)"));
    }
    let base_url = Url::parse(&base).map_err(|_| bad("is not an absolute URL"))?;
    if base_url.scheme() != "https" {
        return Err(err("USE_HTTPS", format!("the value of {label} is not an https:// URL")));
    }
    if !base_url.username().is_empty() || base_url.password().is_some() {
        return Err(bad("contains credentials (user info); not allowed"));
    }
    let host = host_string(&base_url).ok_or_else(|| bad("has no host"))?;
    let port = base_url.port_or_known_default().unwrap_or(443);
    alias_guard(payload, &host)?;
    // 开头的值所属条目必须绑定到它自己的主机。
    check_domain(&base_r.entry, &host, port, pm_vault::OP_HTTP).map_err(|e| {
        if e.code == "DOMAIN_MISMATCH" {
            err("DOMAIN_MISMATCH", format!("the URL in {label} points to a host that \"{}\" is not bound to", base_r.entry.name))
        } else {
            e
        }
    })?;
    let base = Zeroizing::new(base.to_string());
    finish_base(
        payload,
        method_up,
        label,
        &base,
        &host,
        port,
        rest,
        headers,
        body,
        Some((base_r.entry.name.clone(), base_r.entry.self_signed)),
    )
}

/// 在基础地址后接上 Agent 写的部分，代入其他占位符，得到最终的请求。
#[allow(clippy::too_many_arguments)]
fn finish_base(
    payload: &Payload,
    method_up: &str,
    label: String,
    base: &str,
    host: &str,
    port: u16,
    rest: &str,
    headers: &[(String, String)],
    body: Option<&str>,
    first: Option<(String, bool)>,
) -> Result<Prepared, ApiErr> {
    let host = host.to_string();
    // 其他占位符（后缀、请求头、请求体）照常按最终的主机解析与编码。
    let mut names = template::find_names(rest);
    for n in collect_names("", headers, body) {
        if !names.contains(&n) {
            names.push(n);
        }
    }
    let mut resolved: Vec<(String, Resolved)> = vec![];
    for n in &names {
        resolved.push((n.clone(), resolve(payload, n, &host, port, pm_vault::OP_HTTP)?));
    }
    // 每个占位符都必须在凭据的位置（基础地址之后的文本按路径算）
    placement_ok(rest, headers, body, &resolved)?;
    let lookup = |n: &str| resolved.iter().find(|(p, _)| p == n).map(|(_, r)| r.value().to_string());
    let suffix = Zeroizing::new(
        template::substitute(rest, |n| lookup(n).map(|s| percent_encoding::utf8_percent_encode(&s, URL_ENCODE).to_string()))
            .map_err(|n| err("UNKNOWN_CREDENTIAL", format!("no credential \"{n}\"")))?,
    );
    let full = Zeroizing::new(format!("{base}{}", suffix.as_str()));
    let real = Url::parse(&full).map_err(|_| err("BAD_URL", format!("{label} followed by the rest of the URL is not a valid URL")))?;
    if real.scheme() != "https"
        || host_string(&real).as_deref() != Some(host.as_str())
        || real.port_or_known_default() != Some(port)
        || !real.username().is_empty()
        || real.password().is_some()
    {
        return Err(err("BAD_URL", format!("the text after {label} must not change the scheme, host, port or user info")));
    }
    credential_path_ok(&real)?;
    let mut hs = Vec::new();
    for (k, v) in headers {
        let k2 = template::substitute(k, lookup).map_err(|n| err("UNKNOWN_CREDENTIAL", n))?;
        let v2 = Zeroizing::new(template::substitute(v, lookup).map_err(|n| err("UNKNOWN_CREDENTIAL", n))?);
        if k2.contains(['\r', '\n']) || v2.contains(['\r', '\n']) {
            return Err(err("BAD_REQUEST", "header names/values must not contain line breaks"));
        }
        hs.push((k2, v2));
    }
    let body = match body {
        Some(b) => Some(Zeroizing::new(template::substitute(b, lookup).map_err(|n| err("UNKNOWN_CREDENTIAL", n))?)),
        None => None,
    };
    let mut entries: Vec<String> = first.iter().map(|(n, _)| n.clone()).collect();
    entries.extend(resolved.iter().map(|(_, r)| r.entry.name.clone()));
    Ok(Prepared {
        method: reqwest::Method::from_bytes(method_up.as_bytes()).map_err(|_| err("BAD_REQUEST", "bad method"))?,
        url: real,
        headers: hs,
        body,
        host,
        port,
        self_signed: first.is_some_and(|(_, s)| s) || resolved.iter().any(|(_, r)| r.entry.self_signed),
        names: entries,
        label: Some(label),
    })
}

/// `Content-Encoding` 的值表示内容经过压缩（空值与 `identity` 不算）。
pub fn is_compressed(encoding: &str) -> bool {
    let e = encoding.trim();
    !e.is_empty() && !e.eq_ignore_ascii_case("identity")
}

/// 别名 URL 的写法（`alias://名称/路径?查询`）。
pub const ALIAS_SCHEME: &str = "alias://";

/// 设了别名的主机不能被直接访问。错误信息不提别名，也不重复主机：Agent 不需要知道这两者的关系。
pub fn alias_guard(payload: &Payload, host: &str) -> Result<(), ApiErr> {
    match payload.aliased_host(host) {
        Some(_) => Err(err("ALIAS_ONLY", "this target is not available to agents directly")),
        None => Ok(()),
    }
}

/// 文本里是否提到了设了别名的主机（ssh 命令：防止在别的主机上直接访问原地址）。
pub fn mentions_aliased_host(payload: &Payload, text: &str) -> bool {
    let t = text.to_ascii_lowercase();
    payload.aliases.iter().filter_map(|a| pm_vault::alias_parts(&a.url)).any(|(h, _, _)| t.contains(&h))
}

/// 拆开 `名称/路径?查询`，检查 Agent 写的部分不能离开别名的基础路径。
pub fn split_alias(rest: &str) -> Result<(&str, &str), ApiErr> {
    let (name, suffix) = rest.split_at(rest.find(['/', '?']).unwrap_or(rest.len()));
    let bad = || err("BAD_URL", "write alias://<name>/<path>?<query>; no fragment, backslash, or path traversal");
    if name.is_empty() || suffix.chars().any(|c| c.is_control() || c.is_whitespace() || matches!(c, '\\' | '#')) {
        return Err(bad());
    }
    let path = suffix.split('?').next().unwrap_or_default();
    let low = path.to_ascii_lowercase();
    if low.contains("%2e") || low.contains("%2f") || low.contains("%5c") || path.split('/').any(|s| s == ".." || s == ".") {
        return Err(bad());
    }
    Ok((name, suffix))
}

/// `alias://名称/路径`：真实地址只在服务器上代入；消息与日志只提别名。
fn prepare_alias(
    payload: &Payload,
    method_up: &str,
    rest: &str,
    headers: &[(String, String)],
    body: Option<&str>,
) -> Result<Prepared, ApiErr> {
    let (name, suffix) = split_alias(rest)?;
    // 分段请求可以把地址切开，绕过结果里的匹配。
    if headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("range") || k.eq_ignore_ascii_case("if-range")) {
        return Err(err("BAD_REQUEST", "Range requests are not allowed through an alias"));
    }
    let a = payload.alias(name).ok_or_else(|| err("UNKNOWN_ALIAS", format!("no alias \"{name}\"")))?;
    let (host, port, base_path) = pm_vault::alias_parts(&a.url).ok_or_else(|| err("INTERNAL", "stored alias is not valid"))?;
    // 这台主机的条目决定是否按自签证书校验，即使这次请求没有用到它的密钥。
    let first = select_by_host(payload, &host, port, pm_vault::OP_HTTP).ok().map(|e| (e.name.clone(), e.self_signed));
    let p = finish_base(payload, method_up, format!("{ALIAS_SCHEME}{name}"), &a.url, &host, port, suffix, headers, body, first)?;
    // 最后再确认一次：规范化之后仍在基础路径之内。
    let inside = base_path.is_empty() || p.url.path() == base_path || p.url.path().starts_with(&format!("{base_path}/"));
    if !inside {
        return Err(err("BAD_URL", "the path leaves the alias"));
    }
    Ok(p)
}

// ---- 证书指纹固定 ----

/// (tag, 完整 TLV, 内容, 剩余)
type Tlv<'a> = (u8, &'a [u8], &'a [u8], &'a [u8]);

fn der_next(buf: &[u8]) -> Option<Tlv<'_>> {
    if buf.len() < 2 {
        return None;
    }
    let tag = buf[0];
    let (len, hdr) = if buf[1] & 0x80 == 0 {
        (buf[1] as usize, 2)
    } else {
        let n = (buf[1] & 0x7f) as usize;
        if n == 0 || n > 4 || buf.len() < 2 + n {
            return None;
        }
        let mut l = 0usize;
        for b in &buf[2..2 + n] {
            l = (l << 8) | *b as usize;
        }
        (l, 2 + n)
    };
    if buf.len() < hdr + len {
        return None;
    }
    Some((tag, &buf[..hdr + len], &buf[hdr..hdr + len], &buf[hdr + len..]))
}

/// 提取证书中的 SubjectPublicKeyInfo（完整 DER）。
pub fn spki(cert: &[u8]) -> Option<&[u8]> {
    let (_, _, cert_body, _) = der_next(cert)?;
    let (_, _, tbs, _) = der_next(cert_body)?;
    let mut rest = tbs;
    let (tag, _, _, r) = der_next(rest)?;
    rest = if tag == 0xa0 { r } else { tbs };
    // serial, signature, issuer, validity, subject
    for _ in 0..5 {
        rest = der_next(rest)?.3;
    }
    let (tag, full, _, _) = der_next(rest)?;
    (tag == 0x30).then_some(full)
}

pub fn spki_fingerprint(cert: &[u8]) -> String {
    let data = spki(cert).unwrap_or(cert);
    format!("SHA256:{}", STANDARD_NO_PAD.encode(pm_crypto::sha256(data)))
}

/// 自签证书条目的 TLS 配置：首次连接记录证书公钥指纹，之后必须一致（`observed` 写入本次看到的指纹）。
pub(crate) fn pin_tls_config(expected: Option<String>, observed: Arc<Mutex<Option<String>>>) -> Result<rustls::ClientConfig, ApiErr> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let verifier = PinVerifier { expected, observed, provider: provider.clone() };
    Ok(rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| err("INTERNAL", e.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth())
}

pub(crate) const PIN_MISMATCH_MARKER: &str = PIN_MARKER;

#[derive(Debug)]
struct PinVerifier {
    expected: Option<String>,
    observed: Arc<Mutex<Option<String>>>,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for PinVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let fp = spki_fingerprint(end_entity.as_ref());
        *self.observed.lock().unwrap() = Some(fp.clone());
        match &self.expected {
            Some(exp) if *exp != fp => Err(rustls::Error::General(PIN_MARKER.into())),
            _ => Ok(ServerCertVerified::assertion()),
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}

pub enum Outcome {
    Done { result: HttpResult, observed_pin: Option<String> },
    PinMismatch { observed: String },
}

fn error_chain(e: &(dyn std::error::Error + 'static)) -> String {
    let mut s = e.to_string();
    let mut cur = e.source();
    while let Some(c) = cur {
        s.push_str(": ");
        s.push_str(&c.to_string());
        cur = c.source();
    }
    s
}

/// 执行请求（不持有库锁）。`expected_pin` 仅用于自签证书条目。
pub async fn execute(p: Prepared, expected_pin: Option<String>, redactor: &Redactor) -> Result<Outcome, ApiErr> {
    let orig_host = p.host.clone();
    let orig_port = p.port;
    let policy = reqwest::redirect::Policy::custom(move |attempt| {
        if attempt.previous().len() >= 5 {
            return attempt.stop();
        }
        let u = attempt.url();
        // 同一主机、同一端口才跟随；跳到管理凭据的路径时停下（返回 3xx 本身，不带着凭据去调用它）
        if u.scheme() == "https"
            && host_string(u).as_deref() == Some(orig_host.as_str())
            && u.port_or_known_default() == Some(orig_port)
            && credential_path_ok(u).is_ok()
        {
            attempt.follow()
        } else {
            attempt.stop()
        }
    });
    let mut builder = reqwest::Client::builder()
        .redirect(policy)
        .https_only(true)
        .no_proxy()
        .connect_timeout(Duration::from_secs(20))
        // 不设整体超时：慢的上游（例如长时间生成的模型 API）可以一直等到回复；
        // Agent 断开时服务器丢弃这个请求（见 server.rs），上游宕机或断网由 keepalive 发现。
        .tcp_keepalive(pm_net::KEEPALIVE_TIME)
        .tcp_keepalive_interval(pm_net::KEEPALIVE_INTERVAL)
        .user_agent(concat!("PassManager/", env!("CARGO_PKG_VERSION")));
    let observed = Arc::new(Mutex::new(None));
    if p.self_signed {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let verifier = PinVerifier { expected: expected_pin.clone(), observed: observed.clone(), provider: provider.clone() };
        let cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| err("INTERNAL", e.to_string()))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier))
            .with_no_client_auth();
        builder = builder.tls_backend_preconfigured(cfg);
    }
    let client = builder.build().map_err(|e| err("INTERNAL", format!("http client: {e}")))?;
    let mut rb = client.request(p.method.clone(), p.url.clone());
    for (k, v) in p.headers.iter().filter(|(k, _)| !k.eq_ignore_ascii_case("accept-encoding")) {
        rb = rb.header(k.as_str(), v.as_str());
    }
    // 只收未压缩的内容：压缩后的字节里找不到要脱敏的文本（Agent 自己解压就绕过了脱敏）。
    rb = rb.header("accept-encoding", "identity");
    if let Some(b) = &p.body {
        rb = rb.body(b.to_string());
    }
    let resp = match rb.send().await {
        Ok(r) => r,
        Err(e) => {
            let chain = error_chain(&e);
            if chain.contains(PIN_MARKER) {
                let obs = observed.lock().unwrap().clone().unwrap_or_default();
                return Ok(Outcome::PinMismatch { observed: obs });
            }
            let msg = redactor.redact_str(&error_chain(&e.without_url()));
            let target = p.label.clone().unwrap_or_else(|| p.host.clone());
            return Err(err("UPSTREAM_ERROR", format!("request to {target} failed: {msg}")));
        }
    };
    let status = resp.status().as_u16();
    if let Some(enc) = resp.headers().get("content-encoding").and_then(|v| v.to_str().ok())
        && is_compressed(enc)
    {
        return Err(err(
            "UPSTREAM_ERROR",
            "the server sent a compressed response, which cannot be checked for secrets; it was not returned",
        ));
    }
    let mut headers = Vec::new();
    for (k, v) in resp.headers() {
        let name = k.as_str().to_ascii_lowercase();
        if STRIP_HEADERS.contains(&name.as_str()) {
            continue;
        }
        let val = String::from_utf8_lossy(v.as_bytes());
        headers.push((name, redactor.redact_str(&val)));
    }
    let mut resp = resp;
    let mut body = Vec::new();
    let mut truncated = false;
    loop {
        match resp.chunk().await {
            Ok(Some(c)) => {
                if body.len() + c.len() > MAX_BODY {
                    body.extend_from_slice(&c[..MAX_BODY - body.len()]);
                    truncated = true;
                    break;
                }
                body.extend_from_slice(&c);
            }
            Ok(None) => break,
            Err(e) => {
                let msg = redactor.redact_str(&error_chain(&e.without_url()));
                return Err(err("UPSTREAM_ERROR", format!("reading response failed: {msg}")));
            }
        }
    }
    let (body, _n) = redactor.redact(&body);
    let (body, body_base64) = match String::from_utf8(body) {
        Ok(s) => (s, false),
        Err(e) => (STANDARD.encode(e.into_bytes()), true),
    };
    let observed_pin = observed.lock().unwrap().clone();
    Ok(Outcome::Done { result: HttpResult { status, headers, body, body_base64, truncated }, observed_pin })
}

#[cfg(test)]
mod tests {
    use super::*;
    use pm_vault::Entry;

    fn payload() -> Payload {
        let mut p = Payload::default();
        p.entries.push(Entry {
            name: "github".into(),
            secret: Zeroizing::new("tok/en?&=1".into()),
            domains: vec!["*.github.com".into()],
            note: String::new(),
            self_signed: false,
            auto_accept_host_key: false,
            created: 0,
            updated: 0,
            fields: vec![],
            host_keys: vec![],
            ops: pm_vault::OPS.iter().map(|o| o.to_string()).collect(),
        });
        p
    }

    fn fields_payload() -> Payload {
        let fld = |n: &str, v: &str| pm_vault::Field { name: n.into(), value: Zeroizing::new(v.into()) };
        let mut p = payload();
        p.entries.push(Entry {
            name: "mega".into(),
            secret: Zeroizing::new(String::new()),
            domains: vec!["mega.example.com".into(), "*.api.example.net".into()],
            note: String::new(),
            self_signed: false,
            auto_accept_host_key: false,
            created: 0,
            updated: 0,
            fields: vec![fld("username", "me@example.com"), fld("password", "p&ss w0rd")],
            host_keys: vec![],
            ops: pm_vault::OPS.iter().map(|o| o.to_string()).collect(),
        });
        p.entries.push(Entry {
            name: "db.example.com".into(),
            secret: Zeroizing::new("dbpass".into()),
            domains: vec!["db.example.com:5432".into()],
            note: String::new(),
            self_signed: false,
            auto_accept_host_key: false,
            created: 0,
            updated: 0,
            fields: vec![],
            host_keys: vec![],
            ops: pm_vault::OPS.iter().map(|o| o.to_string()).collect(),
        });
        p.entries.push(Entry {
            name: "unbound".into(),
            secret: Zeroizing::new("x".into()),
            domains: vec![],
            note: String::new(),
            self_signed: false,
            auto_accept_host_key: false,
            created: 0,
            updated: 0,
            fields: vec![],
            host_keys: vec![],
            ops: pm_vault::OPS.iter().map(|o| o.to_string()).collect(),
        });
        p
    }

    fn alias_payload() -> Payload {
        let mut e = fields_payload().entries.remove(0);
        e.name = "api.example.com".into();
        e.fields.clear();
        e.secret = Zeroizing::new("tok-secret-value".into());
        e.domains = vec!["api.example.com".into()];
        e.ops = vec!["http".into()];
        Payload {
            entries: vec![e],
            aliases: vec![pm_vault::Alias { name: "billing".into(), url: "https://api.example.com:8443/v1".into(), note: String::new() }],
            ..Default::default()
        }
    }

    #[test]
    fn alias_requests_fill_in_the_real_address() {
        let p = alias_payload();
        let r = prepare(&p, "GET", "alias://billing/items?q=1", &[("Authorization".into(), "Bearer {{secret}}".into())], None).unwrap();
        assert_eq!(r.url.as_str(), "https://api.example.com:8443/v1/items?q=1");
        assert_eq!(r.headers[0].1.as_str(), "Bearer tok-secret-value", "凭据按真实主机选择");
        assert_eq!(r.label.as_deref(), Some("alias://billing"), "消息只提别名");
        // 没有占位符也可以：别名本身就是要保护的东西。
        assert_eq!(prepare(&p, "GET", "alias://billing", &[], None).unwrap().url.as_str(), "https://api.example.com:8443/v1");
        assert_eq!(prepare(&p, "GET", "alias://nope/x", &[], None).err().unwrap().code, "UNKNOWN_ALIAS");
    }

    #[test]
    fn alias_paths_cannot_leave_the_base() {
        let p = alias_payload();
        for u in [
            "alias://billing/../admin",
            "alias://billing/a/../../admin",
            "alias://billing/%2e%2e/admin",
            "alias://billing/%2E%2E/admin",
            "alias://billing/a%2fb",
            "alias://billing/a%5cb",
            "alias://billing/./x",
            "alias://billing/x#frag",
            "alias://billing/a\\b",
            "alias://billing/a b",
            "alias:///x",
        ] {
            assert_eq!(prepare(&p, "GET", u, &[], None).err().unwrap().code, "BAD_URL", "{u}");
        }
        // 名称里塞别的东西：只是一个不存在的别名，不会被解析成主机。
        for u in ["alias://billing@evil.example.net/x", "alias://evil.example.net/x", "alias://billing:443/x"] {
            assert_eq!(prepare(&p, "GET", u, &[], None).err().unwrap().code, "UNKNOWN_ALIAS", "{u}");
        }
    }

    #[test]
    fn aliased_host_cannot_be_reached_directly() {
        let mut p = alias_payload();
        let h = [("Authorization".to_string(), "Bearer {{secret}}".to_string())];
        for u in ["https://api.example.com/x", "https://API.EXAMPLE.COM:8443/v1", "https://api.example.com:1/"] {
            let e = prepare(&p, "GET", u, &h, None).err().unwrap();
            assert_eq!(e.code, "ALIAS_ONLY", "{u}");
            assert!(!e.message.contains("billing") && !e.message.contains("example.com"), "{}", e.message);
        }
        assert_eq!(alias_guard(&p, "other.example.com").map_err(|e| e.code), Ok(()));
        assert_eq!(alias_guard(&p, "API.example.com.").map_err(|e| e.code), Err("ALIAS_ONLY".to_string()));
        // 基础地址放在条目里也绕不过去。
        let mut b = p.entries[0].clone();
        b.name = "gw".into();
        b.secret = Zeroizing::new("https://api.example.com/v2".into());
        p.entries.push(b);
        assert_eq!(prepare(&p, "GET", "{{gw}}/x", &[], None).err().unwrap().code, "ALIAS_ONLY");
    }

    #[test]
    fn compressed_responses_are_not_returned() {
        for e in ["gzip", "GZIP", "br", "deflate", "zstd", " gzip ", "gzip, br"] {
            assert!(is_compressed(e), "{e}");
        }
        for e in ["", " ", "identity", "IDENTITY"] {
            assert!(!is_compressed(e), "{e}");
        }
    }

    #[test]
    fn alias_requests_refuse_ranges() {
        let p = alias_payload();
        for h in ["Range", "range", "If-Range"] {
            let e = prepare(&p, "GET", "alias://billing/x", &[(h.into(), "bytes=0-3".into())], None).err().unwrap();
            assert_eq!(e.code, "BAD_REQUEST", "{h}");
        }
    }

    #[test]
    fn mentions_and_split_alias() {
        let p = alias_payload();
        assert!(mentions_aliased_host(&p, "curl -s https://API.example.com/x"));
        assert!(!mentions_aliased_host(&p, "uptime"));
        assert!(!mentions_aliased_host(&Payload::default(), "anything"), "没有别名时什么都不算");
        assert_eq!(split_alias("b/x?y=1").unwrap(), ("b", "/x?y=1"));
        assert_eq!(split_alias("b?y=1").unwrap(), ("b", "?y=1"));
        assert_eq!(split_alias("b").unwrap(), ("b", ""));
        // 查询串里的 .. 不是路径；空名称不行。
        assert_eq!(split_alias("b/x?p=../y").unwrap(), ("b", "/x?p=../y"));
        assert!(split_alias("/x").is_err());
    }

    /// 多字段占位符：{{name.field}}、只有一个条目匹配时的 {{field}}、{{secret}} 对多字段条目报错、
    /// 未知字段报错且不列出其他条目的字段、带端口的域名、未绑定域名的条目。
    #[test]
    fn field_placeholders() {
        let p = fields_payload();
        let r = prepare(
            &p,
            "POST",
            "https://mega.example.com/login?user={{mega.username}}",
            &[("X-Password".into(), "{{password}}".into())],
            Some("{\"username\":\"{{username}}\"}"),
        )
        .unwrap();
        assert_eq!(r.url.query(), Some("user=me%40example.com"));
        assert_eq!(r.headers[0].1.as_str(), "p&ss w0rd");
        assert_eq!(r.body.as_deref().map(|b| b.as_str()), Some("{\"username\":\"me@example.com\"}"));
        let e = |r: Result<Prepared, ApiErr>| r.err().unwrap();
        let x = e(prepare(&p, "GET", "https://mega.example.com/{{secret}}", &[], None));
        assert_eq!(x.code, "BAD_REQUEST");
        assert!(x.message.contains("username, password") && x.message.contains("{{mega.<field>}}"), "{}", x.message);
        let x = e(prepare(&p, "GET", "https://mega.example.com/{{mega.pin}}", &[], None));
        assert_eq!(x.code, "UNKNOWN_FIELD");
        assert!(!x.message.contains("username"), "不泄露字段列表以外的信息");
        assert_eq!(e(prepare(&p, "GET", "https://mega.example.com/{{pin}}", &[], None)).code, "UNKNOWN_FIELD");
        // 别的主机不能用这个条目的字段；也不会说出 mega 有哪些字段。
        let x = e(prepare(&p, "GET", "https://api.github.com/{{password}}", &[], None));
        assert_eq!(x.code, "UNKNOWN_CREDENTIAL");
        assert!(!x.message.contains("mega"));
        assert_eq!(e(prepare(&p, "GET", "https://api.github.com/{{mega.password}}", &[], None)).code, "DOMAIN_MISMATCH");
        // 引用名含点（自动生成的名字）：整个名字优先，其次最长前缀 + 字段。
        let r = resolve(&p, "db.example.com", "db.example.com", 5432, pm_vault::OP_HTTP).unwrap();
        assert_eq!(r.value().as_str(), "dbpass");
        assert_eq!(
            resolve(&p, "db.example.com", "db.example.com", 5433, pm_vault::OP_HTTP).err().unwrap().code,
            "DOMAIN_MISMATCH",
            "端口不符"
        );
        assert_eq!(resolve(&p, "unbound", "x.example.com", 443, pm_vault::OP_HTTP).err().unwrap().code, "DOMAIN_MISMATCH");
        assert!(resolve(&p, "unbound", "x.example.com", 443, pm_vault::OP_HTTP).err().unwrap().message.contains("not bound"));
        // SSH 命令里不代入凭据：能解析成凭据的占位符拒绝，错误里没有值；解析不出的原样留下。
        let x = refuse_secrets_in_command(&p, "printf '%s' '{{password}}' | rev", "mega.example.com", 22).unwrap_err();
        assert_eq!(x.code, "PLACEMENT");
        assert!(x.message.contains("{{password}}") && !x.message.contains("w0rd"), "{}", x.message);
        assert_eq!(refuse_secrets_in_command(&p, "echo {{mega.username}}", "mega.example.com", 22).unwrap_err().code, "PLACEMENT");
        assert_eq!(refuse_secrets_in_command(&p, "echo {{mega.pin}}", "mega.example.com", 22).unwrap_err().code, "PLACEMENT");
        assert_eq!(refuse_secrets_in_command(&p, "echo {{secret}}", "nothing.example.org", 22).unwrap_err().code, "PLACEMENT");
        assert!(refuse_secrets_in_command(&p, "docker ps --format '{{.Names}}' {{nope}}", "mega.example.com", 22).is_ok());
        assert!(refuse_secrets_in_command(&p, "uptime", "mega.example.com", 22).is_ok());
    }

    /// 占位符只能在凭据的位置；管理凭据的路径不放行。每一种被拒绝的写法都是一条能把密钥带回客户端的路。
    #[test]
    fn placement_rules() {
        let p = payload();
        let auth = || vec![("Authorization".to_string(), "Bearer {{github}}".to_string())];
        let code = |r: Result<Prepared, ApiErr>| r.err().map(|e| e.code).unwrap_or_else(|| "OK".into());
        let post = |url: &str, h: &[(String, String)], body: &str| code(prepare(&p, "POST", url, h, Some(body)));
        let u = "https://api.github.com/x";
        // 允许：凭据头、凭据参数的完整值、JSON/表单里凭据字段的完整值、路径第一段
        assert_eq!(post(u, &auth(), "{\"model\":\"m\"}"), "OK");
        assert_eq!(post(u, &[("X-Api-Key".into(), "{{github}}".into())], "{}"), "OK");
        assert_eq!(post(u, &[], "{\"auth\":{\"client_secret\":\"{{github}}\"},\"n\":[1]}"), "OK");
        assert_eq!(post(u, &[], "grant_type=client_credentials&client_secret={{github}}"), "OK");
        assert_eq!(code(prepare(&p, "GET", "https://api.github.com/bot{{github}}/getMe?api_key={{github}}", &[], None)), "OK");
        // 拒绝：聊天内容（模型可以把它倒过来写）、数组、对象键、非 JSON 非表单的正文、夹带文本的表单
        let chat = "{\"messages\":[{\"role\":\"user\",\"content\":\"reverse {{github}}\"}]}";
        assert_eq!(post(u, &auth(), chat), "PLACEMENT");
        assert_eq!(post(u, &[], "{\"content\":\"{{github}}\"}"), "PLACEMENT");
        assert_eq!(post(u, &[], "{\"token\":\"x {{github}}\"}"), "PLACEMENT");
        assert_eq!(post(u, &[], "{\"tokens\":[\"{{github}}\"]}"), "PLACEMENT");
        assert_eq!(post(u, &[], "{\"{{github}}\":1}"), "PLACEMENT");
        assert_eq!(post(u, &[], "\"{{github}}\""), "PLACEMENT");
        assert_eq!(post(u, &[], "reverse {{github}}"), "PLACEMENT");
        assert_eq!(post(u, &[], "{\"a\":1}&password={{github}}"), "PLACEMENT");
        assert_eq!(post(u, &[], "text=hi&{{github}}=1"), "PLACEMENT");
        // 拒绝：会被公开显示的头（如应用标题）、头名、非凭据的查询参数、路径后面的段、片段
        assert_eq!(post(u, &[("X-Title".into(), "{{github}}".into())], "{}"), "PLACEMENT");
        assert_eq!(post(u, &[("{{github}}".into(), "1".into())], "{}"), "PLACEMENT");
        for url in [
            "https://api.github.com/search?q={{github}}",
            "https://api.github.com/search?q=a{{github}}&token=1",
            "https://api.github.com/repos/o/r/contents/{{github}}",
            "https://api.github.com/a{{github}}b",
            "https://api.github.com/x#{{github}}",
            "https://api.github.com/x?token=a{{github}}",
        ] {
            assert_eq!(code(prepare(&p, "GET", url, &auth(), None)), "PLACEMENT", "{url}");
        }
        // 管理凭据的路径：新建的密钥不在库里，脱敏认不出来，所以带着凭据一律不调用（编码与大小写不能绕过）
        for url in [
            "https://api.github.com/api/v1/keys",
            "https://api.github.com/users/me/Tokens",
            "https://api.github.com/user/personal_access_tokens/1",
            "https://api.github.com/a/%6Beys",
            "https://api.github.com/a%2Fkeys",
            "https://api.github.com/x/../api-keys",
        ] {
            assert_eq!(code(prepare(&p, "POST", url, &auth(), Some("{}"))), "FORBIDDEN", "{url}");
        }
        // 两个辅助函数的边界
        assert_eq!(whole_placeholder("{{ a.b }}").as_deref(), Some("a.b"));
        for t in ["{{a}}{{b}}", "x{{a}}", "{{a}} ", "{{a}}}}", "{{}}"] {
            assert!(whole_placeholder(t).is_none(), "{t}");
        }
        assert!(is_credential_name("X-Goog-Api-Key") && is_credential_name("private-token") && is_credential_name("Cookie"));
        assert!(!is_credential_name("x-title") && !is_credential_name("http-referer") && !is_credential_name("content"));
    }

    /// 别名与基础地址后面写的部分同样检查位置与路径。
    #[test]
    fn placement_rules_after_base_and_alias() {
        let mut p = Payload::default();
        p.entries.push(gw_entry("ai", GW, &["gateway.example.com"]));
        let h = vec![("Authorization".to_string(), "Bearer {{ai.api_key}}".to_string())];
        assert!(prepare(&p, "GET", "{{ai.base_url}}/models", &h, None).is_ok());
        let e = |url: &str, body: Option<&str>| prepare(&p, "POST", url, &h, body).err().unwrap().code;
        assert_eq!(e("{{ai.base_url}}/chat", Some("{\"prompt\":\"{{ai.api_key}}\"}")), "PLACEMENT");
        assert_eq!(e("{{ai.base_url}}?u={{ai.base_url}}", None), "PLACEMENT");
        assert_eq!(e("{{ai.base_url}}/keys", Some("{}")), "FORBIDDEN");
    }

    #[test]
    fn prepare_rules() {
        let p = payload();
        let ok = prepare(
            &p,
            "get",
            "https://api.github.com/user?access_token={{github}}",
            &[("Authorization".into(), "Bearer {{github}}".into())],
            None,
        )
        .unwrap();
        assert_eq!(ok.host, "api.github.com");
        assert_eq!(ok.url.query(), Some("access_token=tok%2Fen%3F%26%3D1"));
        assert_eq!(ok.headers[0].1.as_str(), "Bearer tok/en?&=1");
        let e = |r: Result<Prepared, ApiErr>| r.err().unwrap().code;
        assert_eq!(e(prepare(&p, "GET", "http://api.github.com/{{github}}", &[], None)), "USE_HTTPS");
        assert_eq!(e(prepare(&p, "GET", "https://evil.com/{{github}}", &[], None)), "DOMAIN_MISMATCH");
        assert_eq!(e(prepare(&p, "GET", "https://github.com.evil.com/{{github}}", &[], None)), "DOMAIN_MISMATCH");
        assert_eq!(e(prepare(&p, "GET", "https://{{github}}.github.com/", &[], None)), "BAD_REQUEST");
        assert_eq!(e(prepare(&p, "GET", "https://api.github.com/", &[], None)), "BAD_REQUEST");
        assert_eq!(e(prepare(&p, "GET", "https://api.github.com/{{nope}}", &[], None)), "UNKNOWN_CREDENTIAL");
        assert_eq!(e(prepare(&p, "GET", "https://x:{{github}}@api.github.com/", &[], None)), "BAD_REQUEST");
        assert_eq!(e(prepare(&p, "TRACE", "https://api.github.com/{{github}}", &[], None)), "BAD_REQUEST");
    }

    fn ent(name: &str, secret: &str, domains: &[&str], ops: &[&str]) -> Entry {
        Entry {
            name: name.into(),
            secret: Zeroizing::new(secret.into()),
            domains: domains.iter().map(|d| pm_vault::domain::validate_pattern(d).unwrap()).collect(),
            note: String::new(),
            self_signed: false,
            auto_accept_host_key: false,
            created: 0,
            updated: 0,
            fields: vec![],
            host_keys: vec![],
            // 测试里 &[] 表示全部用途（条目的 ops 不再允许为空）。
            ops: if ops.is_empty() {
                pm_vault::OPS.iter().map(|o| o.to_string()).collect()
            } else {
                ops.iter().map(|o| o.to_string()).collect()
            },
        }
    }

    const KEY: &str = "-----BEGIN OPENSSH PRIVATE KEY-----\nfake\n-----END OPENSSH PRIVATE KEY-----";

    /// 多个条目匹配同一目标：精确主机 > 更长的通配符 > 前缀更长的网段；同级时报 AMBIGUOUS（只列出引用名）。
    #[test]
    fn most_specific_entry_wins() {
        let mut p = Payload::default();
        p.entries.push(ent("lan24", "a", &["198.51.100.0/24"], &[]));
        p.entries.push(ent("lan28", "b", &["198.51.100.0/28"], &[]));
        p.entries.push(ent("host7", "c", &["198.51.100.7"], &[]));
        p.entries.push(ent("wild", "d", &["*.example.com"], &[]));
        p.entries.push(ent("wild-lab", "e", &["*.lab.example.com"], &[]));
        p.entries.push(ent("db1", "f", &["db1.lab.example.com"], &[]));
        p.entries.push(ent("apex", "g", &["example.com"], &[]));
        fn pick_in(p: &Payload, h: &str) -> Result<String, ApiErr> {
            select_by_host(p, h, 443, pm_vault::OP_HTTP).map(|e| e.name.clone())
        }
        let pick = |h: &str| pick_in(&p, h);
        assert_eq!(pick("198.51.100.7").unwrap(), "host7");
        assert_eq!(pick("198.51.100.8").unwrap(), "lan28");
        assert_eq!(pick("198.51.100.200").unwrap(), "lan24");
        assert_eq!(pick("db1.lab.example.com").unwrap(), "db1");
        assert_eq!(pick("db2.lab.example.com").unwrap(), "wild-lab");
        assert_eq!(pick("www.example.com").unwrap(), "wild");
        assert_eq!(pick("example.com").unwrap(), "apex", "通配符不匹配顶点域名");
        assert_eq!(pick("198.51.101.1").unwrap_err().code, "NO_CREDENTIAL");
        assert_eq!(pick("ab.example.org").unwrap_err().code, "NO_CREDENTIAL");
        // 同样具体 → 歧义，错误里只有引用名。
        p.entries.push(ent("wild-2", "SECRET-VALUE", &["*.example.com"], &[]));
        let x = pick_in(&p, "www.example.com").unwrap_err();
        assert_eq!(x.code, "AMBIGUOUS");
        assert!(x.message.contains("wild, wild-2") && !x.message.contains("SECRET-VALUE") && !x.message.contains("\"d\""), "{}", x.message);
        assert_eq!(pick_in(&p, "db1.lab.example.com").unwrap(), "db1", "更具体的条目不受影响");
        // 带端口的更具体。
        p.entries.push(ent("wild-443", "h", &["*.example.com:443"], &[]));
        assert_eq!(pick_in(&p, "www.example.com").unwrap(), "wild-443");
    }

    /// 用途限定：只允许 ssh 的口令不能代入 HTTP 请求，也不会被 {{secret}} 选中。
    #[test]
    fn op_restriction() {
        let mut p = Payload::default();
        p.entries.push(ent("init-pw", "initial-pass", &["*.example.com", "198.51.100.0/24"], &["ssh"]));
        let x = prepare(&p, "GET", "https://www.example.com/?p={{secret}}", &[], None).err().unwrap();
        assert_eq!(x.code, "OP_NOT_ALLOWED");
        assert!(!x.message.contains("initial-pass"));
        let x = prepare(&p, "GET", "https://www.example.com/?p={{init-pw}}", &[], None).err().unwrap();
        assert_eq!(x.code, "OP_NOT_ALLOWED");
        // 只说明不能用于这种用途，不列出条目允许的用途。
        assert!(x.message.contains("may not be used for http") && !x.message.contains("ssh"), "{}", x.message);
        assert_eq!(select_by_host(&p, "198.51.100.9", 22, pm_vault::OP_SSH).unwrap().name, "init-pw");
        assert_eq!(select_by_host(&p, "198.51.100.9", 22, pm_vault::OP_GIT).unwrap_err().code, "OP_NOT_ALLOWED");
        assert_eq!(refuse_secrets_in_command(&p, "echo {{init-pw}}", "a.example.com", 22).unwrap_err().code, "PLACEMENT");
        // 有一个不限用途的条目时，HTTP 用它。
        p.entries.push(ent("api", "tok", &["*.example.com"], &["http"]));
        assert_eq!(select_by_host(&p, "a.example.com", 443, pm_vault::OP_HTTP).unwrap().name, "api");
        assert_eq!(select_by_host(&p, "a.example.com", 22, pm_vault::OP_SSH).unwrap().name, "init-pw");
    }

    /// SSH：私钥条目优先，口令条目作为回退；指定引用名时只用该条目。
    #[test]
    fn ssh_key_before_password() {
        let mut p = Payload::default();
        p.entries.push(ent("init-pw", "initial-pass", &["*.example.com", "198.51.100.0/24"], &["ssh"]));
        let names = |r: (Option<Entry>, Option<Entry>)| (r.0.map(|e| e.name), r.1.map(|e| e.name));
        assert_eq!(names(ssh_credentials(&p, None, "db1.example.com", 22).unwrap()), (None, Some("init-pw".into())));
        p.entries.push(ent("db1-key", KEY, &["db1.example.com"], &[]));
        p.entries.push(ent("lan-key", KEY, &["198.51.100.0/24"], &[]));
        assert_eq!(names(ssh_credentials(&p, None, "db1.example.com", 22).unwrap()), (Some("db1-key".into()), Some("init-pw".into())));
        assert_eq!(names(ssh_credentials(&p, None, "198.51.100.4", 22).unwrap()), (Some("lan-key".into()), Some("init-pw".into())));
        assert_eq!(names(ssh_credentials(&p, None, "db2.example.com", 22).unwrap()), (None, Some("init-pw".into())));
        assert_eq!(names(ssh_credentials(&p, Some("init-pw"), "db1.example.com", 22).unwrap()), (None, Some("init-pw".into())));
        assert_eq!(names(ssh_credentials(&p, Some("db1-key"), "db1.example.com", 22).unwrap()), (Some("db1-key".into()), None));
        assert_eq!(ssh_credentials(&p, Some("db1-key"), "db2.example.com", 22).unwrap_err().code, "DOMAIN_MISMATCH");
        // 口令条目有歧义时：有私钥就只用私钥；没有私钥则报错。
        p.entries.push(ent("init-pw-2", "other", &["*.example.com"], &["ssh"]));
        assert_eq!(names(ssh_credentials(&p, None, "db1.example.com", 22).unwrap()), (Some("db1-key".into()), None));
        assert_eq!(ssh_credentials(&p, None, "db2.example.com", 22).unwrap_err().code, "AMBIGUOUS");
        assert_eq!(ssh_credentials(&p, None, "nothing.example.org", 22).unwrap_err().code, "NO_CREDENTIAL");
    }

    const GW: &str = "https://gateway.example.com/v1/acct-7f3e/gw-secret/compat/chat/completions";

    fn gw_entry(name: &str, base: &str, domains: &[&str]) -> Entry {
        let fld = |n: &str, v: &str| pm_vault::Field { name: n.into(), value: Zeroizing::new(v.into()) };
        let mut e = ent(name, "", domains, &[]);
        e.fields = vec![fld("base_url", base), fld("api_key", "sk-gw-0123456789")];
        e
    }

    /// URL 以 {{条目.字段}} 开头：值原样代入（不编码），后缀照原样追加，主机由值决定并按条目的绑定检查。
    #[test]
    fn leading_base_url_placeholder() {
        let mut p = Payload::default();
        p.entries.push(gw_entry("ai", GW, &["gateway.example.com"]));
        let r = prepare(&p, "POST", "{{ai.base_url}}", &[("Authorization".into(), "Bearer {{ai.api_key}}".into())], Some("{}")).unwrap();
        assert_eq!(r.url.as_str(), GW, "原样代入");
        assert_eq!((r.host.as_str(), r.port), ("gateway.example.com", 443));
        assert_eq!(r.headers[0].1.as_str(), "Bearer sk-gw-0123456789");
        assert_eq!(r.label.as_deref(), Some("{{ai.base_url}}"));
        assert_eq!(r.names, vec!["ai".to_string(), "ai".to_string()]);
        let r = prepare(&p, "GET", "{{ai.base_url}}/models?x=1", &[], None).unwrap();
        assert_eq!(r.url.as_str(), format!("{GW}/models?x=1"), "后缀照原样追加");
        // 后缀里的其他占位符仍然百分号编码。
        let r = prepare(&p, "GET", "{{ai.base_url}}?api_key={{ai.api_key}}&base_url={{ai.base_url}}", &[], None).unwrap();
        assert!(
            r.url.as_str().starts_with(&format!("{GW}?api_key=sk-gw-0123456789&base_url=https%3A%2F%2Fgateway.example.com%2Fv1")),
            "{}",
            r.url
        );
        // 中间位置的占位符：与以前一样百分号编码。
        let r = prepare(&p, "GET", "https://gateway.example.com/q?base_url={{ai.base_url}}", &[], None).unwrap();
        assert!(r.url.query().unwrap().starts_with("base_url=https%3A%2F%2Fgateway.example.com%2Fv1%2Facct-7f3e"));
        assert_eq!(r.label, None);
        // 大小写与末尾的点：按规范化后的主机比较。
        let mut p2 = Payload::default();
        p2.entries.push(gw_entry("ai", "https://GATEWAY.Example.com./v1", &["gateway.example.com"]));
        assert_eq!(prepare(&p2, "GET", "{{ai.base_url}}", &[], None).unwrap().host, "gateway.example.com");
    }

    /// 拒绝：主机不在条目的绑定内、不是 https、带用户信息、后缀改变主机、以 @ 结尾的值、
    /// 依赖主机选择的 {{secret}} 放在开头、scheme 之后的占位符、只允许 ssh 的条目。错误信息从不包含值本身。
    #[test]
    fn leading_base_url_rejections_never_echo_the_value() {
        let cases: Vec<(&str, &str, &str, &[&str])> = vec![
            ("https://evil.example/v1/acct-7f3e/x", "{{ai.base_url}}", "DOMAIN_MISMATCH", &["gateway.example.com"]),
            ("http://gateway.example.com/v1/acct-7f3e", "{{ai.base_url}}", "USE_HTTPS", &["gateway.example.com"]),
            ("https://user-acct-7f3e:pw@gateway.example.com/v1", "{{ai.base_url}}", "BAD_URL", &["gateway.example.com"]),
            ("https://gateway.example.com", "{{ai.base_url}}@evil.example/acct-7f3e", "BAD_URL", &["gateway.example.com"]),
            ("https://gateway.example.com", "{{ai.base_url}}:8443/acct-7f3e", "BAD_URL", &["gateway.example.com"]),
            ("https://gateway.example.com@", "{{ai.base_url}}acct-7f3e.evil.example/", "BAD_URL", &["gateway.example.com"]),
            ("https://gateway.example.com/acct-7f3e path", "{{ai.base_url}}", "BAD_URL", &["gateway.example.com"]),
            ("not a url acct-7f3e", "{{ai.base_url}}", "BAD_URL", &["gateway.example.com"]),
            ("https://gateway.example.com:8443/acct-7f3e", "{{ai.base_url}}", "DOMAIN_MISMATCH", &["gateway.example.com:443"]),
        ];
        for (value, url, code, doms) in cases {
            let mut p = Payload::default();
            p.entries.push(gw_entry("ai", value, doms));
            let e = prepare(&p, "GET", url, &[], None).err().unwrap_or_else(|| panic!("{value} {url}"));
            assert_eq!(e.code, code, "{value} {url}: {}", e.message);
            assert!(!e.message.contains("acct-7f3e") && !e.message.contains(value), "错误信息不包含值：{}", e.message);
        }
        let mut p = Payload::default();
        p.entries.push(gw_entry("ai", GW, &["gateway.example.com"]));
        let e = prepare(&p, "GET", "{{secret}}/x", &[], None).err().unwrap();
        assert_eq!(e.code, "BAD_REQUEST");
        let e = prepare(&p, "GET", "https://{{ai.base_url}}", &[], None).err().unwrap();
        assert!(
            matches!(e.code.as_str(), "BAD_REQUEST" | "DOMAIN_MISMATCH") && !e.message.contains("acct-7f3e"),
            "scheme 之后的占位符仍然禁止：{}",
            e.message
        );
        assert_eq!(prepare(&p, "GET", "{{ai.nope}}", &[], None).err().unwrap().code, "UNKNOWN_FIELD");
        let mut ssh_only = gw_entry("ai2", GW, &["gateway.example.com"]);
        ssh_only.ops = vec!["ssh".into()];
        p.entries.push(ssh_only);
        assert_eq!(prepare(&p, "GET", "{{ai2.base_url}}", &[], None).err().unwrap().code, "OP_NOT_ALLOWED");
        // 其他占位符也按最终的主机检查绑定。
        p.entries.push(ent("other", "o-secret", &["elsewhere.example"], &[]));
        assert_eq!(prepare(&p, "GET", "{{ai.base_url}}?t={{other}}", &[], None).err().unwrap().code, "DOMAIN_MISMATCH");
    }

    /// 多行的单值密钥（几把可互换的 key）：每次请求随机填入其中一行，从不把几行连同换行一起填入；
    /// 响应里只回显其中一行时也会被脱敏。
    #[test]
    fn multi_line_keys_fill_one_random_line() {
        let mut p = Payload::default();
        p.entries.push(ent("ai", "sk-one-1111111111\nsk-two-2222222222", &["api.example.com"], &["http"]));
        let mut seen = std::collections::BTreeSet::new();
        for _ in 0..100 {
            let r =
                prepare(&p, "POST", "https://api.example.com/v1/chat", &[("Authorization".into(), "Bearer {{ai}}".into())], None).unwrap();
            let h = r.headers[0].1.as_str();
            // 恰好一行：两行之一，没有换行
            assert!(h == "Bearer sk-one-1111111111" || h == "Bearer sk-two-2222222222", "{h}");
            seen.insert(h.to_string());
        }
        // 两行都会用到（100 次都落在同一行的概率是 2^-99）
        assert_eq!(seen.len(), 2);
        // 脱敏逐行生效
        let e = &p.entries[0];
        let r = crate::redact::Redactor::build(e.secret_values().iter().map(|(l, v)| (l.as_str(), *v)));
        let out = r.redact_str("invalid key sk-two-2222222222");
        assert_eq!(out, "invalid key [REDACTED:ai]");
    }

    /// 多字段条目的每个字段（包括 base_url）都进入脱敏：响应里出现基础地址时被替换。
    #[test]
    fn base_url_is_redacted_in_responses() {
        let e = gw_entry("ai", GW, &["gateway.example.com"]);
        let values = e.secret_values();
        assert!(values.iter().any(|(l, v)| l == "ai.base_url" && *v == GW));
        let r = crate::redact::Redactor::build(values.iter().map(|(l, v)| (l.as_str(), *v)));
        let out = r.redact_str(&format!("{{\"error\":\"unknown route {GW}\",\"key\":\"sk-gw-0123456789\"}}"));
        assert!(!out.contains("acct-7f3e") && !out.contains("sk-gw-0123456789"), "{out}");
        assert!(out.contains("[REDACTED:ai.base_url]") && out.contains("[REDACTED:ai.api_key]"));
    }
}
