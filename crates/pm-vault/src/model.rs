//! 库内数据模型（整体加密保存）。

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::domain;

pub fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// 多字段条目中的一个字段（例如 `username`、`password`）。值只写不读。
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Field {
    pub name: String,
    pub value: Zeroizing<String>,
}

impl std::fmt::Debug for Field {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Field").field("name", &self.name).field("value", &"<redacted>").finish()
    }
}

/// 条目：名称 + 密钥（单个值，或有序的命名字段）+ 域名（+ 可选说明与高级选项）。
#[derive(Clone, Serialize, Deserialize)]
pub struct Entry {
    pub name: String,
    pub secret: Zeroizing<String>,
    pub domains: Vec<String>,
    #[serde(default)]
    pub note: String,
    /// 自签证书：不走公共 CA，改用首次连接时记录的证书公钥指纹。
    #[serde(default)]
    pub self_signed: bool,
    /// 私钥条目：主机密钥变更时自动接受。
    #[serde(default)]
    pub auto_accept_host_key: bool,
    pub created: u64,
    pub updated: u64,
    /// 多字段条目（非空时 `secret` 为空）。库文件 v2 载荷新增，旧库读入时为空。
    pub fields: Vec<Field>,
    /// SSH 私钥条目：允许 ssh-agent 桥代为签名的主机密钥指纹（`SHA256:…`）。v2 新增。
    pub host_keys: Vec<String>,
    /// 允许的用途（[`OPS`]：`http`、`ssh`、`git`）；为空表示什么都不允许。v2 新增。
    /// 例如只用于 SSH 登录的初始口令设为 `ssh`，就不会被代入 HTTP 请求。`ssh` 包括 scp / sftp 与 ssh-agent 桥。
    pub ops: Vec<String>,
}

impl std::fmt::Debug for Entry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Entry")
            .field("name", &self.name)
            .field("secret", &"<redacted>")
            .field("fields", &self.fields.iter().map(|x| x.name.as_str()).collect::<Vec<_>>())
            .field("domains", &self.domains)
            .finish()
    }
}

/// 0.1.0 的条目结构（库文件 v1 载荷），只用于读取旧库。
#[derive(Clone, Serialize, Deserialize)]
pub struct EntryV1 {
    pub name: String,
    pub secret: Zeroizing<String>,
    pub domains: Vec<String>,
    #[serde(default)]
    pub note: String,
    #[serde(default)]
    pub self_signed: bool,
    #[serde(default)]
    pub auto_accept_host_key: bool,
    pub created: u64,
    pub updated: u64,
}

impl From<EntryV1> for Entry {
    fn from(e: EntryV1) -> Self {
        Self {
            name: e.name,
            secret: e.secret,
            domains: e.domains,
            note: e.note,
            self_signed: e.self_signed,
            auto_accept_host_key: e.auto_accept_host_key,
            created: e.created,
            updated: e.updated,
            fields: Vec::new(),
            host_keys: Vec::new(),
            ops: Vec::new(),
        }
    }
}

/// 条目可限定的用途。
pub const OPS: [&str; 3] = ["http", "ssh", "git"];
pub const OP_HTTP: &str = "http";
pub const OP_SSH: &str = "ssh";
pub const OP_GIT: &str = "git";

/// 主机密钥指纹：`SHA256:` + 43 个 base64 字符（OpenSSH 格式）。
pub fn validate_host_key_fp(fp: &str) -> Result<(), String> {
    let ok =
        fp.strip_prefix("SHA256:").is_some_and(|b| b.len() == 43 && b.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'+' || c == b'/'));
    if ok { Ok(()) } else { Err("主机密钥指纹格式无效（应为 SHA256:… ，可用 ssh-keygen -lf 查看）".into()) }
}

/// 字段名：1~64 个字符，字母、数字、`_`、`-`（不含 `.`，因为 `{{条目.字段}}` 用点分隔）。
pub fn validate_field_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > 64 {
        return Err("字段名长度必须为 1~64 个字符".into());
    }
    if name == AUTO_PLACEHOLDER {
        return Err(format!("\"{AUTO_PLACEHOLDER}\" 不能用作字段名"));
    }
    if !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-') {
        return Err("字段名只能包含字母、数字、_、-".into());
    }
    Ok(())
}

impl Entry {
    /// 条目是否允许用于该用途。`ops` 为空表示**什么都不允许**：空集合从不等于"全部"
    /// （OpenSSH 10.3 改掉的同类语义：空 principals 曾匹配任何用户）。旧库的空 `ops` 由 [`Payload::migrate_ops`] 显式化。
    pub fn allows(&self, op: &str) -> bool {
        self.ops.iter().any(|o| o == op)
    }

    /// 密钥内容看起来是 SSH/PEM 私钥。
    pub fn is_private_key(&self) -> bool {
        let s = self.secret.trim_start();
        self.fields.is_empty() && s.starts_with("-----BEGIN") && s.contains("PRIVATE KEY-----")
    }

    pub fn field(&self, name: &str) -> Option<&Field> {
        self.fields.iter().find(|f| f.name == name)
    }

    /// 用于登录（SSH 口令、sudo）的口令：单值条目是整个密钥；多字段条目是名为 `password` 的字段。
    pub fn password(&self) -> Option<&str> {
        if self.fields.is_empty() { Some(self.secret.as_str()) } else { self.field("password").map(|f| f.value.as_str()) }
    }

    /// 所有需要脱敏的值：(标签, 值)。单值条目标签为引用名，字段为 `引用名.字段`。
    /// 多行的值逐行脱敏由 `redact::variants` 负责。
    pub fn secret_values(&self) -> Vec<(String, &str)> {
        if self.fields.is_empty() {
            vec![(self.name.clone(), self.secret.as_str())]
        } else {
            self.fields.iter().map(|f| (format!("{}.{}", self.name, f.name), f.value.as_str())).collect()
        }
    }
}

/// 值里可供使用的行：多行口令（例如几把可以互换的 API key，网页里"新增一行"得到）每一非空行是一个候选；
/// PEM 私钥是一个整体，不拆行。全是空白时没有候选。
pub fn value_lines(value: &str) -> Vec<&str> {
    // PEM（私钥、证书）整体使用
    if value.trim_start().starts_with("-----BEGIN") {
        return vec![value];
    }
    // 其余按行拆开（`lines` 去掉 \n 与 \r\n），跳过空白行；行内的空格原样保留
    value.lines().filter(|l| !l.trim().is_empty()).collect()
}

/// 用随机数 `r` 从候选行里取一行：没有候选时原样返回整个值。
pub fn pick_line(value: &str, r: u64) -> &str {
    let lines = value_lines(value);
    match lines.len() {
        // 空值或全是空白：原样返回（调用方会按空值处理）
        0 => value,
        // r 对行数取模；行数很小，取模偏差可以忽略（这里只是在几把 key 之间分摊，不是生成密钥）
        n => lines[(r % n as u64) as usize],
    }
}

/// 每次使用凭据时取的值：只有一行时就是这一行；多行时随机取一行（操作系统 CSPRNG），绝不把几行一起发出去。
pub fn pick_value(value: &str) -> Zeroizing<String> {
    // 读 8 个随机字节；万一失败就用第一行（只影响分摊，不影响安全）
    let mut b = [0u8; 8];
    let r = if getrandom::fill(&mut b).is_ok() { u64::from_le_bytes(b) } else { 0 };
    Zeroizing::new(pick_line(value, r).to_string())
}

/// 自动选择凭据的占位符：`{{secret}}` 表示"与目标主机匹配的那个凭据"。
pub const AUTO_PLACEHOLDER: &str = "secret";

/// 引用名（内部标识）：1~64 个字符，只允许字母、数字、`_`、`-`、`.`。
/// 用户不需要填写：留空时按第一个域名自动生成（见 [`auto_name`]）。
pub fn validate_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > 64 {
        return Err("名称长度必须为 1~64 个字符".into());
    }
    if name == AUTO_PLACEHOLDER {
        return Err(format!("\"{AUTO_PLACEHOLDER}\" 是保留字（{{{{{AUTO_PLACEHOLDER}}}}} 表示按主机自动选择凭据）"));
    }
    if !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.') {
        return Err("名称只能包含字母、数字、_、-、.".into());
    }
    Ok(())
}

/// 按第一个域名生成引用名（如 `*.github.com` → `github.com`），与已有名称冲突时追加 `-2`、`-3`……
pub fn auto_name(domains: &[String], taken: &[&str]) -> String {
    let base: String = domains
        .first()
        .map(|d| {
            d.trim_start_matches("*.").chars().map(|c| if c.is_ascii_alphanumeric() || c == '.' || c == '-' { c } else { '-' }).collect()
        })
        .filter(|s: &String| !s.is_empty())
        .unwrap_or_else(|| "credential".into());
    let base: String = base.chars().take(56).collect();
    let base = if base == AUTO_PLACEHOLDER { format!("{base}-1") } else { base };
    if !taken.contains(&base.as_str()) {
        return base;
    }
    (2..).map(|i| format!("{base}-{i}")).find(|n| !taken.contains(&n.as_str())).unwrap()
}

/// 校验并规范化条目（名称、密钥或字段、域名）。
/// 没有域名的条目是允许的：会保存，但在添加域名之前 Agent 无法使用（列表中显示"未绑定域名"）。
pub fn validate_entry(e: &mut Entry) -> Result<(), String> {
    validate_name(&e.name)?;
    if e.fields.is_empty() {
        if e.secret.is_empty() {
            return Err("密钥不能为空".into());
        }
    } else {
        if !e.secret.is_empty() {
            return Err("多字段条目不能同时有单独的密钥".into());
        }
        let mut seen: Vec<&str> = Vec::new();
        for f in &e.fields {
            validate_field_name(&f.name)?;
            if f.value.is_empty() {
                return Err(format!("字段 {} 的值不能为空", f.name));
            }
            if seen.contains(&f.name.as_str()) {
                return Err(format!("字段 {} 重复", f.name));
            }
            seen.push(&f.name);
        }
    }
    for h in &e.host_keys {
        validate_host_key_fp(h)?;
    }
    let mut ops: Vec<String> = Vec::new();
    for o in &e.ops {
        let o = o.trim().to_ascii_lowercase();
        if !OPS.contains(&o.as_str()) {
            return Err(format!("未知的用途 {o}（可用：{}）", OPS.join("、")));
        }
        if !ops.contains(&o) {
            ops.push(o);
        }
    }
    if ops.is_empty() {
        return Err(format!("至少选择一种用途（{}）", OPS.join("、")));
    }
    ops.sort_by_key(|o| OPS.iter().position(|x| x == o));
    e.ops = ops;
    let mut out = Vec::new();
    for d in &e.domains {
        let v = domain::validate_pattern(d).map_err(|err| err.to_string())?;
        if !out.contains(&v) {
            out.push(v);
        }
    }
    e.domains = out;
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum PinKind {
    Ssh,
    Https,
}

/// 首次连接时记录的主机指纹（SSH 主机密钥或自签证书公钥）。
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Pin {
    pub kind: PinKind,
    /// `host:port`
    pub host_port: String,
    pub algo: String,
    /// `SHA256:<base64>` 格式。
    pub fingerprint: String,
    pub first_seen: u64,
}

/// Agent 访问令牌（只保存 SHA-256）。令牌保存在库外的 `tokens.json` 中，
/// 这样库处于锁定状态时也能识别合法令牌，并给出"请解锁"的提示（令牌本身有 256 bit 熵，哈希不可逆）。
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Token {
    pub id: String,
    pub label: String,
    pub hash: [u8; 32],
    pub created: u64,
    pub last_used: Option<u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Settings {
    /// 空闲多少小时后自动锁定；0 表示不自动锁定。
    pub auto_lock_hours: u32,
}

impl Default for Settings {
    fn default() -> Self {
        Self { auto_lock_hours: 12 }
    }
}

/// URL 别名：Agent 只用 `alias://名称/路径`，服务器代入真实地址；这台主机不能再被直接访问，真实地址也不会出现在给 Agent 的结果里。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Alias {
    pub name: String,
    /// 规范形式：`https://主机[:端口][/路径]`（没有末尾的 `/`、查询串、片段与用户信息）。
    pub url: String,
    pub note: String,
}

/// 别名的主机、端口与路径（`url` 已由 [`validate_alias`] 规范化；不合法时 None）。
pub fn alias_parts(url: &str) -> Option<(String, u16, String)> {
    let rest = url.strip_prefix("https://")?;
    let (authority, path) = rest.find('/').map_or((rest, ""), |i| rest.split_at(i));
    let (host, port) = domain::pattern_parts(authority);
    Some((domain::normalize_host(&host), port.unwrap_or(443), path.to_string()))
}

/// 校验并规范化别名：名称只能是小写字母、数字与 `-`；地址必须是具体的 https URL，不能有通配符、占位符、
/// 用户信息、查询串或片段（别名绑定一个确定的地址，不是模式）。
pub fn validate_alias(a: &mut Alias) -> Result<(), String> {
    a.name = a.name.trim().to_string();
    let n = a.name.as_bytes();
    if n.is_empty() || n.len() > 63 || !n.iter().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-') || n[0] == b'-' {
        return Err("别名只能包含小写字母、数字和 -，以字母或数字开头，长度 1~63".into());
    }
    let raw = a.url.trim();
    let bad = || format!("地址必须是具体的 https URL，例如 https://api.example.com/v1：{raw}");
    let lower = raw.get(..8).map(str::to_ascii_lowercase).ok_or_else(bad)?;
    if lower != "https://" {
        return Err(bad());
    }
    let rest = &raw[8..];
    if rest.chars().any(|c| c.is_control() || c.is_whitespace() || matches!(c, '*' | '{' | '}' | '@' | '\\' | '?' | '#' | ',')) {
        return Err(bad());
    }
    let (authority, path) = rest.find('/').map_or((rest, ""), |i| rest.split_at(i));
    let explicit = authority.contains("]:") || (!authority.starts_with('[') && authority.contains(':'));
    let (host, port) = domain::pattern_parts(authority);
    if explicit && port.is_none_or(|p| p == 0) {
        return Err(bad());
    }
    // 太短的主机名无法可靠地从结果里脱敏（短串会命中无关内容，脱敏也有最短长度）。
    if !domain::valid_target_host(&host) || host.len() < 4 {
        return Err(bad());
    }
    if path.split('/').any(|s| s == ".." || s == "." || s.to_ascii_lowercase().contains("%2e") || s.to_ascii_lowercase().contains("%2f")) {
        return Err(bad());
    }
    let h = domain::normalize_host(&host);
    let h = if h.contains(':') { format!("[{h}]") } else { h };
    let port = port.filter(|p| *p != 443).map(|p| format!(":{p}")).unwrap_or_default();
    a.url = format!("https://{h}{port}{}", path.trim_end_matches('/'));
    a.note = a.note.trim().to_string();
    Ok(())
}

/// 按条目生成别名：真实地址来自条目绑定的主机，所以条目只能绑定一个具体主机，并且允许 HTTP。
pub fn alias_for_entry(e: &Entry, name: &str) -> Result<Alias, String> {
    let [d] = e.domains.as_slice() else {
        return Err("设别名的条目只能绑定一个具体主机".into());
    };
    let (host, port) = domain::pattern_parts(d);
    if host.starts_with("*.") || host.contains('/') {
        return Err("设别名的条目只能绑定一个具体主机，不能是通配符或网段".into());
    }
    if !e.allows(OP_HTTP) {
        return Err("别名用于 HTTP 请求，请勾选 HTTP 用途".into());
    }
    let h = if host.contains(':') { format!("[{host}]") } else { host };
    let port = port.map(|p| format!(":{p}")).unwrap_or_default();
    let mut a = Alias { name: name.trim().to_string(), url: format!("https://{h}{port}"), note: String::new() };
    validate_alias(&mut a)?;
    Ok(a)
}

/// 这个条目值得管理员复查的宽绑定（只提示，不阻止：写在状态与安全页，不含任何秘密）。
pub fn entry_risks(e: &Entry) -> Vec<String> {
    let mut out = Vec::new();
    let all_ops = OPS.iter().all(|o| e.ops.iter().any(|x| x == o));
    for d in &e.domains {
        let (h, _) = domain::pattern_parts(d);
        if h.starts_with("*.") && all_ops {
            out.push(format!("{}：通配符绑定 {d} 同时允许全部用途，建议只保留需要的用途", e.name));
        }
        if let Some((_, len)) = h.rsplit_once('/')
            && len.parse::<u32>().is_ok_and(|l| l < if h.contains(':') { 48 } else { 16 })
        {
            out.push(format!("{}：网段绑定 {d} 很宽，建议缩小", e.name));
        }
    }
    out
}

/// v2 载荷（0.2 到 0.3.11-rc.6），只用于读取旧库。
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PayloadV2 {
    pub entries: Vec<Entry>,
    pub pins: Vec<Pin>,
    pub settings: Settings,
}

impl From<PayloadV2> for Payload {
    fn from(p: PayloadV2) -> Self {
        Self {
            entries: p.entries,
            pins: p.pins,
            settings: p.settings,
            aliases: Vec::new(),
            relay: Vec::new(),
            managed_certs: Vec::new(),
            otp: Vec::new(),
            via_client: Vec::new(),
            relay_switch: Vec::new(),
            sudo_switch: Vec::new(),
        }
    }
}

/// v3 载荷（0.3.11-rc.6 起，有别名时写入），只用于读取：比 v2 多了别名。
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PayloadV3 {
    pub entries: Vec<Entry>,
    pub pins: Vec<Pin>,
    pub settings: Settings,
    pub aliases: Vec<Alias>,
}

impl From<PayloadV3> for Payload {
    fn from(p: PayloadV3) -> Self {
        Self {
            entries: p.entries,
            pins: p.pins,
            settings: p.settings,
            aliases: p.aliases,
            relay: Vec::new(),
            managed_certs: Vec::new(),
            otp: Vec::new(),
            via_client: Vec::new(),
            relay_switch: Vec::new(),
            sudo_switch: Vec::new(),
        }
    }
}

/// v4 载荷（0.3.11-rc.10 起，有中继策略时写入），只用于读取：比 v3 多了中继策略。
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PayloadV4 {
    pub entries: Vec<Entry>,
    pub pins: Vec<Pin>,
    pub settings: Settings,
    pub aliases: Vec<Alias>,
    pub relay: Vec<crate::relay::RelayPolicy>,
}

impl From<PayloadV4> for Payload {
    fn from(p: PayloadV4) -> Self {
        Self {
            entries: p.entries,
            pins: p.pins,
            settings: p.settings,
            aliases: p.aliases,
            relay: p.relay,
            managed_certs: Vec::new(),
            otp: Vec::new(),
            via_client: Vec::new(),
            relay_switch: Vec::new(),
            sudo_switch: Vec::new(),
        }
    }
}

/// v5 载荷（0.3.11-rc.21 起，有托管证书时写入），只用于读取：比 v4 多了托管证书。
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PayloadV5 {
    pub entries: Vec<Entry>,
    pub pins: Vec<Pin>,
    pub settings: Settings,
    pub aliases: Vec<Alias>,
    pub relay: Vec<crate::relay::RelayPolicy>,
    pub managed_certs: Vec<crate::managed_cert::ManagedCert>,
}

impl From<PayloadV5> for Payload {
    fn from(p: PayloadV5) -> Self {
        Self {
            entries: p.entries,
            pins: p.pins,
            settings: p.settings,
            aliases: p.aliases,
            relay: p.relay,
            managed_certs: p.managed_certs,
            otp: Vec::new(),
            via_client: Vec::new(),
            relay_switch: Vec::new(),
            sudo_switch: Vec::new(),
        }
    }
}

/// 0.1.0 的载荷结构（v1），只用于读取旧库。
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PayloadV1 {
    pub entries: Vec<EntryV1>,
    pub pins: Vec<Pin>,
    pub settings: Settings,
}

impl std::fmt::Debug for EntryV1 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EntryV1").field("name", &self.name).finish()
    }
}

impl From<PayloadV1> for Payload {
    fn from(p: PayloadV1) -> Self {
        Self {
            entries: p.entries.into_iter().map(Entry::from).collect(),
            pins: p.pins,
            settings: p.settings,
            aliases: Vec::new(),
            relay: Vec::new(),
            managed_certs: Vec::new(),
            otp: Vec::new(),
            via_client: Vec::new(),
            relay_switch: Vec::new(),
            sudo_switch: Vec::new(),
        }
    }
}

/// 加密载荷。
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Payload {
    pub entries: Vec<Entry>,
    pub pins: Vec<Pin>,
    pub settings: Settings,
    pub aliases: Vec<Alias>,
    /// `passmanager run --http` 的凭据策略（每个条目最多一份）。v4 新增。
    pub relay: Vec<crate::relay::RelayPolicy>,
    /// 托管证书（为别的主机签发并经 SSH 投递；按域名唯一）。v5 新增。
    pub managed_certs: Vec<crate::managed_cert::ManagedCert>,
    /// 两步验证账户（种子平时不出库，只有网页点"显示密钥"时返回）。v6 新增。
    pub otp: Vec<crate::otp::OtpAccount>,
    /// 经客户端网络连接的 SSH 主机。v7 新增（rc.26）；rc.27 起不再使用，只为读写 rc.26 的库保留。
    pub via_client: Vec<ViaClientHost>,
    /// 中继开关（每个条目最多一行，只记关闭或不限制路径）。v8 新增（rc.34）。
    pub relay_switch: Vec<crate::relay::RelaySwitch>,
    /// sudo 口令开关（每个条目最多一行，只记打开的条目；没有这一行就是关闭）。v9 新增（rc.35）。
    pub sudo_switch: Vec<SudoSwitch>,
}

/// v8 载荷（0.3.11-rc.34 起，有中继开关时写入），只用于读取：比 v9 少了 sudo 口令开关。
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PayloadV8 {
    pub entries: Vec<Entry>,
    pub pins: Vec<Pin>,
    pub settings: Settings,
    pub aliases: Vec<Alias>,
    pub relay: Vec<crate::relay::RelayPolicy>,
    pub managed_certs: Vec<crate::managed_cert::ManagedCert>,
    pub otp: Vec<crate::otp::OtpAccount>,
    pub via_client: Vec<ViaClientHost>,
    pub relay_switch: Vec<crate::relay::RelaySwitch>,
}

impl From<PayloadV8> for Payload {
    fn from(p: PayloadV8) -> Self {
        Self {
            entries: p.entries,
            pins: p.pins,
            settings: p.settings,
            aliases: p.aliases,
            relay: p.relay,
            managed_certs: p.managed_certs,
            otp: p.otp,
            via_client: p.via_client,
            relay_switch: p.relay_switch,
            sudo_switch: Vec::new(),
        }
    }
}

/// 条目的 sudo 口令用法（网页上设置，默认关闭）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SudoMode {
    /// 关闭：以 sudo 开头的命令原样执行，不代入口令。
    Off,
    /// 打开：用这个条目登录时，以 sudo 开头的命令代入它自己的口令。
    On,
    /// 只作 sudo 口令：不用于登录；连到它绑定的主机时，以 sudo 开头的命令代入它的口令。
    Only,
}

impl SudoMode {
    /// 写在请求和命令行里的名字：off、on、only。
    pub fn as_str(self) -> &'static str {
        match self {
            SudoMode::Off => "off",
            SudoMode::On => "on",
            SudoMode::Only => "only",
        }
    }

    /// 从 off、on、only 解析（不分大小写）；别的写法返回 None。
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "off" => Some(SudoMode::Off),
            "on" => Some(SudoMode::On),
            "only" => Some(SudoMode::Only),
            _ => None,
        }
    }
}

/// sudo 口令开关的一行（v9）：只记打开的条目，`only` 为真表示只作 sudo 口令、不用于登录。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SudoSwitch {
    /// 条目的引用名。
    pub entry: String,
    pub only: bool,
}

/// v7 载荷（0.3.11-rc.26 起，有经客户端连接的主机时写入），只用于读取：比 v8 少了中继开关。
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PayloadV7 {
    pub entries: Vec<Entry>,
    pub pins: Vec<Pin>,
    pub settings: Settings,
    pub aliases: Vec<Alias>,
    pub relay: Vec<crate::relay::RelayPolicy>,
    pub managed_certs: Vec<crate::managed_cert::ManagedCert>,
    pub otp: Vec<crate::otp::OtpAccount>,
    pub via_client: Vec<ViaClientHost>,
}

impl From<PayloadV7> for Payload {
    fn from(p: PayloadV7) -> Self {
        Self {
            entries: p.entries,
            pins: p.pins,
            settings: p.settings,
            aliases: p.aliases,
            relay: p.relay,
            managed_certs: p.managed_certs,
            otp: p.otp,
            via_client: p.via_client,
            relay_switch: Vec::new(),
            sudo_switch: Vec::new(),
        }
    }
}

/// 一台经客户端网络连接的 SSH 主机：服务器请发起请求的客户端替它建立 TCP 连接，
/// SSH 握手、主机密钥核对与认证仍在服务器上端到端完成，客户端只转发密文。0.3.11-rc.26 在网页上设置；
/// rc.27 起改为 Agent 在请求里显式要求，这张表不再使用，只为能照常打开 rc.26 写过的库而保留。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ViaClientHost {
    /// `host:port`（主机名已规范化，和主机指纹的写法一样）。
    pub host_port: String,
    pub added: u64,
}

/// v6 载荷（0.3.11-rc.22 起，有两步验证账户时写入），只用于读取：比 v7 少了经客户端连接的主机。
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PayloadV6 {
    pub entries: Vec<Entry>,
    pub pins: Vec<Pin>,
    pub settings: Settings,
    pub aliases: Vec<Alias>,
    pub relay: Vec<crate::relay::RelayPolicy>,
    pub managed_certs: Vec<crate::managed_cert::ManagedCert>,
    pub otp: Vec<crate::otp::OtpAccount>,
}

impl From<PayloadV6> for Payload {
    fn from(p: PayloadV6) -> Self {
        Self {
            entries: p.entries,
            pins: p.pins,
            settings: p.settings,
            aliases: p.aliases,
            relay: p.relay,
            managed_certs: p.managed_certs,
            otp: p.otp,
            via_client: Vec::new(),
            relay_switch: Vec::new(),
            sudo_switch: Vec::new(),
        }
    }
}

impl Payload {
    /// `host:port` 是否设成了经客户端网络连接。
    pub fn via_client_host(&self, host_port: &str) -> bool {
        self.via_client.iter().any(|h| h.host_port == host_port)
    }

    /// 条目的中继策略。
    pub fn relay(&self, entry: &str) -> Option<&crate::relay::RelayPolicy> {
        self.relay.iter().find(|p| p.entry == entry)
    }

    /// 条目的中继开关 `(off, open)`；没有记录时是 `(false, false)`（有策略就按规则放行）。
    pub fn relay_switch(&self, entry: &str) -> (bool, bool) {
        self.relay_switch.iter().find(|s| s.entry == entry).map(|s| (s.off, s.open)).unwrap_or((false, false))
    }

    /// 设置条目的中继开关：与默认相同（开着且按规则）时删掉这一行，库就照旧写成低版本。
    pub fn set_relay_switch(&mut self, entry: &str, off: bool, open: bool) {
        self.relay_switch.retain(|s| s.entry != entry);
        if off || open {
            self.relay_switch.push(crate::relay::RelaySwitch { entry: entry.to_string(), off, open });
        }
    }

    /// 条目改名时把中继开关一起改名。
    pub fn rename_relay_switch(&mut self, old: &str, new: &str) {
        for s in self.relay_switch.iter_mut().filter(|s| s.entry == old) {
            s.entry = new.to_string();
        }
    }

    /// 条目的 sudo 口令用法；没有记录时是关闭。
    pub fn sudo_mode(&self, entry: &str) -> SudoMode {
        match self.sudo_switch.iter().find(|s| s.entry == entry) {
            Some(s) if s.only => SudoMode::Only,
            Some(_) => SudoMode::On,
            None => SudoMode::Off,
        }
    }

    /// 设置条目的 sudo 口令用法：关闭时删掉这一行，库就照旧写成低版本。
    pub fn set_sudo_mode(&mut self, entry: &str, mode: SudoMode) {
        self.sudo_switch.retain(|s| s.entry != entry);
        if mode != SudoMode::Off {
            self.sudo_switch.push(SudoSwitch { entry: entry.to_string(), only: mode == SudoMode::Only });
        }
    }

    /// 条目改名时把 sudo 口令开关一起改名。
    pub fn rename_sudo_switch(&mut self, old: &str, new: &str) {
        for s in self.sudo_switch.iter_mut().filter(|s| s.entry == old) {
            s.entry = new.to_string();
        }
    }

    /// 某域名的托管证书配置。
    pub fn managed_cert(&self, domain: &str) -> Option<&crate::managed_cert::ManagedCert> {
        self.managed_certs.iter().find(|c| c.domain == domain)
    }

    pub fn entry(&self, name: &str) -> Option<&Entry> {
        self.entries.iter().find(|e| e.name == name)
    }

    pub fn alias(&self, name: &str) -> Option<&Alias> {
        self.aliases.iter().find(|a| a.name == name)
    }

    /// 这台主机所属的别名（不看端口：设了别名的主机整台都不能被直接访问）。
    pub fn aliased_host(&self, host: &str) -> Option<&Alias> {
        let h = domain::normalize_host(host);
        self.aliases.iter().find(|a| alias_parts(&a.url).is_some_and(|(ah, _, _)| ah == h))
    }

    /// 这个条目的别名：它绑定的具体主机设了别名时。
    pub fn alias_of(&self, e: &Entry) -> Option<&Alias> {
        e.domains.iter().find_map(|d| {
            let (h, _) = domain::pattern_parts(d);
            if h.starts_with("*.") || h.contains('/') { None } else { self.aliased_host(&h) }
        })
    }

    /// 别名 `a` 能否加入：名称和主机都不能属于别的别名（`own` 是要被它替换的那个）。
    pub fn alias_conflict(&self, a: &Alias, own: Option<&str>) -> Result<(), String> {
        if self.aliases.iter().any(|x| x.name == a.name && Some(x.name.as_str()) != own) {
            return Err(format!("别名 {} 已被使用", a.name));
        }
        let host = alias_parts(&a.url).map(|p| p.0).unwrap_or_default();
        match self.aliased_host(&host) {
            Some(x) if Some(x.name.as_str()) != own => Err(format!("这台主机已经有别名 {}", x.name)),
            _ => Ok(()),
        }
    }

    /// 旧库的 `ops` 为空表示不限：显式写成全部用途，权限不变，但在界面上可见，也不再依赖"空等于全部"。返回改动的条目数。
    pub fn migrate_ops(&mut self) -> usize {
        let mut n = 0;
        for e in self.entries.iter_mut().filter(|e| e.ops.is_empty()) {
            e.ops = OPS.iter().map(|o| o.to_string()).collect();
            n += 1;
        }
        n
    }

    pub fn pin(&self, kind: PinKind, host_port: &str) -> Option<&Pin> {
        self.pins.iter().find(|p| p.kind == kind && p.host_port == host_port)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn value_lines_split_passwords_but_not_pem() {
        // 多行口令：空白行不算，行内空格保留，\r\n 也认
        assert_eq!(value_lines("key-one\n\n  \nkey two\r\nkey-3\n"), vec!["key-one", "key two", "key-3"]);
        // 单行与空值
        assert_eq!(value_lines("only"), vec!["only"]);
        assert!(value_lines(" \n ").is_empty());
        // PEM 整体是一个值
        let pem = "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\nBBBB\n-----END OPENSSH PRIVATE KEY-----\n";
        assert_eq!(value_lines(pem), vec![pem]);
    }

    #[test]
    fn pick_line_takes_exactly_one_line() {
        let v = "key-one\nkey-two\nkey-three";
        // 随机数取模选行，结果永远不含换行
        assert_eq!(pick_line(v, 0), "key-one");
        assert_eq!(pick_line(v, 1), "key-two");
        assert_eq!(pick_line(v, 5), "key-three");
        assert_eq!(pick_line(v, u64::MAX), "key-one");
        // 单行值去掉结尾换行；空值原样
        assert_eq!(pick_line("tok\n", 7), "tok");
        assert_eq!(pick_line("", 3), "");
    }

    #[test]
    fn pick_value_reaches_every_line() {
        let v = "key-one\nkey-two";
        let mut seen = std::collections::BTreeSet::new();
        // 两行时 200 次全落在同一行的概率是 2^-199
        for _ in 0..200 {
            let p = pick_value(v);
            assert!(p.as_str() == "key-one" || p.as_str() == "key-two");
            seen.insert(p.to_string());
        }
        assert_eq!(seen.len(), 2);
        // 单行值总是这一行
        assert_eq!(pick_value("solo").as_str(), "solo");
    }
}
