//! 客户端（TUI / MCP / CLI）与 PassManager 服务之间的本地协议。
//!
//! 帧格式：`u32 BE 长度 ‖ JSON`。每条连接的第一帧必须是 [`Hello`] 握手；
//! 握手失败时服务端直接断开，不返回任何错误或特征信息（防探测）。

pub mod agent_text;
pub mod update;

use std::io::{Read, Write};
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::Value;

pub use pm_platform::harden::Report;

pub const PROTO_V: u32 = 1;
pub const MAX_FRAME: usize = 96 * 1024 * 1024;
pub const ENV_TOKEN: &str = "PASSMANAGER_TOKEN";
pub const TOKEN_PREFIX: &str = "pm_";
/// 上传/下载文件的大小上限。
pub const MAX_FILE: usize = 64 * 1024 * 1024;

#[derive(Serialize, Deserialize)]
#[serde(tag = "auth", rename_all = "snake_case")]
pub enum Hello {
    /// Agent（MCP / CLI）：访问令牌，只能执行"使用类"操作。
    /// `dial`：这个客户端能按服务器的要求，从自己的网络连接 SSH 主机并转发字节（见 [`DialAsk`]）。
    /// 旧客户端不发这个字段（读作 false），服务器就不会要它转发；旧服务器忽略这个字段。
    Token {
        v: u32,
        token: String,
        #[serde(default)]
        dial: bool,
    },
    /// 经客户端网络转发的数据连接：同一个访问令牌 + 服务器在 [`DialAsk`] 里给的一次性票据。
    /// 握手确认后，这条连接只承载客户端与 SSH 主机之间的原始字节（SSH 自己的加密，客户端看不到内容）。
    /// `error` 非空：客户端没能连上目标（或拒绝了这个要求），服务器不再等这张票据，连接随即关闭。
    Dial {
        v: u32,
        token: String,
        ticket: String,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        error: String,
    },
    /// TUI：口令，可执行管理操作；库处于锁定状态时同时完成解锁。
    Password { v: u32, password: String },
    /// 首次设置口令（仅当库尚不存在时有效；系统模式下仅接受 root/管理员）。
    Setup { v: u32, password: String },
    /// 服务器模式的 root 管理会话（`passmanager login|token|status|lock`）：只在本地 socket 上、
    /// 且对端 uid 为 0 时接受；经网络一律静默拒绝。
    Root { v: u32 },
    /// 服务器模式的 Agent 注册：一次性注册码换取访问令牌。只在网络通道（双层加密）上接受。
    Enroll {
        v: u32,
        code: String,
        #[serde(default)]
        host: String,
    },
}

/// 装着敏感内容（二维码里的链接、2FAS 备份文件、备份口令）的字符串：序列化时原样，`Debug` 只显示长度，用完清零。
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Sensitive(pub zeroize::Zeroizing<String>);

impl Sensitive {
    pub fn new(s: impl Into<String>) -> Self {
        Sensitive(zeroize::Zeroizing::new(s.into()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for Sensitive {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "<redacted {} bytes>", self.0.len())
    }
}

/// 多字段条目的一个字段。`value` 为 None 或空串表示保留原值（编辑时）。
#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct FieldInput {
    pub name: String,
    #[serde(default)]
    pub value: Option<String>,
}

pub const KIND_PASSWORD: &str = "password";
pub const KIND_SSH_KEY: &str = "ssh-key";
pub const KIND_FIELDS: &str = "fields";

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct EntryInput {
    /// 引用名；留空时按第一个域名自动生成（编辑时留空表示不改）。
    #[serde(default)]
    pub name: String,
    /// None 表示保留原密钥（编辑时）。
    pub secret: Option<String>,
    pub domains: Vec<String>,
    #[serde(default)]
    pub note: String,
    #[serde(default)]
    pub self_signed: bool,
    #[serde(default)]
    pub auto_accept_host_key: bool,
    /// 多字段条目：按顺序给出全部字段（未列出的字段被删除）。None 表示不改变条目的字段结构。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fields: Option<Vec<FieldInput>>,
    /// 声明的类型（`password` / `ssh-key`）。`ssh-key` 时服务端校验私钥能被解析（不接受加密私钥）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    /// SSH 私钥条目：允许 ssh-agent 桥签名的主机密钥指纹（`SHA256:…`）。None 表示不改。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_keys: Option<Vec<String>>,
    /// URL 别名：None 表示不改，空字符串表示取消，其他值表示设置。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alias: Option<String>,
    /// 允许的用途（`http` / `ssh` / `git`，至少一种）。None 表示不改。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ops: Option<Vec<String>>,
    /// 单值条目按行编辑（网页遮住时的"删除某几行、追加几行"）：服务端在原值上操作，网页从不需要知道原值。
    /// 与 `secret` 互斥。None 表示不按行编辑。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_lines: Option<SecretLines>,
}

/// 按行编辑单值条目。`expect` 是网页看到的行数：与服务端的不一致（期间被改过）时拒绝，免得删错行。
#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
pub struct SecretLines {
    pub expect: usize,
    /// 要删除的行（从 0 开始）。
    #[serde(default)]
    pub remove: Vec<usize>,
    /// 追加在最后的行。
    #[serde(default)]
    pub append: Vec<String>,
}

#[derive(Serialize, Deserialize, Debug)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Request {
    // ---- 使用类（令牌即可） ----
    /// 已废弃：不再返回条目，只返回 `USE_LOOKUP` 错误（0.3.8 及更早的客户端仍会发送）。
    List,
    /// 按目标查询可用的凭据：只返回能用于这一个目标的条目名、字段名与现成的写法（[`LookupView`]）。
    /// `target`：URL、`[名称/]user@host[:port]`、主机名，或条目名（`{{名称}}` / `{{名称.base_url}}`）。
    /// `use_`：`http`、`ssh`、`scp`、`git`；省略时按 `target` 推断（URL → http，user@host → ssh）。
    Lookup {
        target: String,
        #[serde(default, rename = "use", skip_serializing_if = "Option::is_none")]
        use_: Option<String>,
    },
    /// git-proxy 的主机发现：只返回有 `git` 用途条目绑定的域名（不含其他任何信息）。
    GitHosts,
    Http {
        method: String,
        url: String,
        #[serde(default)]
        headers: Vec<(String, String)>,
        #[serde(default)]
        body: Option<String>,
    },
    /// `target` 写成 `user@host[:port]`（可选前缀 `<引用名>/` 指定凭据）；命令以 `sudo ` 开头时自动提供 sudo 密码。
    Ssh {
        target: String,
        command: String,
    },
    /// 上传到 `target` 上的 `path`。
    Upload {
        target: String,
        path: String,
        data_base64: String,
    },
    /// 下载 `target` 上的 `path`（内容会脱敏）。
    Download {
        target: String,
        path: String,
    },
    Lock,
    Status,
    /// ssh-agent 桥：可用于签名的公钥（SSH 私钥条目）。
    AgentKeys,
    /// ssh-agent 桥：代为签名（只签与 `binding` 同一会话的 publickey 认证请求）。返回签名（base64）。
    AgentSign {
        key: String,
        data: String,
        #[serde(default)]
        flags: u32,
        #[serde(default)]
        binding: Option<AgentBinding>,
    },
    /// git 凭据注入代理（流式）：见 `Client::git_proxy`。
    GitProxy {
        method: String,
        url: String,
        #[serde(default)]
        headers: Vec<(String, String)>,
    },
    /// `passmanager run --http`：为这次运行打开一个中继。服务器按 `origin` 找到凭据和它的策略，返回运行编号；
    /// 三个上限只能收窄策略（0 表示沿用策略），`require` 是额外的请求体规则（`json:键=值`）。
    RelayOpen {
        origin: String,
        #[serde(default)]
        max_requests: u64,
        #[serde(default)]
        max_bytes: u64,
        #[serde(default)]
        require: Vec<String>,
    },
    /// 中继一个请求（流式，见 `Client::relay`）。`path` 是 origin 之后的路径，含查询串。
    Relay {
        run: String,
        method: String,
        path: String,
        #[serde(default)]
        headers: Vec<(String, String)>,
    },
    /// 运行结束：作废运行编号。
    RelayClose {
        run: String,
    },
    // ---- 管理类（口令会话） ----
    Entries,
    /// 中继策略（root）。
    RelayPolicies,
    /// 新增或替换一个条目的中继策略。
    PutRelayPolicy {
        policy: RelayPolicyView,
    },
    DeleteRelayPolicy {
        entry: String,
    },
    /// 中继开关（网页）：`on` 为真时打开；条目没有 http 用途时加上，没有策略时建一份不限制路径的；
    /// 为假时关闭，策略保留。返回 [`RelayPolicyView`]。
    RelaySwitch {
        entry: String,
        on: bool,
    },
    /// sudo 口令开关（网页、root）：`mode` 是 `off`（默认，sudo 命令原样执行）、`on`（用这个条目登录时，以 sudo 开头的命令
    /// 代入它的口令）或 `only`（只作 sudo 口令，不用于登录）。打开时条目没有 ssh 用途会加上。返回 [`SudoSwitchView`]。
    SudoSwitch {
        entry: String,
        mode: String,
    },
    /// 托管证书（root）：服务器为别的主机签发证书并经 SSH 投递，返回 `Vec<ManagedCertView>`。
    ManagedCerts,
    /// 新增或替换一张托管证书的配置（按域名唯一），返回保存后的 [`ManagedCertView`]。
    PutManagedCert {
        cert: ManagedCertView,
    },
    /// 删除一张托管证书的配置与已保存的证书文件。
    DeleteManagedCert {
        domain: String,
    },
    /// 立即为该域名重新签发并投递（不等退避与续期窗口）；请求只是排队，结果用 `ManagedCerts` 查看。
    RenewManagedCert {
        domain: String,
    },
    /// URL 别名（只给管理员：Agent 看不到真实地址，也不能列出别名）。
    Aliases,
    /// 新增或替换别名。
    PutAlias {
        name: String,
        url: String,
        note: String,
    },
    DeleteAlias {
        name: String,
    },
    AddEntry {
        entry: EntryInput,
    },
    UpdateEntry {
        original: String,
        entry: EntryInput,
    },
    DeleteEntry {
        name: String,
    },
    Reveal {
        name: String,
        password: String,
    },
    /// 网页管理的"全部显示"：返回一个条目的全部值（单值或全部字段）。只有网页会话能用，每次都记日志（只记名称）。
    ShowEntry {
        name: String,
    },
    // ---- 两步验证（只有网页会话能用；种子只在"显示密钥"时返回，每次都记日志） ----
    /// 账户列表（不含种子，也不含验证码）。
    OtpList,
    /// 一个账户的详情与此刻的验证码；`reveal` 为真时另外返回种子（Base32 与 otpauth 链接）。每次都记日志（只记名称）。
    OtpDetail {
        name: String,
        #[serde(default)]
        reveal: bool,
    },
    /// 导入：`texts` 是粘贴的或从二维码读出的链接（每项可以有多行），`twofas` 是 2FAS 备份文件的内容，
    /// `password` 是它的备份口令（不加密的备份不需要）。
    OtpImport {
        #[serde(default)]
        texts: Vec<Sensitive>,
        #[serde(default)]
        twofas: Option<Sensitive>,
        #[serde(default)]
        password: Option<Sensitive>,
    },
    OtpRename {
        name: String,
        new_name: String,
    },
    OtpDelete {
        name: String,
    },
    /// 客户端自动更新：报上自己能用的平台包（按优先顺序）与自己的版本；服务器正在运行的正式发布更新时，
    /// 回复 [`update::ClientUpdateView`]（含程序），否则回复 null。
    ClientUpdate {
        targets: Vec<String>,
        have: String,
    },
    Pins,
    PendingPins,
    TrustPins {
        pattern: String,
    },
    /// 经发起请求的客户端的网络执行一个 SSH 类请求（`ssh` / scp 上传 / scp 下载）：服务器连不到、这台机器连得到的主机。
    /// 只有 Agent 显式这样包装时才经客户端（用户明确同意后才这样做）；不包装的请求一律由服务器直接连接。
    /// 里面不是 SSH 类请求时拒绝。
    ViaClient {
        request: Box<Request>,
    },
    Tokens,
    CreateToken {
        label: String,
    },
    RevokeToken {
        id: String,
    },
    GetSettings,
    SetSettings {
        auto_lock_hours: u32,
    },
    ChangePassword {
        old: String,
        new: String,
    },
    Security,
    // ---- 服务器模式（局域网在线版） ----
    /// 解锁无口令库（管理会话）。
    Unlock,
    /// 新建一次性注册码（10 分钟有效、只能用一次），返回 [`EnrollView`]。
    EnrollCreate {
        label: String,
    },
    /// 新建注册码并生成给 AI Agent 的接入说明（`passmanager show --label`、网页令牌页），返回 [`AgentSetupView`]。
    AgentSetup {
        label: String,
        #[serde(default)]
        lang: String,
    },
    /// 网页的 `/a/<注册码>`：查询注册码是否有效（**不消耗**），返回 [`EnrollPeekView`]；`what` 用于审计记录。
    EnrollPeek {
        code: String,
        #[serde(default)]
        what: String,
        #[serde(default)]
        peer: String,
    },
    /// 尚未使用的注册码。
    Enrollments,
    /// 作废一个尚未使用的注册码。
    EnrollCancel {
        id: String,
    },
    /// 生成网页的一次性登录链接（只限 root 会话），返回 URL 字符串。
    LoginLink,
    /// 打开后直接进入管理界面的一次性链接（`passmanager login --auto`，只给 root）。
    AutoLoginLink,
    /// 服务器状态（封存等级、证书、监听端口、令牌数量），返回 [`ServerStatusView`]。
    ServerStatus,
}

impl Request {
    /// 等待回复时不设读超时：上游 HTTP 请求不限时（Agent 断开时服务器取消它）。
    pub fn waits_unbounded(&self) -> bool {
        matches!(self, Request::Http { .. })
    }

    /// SSH 类请求（ssh / scp 上传 / scp 下载）的目标；经客户端包装时是里面那个请求的目标。
    pub fn ssh_target(&self) -> Option<&str> {
        match self {
            Request::Ssh { target, .. } | Request::Upload { target, .. } | Request::Download { target, .. } => Some(target),
            // 只包一层：里面再包的不算
            Request::ViaClient { request } if !matches!(**request, Request::ViaClient { .. }) => request.ssh_target(),
            _ => None,
        }
    }

    /// 是否是合法的经客户端请求（里面是 SSH 类请求）。
    pub fn via_client(&self) -> bool {
        matches!(self, Request::ViaClient { .. }) && self.ssh_target().is_some()
    }

    /// 是否允许令牌会话（Agent）执行。
    /// 两步验证类请求：只有网页会话能用。
    pub fn is_otp(&self) -> bool {
        matches!(
            self,
            Request::OtpList
                | Request::OtpDetail { .. }
                | Request::OtpImport { .. }
                | Request::OtpRename { .. }
                | Request::OtpDelete { .. }
        )
    }

    pub fn is_usage(&self) -> bool {
        matches!(
            self,
            Request::List
                | Request::Lookup { .. }
                | Request::GitHosts
                | Request::Http { .. }
                | Request::Ssh { .. }
                | Request::Upload { .. }
                | Request::Download { .. }
                | Request::Lock
                | Request::Status
                | Request::AgentKeys
                | Request::AgentSign { .. }
                | Request::GitProxy { .. }
                | Request::RelayOpen { .. }
                | Request::Relay { .. }
                | Request::RelayClose { .. }
                | Request::ClientUpdate { .. }
        ) || self.via_client()
    }
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct Response {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

impl Response {
    pub fn ok(data: impl Serialize) -> Self {
        Self { ok: true, data: Some(serde_json::to_value(data).unwrap_or(Value::Null)), code: None, message: None }
    }

    pub fn err(code: &str, message: impl Into<String>) -> Self {
        Self { ok: false, data: None, code: Some(code.into()), message: Some(message.into()) }
    }
}

// ---- 返回数据类型 ----

/// `lookup` 的结果：只描述这一个目标可用的凭据——不含其他条目、该条目绑定的其他域名、备注或用途清单。
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct LookupView {
    /// 规范化后的目标：`host:port`，按条目名查询时为占位符（例如 `{{ai.base_url}}`）。
    pub target: String,
    /// 用途：`http`、`ssh`、`scp` 或 `git`。
    #[serde(rename = "use")]
    pub use_: String,
    /// 会被使用的条目名（SSH 可能是私钥与口令两个）。
    pub credentials: Vec<String>,
    /// 多字段条目的字段名（只有名字）。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<String>,
    /// 现成的写法（照抄即可）。
    pub how: String,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct EntryView {
    pub name: String,
    pub domains: Vec<String>,
    pub note: String,
    pub self_signed: bool,
    pub auto_accept_host_key: bool,
    pub private_key: bool,
    pub created: u64,
    pub updated: u64,
    /// `password` / `ssh-key` / `fields`。
    #[serde(default)]
    pub kind: String,
    /// 多字段条目的字段名。
    #[serde(default)]
    pub fields: Vec<String>,
    /// SSH 私钥条目的公钥指纹（`算法 SHA256:…`），其他条目为 None。
    #[serde(default)]
    pub public_key: Option<String>,
    /// 允许 ssh-agent 桥签名的主机密钥指纹。
    #[serde(default)]
    pub host_keys: Vec<String>,
    /// 限定的用途。
    #[serde(default)]
    pub ops: Vec<String>,
    /// URL 别名（没有时为空）。
    #[serde(default)]
    pub alias: String,
    /// 口令 / 令牌条目的行数（网页按行显示遮罩，每行可以单独删除）；SSH 私钥与多字段条目为 0。只有行数，没有内容。
    #[serde(default)]
    pub secret_lines: usize,
    /// sudo 口令开关：`off`、`on` 或 `only`（旧服务端没有这个字段，按 `off`）。
    #[serde(default)]
    pub sudo: String,
}

/// `SudoSwitch` 的结果：条目名与保存后的用法。
#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
pub struct SudoSwitchView {
    pub entry: String,
    pub mode: String,
}

/// `ShowEntry` 的结果：单值条目的值，或多字段条目的全部字段（名称，值）。
#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct ShownEntry {
    pub secret: Option<String>,
    pub fields: Vec<(String, String)>,
}

/// `OtpList` 的一项：两步验证账户的公开信息（没有种子）。
#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
pub struct OtpView {
    pub name: String,
    pub issuer: String,
    pub account: String,
    /// `TOTP` 或 `Steam`。
    pub kind: String,
    /// 算法名，例如 `SHA1`。
    pub alg: String,
    pub digits: u8,
    pub period: u32,
    pub created: u64,
}

/// `OtpDetail` 的结果。
#[derive(Serialize, Deserialize, Clone, Default, PartialEq, Eq)]
pub struct OtpDetailView {
    #[serde(flatten)]
    pub view: OtpView,
    /// 此刻的验证码。
    pub code: String,
    /// 这个验证码还剩几秒（1～周期）。
    pub remaining: u32,
    /// 服务器此刻的 Unix 时间（网页用来比对浏览器时钟）。
    pub now: u64,
    /// 种子的 Base32（只在 reveal 时有）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret: Option<String>,
    /// 完整的 otpauth:// 链接（只在 reveal 时有）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uri: Option<String>,
}

impl std::fmt::Debug for OtpDetailView {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // 验证码与种子不出现在 Debug 输出里
        f.debug_struct("OtpDetailView").field("view", &self.view).field("revealed", &self.secret.is_some()).finish()
    }
}

/// `OtpImport` 的结果。
#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
pub struct OtpImportReport {
    /// 新加入的账户名。
    pub added: Vec<String>,
    /// 库里已经有的（已有的账户名）。
    pub duplicates: Vec<String>,
    /// 没有导入的：（名称，原因）。
    pub skipped: Vec<(String, String)>,
}

/// git 代理的响应头（经白名单过滤）。
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct GitHead {
    pub status: u16,
    pub headers: Vec<(String, String)>,
}

/// git 代理的帧大小（请求体与响应体都按这个大小分帧）。
pub const GIT_CHUNK: usize = 64 * 1024;

/// 中继策略（root 查看与设置；`require` 每条写成 `json:键=值`）。上限为 0 表示不限。
#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
pub struct RelayPolicyView {
    pub entry: String,
    pub allow: Vec<String>,
    pub auth: String,
    #[serde(default)]
    pub require: Vec<String>,
    #[serde(default)]
    pub response_headers: Vec<String>,
    #[serde(default)]
    pub max_requests_run: u64,
    #[serde(default)]
    pub max_bytes_run: u64,
    #[serde(default)]
    pub max_requests_day: u64,
    #[serde(default)]
    pub max_bytes_day: u64,
    /// 中继已关闭（策略保留）。只读：保存策略不改它，开关用 `RelaySwitch`。
    #[serde(default)]
    pub off: bool,
    /// 不限制路径（"允许的请求"可以为空）；管理凭据或账号的路径仍然拒绝。
    #[serde(default)]
    pub open: bool,
}

/// 托管证书的配置与状态（root 查看与设置）。配置四项来自 `passmanager cert add`，其余由服务填写。
#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
pub struct ManagedCertView {
    pub domain: String,
    pub target: String,
    pub dir: String,
    pub after: String,
    /// 已签发并保存在服务器上的证书的到期时间（Unix 秒）；None 表示还没有签出。
    #[serde(default)]
    pub not_after: Option<i64>,
    /// 最近一次成功投递到远端的证书的到期时间；与 `not_after` 相同表示当前证书已装好。
    #[serde(default)]
    pub delivered_not_after: Option<i64>,
    /// 最近一次尝试（签发或投递）的时间，0 表示还没有尝试。
    #[serde(default)]
    pub last_attempt: i64,
    /// 尝试的累计次数。
    #[serde(default)]
    pub attempts: u64,
    /// 连续失败次数（签发按它退避）。
    #[serde(default)]
    pub failures: u32,
    /// 最近一次失败的原因；成功后清空。
    #[serde(default)]
    pub last_error: Option<String>,
    /// 已排队的立即续期请求还没有被处理。
    #[serde(default)]
    pub pending: bool,
}

/// 打开的中继：运行编号（只在这次运行有效），以及给日志用的 origin 写法（别名时是 `alias://名称`）。
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct RelayRunView {
    pub run: String,
    pub origin: String,
}

/// 中继响应的帧类型（每帧第一个字节）：响应头（JSON 的 `GitHead`）、数据、心跳、错误（JSON 的 `Response`）、结束。
pub const RELAY_HEAD: u8 = b'H';
pub const RELAY_DATA: u8 = b'D';
pub const RELAY_KEEPALIVE: u8 = b'K';
pub const RELAY_ERROR: u8 = b'E';
pub const RELAY_END: u8 = b'Z';

/// ssh-agent 桥：OpenSSH 的 `session-bind@openssh.com` 绑定信息（base64）。
#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct AgentBinding {
    pub host_key: String,
    pub session_id: String,
    pub signature: String,
    pub forwarding: bool,
}

/// ssh-agent 桥列出的公钥。
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct AgentKeyView {
    /// 公钥（SSH 线上格式，base64）。
    pub blob: String,
    pub comment: String,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct HttpResult {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: String,
    #[serde(default)]
    pub body_base64: bool,
    #[serde(default)]
    pub truncated: bool,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct SshResult {
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    #[serde(default)]
    pub truncated: bool,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct DownloadResult {
    pub data_base64: String,
    pub size: usize,
    /// 内容中命中脱敏的次数（>0 表示文件已被改写）。
    pub redactions: usize,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct PinView {
    pub kind: String,
    pub host_port: String,
    pub algo: String,
    pub fingerprint: String,
    pub first_seen: u64,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct PendingPinView {
    pub kind: String,
    pub host_port: String,
    pub old_fingerprint: String,
    pub new_fingerprint: String,
    pub seen_at: u64,
}

/// 服务器在一个 SSH 类请求处理到一半时发给客户端的一帧（`{"dial": {...}}`）：
/// 请从你的网络连接 `host:port`，再用同一个令牌和这个票据开一条 [`Hello::Dial`] 连接，在两者之间转发字节。
/// 只发给握手时声明了 `dial` 的客户端；客户端只接受请求本身的目标（见 `passmanager` 的检查）。
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct DialAsk {
    pub ticket: String,
    pub host: String,
    pub port: u16,
}

/// 服务器 → 客户端：转发要求。
#[derive(Serialize, Deserialize, Debug)]
pub struct DialFrame {
    pub dial: DialAsk,
}

/// 客户端执行转发要求的回调：参数是正在等回复的请求和服务器的要求。回调自己开 [`Hello::Dial`] 连接
/// （成功时转发，失败时带上原因），原来的连接上不回任何内容：服务器处理请求期间只写不读这条连接。
pub type Dialer = Box<dyn FnMut(&Request, &DialAsk) + Send>;

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct TokenView {
    pub id: String,
    pub label: String,
    pub created: u64,
    pub last_used: Option<u64>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct NewToken {
    pub id: String,
    pub token: String,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct StatusView {
    pub initialized: bool,
    pub locked: bool,
    pub level: u8,
    pub mode: String,
    /// 安全检查是否全部通过。
    pub ready: bool,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct SecurityView {
    pub level: u8,
    pub method: String,
    pub description: String,
    /// L1 时的原因说明。
    pub l1_reason: Option<String>,
    pub mode: String,
    pub report: Report,
    /// 运行时发现的问题（例如设备密钥无法解封、等级不一致）。
    pub runtime_issues: Vec<String>,
    /// 值得复查的宽绑定（只提示，不影响是否就绪；只有条目名与绑定，不含秘密）。
    #[serde(default)]
    pub warnings: Vec<String>,
}

/// 管理员看到的别名。
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq, Default)]
pub struct AliasView {
    pub name: String,
    pub url: String,
    pub note: String,
}

/// 新建的注册码。`url` 只显示这一次。
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct EnrollView {
    pub id: String,
    pub label: String,
    pub url: String,
    pub expires_in_secs: u64,
}

/// `show --label` 的结果：一段给 AI Agent 的文字（含一次性注册码）。
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct AgentSetupView {
    pub id: String,
    pub label: String,
    pub text: String,
    pub expires_in_secs: u64,
}

/// 有效注册码对应的完整 `pm-enroll://` URL。
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct EnrollPeekView {
    pub url: String,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct PendingEnrollView {
    pub id: String,
    pub label: String,
    pub expires_in_secs: u64,
}

#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct ServerStatusView {
    pub domain: String,
    pub web_port: u16,
    pub agent_port: u16,
    pub lan: Vec<String>,
    /// 额外允许访问服务端口的地址或网段。
    #[serde(default)]
    pub allow: Vec<String>,
    /// 只有这些来源能打开管理界面；None 表示不额外限制。
    #[serde(default)]
    pub admin_allow: Option<Vec<String>>,
    pub locked: bool,
    pub initialized: bool,
    pub vault_mode: String,
    pub level: u8,
    pub seal_method: String,
    pub tpm_device: bool,
    pub tpm_rng: String,
    pub cert_not_after: Option<i64>,
    pub cert_error: Option<String>,
    pub tokens: usize,
    pub pending_enrollments: usize,
    pub server_key_fingerprint: String,
    pub vault_recovered_from_backup: bool,
    /// 安全检查是否全部通过（不通过时库保持锁定，Agent 得到 NOT_READY）。
    #[serde(default)]
    pub ready: bool,
    /// 未通过的检查项与运行时问题（部署时排查用）。
    #[serde(default)]
    pub issues: Vec<String>,
    /// 托管证书（为别的主机签发并投递）的配置与状态。
    #[serde(default)]
    pub managed_certs: Vec<ManagedCertView>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct SettingsView {
    pub auto_lock_hours: u32,
}

// ---- 帧读写 ----

pub fn write_frame<W: Write>(w: &mut W, data: &[u8]) -> std::io::Result<()> {
    if data.len() > MAX_FRAME {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "frame too large"));
    }
    w.write_all(&(data.len() as u32).to_be_bytes())?;
    w.write_all(data)?;
    w.flush()
}

pub fn read_frame<R: Read>(r: &mut R) -> std::io::Result<Vec<u8>> {
    let mut len = [0u8; 4];
    r.read_exact(&mut len)?;
    let len = u32::from_be_bytes(len) as usize;
    if len > MAX_FRAME {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "frame too large"));
    }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf)?;
    Ok(buf)
}

// ---- 阻塞式客户端 ----

#[derive(Debug, thiserror::Error, Clone, Serialize, Deserialize)]
#[error("{code}: {message}")]
pub struct ApiError {
    pub code: String,
    pub message: String,
}

impl ApiError {
    pub fn new(code: &str, message: impl Into<String>) -> Self {
        Self { code: code.into(), message: message.into() }
    }
}

trait Rw: Read + Write + Send {}
impl<T: Read + Write + Send> Rw for T {}

/// 调整连接读超时的开关：`true` 时不设读超时，`false` 时恢复默认（只有网络连接有）。
pub type LongWait = Box<dyn Fn(bool) -> std::io::Result<()> + Send>;

pub struct Client {
    stream: Box<dyn Rw>,
    long_wait: Option<LongWait>,
    /// 执行服务器转发要求的回调（只有远程客户端有，见 [`Client::with_dialer`]）。
    dialer: Option<Dialer>,
}

/// 注册握手的回复。
#[derive(Deserialize)]
struct EnrollAck {
    ok: bool,
    #[serde(default)]
    token: String,
}

fn open_stream(path: &Path) -> std::io::Result<Box<dyn Rw>> {
    #[cfg(unix)]
    {
        Ok(Box::new(std::os::unix::net::UnixStream::connect(path)?))
    }
    #[cfg(windows)]
    {
        // 服务每接受一个连接后才创建下一个管道实例；期间打开会得到 ERROR_PIPE_BUSY(231)，稍后重试。
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            match std::fs::OpenOptions::new().read(true).write(true).open(path) {
                Ok(f) => return Ok(Box::new(f)),
                Err(e) if e.raw_os_error() == Some(231) && std::time::Instant::now() < deadline => {
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
                Err(e) => return Err(e),
            }
        }
    }
}

impl Client {
    /// 连接到当前布局的服务并完成握手。
    pub fn connect(hello: &Hello) -> Result<Self, ApiError> {
        let layout = pm_platform::Layout::detect_client();
        Self::connect_at(&layout.socket, hello)
    }

    pub fn connect_at(path: &Path, hello: &Hello) -> Result<Self, ApiError> {
        let stream = open_stream(path).map_err(|_| {
            ApiError::new(
                "NOT_RUNNING",
                "PassManager service is not running or not installed. Ask the user to run: sudo PassManager install",
            )
        })?;
        Self::handshake(stream, hello)
    }

    /// 在任意已建立的流上握手（远程模式：双层加密的网络流）。
    pub fn connect_stream<S: Read + Write + Send + 'static>(stream: S, hello: &Hello) -> Result<Self, ApiError> {
        Self::handshake(Box::new(stream), hello)
    }

    /// 注册：用一次性注册码换取访问令牌（只返回这一次）。
    pub fn enroll_stream<S: Read + Write + Send + 'static>(stream: S, code: &str, host: &str) -> Result<String, ApiError> {
        let mut stream: Box<dyn Rw> = Box::new(stream);
        let hello = Hello::Enroll { v: PROTO_V, code: code.into(), host: host.into() };
        let hello_bytes = serde_json::to_vec(&hello).map_err(|e| ApiError::new("INTERNAL", e.to_string()))?;
        let ack = write_frame(&mut stream, &hello_bytes).and_then(|_| read_frame(&mut stream));
        let fail = || {
            ApiError::new(
                "ENROLL_FAILED",
                "注册码无效、已使用或已过期（有效期 10 分钟，只能使用一次）。请在服务器上重新运行：passmanager show --label <名称>",
            )
        };
        let ack: EnrollAck = serde_json::from_slice(&ack.map_err(|_| fail())?).map_err(|_| fail())?;
        if ack.ok && ack.token.starts_with(TOKEN_PREFIX) { Ok(ack.token) } else { Err(fail()) }
    }

    fn handshake(mut stream: Box<dyn Rw>, hello: &Hello) -> Result<Self, ApiError> {
        let hello_bytes = serde_json::to_vec(hello).map_err(|e| ApiError::new("INTERNAL", e.to_string()))?;
        let ack = write_frame(&mut stream, &hello_bytes).and_then(|_| read_frame(&mut stream));
        match ack {
            Ok(_) => Ok(Self { stream, long_wait: None, dialer: None }),
            Err(_) => Err(match hello {
                Hello::Token { .. } => ApiError::new(
                    "AUTH_FAILED",
                    "Connection rejected: the access token is missing or invalid (or the agent runs as root/administrator). Ask the user to check PassManager → Agent 接入.",
                ),
                Hello::Password { .. } => ApiError::new(
                    "AUTH_FAILED",
                    "口令错误、尝试过于频繁，或服务未就绪（尚未初始化 / 设备密钥无法解封）。口令确认无误时请查看服务日志，或运行 sudo PassManager harden --check。",
                ),
                Hello::Setup { .. } => ApiError::new("AUTH_FAILED", "无法完成初始化（库已存在，或需要以管理员身份运行）。"),
                Hello::Root { .. } => ApiError::new(
                    "AUTH_FAILED",
                    "服务拒绝了 root 管理会话：需要以 root 在服务器本机运行，且服务处于服务器模式（passmanager init）。",
                ),
                Hello::Enroll { .. } => ApiError::new("ENROLL_FAILED", "注册失败。"),
                Hello::Dial { .. } => ApiError::new("DIAL_REJECTED", "the server did not accept the relay connection"),
            }),
        }
    }

    /// 设置读超时开关（网络连接）：之后不限时的请求（见 [`Request::waits_unbounded`]）等待回复时不设读超时。
    pub fn with_long_wait(mut self, f: LongWait) -> Self {
        self.long_wait = Some(f);
        self
    }

    /// 设置转发回调：服务器要求经这台客户端的网络连接 SSH 主机时调用（握手时须声明 `dial: true`）。
    pub fn with_dialer(mut self, f: Dialer) -> Self {
        self.dialer = Some(f);
        self
    }

    pub fn call(&mut self, req: &Request) -> Result<Value, ApiError> {
        let long = req.waits_unbounded();
        // 不限时的请求：等待期间去掉读超时（设置失败时保留原来的超时，请求照常发出）
        if long && let Some(f) = &self.long_wait {
            let _ = f(true);
        }
        let out = self.exchange(req);
        // 无论成功与否都恢复读超时，后面的请求仍有上限
        if long && let Some(f) = &self.long_wait {
            let _ = f(false);
        }
        out
    }

    /// 执行一个转发要求。没有回调的客户端（本机 socket、测试）握手时没有声明 `dial`，服务器不会发来；
    /// 万一收到就不理它，服务器等不到转发连接会自己超时并回复错误。
    fn on_dial(&mut self, req: &Request, ask: &DialAsk) {
        if let Some(d) = self.dialer.as_mut() {
            d(req, ask);
        }
    }

    /// 发送一个请求并读取它的回复。
    fn exchange(&mut self, req: &Request) -> Result<Value, ApiError> {
        let bytes = serde_json::to_vec(req).map_err(|e| ApiError::new("INTERNAL", e.to_string()))?;
        write_frame(&mut self.stream, &bytes).map_err(|e| ApiError::new("DISCONNECTED", e.to_string()))?;
        let resp = loop {
            let frame = read_frame(&mut self.stream).map_err(|e| ApiError::new("DISCONNECTED", e.to_string()))?;
            // 服务器要求经这台客户端的网络连接 SSH 主机：照做（或回报失败），然后继续等这个请求的回复
            match serde_json::from_slice::<DialFrame>(&frame) {
                Ok(f) => self.on_dial(req, &f.dial),
                Err(_) => break frame,
            }
        };
        let resp: Response = serde_json::from_slice(&resp).map_err(|e| ApiError::new("INTERNAL", e.to_string()))?;
        if resp.ok {
            Ok(resp.data.unwrap_or(Value::Null))
        } else {
            Err(ApiError::new(resp.code.as_deref().unwrap_or("ERROR"), resp.message.unwrap_or_default()))
        }
    }

    /// git 代理（流式）：发送请求 → 等服务端确认 → 发送请求体（分帧，空帧结束）→ 收到响应头 → 把响应体写入 `out`。
    pub fn git_proxy(
        &mut self,
        req: &Request,
        body: &mut dyn Read,
        on_head: &mut dyn FnMut(&GitHead) -> std::io::Result<()>,
        out: &mut dyn Write,
    ) -> Result<(), ApiError> {
        let dis = |e: std::io::Error| ApiError::new("DISCONNECTED", e.to_string());
        let bytes = serde_json::to_vec(req).map_err(|e| ApiError::new("INTERNAL", e.to_string()))?;
        write_frame(&mut self.stream, &bytes).map_err(dis)?;
        let first: Response =
            serde_json::from_slice(&read_frame(&mut self.stream).map_err(dis)?).map_err(|e| ApiError::new("INTERNAL", e.to_string()))?;
        if !first.ok {
            return Err(ApiError::new(first.code.as_deref().unwrap_or("ERROR"), first.message.unwrap_or_default()));
        }
        let mut buf = vec![0u8; GIT_CHUNK];
        loop {
            let n = body.read(&mut buf).map_err(|e| ApiError::new("BAD_REQUEST", format!("reading request body: {e}")))?;
            if n == 0 {
                break;
            }
            write_frame(&mut self.stream, &buf[..n]).map_err(dis)?;
        }
        write_frame(&mut self.stream, &[]).map_err(dis)?;
        let head: Response =
            serde_json::from_slice(&read_frame(&mut self.stream).map_err(dis)?).map_err(|e| ApiError::new("INTERNAL", e.to_string()))?;
        if !head.ok {
            return Err(ApiError::new(head.code.as_deref().unwrap_or("ERROR"), head.message.unwrap_or_default()));
        }
        let head: GitHead = serde_json::from_value(head.data.unwrap_or_default()).map_err(|e| ApiError::new("INTERNAL", e.to_string()))?;
        on_head(&head).map_err(dis)?;
        loop {
            let f = read_frame(&mut self.stream).map_err(dis)?;
            if f.is_empty() {
                return Ok(());
            }
            out.write_all(&f).map_err(dis)?;
        }
    }

    /// 中继（流式）：发送请求 → 等服务端确认 → 发送请求体（分帧，空帧结束）→ 读带类型的帧：
    /// 响应头交给 `on_head`，数据写入 `out` 并立即 flush（SSE 事件不在这里积压），心跳时问一次 `cancelled`
    /// （本机程序已断开就返回 CANCELLED：连接随之关闭，服务器取消上游请求），错误帧与结束帧结束。
    pub fn relay(
        &mut self,
        req: &Request,
        body: &mut dyn Read,
        on_head: &mut dyn FnMut(&GitHead) -> std::io::Result<()>,
        out: &mut dyn Write,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<(), ApiError> {
        let dis = |e: std::io::Error| ApiError::new("DISCONNECTED", e.to_string());
        let parse = |b: &[u8]| serde_json::from_slice::<Response>(b).map_err(|e| ApiError::new("INTERNAL", e.to_string()));
        let fail = |r: Response| ApiError::new(r.code.as_deref().unwrap_or("ERROR"), r.message.unwrap_or_default());
        let bytes = serde_json::to_vec(req).map_err(|e| ApiError::new("INTERNAL", e.to_string()))?;
        write_frame(&mut self.stream, &bytes).map_err(dis)?;
        let first = parse(&read_frame(&mut self.stream).map_err(dis)?)?;
        if !first.ok {
            return Err(fail(first));
        }
        let mut buf = vec![0u8; GIT_CHUNK];
        loop {
            let n = body.read(&mut buf).map_err(|e| ApiError::new("BAD_REQUEST", format!("reading request body: {e}")))?;
            if n == 0 {
                break;
            }
            write_frame(&mut self.stream, &buf[..n]).map_err(dis)?;
        }
        write_frame(&mut self.stream, &[]).map_err(dis)?;
        loop {
            let f = read_frame(&mut self.stream).map_err(dis)?;
            if cancelled() {
                return Err(ApiError::new("CANCELLED", "the local program disconnected"));
            }
            let (kind, rest) = f.split_first().ok_or_else(|| ApiError::new("INTERNAL", "empty relay frame"))?;
            match *kind {
                RELAY_KEEPALIVE => {}
                RELAY_HEAD => {
                    let head: GitHead = serde_json::from_slice(rest).map_err(|e| ApiError::new("INTERNAL", e.to_string()))?;
                    on_head(&head).map_err(dis)?;
                }
                RELAY_DATA => {
                    out.write_all(rest).map_err(dis)?;
                    out.flush().map_err(dis)?;
                }
                RELAY_ERROR => return Err(fail(parse(rest)?)),
                RELAY_END => return Ok(()),
                _ => return Err(ApiError::new("INTERNAL", "unknown relay frame")),
            }
        }
    }

    /// 调用并反序列化为具体类型。
    pub fn call_as<T: for<'de> Deserialize<'de>>(&mut self, req: &Request) -> Result<T, ApiError> {
        let v = self.call(req)?;
        serde_json::from_value(v).map_err(|e| ApiError::new("INTERNAL", e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hello_wire_format() {
        assert_eq!(serde_json::to_string(&Hello::Root { v: 1 }).unwrap(), r#"{"auth":"root","v":1}"#);
        let e: Hello = serde_json::from_str(r#"{"auth":"enroll","v":1,"code":"abc"}"#).unwrap();
        assert!(matches!(e, Hello::Enroll { ref code, ref host, .. } if code == "abc" && host.is_empty()));
        let t: Hello = serde_json::from_str(r#"{"auth":"token","v":1,"token":"pm_x"}"#).unwrap();
        assert!(matches!(t, Hello::Token { .. }));
        // 旧客户端不发 dial：读作 false，服务器不会要它转发
        assert!(matches!(t, Hello::Token { dial: false, .. }));
        let t: Hello = serde_json::from_str(r#"{"auth":"token","v":1,"token":"pm_x","dial":true}"#).unwrap();
        assert!(matches!(t, Hello::Token { dial: true, .. }));
        // 转发连接的握手
        let d = Hello::Dial { v: 1, token: "pm_x".into(), ticket: "t1".into(), error: String::new() };
        assert_eq!(serde_json::to_string(&d).unwrap(), r#"{"auth":"dial","v":1,"token":"pm_x","ticket":"t1"}"#);
        let d: Hello = serde_json::from_str(r#"{"auth":"dial","v":1,"token":"pm_x","ticket":"t1","error":"refused"}"#).unwrap();
        assert!(matches!(d, Hello::Dial { ref error, .. } if error == "refused"));
        assert!(serde_json::from_str::<Hello>(r#"{"auth":"admin","v":1}"#).is_err());
    }

    #[test]
    fn server_requests_are_not_usage_operations() {
        for r in [
            Request::Unlock,
            Request::EnrollCreate { label: "x".into() },
            Request::AgentSetup { label: "x".into(), lang: String::new() },
            Request::EnrollPeek { code: "x".into(), what: String::new(), peer: String::new() },
            Request::Enrollments,
            Request::EnrollCancel { id: "x".into() },
            Request::LoginLink,
            Request::ServerStatus,
        ] {
            assert!(!r.is_usage(), "{r:?}");
        }
        let r: Request = serde_json::from_str(r#"{"op":"login_link"}"#).unwrap();
        assert!(matches!(r, Request::LoginLink));
    }

    #[test]
    fn ssh_target_and_via_client() {
        // 三种 SSH 类请求都给出目标，其他请求没有
        let ssh = Request::Ssh { target: "a>root@h".into(), command: "true".into() };
        assert_eq!(ssh.ssh_target(), Some("a>root@h"));
        let up = Request::Upload { target: "u@h:2222".into(), path: "/p".into(), data_base64: String::new() };
        assert_eq!(up.ssh_target(), Some("u@h:2222"));
        assert_eq!(Request::Download { target: "h".into(), path: "/p".into() }.ssh_target(), Some("h"));
        assert_eq!(Request::Status.ssh_target(), None);
        // 经客户端包装：线上格式；目标是里面请求的目标；是 Agent 能用的操作
        let via = Request::ViaClient { request: Box::new(Request::Ssh { target: "a>root@h".into(), command: "true".into() }) };
        let wire = serde_json::to_string(&via).unwrap();
        assert!(wire.starts_with(r#"{"op":"via_client","request":{"op":"ssh""#), "{wire}");
        assert_eq!(serde_json::from_str::<Request>(&wire).unwrap().ssh_target(), Some("a>root@h"));
        assert!(via.via_client() && via.is_usage() && !ssh.via_client());
        // 里面不是 SSH 类请求、或者包了两层：不合法，Agent 也不能用
        let twice = Request::ViaClient { request: Box::new(via) };
        for bad in [Request::ViaClient { request: Box::new(Request::Status) }, twice] {
            assert!(!bad.via_client() && !bad.is_usage() && bad.ssh_target().is_none(), "{bad:?}");
        }
    }

    /// 能在测试里取回客户端写出内容的管道。
    struct SharedPipe {
        input: std::io::Cursor<Vec<u8>>,
        output: std::sync::Arc<std::sync::Mutex<Vec<u8>>>,
    }
    impl Read for SharedPipe {
        fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
            self.input.read(b)
        }
    }
    impl Write for SharedPipe {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.output.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// 把写出的字节切成帧。
    fn frames(mut b: &[u8]) -> Vec<Vec<u8>> {
        let mut out = vec![];
        while b.len() >= 4 {
            let n = u32::from_be_bytes(b[..4].try_into().unwrap()) as usize;
            out.push(b[4..4 + n].to_vec());
            b = &b[4 + n..];
        }
        out
    }

    #[test]
    fn dial_frames_are_handled_before_the_reply() {
        use std::sync::{Arc, Mutex};
        // 服务端脚本：握手确认，两个转发要求，然后这个请求的回复
        let mut v = framed(r#"{"ok":true}"#);
        v.extend(framed(r#"{"dial":{"ticket":"t1","host":"h.example.com","port":22}}"#));
        v.extend(framed(r#"{"dial":{"ticket":"t2","host":"h.example.com","port":2222}}"#));
        v.extend(framed(r#"{"ok":true,"data":7}"#));
        let out = Arc::new(Mutex::new(Vec::new()));
        let pipe = SharedPipe { input: std::io::Cursor::new(v), output: out.clone() };
        // 回调：记下每个要求和当时的请求目标
        let seen = Arc::new(Mutex::new(Vec::new()));
        let rec = seen.clone();
        let hello = Hello::Token { v: 1, token: "pm_x".into(), dial: true };
        let mut c = Client::connect_stream(pipe, &hello).unwrap().with_dialer(Box::new(move |req: &Request, ask: &DialAsk| {
            rec.lock().unwrap().push((req.ssh_target().unwrap_or_default().to_string(), ask.clone()));
        }));
        let req = Request::Ssh { target: "root@h.example.com".into(), command: "true".into() };
        // 转发要求不当作回复：最终拿到的是真正的回复
        assert_eq!(c.call(&req).unwrap(), serde_json::json!(7));
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 2);
        assert_eq!(seen[0].0, "root@h.example.com");
        assert_eq!(seen[1].1, DialAsk { ticket: "t2".into(), host: "h.example.com".into(), port: 2222 });
        // 原来的连接上只写了握手和请求：转发要求不在这里回复
        assert_eq!(frames(&out.lock().unwrap()).len(), 2);

        // 没有回调的客户端：不理转发要求，照样拿到回复
        let mut v = framed(r#"{"ok":true}"#);
        v.extend(framed(r#"{"dial":{"ticket":"t3","host":"h","port":22}}"#));
        v.extend(framed(r#"{"ok":false,"code":"UPSTREAM_ERROR","message":"x"}"#));
        let out = Arc::new(Mutex::new(Vec::new()));
        let mut c =
            Client::connect_stream(SharedPipe { input: std::io::Cursor::new(v), output: out.clone() }, &Hello::Root { v: 1 }).unwrap();
        assert_eq!(c.call(&req).unwrap_err().code, "UPSTREAM_ERROR");
        assert_eq!(frames(&out.lock().unwrap()).len(), 2);
    }

    /// 内存中的双向管道，模拟服务端行为。
    struct Pipe {
        input: std::io::Cursor<Vec<u8>>,
        output: Vec<u8>,
    }
    impl Read for Pipe {
        fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
            self.input.read(b)
        }
    }
    impl Write for Pipe {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.output.write(b)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn framed(json: &str) -> Vec<u8> {
        let mut v = (json.len() as u32).to_be_bytes().to_vec();
        v.extend_from_slice(json.as_bytes());
        v
    }

    #[test]
    fn enroll_ack_parsing() {
        let ok = Pipe { input: std::io::Cursor::new(framed(r#"{"ok":true,"token":"pm_abc"}"#)), output: vec![] };
        assert_eq!(Client::enroll_stream(ok, "code", "pm.example.com").unwrap(), "pm_abc");
        for bad in [r#"{"ok":true}"#, r#"{"ok":true,"token":"nope"}"#, r#"{"ok":false,"token":"pm_x"}"#, "garbage"] {
            let p = Pipe { input: std::io::Cursor::new(framed(bad)), output: vec![] };
            assert_eq!(Client::enroll_stream(p, "code", "h").unwrap_err().code, "ENROLL_FAILED", "{bad}");
        }
        // 服务端静默断开（读到 EOF）。
        let p = Pipe { input: std::io::Cursor::new(vec![]), output: vec![] };
        assert!(Client::enroll_stream(p, "code", "h").is_err());
    }

    /// 一帧：类型字节 + 内容。
    fn typed(kind: u8, body: &[u8]) -> Vec<u8> {
        let mut v = ((body.len() + 1) as u32).to_be_bytes().to_vec();
        v.push(kind);
        v.extend_from_slice(body);
        v
    }

    #[test]
    fn relay_frames() {
        // 服务端脚本：握手确认、继续、心跳、响应头、两块数据、结束。
        let script = |tail: Vec<u8>| {
            let mut v = framed(r#"{"ok":true}"#);
            v.extend(framed(r#"{"ok":true,"data":"continue"}"#));
            v.extend(tail);
            v
        };
        let mut tail = typed(RELAY_KEEPALIVE, b"");
        tail.extend(typed(RELAY_HEAD, br#"{"status":200,"headers":[["content-type","text/event-stream"]]}"#));
        tail.extend(typed(RELAY_DATA, b"data: 1\n\n"));
        tail.extend(typed(RELAY_DATA, b"data: 2\n\n"));
        tail.extend(typed(RELAY_END, b""));
        let pipe = Pipe { input: std::io::Cursor::new(script(tail)), output: vec![] };
        let mut c = Client::connect_stream(pipe, &Hello::Root { v: 1 }).unwrap();
        let req = Request::Relay { run: "r".into(), method: "POST".into(), path: "/v1/x".into(), headers: vec![] };
        let (mut status, mut out) = (0u16, Vec::new());
        c.relay(
            &req,
            &mut &b"{}"[..],
            &mut |h| {
                status = h.status;
                Ok(())
            },
            &mut out,
            &|| false,
        )
        .unwrap();
        assert_eq!((status, out.as_slice()), (200, &b"data: 1\n\ndata: 2\n\n"[..]));

        // 响应头之前的错误帧：返回服务器的错误码。
        let tail = typed(RELAY_ERROR, br#"{"ok":false,"code":"RATE_LIMIT","message":"max requests"}"#);
        let pipe = Pipe { input: std::io::Cursor::new(script(tail)), output: vec![] };
        let mut c = Client::connect_stream(pipe, &Hello::Root { v: 1 }).unwrap();
        let e = c.relay(&req, &mut &b""[..], &mut |_| Ok(()), &mut Vec::new(), &|| false).unwrap_err();
        assert_eq!(e.code, "RATE_LIMIT");

        // 本机程序已断开：下一帧（心跳）时返回 CANCELLED。
        let mut tail = typed(RELAY_KEEPALIVE, b"");
        tail.extend(typed(RELAY_END, b""));
        let pipe = Pipe { input: std::io::Cursor::new(script(tail)), output: vec![] };
        let mut c = Client::connect_stream(pipe, &Hello::Root { v: 1 }).unwrap();
        assert_eq!(c.relay(&req, &mut &b""[..], &mut |_| Ok(()), &mut Vec::new(), &|| true).unwrap_err().code, "CANCELLED");

        // 服务端拒绝请求本身（第一帧就是错误）。
        let mut v = framed(r#"{"ok":true}"#);
        v.extend(framed(r#"{"ok":false,"code":"FORBIDDEN","message":"no"}"#));
        let mut c = Client::connect_stream(Pipe { input: std::io::Cursor::new(v), output: vec![] }, &Hello::Root { v: 1 }).unwrap();
        assert_eq!(c.relay(&req, &mut &b""[..], &mut |_| Ok(()), &mut Vec::new(), &|| false).unwrap_err().code, "FORBIDDEN");
        assert!(req.is_usage() && Request::RelayClose { run: "r".into() }.is_usage() && !Request::RelayPolicies.is_usage());
        // 中继开关只给网页与 root：Agent 不能自己打开中继
        let sw = Request::RelaySwitch { entry: "or".into(), on: true };
        assert!(!sw.is_usage());
        assert_eq!(serde_json::to_string(&sw).unwrap(), r#"{"op":"relay_switch","entry":"or","on":true}"#);
        // sudo 口令开关同样不是 Agent 能用的请求
        let sw = Request::SudoSwitch { entry: "hci-sudo".into(), mode: "only".into() };
        assert!(!sw.is_usage());
        assert_eq!(serde_json::to_string(&sw).unwrap(), r#"{"op":"sudo_switch","entry":"hci-sudo","mode":"only"}"#);
        // 旧服务端的条目没有 sudo 字段：按空（关闭）处理
        let old: EntryView = serde_json::from_str(
            r#"{"name":"a","domains":[],"note":"","self_signed":false,"auto_accept_host_key":false,"private_key":false,"created":0,"updated":0}"#,
        )
        .unwrap();
        assert_eq!(old.sudo, "");
        // 旧客户端发来的策略没有 off/open：按"开着、按规则"处理
        let old: RelayPolicyView = serde_json::from_str(r#"{"entry":"or","allow":["GET /v1/x"],"auth":"A: {{secret}}"}"#).unwrap();
        assert!(!old.off && !old.open);
    }

    #[test]
    fn only_http_waits_unbounded() {
        let http = Request::Http { method: "GET".into(), url: "https://example.com/".into(), headers: vec![], body: None };
        assert!(http.waits_unbounded());
        assert!(!Request::Ssh { target: "root@example.com".into(), command: "true".into() }.waits_unbounded());
        assert!(!Request::Status.waits_unbounded());
    }

    #[test]
    fn call_lifts_the_read_timeout_only_for_http() {
        use std::sync::{Arc, Mutex};
        // 服务端脚本：握手确认，然后三个回复（成功、成功、错误）
        let mut v = framed(r#"{"ok":true}"#);
        v.extend(framed(r#"{"ok":true,"data":1}"#));
        v.extend(framed(r#"{"ok":true,"data":2}"#));
        v.extend(framed(r#"{"ok":false,"code":"UPSTREAM_ERROR","message":"x"}"#));
        let pipe = Pipe { input: std::io::Cursor::new(v), output: vec![] };
        // 记录开关的每次调用
        let seen = Arc::new(Mutex::new(Vec::new()));
        let rec = seen.clone();
        let mut c = Client::connect_stream(pipe, &Hello::Root { v: 1 }).unwrap().with_long_wait(Box::new(move |on| {
            rec.lock().unwrap().push(on);
            Ok(())
        }));
        let http = Request::Http { method: "GET".into(), url: "https://example.com/".into(), headers: vec![], body: None };
        // Http：先去掉读超时，回复后恢复
        assert_eq!(c.call(&http).unwrap(), serde_json::json!(1));
        assert_eq!(*seen.lock().unwrap(), vec![true, false]);
        // 其他请求：不碰读超时
        assert_eq!(c.call(&Request::Status).unwrap(), serde_json::json!(2));
        assert_eq!(*seen.lock().unwrap(), vec![true, false]);
        // 出错的 Http 也要恢复
        assert_eq!(c.call(&http).unwrap_err().code, "UPSTREAM_ERROR");
        assert_eq!(*seen.lock().unwrap(), vec![true, false, true, false]);
    }
}
