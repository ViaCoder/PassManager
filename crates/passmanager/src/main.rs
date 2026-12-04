//! PassManager —— 面向 AI Agent 的抗量子密码管理器。
//!
//! - `PassManager`：打开管理界面（TUI，只在单机模式；服务器和已注册的客户端只用网页管理）。
//! - `PassManager unlock` / `PassManager trust <主机>`：只弹出对应对话框（同样只在单机模式）。
//! - `PassManager mcp`：MCP 服务器（供 AI Agent 使用）。
//! - `PassManager list|http|ssh|scp`：CLI（输出 JSON，供 AI Agent 使用）。
//! - `sudo PassManager install`：一键安装。
//! - 局域网在线版（服务器，root）：`passmanager init|login|show|token|status|lock|unlock|reseal`；
//!   接入 Agent：`passmanager show --label <名称>`（一次性注册码 + 给 AI Agent 的完整说明）；
//!   Agent 端：一行安装命令或 `passmanager enroll <注册码>`，之后 MCP / CLI 用法不变。

mod agent_instructions;
mod cli;
mod dial;
mod git_proxy;
mod git_service;
#[cfg(unix)]
mod http_relay;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
mod import;
mod install;
mod mcp;
mod prompt;
mod remote;
#[cfg(unix)]
mod run;
#[cfg(unix)]
mod self_update;
#[cfg(target_os = "linux")]
mod server;
#[cfg(not(target_os = "linux"))]
#[path = "server_stub.rs"]
mod server;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
mod server_opts;
#[cfg(unix)]
mod ssh_agent;
mod web;

use std::process::ExitCode;

use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(name = "PassManager", version, about = "面向 AI Agent 的抗量子密码管理器。不带参数运行即打开管理界面。")]
struct Cli {
    #[command(subcommand)]
    cmd: Option<Cmd>,
}

#[derive(Subcommand)]
enum Cmd {
    /// 解锁库（单机：弹出解锁对话框，完成后退出；服务器：root 用设备密钥解锁）
    Unlock,
    /// 信任主机的新指纹（单机模式；服务器和已注册的客户端请在网页的"主机指纹"页信任）
    Trust {
        /// 主机名（如 db1.example.com，清除该主机所有端口的记录）、*.domain 批量，或 host:port 只清除一个端口
        pattern: String,
    },
    /// 一键安装（需要管理员权限；无管理员权限时用 --user）
    Install {
        /// 用户模式（L1，无账户隔离，仅在没有管理员权限时使用）
        #[arg(long)]
        user: bool,
        /// 指定日常使用的账户（默认取 SUDO_USER）
        #[arg(long)]
        client_user: Option<String>,
        /// 不询问，直接执行自动修改
        #[arg(long, short)]
        yes: bool,
        /// 非交互：从标准输入读取口令（视为已确认"没有恢复机制"），用于自动化部署与 CI
        #[arg(long)]
        password_stdin: bool,
        /// 只做安全检查，不执行任何自动修改
        #[arg(long)]
        no_fix: bool,
    },
    /// 卸载（删除服务、服务账户与全部数据）
    Uninstall {
        #[arg(long)]
        user: bool,
        /// 同时还原账户加固前备份的配置文件
        #[arg(long)]
        restore_hardening: bool,
        #[arg(long, short)]
        yes: bool,
    },
    /// 安全检查与账户加固（需要管理员权限）
    Harden {
        /// 只检查，不修改
        #[arg(long)]
        check: bool,
        /// 自动修改可以修改的项
        #[arg(long)]
        fix: bool,
        #[arg(long, short)]
        yes: bool,
    },
    /// 运行服务（由 systemd / launchd / Windows 服务管理器启动）
    Service {
        #[arg(long)]
        user: bool,
    },
    #[command(hide = true)]
    ServicePrepare,
    #[command(hide = true)]
    SealDeviceKey {
        #[arg(long)]
        stdin: bool,
    },
    #[command(hide = true)]
    ExportDeviceKey,
    /// 输出当前使用的本地 socket / 命名管道地址（测试脚本用）
    #[command(hide = true)]
    SocketPath,
    /// 内部用：服务进程把网页上传的二维码图片交给这个子进程解码（标准输入是图片，标准输出是 JSON）
    #[command(hide = true)]
    QrDecode,
    /// MCP 服务器（stdio），供 AI Agent 使用
    Mcp,
    /// 查询某个目标（URL、user@host 或主机）可用的凭据，返回照抄即可的写法（只显示这一个目标的信息）
    Lookup {
        /// URL、user@host[:port]、主机，或 {{名称}}
        target: String,
        /// 用途：http、ssh、scp、git（省略时按目标推断）
        #[arg(long = "use")]
        use_: Option<String>,
    },
    /// 已废弃：不再列出条目，请用 lookup
    #[command(hide = true)]
    List,
    /// HTTPS 请求（curl 风格）：在需要密钥的位置写 {{secret}}
    #[command(override_usage = "PassManager http [METHOD] <URL> [-X METHOD] [-H 'K: V']... [-d BODY | -d @file | --json BODY]")]
    Http {
        /// [METHOD] URL
        #[arg(required = true, num_args = 1..=2)]
        args: Vec<String>,
        /// 请求方法（同 curl -X）
        #[arg(short = 'X', long = "request")]
        request: Option<String>,
        /// 请求头，如 -H 'Authorization: Bearer {{secret}}'
        #[arg(short = 'H', long = "header")]
        headers: Vec<String>,
        /// 请求体；@文件名 从文件读取，@- 从标准输入读取；多个 -d 用 & 连接（同 curl）
        #[arg(short = 'd', long = "data", visible_aliases = ["data-raw", "data-binary", "data-urlencode"])]
        data: Vec<String>,
        /// JSON 请求体（同 curl --json：自动加 Content-Type 与 Accept）
        #[arg(long)]
        json: Option<String>,
        /// 兼容 curl 的常见选项（忽略）
        #[arg(short = 's', long = "silent", hide = true)]
        _silent: bool,
        #[arg(short = 'S', long = "show-error", hide = true)]
        _show_error: bool,
        #[arg(short = 'L', long = "location", hide = true)]
        _location: bool,
        #[arg(short = 'f', long = "fail", hide = true)]
        _fail: bool,
        #[arg(long = "compressed", hide = true)]
        _compressed: bool,
    },
    /// 通过 SSH 执行命令（OpenSSH 风格）：PassManager ssh [-p 端口] [-l 用户] [-J 跳板] user@host <命令>
    Ssh {
        /// 端口（同 ssh -p）
        #[arg(short = 'p', long)]
        port: Option<u16>,
        /// 用户（同 ssh -l）
        #[arg(short = 'l', long = "login")]
        login: Option<String>,
        /// 跳板（同 ssh -J）：jumpuser@jumphost[:port]，跳板与目标各用自己保存的凭据
        #[arg(short = 'J', long = "jump")]
        jump: Option<String>,
        /// 经这台机器的网络连接（服务器连不到的主机；用户明确同意后才用）
        #[arg(long = "via-client")]
        via_client: bool,
        /// 兼容 ssh 的常见选项（忽略）
        #[arg(short = 'o', hide = true)]
        _options: Vec<String>,
        #[arg(short = 't', hide = true)]
        _tty: bool,
        #[arg(short = 'T', hide = true)]
        _no_tty: bool,
        #[arg(short = 'q', hide = true)]
        _quiet: bool,
        /// user@host、user@host:port 或 ssh://user@host:port
        target: String,
        #[arg(trailing_var_arg = true, required = true, allow_hyphen_values = true)]
        command: Vec<String>,
    },
    /// [服务器，root] 初始化局域网在线版：设备密钥、内层通道密钥、无口令密码库、证书、systemd 服务
    #[command(after_help = "\
示例：
  # 在服务器上（root）：域名与允许的网段必须指定；Cloudflare token 从标准输入读入，用设备密钥封存
  passmanager init --domain pm.example.com --lan-cidr 198.51.100.0/24 --cf-token-stdin < /root/cf-token
  # 不使用 ACME：跳过证书申请，之后用 import-cert 导入
  passmanager init --domain pm.example.com --lan-cidr 198.51.100.0/24 --skip-acme
  # 重复运行是安全的：已有的密钥、库与证书保持不变，只更新指定的配置项
  passmanager init --lan-cidr 198.51.100.0/24 --lan-cidr 203.0.113.0/24
  # 单端口模式（网页与 Agent 共用 8121），并允许两个额外的地址访问该端口（不含 SSH）
  passmanager init --port 8121 --allow \"203.0.113.7 2001:db8::/32\"
  # 清空允许列表
  passmanager init --allow \"\"")]
    Init {
        /// 域名（证书与 Host 校验）；首次初始化时必须指定
        #[arg(long)]
        domain: Option<String>,
        /// 允许访问的 IPv4 网段（可重复）；首次初始化时必须指定，没有默认值
        #[arg(long = "lan-cidr", visible_alias = "lan")]
        lan: Vec<String>,
        /// 监听地址（IPv4），默认 0.0.0.0
        #[arg(long)]
        bind: Option<String>,
        /// 网页端口，默认 443
        #[arg(long)]
        web_port: Option<u16>,
        /// Agent 端口，默认 8443
        #[arg(long)]
        agent_port: Option<u16>,
        /// 单端口模式：网页与 Agent 通道共用这个端口（按 TLS ALPN 分流），例如 --port 8121
        #[arg(long, conflicts_with_all = ["web_port", "agent_port"])]
        port: Option<u16>,
        /// 额外允许访问服务端口的 IPv4 / IPv6 地址或网段（可重复；一个值可含多个以空格分隔的条目；
        /// 给空字符串表示清空）。与 --lan-cidr 不同，防火墙不为它们开放 SSH
        #[arg(long = "allow")]
        allow: Option<Vec<String>>,
        /// 从标准输入读取 Cloudflare API token（第一行），用设备密钥封存
        #[arg(long)]
        cf_token_stdin: bool,
        /// 不申请证书
        #[arg(long)]
        skip_acme: bool,
        /// ACME 目录 URL（默认 Let's Encrypt 正式环境；空字符串表示不使用 ACME）
        #[arg(long)]
        acme_directory: Option<String>,
        /// 测试：ACME 服务器的根证书（Pebble）
        #[arg(long, hide = true)]
        acme_root_pem: Option<std::path::PathBuf>,
        /// 测试：DNS-01 方式（cloudflare 或 challtest:<url>）
        #[arg(long, hide = true)]
        dns: Option<String>,
        /// 可选：swtpm 数据套接字（Unix 套接字，存在时优先于自动检测的 /dev/tpmrm0；空字符串取消配置）
        #[arg(long)]
        tpm_socket: Option<String>,
        /// 可选：本机 tangd 的回环地址（如 127.0.0.1:7500）；网页端口上提供 /tang/ 给 Clevis（网络绑定加密），来源限制与网页相同；空字符串取消
        #[arg(long)]
        tang: Option<String>,
        /// 可选：只有这些地址或网段能打开管理界面（可重复；any 表示取消限制）；/tang/ 与一次性接入不受影响
        #[arg(long)]
        admin_allow: Option<Vec<String>>,
        /// 只写配置，不启动服务
        #[arg(long)]
        no_start: bool,
    },
    /// [服务器，root] 输出网页管理的一次性登录链接（2 分钟有效，只能使用一次）
    #[command(after_help = "示例：\n  ssh root@server passmanager login\n  # 在浏览器打开输出的 https://pm.example.com/l/… 并点击\"登录\"")]
    Login {
        /// 打开即登录（给 passmanager web 用，不要把这种链接发给别人）
        #[arg(long)]
        auto: bool,
    },
    /// 在自己的电脑上打开网页管理：经 PassManager 登录服务器取一次性链接，自动在浏览器里进入
    #[command(
        after_help = "示例：\n  passmanager web --ssh root@198.51.100.5   # 第一次写目标，之后记住\n  passmanager web --install                 # 注册协议，启用登录页的一键登录"
    )]
    Web {
        /// 服务器的 SSH 目标（成功后记住；默认 root@注册的服务器）
        #[arg(long)]
        ssh: Option<String>,
        /// 注册 passmanager-web:// 协议（登录页的一键登录按钮用它）
        #[arg(long)]
        install: bool,
    },
    /// [服务器，root] 从标准输入导入密钥（不回显、不记录；只打印名称、字节数与域名数）
    #[command(after_help = "\
内容原样保存（可以多行，例如 PEM 私钥），只去掉末尾的一个换行；上限 64 KiB。
--fields 时第 1..n 行依次是各字段的值（行数必须正好等于字段数）。没有 --domain 时条目为\"未绑定域名\"，
在网页里添加域名之前 Agent 无法使用。

示例：
  passmanager import --name github --domain api.github.com < token.txt
  passmanager import --name mail --fields username,password --domain mail.example.com < creds.txt
  passmanager import --name admin-key --kind ssh-key --domain db1.example.com:22 \\
      --host-key \"$(ssh-keyscan -t ecdsa db1.example.com 2>/dev/null)\" < id_ecdsa
  passmanager import --name init-pw --domain '*.example.com' --domain 198.51.100.0/24 --ops ssh < initial-password.txt
  passmanager import --name github --replace --domain api.github.com < new-token.txt
  passmanager import --name pin --interactive              # 在终端里不回显地输入")]
    Import {
        /// 引用名
        #[arg(long)]
        name: String,
        /// 绑定的目标（可重复）：主机名、*.example.com（不含 example.com 本身）、IP、网段（198.51.100.0/24，只匹配直接用 IP 访问的目标），都可加 :端口
        #[arg(long = "domain")]
        domains: Vec<String>,
        /// 只允许这些用途（逗号分隔：http、ssh、git；默认不限），例如只用于 SSH 登录的初始口令写 --ops ssh
        #[arg(long, value_delimiter = ',')]
        ops: Vec<String>,
        /// 备注：一句用途说明（不要写路径、URL、账号或秘密）
        #[arg(long, default_value = "")]
        note: String,
        /// 自签证书（首次连接时记录证书指纹）
        #[arg(long)]
        self_signed: bool,
        /// 同名条目已存在时替换
        #[arg(long)]
        replace: bool,
        /// 类型：password（默认）或 ssh-key（校验私钥并打印公钥指纹）
        #[arg(long)]
        kind: Option<String>,
        /// 多字段：字段名（逗号分隔），标准输入每行一个值
        #[arg(long, value_delimiter = ',')]
        fields: Option<Vec<String>>,
        /// 在终端里以不回显方式输入（标准输入是终端时必须）
        #[arg(long)]
        interactive: bool,
        /// SSH 私钥：允许 ssh-agent 桥签名的主机密钥（SHA256:… 指纹或公钥行，可重复）
        #[arg(long = "host-key")]
        host_keys: Vec<String>,
    },
    /// [服务器 root] 修改条目的绑定、用途或备注（不涉及密钥）
    #[command(after_help = "\
示例：
  ssh root@server passmanager update --name forge --domain git.example.com
  ssh root@server passmanager update --name init --add-op ssh --remove-domain 203.0.113.0/24
  ssh root@server passmanager update --name ai --note 'AI gateway key'

备注只写一句用途：不要写路径、URL、账号或秘密。")]
    Update {
        /// 引用名
        #[arg(long)]
        name: String,
        /// 增加绑定的目标（可重复，格式同 import --domain）
        #[arg(long = "domain")]
        add_domains: Vec<String>,
        /// 移除绑定的目标（可重复）
        #[arg(long = "remove-domain")]
        remove_domains: Vec<String>,
        /// 增加允许的用途（http、ssh、git；可重复或逗号分隔）
        #[arg(long = "add-op", value_delimiter = ',')]
        add_ops: Vec<String>,
        /// 移除允许的用途
        #[arg(long = "remove-op", value_delimiter = ',')]
        remove_ops: Vec<String>,
        /// 新的备注（一句用途说明）
        #[arg(long)]
        note: Option<String>,
    },
    /// [服务器 root] URL 别名：Agent 只能写 alias://名称，这台主机不能再被直接访问，真实地址不会出现在结果里
    #[command(subcommand)]
    Alias(AliasCmd),
    /// [服务器 root] 中继策略：本机程序经 passmanager run --http 使用凭据时，服务器只放行策略之内的请求
    #[command(subcommand)]
    Relay(RelayCmd),
    /// [服务器 root] sudo 口令开关（默认关闭）：on 用这个条目登录时，以 sudo 开头的命令代入它的口令；
    /// only 只作 sudo 口令，不用于登录；off 关闭（sudo 命令原样执行）
    #[command(after_help = "示例：passmanager sudo only hci-sudo　或　passmanager sudo on web1　或　passmanager sudo off web1")]
    Sudo {
        /// on、only 或 off
        #[arg(value_parser = ["on", "only", "off"])]
        mode: String,
        /// 条目名（必须是口令条目，多字段条目要有 password 字段）
        name: String,
    },
    /// [服务器 root] 托管证书：用服务器的 ACME 账号与 Cloudflare 令牌为别的主机签发证书，经 SSH 推送并执行安装命令
    #[command(subcommand)]
    Cert(CertCmd),
    /// 显示 Agent 接入说明；服务器上的 root 加 --label 时附带一次性注册码（10 分钟有效，只能使用一次）
    #[command(after_help = "\
服务器上的 root 加 --label：生成一次性注册码，打印给 AI Agent 的完整接入说明——一行安装命令（安装客户端、注册、
配置 MCP、使用规则与 git 凭据代理服务）、curl 不支持后量子 TLS（退出码 35）时从固定的发布源码构建再 enroll 的步骤，
以及使用规则。把整段交给那台机器上的 AI Agent。
不带 --label，或不是服务器上的 root：只打印公开的接入说明（不含注册码）；已注册的机器还会显示连接的服务器。

示例：
  ssh root@server passmanager show --label laptop              # 完整的接入说明（含一行安装命令）
  ssh root@server passmanager show --label laptop --lang en    # 英文
  ssh root@server passmanager show --label laptop --url        # 只打印 pm-enroll://… 注册码
  passmanager show                                             # 公开的接入说明")]
    Show {
        /// 标签（例如机器名或 Agent 名）：为这台 Agent 机器生成一次性注册码（需要服务器上的 root）
        #[arg(long)]
        label: Option<String>,
        /// 只打印 pm-enroll://… 注册码（需要 --label；在 Agent 机器上用 passmanager enroll '<注册码>' 注册）
        #[arg(long, requires = "label")]
        url: bool,
        /// 旧参数（0.3.11-rc.29 起没有使用规则，Agent 只用 MCP 的说明）：只打印这句说明
        #[arg(long, hide = true, conflicts_with_all = ["label", "url"])]
        rules: bool,
        /// 旧参数，与 --rules 一起：立即删除旧版本写进本机各 Agent 全局指令文件的规则块
        #[arg(long, hide = true, requires = "rules")]
        write: bool,
        /// 说明语言：zh（默认）或 en
        #[arg(long, default_value = "zh")]
        lang: String,
    },
    /// [Agent 机器] 取消注册：删除远程配置与令牌、移除 MCP 配置（以及旧版本写入的使用规则）
    Unenroll,
    /// [Agent 机器] 立即检查并安装服务器确认的正式发布（平时运行前最多每 10 分钟自动检查一次）
    #[command(after_help = "\
已注册的客户端在运行 mcp、lookup、http、ssh、scp、run、git-proxy、ssh-agent、status 之前会自动检查：
服务器正在运行的正式发布比本机新时，经加密通道取回程序，核对 SHA-256 与版本后替换自己，再用同样的参数继续运行。
旧程序留在同目录的 .PassManager.previous。开发构建从不被替换；设置 PASSMANAGER_NO_AUTO_UPDATE=1 可以关掉自动检查。

示例：
  passmanager self-update")]
    SelfUpdate,
    /// 内部：一键接入用的 Agent 程序目录（安装脚本使用）
    #[command(hide = true)]
    AgentBinDir,
    /// 内部：校验 IP 地址 / 网段列表（安装脚本与服务使用同一个解析器）；每个有效条目输出"4 条目"或"6 条目"
    #[command(hide = true)]
    CheckNet {
        /// 只接受 IPv4（局域网网段）
        #[arg(long)]
        v4_only: bool,
        /// 条目（每个参数可含多个以空格分隔的条目）
        entries: Vec<String>,
    },
    /// 构建信息：版本、发布标签与提交（只有从发布标签构建时才有后两项）
    #[command(hide = true)]
    BuildInfo,
    /// [服务器，root] 管理 Agent 令牌
    #[command(
        subcommand,
        after_help = "新的 Agent 用 passmanager show --label <名称> 接入。\n\n示例：\n  passmanager token list\n  passmanager token revoke 1a2b3c4d"
    )]
    Token(TokenCmd),
    /// 显示状态（服务器上：封存等级、证书、令牌；Agent 机器上：远程配置与连接测试）
    #[command(after_help = "示例：\n  passmanager status")]
    Status,
    /// [服务器，root] 立即锁定密码库（丢弃内存中的密钥）
    Lock,
    /// [服务器，root] 把设备密钥从 L2（主机密钥）升级到 L3（TPM + 主机密钥）
    #[command(after_help = "\
有可用的 TPM 之后运行（/dev/tpmrm0，或用 passmanager init --tpm-socket 配置的 swtpm 套接字）。
不绑定 PCR。升级后只有这块 TPM 能解开设备密钥：TPM 状态丢失或迁移到别的节点后库将永久无法打开（没有恢复途径）。

示例：
  passmanager reseal")]
    Reseal,
    /// [Agent 机器] 用一次性注册码接入服务器：核对指纹、保存令牌（0600）、写入 Claude Code / Codex 等的 MCP 配置
    /// 与 git 凭据代理服务
    #[command(
        after_help = "注册码由服务器上的 root 生成：passmanager show --label <名称> --url（或完整说明：show --label <名称>）。\n\n示例：\n  passmanager enroll 'pm-enroll://pm.example.com:8443/<注册码>#<指纹>'\n  passmanager enroll --no-git-proxy 'pm-enroll://…'   # 不安装 git 代理服务\n  passmanager enroll --no-mcp 'pm-enroll://…'         # 只保存令牌，不改 Agent 与 git 的配置"
    )]
    Enroll {
        /// 注册码（pm-enroll://主机:端口/注册码#指纹）
        code: String,
        /// 不写入 Agent 的 MCP 配置（也不安装 git 代理服务）
        #[arg(long)]
        no_mcp: bool,
        /// 旧参数，不再起作用（0.3.11-rc.29 起不往 Agent 的全局指令文件写规则）；保留是为了旧脚本照样能运行
        #[arg(long, hide = true)]
        no_instructions: bool,
        /// 不安装 git 凭据代理服务，也不写 git 的 insteadOf 配置
        #[arg(long)]
        no_git_proxy: bool,
        /// git 代理服务的监听地址（只能是回环地址），默认 127.0.0.1:7878
        #[arg(long, value_name = "ADDR")]
        git_proxy_listen: Option<String>,
        /// 测试：直接连接的 IPv4:端口
        #[arg(long, hide = true)]
        connect_addr: Option<std::net::SocketAddr>,
        /// 测试：额外信任的 CA 证书文件
        #[arg(long, hide = true)]
        ca_file: Option<std::path::PathBuf>,
    },
    /// [Agent 机器] OpenSSH agent 桥：让普通的 ssh / scp / git 使用服务器上保存的私钥（私钥不离开服务器）
    #[command(after_help = "\
在已注册（passmanager enroll）的机器上运行，按输出设置 SSH_AUTH_SOCK：
  eval \"$(passmanager ssh-agent &)\"        # 或：passmanager ssh-agent --socket ~/.ssh/pm-agent.sock &
  ssh-add -L                                # 列出可用的公钥（服务器上的 SSH 私钥条目）
  ssh deploy@db1.example.com               # 由服务器签名（只签与已绑定主机的会话，拒绝转发会话）

需要 OpenSSH ≥ 8.9（session-bind@openssh.com）。主机密钥必须在条目上绑定（import --host-key 或网页），
或已在 PassManager 的指纹库中、且与条目的域名匹配。")]
    SshAgent {
        /// 套接字路径（默认 $XDG_RUNTIME_DIR/passmanager-agent/agent.sock）
        #[arg(long)]
        socket: Option<std::path::PathBuf>,
    },
    /// [Agent 机器] git 凭据注入代理：git 经本机代理访问 HTTPS 仓库，由服务器带上访问令牌（本机不接触令牌）
    #[command(after_help = "\
enroll 已把它装成开机 / 登录时自动启动的用户服务（Linux：systemd 用户单元；macOS：LaunchAgent；Windows：打印手动步骤），
并为服务器上每个有 git 用途条目的主机写入全局的 git insteadOf，之后直接使用 https:// 地址即可。
新增 git 条目之后重新运行 --install（可重复运行：服务文件与 insteadOf 整体替换，不会重复）。

  passmanager git-proxy --install            # 安装 / 更新服务与 git 配置
  passmanager git-proxy --uninstall          # 停止并移除服务与 git 配置
  passmanager git-proxy &                    # 前台运行，打印每个 git 主机的配置命令
  git config --global url.\"http://127.0.0.1:7878/<路径令牌>/https/github.com/\".insteadOf \"https://github.com/\"

服务器上要有绑定该主机、用途包含 git 的条目（单值 PAT，或带 username 与 token/password 字段的多字段条目）。
只代理 git smart-HTTP 请求；路径令牌持久保存在配置目录（0600），只监听回环地址。")]
    GitProxy {
        /// 监听地址（只能是回环地址），默认 127.0.0.1:7878
        #[arg(long)]
        listen: Option<String>,
        /// git 主机（可重复）；默认是服务器上有 git 用途的所有条目的主机
        #[arg(long = "host")]
        hosts: Vec<String>,
        /// 安装为开机 / 登录时自动启动的用户服务，并写入 git 的 insteadOf
        #[arg(long, conflicts_with = "uninstall")]
        install: bool,
        /// 停止并移除用户服务与 PassManager 写入的 git insteadOf
        #[arg(long, conflicts_with_all = ["listen", "hosts"])]
        uninstall: bool,
    },
    /// [Agent 机器] 只为一条命令准备经服务器转发的认证（git 经服务器带上访问令牌，ssh 由服务器签名），命令结束就全部清除
    #[command(after_help = "\
  passmanager run git push                         # 基于 HTTPS 的 git：由服务器带上访问令牌
  passmanager run git clone https://github.com/<所有者>/<仓库>.git
  passmanager run ssh deploy@db1.example.com       # ssh / scp / rsync / 基于 SSH 的 git：由服务器签名
  passmanager run rsync -a ./site/ deploy@db1.example.com:/srv/site/
  passmanager run --http https://openrouter.ai --env-url OPENAI_BASE_URL=/api/v1 --env-key OPENAI_API_KEY python3 app.py
                                                   # 本机程序调用 HTTPS API：服务器按凭据的中继策略带上凭据

不写任何 git 或 ssh 配置，也不需要常驻服务：转发口（随机端口、一次性令牌）和 agent 套接字只在这条命令运行期间存在。
令牌和私钥从不离开服务器。退出码与命令相同。")]
    Run {
        /// 经 PassManager 的 git 主机（可重复）；默认是服务器上有 git 用途的所有条目的主机
        #[arg(long = "host")]
        hosts: Vec<String>,
        /// 经服务器中继的 HTTPS API：https://<主机>[:<端口>] 或 alias://<名称>（可重复；凭据要有中继策略）
        #[arg(long = "http", value_name = "ORIGIN")]
        http: Vec<String>,
        /// 告诉程序中继的地址：NAME=/路径（多个 --http 时写 NAME=<origin>|/路径）；可重复
        #[arg(long = "env-url", value_name = "NAME=PATH")]
        env_url: Vec<String>,
        /// 给程序一个没有用的占位密钥，只为让它发出认证头（服务器会丢掉它）；可重复
        #[arg(long = "env-key", value_name = "NAME")]
        env_key: Vec<String>,
        /// 这次运行最多中继多少个请求（只能比策略更严）
        #[arg(long, default_value_t = 0, hide_default_value = true)]
        max_requests: u64,
        /// 这次运行最多传多少字节（请求体加回答；只能比策略更严）
        #[arg(long, default_value_t = 0, hide_default_value = true)]
        max_bytes: u64,
        /// 额外的请求体规则：json:键=值（可重复；同一个键的多条表示"之一"）
        #[arg(long, value_name = "json:KEY=VALUE")]
        require: Vec<String>,
        /// 要运行的命令和参数
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<String>,
    },
    /// [服务器，root] 导入 TLS 证书（不使用 ACME 时）
    #[command(hide = true)]
    ImportCert { chain: std::path::PathBuf, key: std::path::PathBuf },
    /// 输出服务器模式的 systemd 单元（安装脚本使用）
    #[command(hide = true)]
    ServerUnit {
        /// 附加组（可访问 TPM，例如 tss）
        #[arg(long)]
        tpm_group: Option<String>,
        /// 输出 tmpfiles.d 配置而不是单元
        #[arg(long)]
        tmpfiles: bool,
    },
    /// 复制文件（scp 风格）：远程一侧写成 user@host:/path
    Scp {
        /// 端口（同 scp -P）
        #[arg(short = 'P', long)]
        port: Option<u16>,
        /// 跳板（同 scp -J）：jumpuser@jumphost[:port]
        #[arg(short = 'J', long = "jump")]
        jump: Option<String>,
        /// 经这台机器的网络连接（服务器连不到的主机；用户明确同意后才用）
        #[arg(long = "via-client")]
        via_client: bool,
        /// 兼容 scp 的常见选项（忽略）
        #[arg(short = 'q', hide = true)]
        _quiet: bool,
        #[arg(short = 'p', hide = true)]
        _preserve: bool,
        #[arg(short = 'o', hide = true)]
        _options: Vec<String>,
        source: String,
        destination: String,
    },
}

#[derive(Subcommand)]
enum CertCmd {
    /// 新增或替换一张托管证书（按域名唯一），保存后立即签发并投递
    #[command(after_help = "\
示例（Proxmox VE 主机，证书装进 pveproxy 并让 Caddy 重载）：
  passmanager cert add --domain lab.example.com --target root@198.51.100.23 --dir /root/pm-cert \\
      --after 'pvenode cert set /root/pm-cert/lab.example.com.pem /root/pm-cert/lab.example.com.key --force --restart && systemctl reload caddy'

服务器用自己的 ACME 账号与 Cloudflare 令牌签发（DNS-01），私钥用设备密钥封存在本机；到期前 30 天自动续期。
投递经服务器的 SSH 会话（库里绑定该主机、用途含 ssh 的凭据）：建目录（0700）→ 上传 <域名>.pem 与 <域名>.key（0600）
→ 执行 --after 命令 → 删掉两个文件。远端主机拿不到 Cloudflare 令牌，也不需要 PassManager 客户端。")]
    Add(CertAddOpts),
    /// 列出托管证书的配置与状态（到期、是否已投递、最近错误）
    List,
    /// 删除一张托管证书的配置与服务器上保存的证书文件（远端已装好的证书不动）
    Remove {
        /// 域名
        domain: String,
    },
    /// 立即重新签发并投递（不等续期窗口与退避）
    Renew {
        /// 域名
        domain: String,
        /// 等待处理完成并打印结果（最多 5 分钟）
        #[arg(long)]
        wait: bool,
    },
}

#[derive(clap::Args)]
struct CertAddOpts {
    /// 证书域名（单个 FQDN）
    #[arg(long)]
    domain: String,
    /// SSH 目标：user@host[:port]，可写 跳板>目标
    #[arg(long)]
    target: String,
    /// 远端临时目录（绝对路径），文件 <域名>.pem / <域名>.key 放在这里，命令结束后删除
    #[arg(long, default_value = "/root/pm-cert")]
    dir: String,
    /// 上传后在远端执行的安装命令（退出码 0 表示成功）
    #[arg(long)]
    after: String,
}

impl CertAddOpts {
    fn into_view(self) -> pm_proto::ManagedCertView {
        pm_proto::ManagedCertView { domain: self.domain, target: self.target, dir: self.dir, after: self.after, ..Default::default() }
    }
}

#[derive(Subcommand)]
enum RelayCmd {
    /// 列出全部中继策略（不含任何密钥）
    List,
    /// 新增或替换一个条目的策略
    #[command(after_help = "\
示例：
  passmanager relay set --name openrouter --allow 'POST /api/v1/chat/completions' --allow 'GET /api/v1/models' \\
      --require 'json:model=@preset/gemma31b' --max-requests-day 2000

规则：允许的请求写成 \"方法 路径\"；路径精确匹配，或以 /* 结尾表示该前缀之下的任意路径。没有其他通配写法。
管理凭据或账号的路径（任何一段是 keys、auth、token、billing、account 等）永远不放行。上限为 0 表示不限。")]
    Set(RelaySetOpts),
    /// 删除一个条目的策略（之后这个凭据不能再经 run --http 使用）
    Remove {
        #[arg(long)]
        name: String,
    },
    /// 打开中继：条目没有 http 用途时加上；没有策略时建一份不限制路径的（管理凭据或账号的路径仍然拒绝）
    #[command(after_help = "示例：passmanager relay on openrouter　或　passmanager relay on alias://miniapi")]
    On {
        /// 条目名，或 alias://别名
        name: String,
    },
    /// 关闭中继：策略保留，再打开时照旧生效
    Off {
        /// 条目名，或 alias://别名
        name: String,
    },
}

#[derive(clap::Args)]
struct RelaySetOpts {
    /// 条目的引用名
    #[arg(long)]
    name: String,
    /// 允许的请求："方法 路径"（可重复）
    #[arg(long = "allow", required = true, value_name = "METHOD PATH")]
    allow: Vec<String>,
    /// 凭据怎样发出：头名: 值，值里恰好一个占位符（单值条目写 {{secret}}，多字段条目写 {{字段名}}）
    #[arg(long, default_value = "Authorization: Bearer {{secret}}")]
    auth: String,
    /// 请求体规则：json:键=值（可重复）
    #[arg(long, value_name = "json:KEY=VALUE")]
    require: Vec<String>,
    /// 额外放行给本机程序的响应头名称（可重复）
    #[arg(long = "response-header", value_name = "NAME")]
    response_headers: Vec<String>,
    /// 每次运行最多多少个请求
    #[arg(long, default_value_t = 0)]
    max_requests_run: u64,
    /// 每次运行最多多少字节（请求体加回答）
    #[arg(long, default_value_t = 0)]
    max_bytes_run: u64,
    /// 每 24 小时最多多少个请求（这个凭据的全部运行合计）
    #[arg(long, default_value_t = 0)]
    max_requests_day: u64,
    /// 每 24 小时最多多少字节
    #[arg(long, default_value_t = 0)]
    max_bytes_day: u64,
}

impl RelaySetOpts {
    fn into_view(self) -> pm_proto::RelayPolicyView {
        pm_proto::RelayPolicyView {
            entry: self.name,
            allow: self.allow,
            auth: self.auth,
            require: self.require,
            response_headers: self.response_headers,
            max_requests_run: self.max_requests_run,
            max_bytes_run: self.max_bytes_run,
            max_requests_day: self.max_requests_day,
            max_bytes_day: self.max_bytes_day,
            ..Default::default()
        }
    }
}

#[derive(Subcommand)]
enum AliasCmd {
    /// 列出别名与备注（真实地址只在网页管理里显示）
    List,
    /// 新增或替换：alias add billing https://api.example.com/v1
    Add {
        name: String,
        url: String,
        /// 备注（Agent 看不到）
        #[arg(long, default_value = "")]
        note: String,
    },
    /// 删除（这台主机恢复直接访问）
    Remove { name: String },
}

#[derive(Subcommand)]
enum TokenCmd {
    /// 列出令牌与未使用的注册码
    List,
    /// 吊销令牌（立即失效），或作废未使用的注册码
    Revoke { id: String },
}

/// 实际的入口放在栈更大的线程里：Windows 主线程只有 1 MiB，clap 派生的解析代码在 debug 构建里会把它用完
/// （子命令一多，任何命令都会在启动时栈溢出）。
const MAIN_STACK: usize = 8 << 20;

fn main() -> ExitCode {
    match std::thread::Builder::new().stack_size(MAIN_STACK).spawn(run_cli) {
        Ok(t) => t.join().unwrap_or(ExitCode::from(101)),
        Err(e) => {
            eprintln!("错误：无法启动主线程：{e}");
            ExitCode::from(1)
        }
    }
}

/// 二维码解码子进程：先加上限（1 GiB 地址空间、10 秒 CPU、不能写文件、不能被调试或转储），再从标准输入读图片解码。
fn qr_decode_child() -> ExitCode {
    pm_platform::process::limit_child(1 << 30, 10);
    let code = pm_otp::qr::child_main(&mut std::io::stdin().lock(), &mut std::io::stdout().lock());
    ExitCode::from(code.clamp(0, 255) as u8)
}

fn run_cli() -> ExitCode {
    let cli = Cli::parse();
    // 已注册的客户端：运行前检查服务器确认的正式发布，有更新就替换自己并重新执行（不返回）
    #[cfg(unix)]
    if auto_update_before(&cli.cmd) && !server_mode() {
        self_update::before_run();
    }
    // 已注册的客户端：删除旧版本写进 Agent 全局指令文件的规则块，只做一次（自动更新后的第一条命令就会做；所有平台）
    if auto_update_before(&cli.cmd) && !server_mode() {
        agent_instructions::migrate_once();
    }
    // 服务器和已注册的客户端没有 TUI：管理只在网页上做（单机模式照常打开 TUI）
    let server = server_mode();
    if opens_tui(&cli.cmd, server)
        && let Some(msg) = no_tui_reason(server, remote::enrolled().as_deref())
    {
        eprintln!("{msg}");
        return ExitCode::FAILURE;
    }
    match cli.cmd {
        None => pm_tui::run(pm_tui::Mode::Full),
        Some(Cmd::QrDecode) => qr_decode_child(),
        Some(Cmd::Unlock) if server => server::lock(true),
        Some(Cmd::Unlock) => pm_tui::run(pm_tui::Mode::Unlock),
        Some(Cmd::Trust { pattern }) => pm_tui::run(pm_tui::Mode::Trust(pattern)),
        Some(Cmd::Install { user, client_user, yes, password_stdin, no_fix }) => {
            install::install(install::InstallOpts { user, client_user, yes, password_stdin, no_fix })
        }
        Some(Cmd::Uninstall { user, restore_hardening, yes }) => install::uninstall(user, restore_hardening, yes),
        Some(Cmd::Harden { check, fix, yes }) => install::harden_cmd(check, fix, yes),
        Some(Cmd::Service { user }) => install::service(user),
        Some(Cmd::ServicePrepare) => install::service_prepare(),
        Some(Cmd::SealDeviceKey { stdin }) => install::seal_device_key_cmd(stdin),
        Some(Cmd::ExportDeviceKey) => install::export_device_key_cmd(),
        Some(Cmd::SocketPath) => {
            println!("{}", pm_platform::Layout::detect_client().socket.display());
            ExitCode::SUCCESS
        }
        Some(Cmd::Mcp) => {
            mcp::run();
            ExitCode::SUCCESS
        }
        Some(Cmd::Lookup { target, use_ }) => cli::tool("lookup", serde_json::json!({"target": target, "use": use_})),
        Some(Cmd::List) => cli::tool("list", serde_json::json!({})),
        Some(Cmd::Http { args, request, headers, data, json, .. }) => cli::http(args, request, headers, data, json),
        Some(Cmd::Ssh { port, login, jump, via_client, target, command, .. }) => cli::ssh(port, login, jump, via_client, target, command),
        Some(Cmd::Scp { port, jump, via_client, source, destination, .. }) => cli::scp(port, jump, via_client, source, destination),
        Some(Cmd::Init {
            domain,
            lan,
            bind,
            web_port,
            agent_port,
            port,
            allow,
            cf_token_stdin,
            skip_acme,
            acme_directory,
            acme_root_pem,
            dns,
            tpm_socket,
            tang,
            admin_allow,
            no_start,
        }) => server::init(server::InitOpts {
            domain,
            lan,
            bind,
            web_port,
            agent_port,
            port,
            allow,
            acme_directory,
            acme_root_pem,
            dns,
            tpm_socket,
            tang,
            admin_allow,
            cf_token_stdin,
            skip_acme,
            no_start,
        }),
        Some(Cmd::Login { auto }) => server::login(auto),
        Some(Cmd::Web { install: true, .. }) => web::install(),
        Some(Cmd::Web { ssh, .. }) => web::run(ssh),
        Some(Cmd::Import { name, domains, ops, note, self_signed, replace, kind, fields, interactive, host_keys }) => {
            server::import(import::ImportOpts { name, domains, ops, note, self_signed, replace, kind, fields, interactive, host_keys })
        }
        Some(Cmd::Update { name, add_domains, remove_domains, add_ops, remove_ops, note }) => {
            server::update(import::UpdateOpts { name, add_domains, remove_domains, add_ops, remove_ops, note })
        }
        Some(Cmd::Alias(AliasCmd::List)) => server::alias_list(),
        Some(Cmd::Alias(AliasCmd::Add { name, url, note })) => server::alias_add(name, url, note),
        Some(Cmd::Alias(AliasCmd::Remove { name })) => server::alias_remove(name),
        Some(Cmd::Relay(RelayCmd::List)) => server::relay_list(),
        Some(Cmd::Relay(RelayCmd::Set(o))) => server::relay_set(o.into_view()),
        Some(Cmd::Relay(RelayCmd::Remove { name })) => server::relay_remove(name),
        Some(Cmd::Relay(RelayCmd::On { name })) => server::relay_switch(name, true),
        Some(Cmd::Relay(RelayCmd::Off { name })) => server::relay_switch(name, false),
        Some(Cmd::Sudo { mode, name }) => server::sudo_switch(name, mode),
        Some(Cmd::Cert(CertCmd::Add(o))) => server::cert_add(o.into_view()),
        Some(Cmd::Cert(CertCmd::List)) => server::cert_list(),
        Some(Cmd::Cert(CertCmd::Remove { domain })) => server::cert_remove(domain),
        Some(Cmd::Cert(CertCmd::Renew { domain, wait })) => server::cert_renew(domain, wait),
        Some(Cmd::Token(TokenCmd::List)) => server::token_list(),
        Some(Cmd::Token(TokenCmd::Revoke { id })) => server::token_revoke(&id),
        Some(Cmd::Status) => server::status(),
        Some(Cmd::Lock) => server::lock(false),
        Some(Cmd::Reseal) => server::reseal(),
        Some(Cmd::Enroll { code, no_mcp, no_instructions: _, no_git_proxy, git_proxy_listen, connect_addr, ca_file }) => {
            remote::enroll_cmd(&code, remote::EnrollOpts { no_mcp, no_git_proxy, git_proxy_listen, connect_addr, ca_file })
        }
        Some(Cmd::Show { label, url, rules, write, lang }) => show(label, url, rules, write, &lang),
        Some(Cmd::Unenroll) => remote::unenroll(),
        Some(Cmd::SelfUpdate) => {
            #[cfg(unix)]
            {
                self_update::cmd()
            }
            #[cfg(not(unix))]
            {
                install::fail("自动更新只支持 Linux 与 macOS。")
            }
        }
        Some(Cmd::BuildInfo) => {
            let b = pm_service::build_info();
            match b.pinned() {
                Some((tag, commit)) => println!("version {}\ntag {tag}\ncommit {commit}", b.version),
                None => println!("version {}\ntag none (development build)\ncommit none", b.version),
            }
            ExitCode::SUCCESS
        }
        Some(Cmd::CheckNet { v4_only, entries }) => {
            for e in server_opts::split_allow(&entries) {
                match pm_platform::paths::parse_net(&e) {
                    Ok((ip, _)) if v4_only && !ip.is_ipv4() => return install::fail(format!("局域网网段只支持 IPv4：{e}")),
                    Ok((ip, _)) => println!("{} {e}", if ip.is_ipv4() { 4 } else { 6 }),
                    Err(m) => return install::fail(m),
                }
            }
            ExitCode::SUCCESS
        }
        Some(Cmd::AgentBinDir) => {
            println!("{}", server::layout().data_dir.join("agent-bin").display());
            ExitCode::SUCCESS
        }
        Some(Cmd::ImportCert { chain, key }) => server::import_cert(&chain, &key),
        Some(Cmd::GitProxy { listen, hosts, install: true, .. }) => git_service::install_cmd(listen, hosts),
        Some(Cmd::GitProxy { uninstall: true, .. }) => git_service::uninstall_cmd(),
        Some(Cmd::GitProxy { listen, hosts, .. }) => git_proxy::run(listen, hosts),
        Some(Cmd::SshAgent { socket }) => {
            #[cfg(unix)]
            {
                ssh_agent::run(socket)
            }
            #[cfg(not(unix))]
            {
                let _ = socket;
                install::fail("ssh-agent 桥目前只支持 Linux / macOS（Unix 套接字）。")
            }
        }
        Some(Cmd::Run { hosts, http, env_url, env_key, max_requests, max_bytes, require, command }) => {
            #[cfg(unix)]
            {
                run::run(hosts, http_relay::Opts { origins: http, env_url, env_key, max_requests, max_bytes, require }, command)
            }
            #[cfg(not(unix))]
            {
                let _ = (hosts, http, env_url, env_key, max_requests, max_bytes, require, command);
                install::fail("passmanager run 目前只支持 Linux / macOS（Unix 套接字）。")
            }
        }
        Some(Cmd::ServerUnit { tpm_group, tmpfiles }) => server::print_unit(tpm_group.as_deref(), tmpfiles),
    }
}

/// `passmanager show`：服务器上的 root 加 `--label` 时生成一次性注册码（完整说明或只有 URL）；
/// 否则打印不含注册码的公开说明（已注册的机器说明连接的服务器）。说明文字只来自 `pm_proto::agent_text`。
fn show(label: Option<String>, url: bool, rules: bool, write: bool, lang: &str) -> ExitCode {
    use pm_proto::agent_text::{Lang, public_text};
    let l = match Lang::parse(lang) {
        Ok(l) => l,
        Err(e) => return install::fail(e),
    };
    if write {
        // 旧的"写入规则"：现在删除旧版本写进各 Agent 全局指令文件的块（与自动迁移相同，立即执行）
        let mut ok = true;
        for (name, path, r) in agent_instructions::remove_all() {
            match r {
                Ok(true) => println!("{name}：已删除旧的使用规则（{}）", path.display()),
                Ok(false) => {}
                Err(e) => {
                    ok = false;
                    println!("{name}：没能删除旧的使用规则（{e}）")
                }
            }
        }
        println!("PassManager 不再往 Agent 的全局指令文件写规则：Agent 只用 MCP 的说明。");
        return if ok { ExitCode::SUCCESS } else { ExitCode::from(1) };
    }
    if rules {
        // 旧的"打印规则"：说明现在怎样工作
        println!("PassManager 不再有写给 Agent 的使用规则：Agent 只用 MCP 的说明（服务器说明、工具描述、lookup 的 how 与错误的 Next:）。");
        println!("删除旧版本写进全局指令文件的块：passmanager show --rules --write（已注册的客户端也会自动删除一次）。");
        return ExitCode::SUCCESS;
    }
    let admin = server_mode() && server::is_admin();
    match label {
        Some(label) if admin && url => server::show_url(&label),
        Some(label) if admin => server::show_code(&label, lang),
        Some(_) if url => install::fail("只有服务器上的 root 能生成注册码：ssh root@<服务器> passmanager show --label <名称> --url"),
        other => {
            if other.is_some() {
                eprintln!("（不是服务器上的 root：只显示公开的接入说明，不生成注册码。）");
            } else if admin {
                eprintln!("（加 --label <名称> 生成一次性注册码与完整的接入说明。）");
            }
            print!("{}", public_text(l, remote::connected_server().as_deref()));
            ExitCode::SUCCESS
        }
    }
}

/// 运行前要检查自动更新的命令：Agent 机器上经服务器工作的那些（注册、管理、内部命令不检查）。
fn auto_update_before(cmd: &Option<Cmd>) -> bool {
    matches!(
        cmd,
        Some(
            Cmd::Mcp
                | Cmd::Lookup { .. }
                | Cmd::List
                | Cmd::Http { .. }
                | Cmd::Ssh { .. }
                | Cmd::Scp { .. }
                | Cmd::Run { .. }
                | Cmd::SshAgent { .. }
                | Cmd::Status
        )
    ) || matches!(cmd, Some(Cmd::GitProxy { install: false, uninstall: false, .. }))
}

/// 这条命令会不会打开 TUI：不带子命令、`trust`，以及非服务器上的 `unlock`（服务器上是 root 用设备密钥解锁）。
fn opens_tui(cmd: &Option<Cmd>, server: bool) -> bool {
    match cmd {
        // 完整界面与信任对话框
        None | Some(Cmd::Trust { .. }) => true,
        // 解锁对话框只在非服务器上出现
        Some(Cmd::Unlock) => !server,
        _ => false,
    }
}

/// 不能打开 TUI 时显示的说明：服务器模式和已注册的客户端都只用网页管理；单机模式返回 None（照常打开 TUI）。
/// `client` 是本机注册的服务器主机名（见 `remote::enrolled`）。
fn no_tui_reason(server: bool, client: Option<&str>) -> Option<String> {
    // 两种情况共用的信任指纹说明
    let pins = "主机重装或证书更换后，在网页的\"主机指纹\"页信任新指纹。";
    if server {
        Some(format!(
            "服务器模式没有 TUI，管理请用网页：以 root 运行 passmanager login 取一次性登录链接（在自己的电脑上可以用 passmanager web）。{pins}"
        ))
    } else {
        client.map(|s| {
            format!("这台机器已注册到 PassManager 服务器 {s}，没有本机 TUI，管理请用服务器的网页：运行 passmanager web 打开。{pins}")
        })
    }
}

/// 本机是否为服务器模式（install.json 有 server 配置）。
fn server_mode() -> bool {
    cfg!(target_os = "linux")
        && pm_platform::InstallInfo::load(&{
            if std::env::var_os("PASSMANAGER_HOME").is_some() { pm_platform::Layout::user() } else { pm_platform::Layout::system() }
        })
        .ok()
        .is_some_and(|i| i.server.is_some())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opens_tui_only_for_tui_commands() {
        let cmd = |argv: &[&str]| Cli::try_parse_from(argv).unwrap_or_else(|e| panic!("{argv:?}: {e}")).cmd;
        // 不带子命令和 trust：任何模式下都会打开 TUI
        for server in [false, true] {
            assert!(opens_tui(&cmd(&["PassManager"]), server));
            assert!(opens_tui(&cmd(&["PassManager", "trust", "db1.example.com"]), server));
        }
        // unlock：非服务器是 TUI 对话框，服务器上是设备密钥解锁
        assert!(opens_tui(&cmd(&["PassManager", "unlock"]), false));
        assert!(!opens_tui(&cmd(&["PassManager", "unlock"]), true));
        // 其他命令都不打开 TUI
        for argv in [&["PassManager", "status"][..], &["PassManager", "login"], &["PassManager", "web"], &["PassManager", "mcp"]] {
            assert!(!opens_tui(&cmd(argv), false) && !opens_tui(&cmd(argv), true), "{argv:?}");
        }
    }

    #[test]
    fn no_tui_on_server_or_enrolled_client() {
        // 单机模式：照常打开 TUI
        assert_eq!(no_tui_reason(false, None), None);
        // 服务器：指向 passmanager login 和网页"主机指纹"页
        let s = no_tui_reason(true, None).unwrap();
        assert!(s.contains("passmanager login") && s.contains("主机指纹"), "{s}");
        // 已注册的客户端：写出服务器名，指向 passmanager web
        let c = no_tui_reason(false, Some("pm.example.com")).unwrap();
        assert!(c.contains("pm.example.com") && c.contains("passmanager web") && c.contains("主机指纹"), "{c}");
    }

    #[test]
    fn auto_update_only_before_client_commands() {
        let check = |argv: &[&str]| auto_update_before(&Cli::try_parse_from(argv).unwrap_or_else(|e| panic!("{argv:?}: {e}")).cmd);
        // 经服务器工作的客户端命令：检查
        for argv in [
            &["PassManager", "mcp"][..],
            &["PassManager", "lookup", "https://example.com"],
            &["PassManager", "list"],
            &["PassManager", "status"],
            &["PassManager", "run", "git", "push"],
            &["PassManager", "git-proxy"],
            &["PassManager", "ssh", "user@example.com", "true"],
        ] {
            assert!(check(argv), "{argv:?}");
        }
        // 注册、自身更新、服务安装、内部与管理命令：不检查
        for argv in [
            &["PassManager"][..],
            &["PassManager", "self-update"],
            &["PassManager", "enroll", "pm-enroll://x"],
            &["PassManager", "unenroll"],
            &["PassManager", "build-info"],
            &["PassManager", "qr-decode"],
            &["PassManager", "git-proxy", "--install"],
            &["PassManager", "git-proxy", "--uninstall"],
            &["PassManager", "show"],
            &["PassManager", "token", "list"],
        ] {
            assert!(!check(argv), "{argv:?}");
        }
    }
}
