//! CLI（与 MCP 工具一一对应，输出 JSON）。

use std::io::Read;
use std::process::ExitCode;

use pm_proto::ApiError;
use serde_json::{Value, json};

fn print_result(r: Result<Value, ApiError>) -> ExitCode {
    match r {
        Ok(v) => {
            println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
            ExitCode::SUCCESS
        }
        Err(e) => {
            let mut v = json!({"error": e.code, "message": e.message});
            if let Some(n) = crate::mcp::next(&e) {
                v["next"] = Value::String(n);
            }
            println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
            ExitCode::from(1)
        }
    }
}

pub fn tool(name: &str, args: Value) -> ExitCode {
    print_result(crate::mcp::call_tool(name, &args))
}

fn read_data(d: &str) -> Result<String, ApiError> {
    match d.strip_prefix('@') {
        Some("-") => {
            let mut s = String::new();
            std::io::stdin().read_to_string(&mut s).map_err(|e| ApiError::new("BAD_REQUEST", format!("cannot read stdin: {e}")))?;
            Ok(s)
        }
        Some(f) => std::fs::read_to_string(f).map_err(|e| ApiError::new("BAD_REQUEST", format!("cannot read {f}: {e}"))),
        None => Ok(d.to_string()),
    }
}

/// curl 风格：`http [METHOD] URL [-X M] [-H ..] [-d ..] [--json ..]`。
pub fn http_args(
    args: Vec<String>,
    request: Option<String>,
    headers: Vec<String>,
    data: Vec<String>,
    json_body: Option<String>,
) -> Result<Value, ApiError> {
    let (method, url) = match args.as_slice() {
        [url] => (None, url.clone()),
        [m, url] => (Some(m.clone()), url.clone()),
        _ => return Err(ApiError::new("BAD_REQUEST", "usage: PassManager http [METHOD] <URL>")),
    };
    let mut hs: Vec<(String, String)> = Vec::new();
    for h in headers {
        match h.split_once(':') {
            Some((k, v)) => hs.push((k.trim().to_string(), v.trim().to_string())),
            None => return Err(ApiError::new("BAD_REQUEST", format!("invalid header \"{h}\", expected 'Name: value'"))),
        }
    }
    let mut body = None;
    if !data.is_empty() {
        let parts: Result<Vec<String>, ApiError> = data.iter().map(|d| read_data(d)).collect();
        body = Some(parts?.join("&"));
        if !hs.iter().any(|(k, _)| k.eq_ignore_ascii_case("content-type")) {
            hs.push(("Content-Type".into(), "application/x-www-form-urlencoded".into()));
        }
    }
    if let Some(j) = json_body {
        body = Some(read_data(&j)?);
        if !hs.iter().any(|(k, _)| k.eq_ignore_ascii_case("content-type")) {
            hs.push(("Content-Type".into(), "application/json".into()));
        }
        if !hs.iter().any(|(k, _)| k.eq_ignore_ascii_case("accept")) {
            hs.push(("Accept".into(), "application/json".into()));
        }
    }
    let method = request.or(method).unwrap_or_else(|| if body.is_some() { "POST".into() } else { "GET".into() });
    Ok(json!({"method": method, "url": url, "headers": hs, "body": body}))
}

pub fn http(args: Vec<String>, request: Option<String>, headers: Vec<String>, data: Vec<String>, json_body: Option<String>) -> ExitCode {
    match http_args(args, request, headers, data, json_body) {
        Ok(a) => tool("http", a),
        Err(e) => print_result(Err(e)),
    }
}

/// OpenSSH 风格的目标：支持 ssh://user@host:port，以及 -l / -p。
pub fn ssh_target(port: Option<u16>, login: Option<String>, target: &str) -> String {
    let mut t = target.trim().trim_start_matches("ssh://").trim_end_matches('/').to_string();
    if let Some(l) = login
        && !t.contains('@')
    {
        t = format!("{l}@{t}");
    }
    if let Some(p) = port {
        let host_part = t.rsplit('@').next().unwrap_or("");
        let has_port = if host_part.starts_with('[') { host_part.contains("]:") } else { host_part.matches(':').count() == 1 };
        if !has_port {
            t = format!("{t}:{p}");
        }
    }
    t
}

/// 加上跳板（同 ssh -J）：`跳板>目标`。
pub fn with_jump(jump: Option<&str>, target: String) -> String {
    match jump {
        Some(j) => format!("{}>{target}", ssh_target(None, None, j)),
        None => target,
    }
}

/// `--via-client`：工具参数里写上 `"via_client": true`（经这台机器的网络连接）；没给时不写。
pub fn via_arg(mut args: Value, via_client: bool) -> Value {
    if via_client {
        args["via_client"] = json!(true);
    }
    args
}

pub fn ssh(
    port: Option<u16>,
    login: Option<String>,
    jump: Option<String>,
    via_client: bool,
    target: String,
    command: Vec<String>,
) -> ExitCode {
    let args = json!({"target": with_jump(jump.as_deref(), ssh_target(port, login, &target)), "command": command.join(" ")});
    tool("ssh", via_arg(args, via_client))
}

/// scp 风格：-P 端口与 -J 跳板加到远程一侧。
pub fn scp_spec(port: Option<u16>, jump: Option<&str>, spec: &str) -> String {
    match crate::mcp::split_remote(spec) {
        None => spec.to_string(),
        Some((target, path)) => {
            let last = target.rsplit('>').next().unwrap_or(&target);
            let target = match port {
                Some(p) if !last.rsplit('@').next().unwrap_or("").contains(':') => format!("{target}:{p}"),
                _ => target,
            };
            format!("{}:{path}", with_jump(jump, target))
        }
    }
}

pub fn scp(port: Option<u16>, jump: Option<String>, via_client: bool, source: String, destination: String) -> ExitCode {
    let j = jump.as_deref();
    tool("scp", via_arg(json!({"source": scp_spec(port, j, &source), "destination": scp_spec(port, j, &destination)}), via_client))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn curl_style() {
        let v =
            http_args(vec!["https://a.example.com/x".into()], None, vec!["Authorization: Bearer {{secret}}".into()], vec![], None).unwrap();
        assert_eq!(v["method"], "GET");
        let v = http_args(vec!["https://a".into()], Some("PUT".into()), vec![], vec!["a=1".into(), "b=2".into()], None).unwrap();
        assert_eq!((v["method"].as_str(), v["body"].as_str()), (Some("PUT"), Some("a=1&b=2")));
        let v = http_args(vec!["https://a".into()], None, vec![], vec![], Some("{\"k\":\"{{secret}}\"}".into())).unwrap();
        assert_eq!(v["method"], "POST");
        assert_eq!(v["headers"][0], json!(["Content-Type", "application/json"]));
        let v = http_args(vec!["delete".into(), "https://a".into()], None, vec![], vec![], None).unwrap();
        assert_eq!(v["method"], "delete");
        assert!(http_args(vec!["https://a".into()], None, vec!["bad".into()], vec![], None).is_err());
    }

    #[test]
    fn ssh_style() {
        assert_eq!(ssh_target(None, None, "deploy@db1"), "deploy@db1");
        assert_eq!(ssh_target(Some(2222), Some("deploy".into()), "db1"), "deploy@db1:2222");
        assert_eq!(ssh_target(Some(2222), None, "u@db1:22"), "u@db1:22");
        assert_eq!(ssh_target(None, None, "ssh://u@db1:2200/"), "u@db1:2200");
        assert_eq!(ssh_target(Some(2200), None, "u@[::1]"), "u@[::1]:2200");
        assert_eq!(scp_spec(Some(2222), None, "u@db1:/tmp/a"), "u@db1:2222:/tmp/a");
        assert_eq!(scp_spec(Some(2222), None, "./local.txt"), "./local.txt");
        // -J 跳板（同 ssh -J）
        assert_eq!(with_jump(Some("root@198.51.100.1"), ssh_target(None, None, "u@db1")), "root@198.51.100.1>u@db1");
        assert_eq!(with_jump(Some("ssh://root@198.51.100.1:2222"), "u@db1:2200".into()), "root@198.51.100.1:2222>u@db1:2200");
        assert_eq!(with_jump(None, "u@db1".into()), "u@db1");
        assert_eq!(scp_spec(None, Some("root@198.51.100.1"), "u@db1:/tmp/a"), "root@198.51.100.1>u@db1:/tmp/a");
        assert_eq!(scp_spec(Some(2200), Some("root@j:2222"), "u@db1:/tmp/a"), "root@j:2222>u@db1:2200:/tmp/a");
        assert_eq!(scp_spec(Some(2200), None, "root@j:2222>u@db1:/tmp/a"), "root@j:2222>u@db1:2200:/tmp/a", "-P 只加到最后一跳");
        assert_eq!(scp_spec(None, Some("root@j"), "./local.txt"), "./local.txt");
    }

    #[test]
    fn via_client_flag_becomes_the_argument() {
        use clap::Parser;
        // 给了 --via-client 才写上，其余参数不变；没给时不写
        assert_eq!(via_arg(json!({"target": "u@h"}), true), json!({"target": "u@h", "via_client": true}));
        assert_eq!(via_arg(json!({"target": "u@h"}), false), json!({"target": "u@h"}));
        // 解析：--via-client 落到 ssh 的开关上
        match crate::Cli::try_parse_from(["PassManager", "ssh", "--via-client", "deploy@db1", "uptime"]).unwrap().cmd {
            Some(crate::Cmd::Ssh { via_client, .. }) => assert!(via_client),
            _ => panic!("not ssh"),
        }
    }

    #[test]
    fn clap_parses_common_forms() {
        use clap::Parser;
        for argv in [
            vec!["PassManager", "http", "https://api.github.com/user", "-H", "Authorization: Bearer {{secret}}", "-s"],
            vec!["PassManager", "http", "-X", "POST", "https://a", "-d", "x=1", "-L"],
            vec!["PassManager", "http", "POST", "https://a", "--json", "{}"],
            vec!["PassManager", "ssh", "-p", "2222", "-o", "StrictHostKeyChecking=no", "deploy@db1", "ls", "-la"],
            vec!["PassManager", "ssh", "deploy@db1", "sudo systemctl restart nginx"],
            vec!["PassManager", "scp", "-P", "2222", "a.txt", "deploy@db1:/tmp/a.txt"],
            vec!["PassManager", "ssh", "-J", "root@198.51.100.1", "deploy@db1", "uptime"],
            vec!["PassManager", "scp", "-J", "root@198.51.100.1", "a.txt", "deploy@db1:/tmp/a.txt"],
            vec!["PassManager", "ssh", "--via-client", "deploy@db1", "uptime"],
            vec!["PassManager", "scp", "--via-client", "a.txt", "deploy@db1:/tmp/a.txt"],
            vec!["PassManager", "list"],
            vec!["PassManager", "lookup", "https://api.github.com/user"],
            vec!["PassManager", "lookup", "root@db1", "--use", "scp"],
            vec!["PassManager", "update", "--name", "x", "--domain", "a.example.com", "--add-op", "git,http", "--note", "y"],
        ] {
            assert!(crate::Cli::try_parse_from(&argv).is_ok(), "failed to parse {argv:?}");
        }
    }

    /// `show` 的各种形式；被它取代的命令不再存在。
    #[test]
    fn clap_show_and_removed_commands() {
        use clap::Parser;
        let parse = |argv: &[&str]| crate::Cli::try_parse_from(argv);
        let show = |argv: &[&str]| match parse(argv).unwrap_or_else(|e| panic!("{argv:?}: {e}")).cmd {
            Some(crate::Cmd::Show { label, url, rules, lang, .. }) => (label, url, rules, lang),
            _ => panic!("not show: {argv:?}"),
        };
        assert_eq!(show(&["PassManager", "show"]), (None, false, false, "zh".to_string()), "默认中文");
        assert_eq!(show(&["PassManager", "show", "--label", "laptop"]), (Some("laptop".into()), false, false, "zh".into()));
        assert_eq!(show(&["PassManager", "show", "--label", "laptop", "--lang", "en"]), (Some("laptop".into()), false, false, "en".into()));
        assert_eq!(show(&["PassManager", "show", "--label", "laptop", "--url"]), (Some("laptop".into()), true, false, "zh".into()));
        assert_eq!(show(&["PassManager", "show", "--rules", "--lang", "en"]), (None, false, true, "en".into()));
        for bad in [
            &["PassManager", "show", "--url"][..],
            &["PassManager", "show", "--rules", "--label", "x"],
            &["PassManager", "show", "--rules", "--url"],
            &["PassManager", "show", "--write"],
            &["PassManager", "lookup"],
            &["PassManager", "update", "--domain", "a"],
            &["PassManager", "show", "--label"],
            &["PassManager", "agent-setup", "--label", "x"],
            &["PassManager", "agent-instructions"],
            &["PassManager", "token", "add", "laptop"],
        ] {
            assert!(parse(bad).is_err(), "should be rejected: {bad:?}");
        }
        for ok in [
            &["PassManager", "token", "list"][..],
            &["PassManager", "token", "revoke", "1a2b3c4d"],
            &["PassManager", "enroll", "pm-enroll://x"],
            &["PassManager", "show", "--rules", "--write"],
        ] {
            assert!(parse(ok).is_ok(), "{ok:?}");
        }
        // enroll 与 git-proxy 的新选项。
        match parse(&["PassManager", "enroll", "--no-git-proxy", "--git-proxy-listen", "127.0.0.1:7000", "pm-enroll://x"]).unwrap().cmd {
            Some(crate::Cmd::Enroll { no_git_proxy, git_proxy_listen, .. }) => {
                assert!(no_git_proxy && git_proxy_listen.as_deref() == Some("127.0.0.1:7000"))
            }
            _ => panic!(),
        }
        match parse(&["PassManager", "git-proxy", "--install", "--host", "github.com"]).unwrap().cmd {
            Some(crate::Cmd::GitProxy { install, uninstall, hosts, .. }) => assert!(install && !uninstall && hosts == ["github.com"]),
            _ => panic!(),
        }
        assert!(parse(&["PassManager", "git-proxy", "--uninstall"]).is_ok());
        // run：选项在命令之前；命令之后的参数（包括以 - 开头的）都属于命令
        match parse(&["PassManager", "run", "--host", "h", "git", "push", "--force", "--host", "x"]).unwrap().cmd {
            Some(crate::Cmd::Run { hosts, http, command, .. }) => {
                assert!(hosts == ["h"] && http.is_empty() && command == ["git", "push", "--force", "--host", "x"])
            }
            _ => panic!("run"),
        }
        // run --http：中继选项也在命令之前；命令自己的 --http 属于命令
        let args = [
            "PassManager",
            "run",
            "--http",
            "https://openrouter.ai",
            "--env-url",
            "OPENAI_BASE_URL=/api/v1",
            "--env-key",
            "OPENAI_API_KEY",
            "--max-requests",
            "5",
            "--require",
            "json:model=m",
            "curl",
            "--http",
            "x",
        ];
        match parse(&args).unwrap().cmd {
            Some(crate::Cmd::Run { http, env_url, env_key, max_requests, max_bytes, require, command, .. }) => {
                assert_eq!(
                    (http, env_url, env_key),
                    (
                        vec!["https://openrouter.ai".to_string()],
                        vec!["OPENAI_BASE_URL=/api/v1".to_string()],
                        vec!["OPENAI_API_KEY".to_string()]
                    )
                );
                assert_eq!((max_requests, max_bytes, require), (5, 0, vec!["json:model=m".to_string()]));
                assert_eq!(command, ["curl", "--http", "x"]);
            }
            _ => panic!("run --http"),
        }
        // relay set：--allow 必须写，--auth 有默认值
        match parse(&["PassManager", "relay", "set", "--name", "or", "--allow", "GET /v1/models"]).unwrap().cmd {
            Some(crate::Cmd::Relay(crate::RelayCmd::Set(o))) => {
                let v = o.into_view();
                assert!(v.entry == "or" && v.allow == ["GET /v1/models"] && v.auth == "Authorization: Bearer {{secret}}");
            }
            _ => panic!("relay set"),
        }
        assert!(parse(&["PassManager", "relay", "set", "--name", "or"]).is_err(), "没有 --allow");
        assert!(parse(&["PassManager", "relay", "remove", "--name", "or"]).is_ok() && parse(&["PassManager", "relay", "list"]).is_ok());
        // sudo 口令开关：on、only、off 之一加条目名
        match parse(&["PassManager", "sudo", "only", "hci-sudo"]).unwrap().cmd {
            Some(crate::Cmd::Sudo { mode, name }) => assert_eq!((mode.as_str(), name.as_str()), ("only", "hci-sudo")),
            _ => panic!("sudo"),
        }
        assert!(parse(&["PassManager", "sudo", "maybe", "x"]).is_err() && parse(&["PassManager", "sudo", "on"]).is_err());
        assert!(parse(&["PassManager", "run"]).is_err(), "run 必须带命令");
        assert!(parse(&["PassManager", "git-proxy", "--install", "--uninstall"]).is_err());
        assert!(parse(&["PassManager", "git-proxy", "--uninstall", "--host", "x"]).is_err());
        // 帮助里有新命令、没有旧命令。
        let help = crate::Cli::try_parse_from(["PassManager", "--help"]).err().unwrap().to_string();
        assert!(help.contains("show") && !help.contains("agent-setup") && !help.contains("agent-instructions"), "{help}");
    }
}
