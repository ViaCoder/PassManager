# PassManager LAN server: deployment guide

English | [简体中文](DEPLOY-LAN.zh-CN.md)

All names and addresses below are examples (`example.com`, RFC 5737 documentation ranges); use your own values.
Design and threat model: [`DESIGN.md`](DESIGN.md) §10.

## 0. Prerequisites

- Server: Linux with systemd ≥ 250 (e.g. Debian 13). 1 GiB RAM is enough (passwordless mode runs no Argon2; the service uses about 20 MB).
- A domain such as `pm.example.com` with an A record pointing to the server's private IPv4 address (e.g. `198.51.100.10`).
- Certificates: Let's Encrypt DNS-01 via Cloudflare. Use an API token limited to Zone → DNS → Edit for that zone; it is passed on
  **stdin** (first line) and sealed with the device key. Without ACME use `--skip-acme` and later `passmanager import-cert`.
- The allowed client CIDR(s) — required, there is no default — e.g. `198.51.100.0/24`.
- The only admin credential is the SSH key that gives root on the server; the web UI has no password (one-time links printed by root).

## 1. Server (root)

```sh
tar xzf PassManager-0.2.0-lan-x86_64-linux.tar.gz && cd PassManager-0.2.0-lan-x86_64-linux
./install-server.sh --domain pm.example.com --lan-cidr 198.51.100.0/24 < /root/cf-token
# or keep the values in a local, never-committed file:
#   DOMAIN=pm.example.com / LAN_CIDRS="198.51.100.0/24 203.0.113.0/24" / TPM_SOCKET=… / WEB_PORT / AGENT_PORT
./install-server.sh --site-file site.local.env < /root/cf-token
```

The script is idempotent: it installs the binary (+ `passmanager` alias), creates the `passmanager` system account, adds root to
`tss` and installs tss2 libraries when a TPM is present, writes `/etc/sysctl.d/99-disable-ipv6.conf`, installs an
`inet passmanager` nftables table that only lets the given CIDRs reach 22 and the web/agent ports (all IPv6 dropped), writes the
systemd unit and runs `passmanager init` (device key at L3 with a TPM, else L2; inner channel keys; passwordless vault; certificate).

Check: `passmanager status`, `ss -tlnp`, `nft list table inet passmanager`, `systemd-analyze security passmanager`.

### 1.1 Single-port mode and IP allowlist

When only one port can reach the server (for example a forwarder that passes a single TCP port), use single-port mode: one TLS
listener serves the web UI and the agent channel and tells them apart by the TLS ALPN protocol (`pm-inner/1` for agents; `h2`,
`http/1.1` or no ALPN for browsers). All generated addresses then carry the port (`https://pm.example.com:8121`,
`pm-enroll://pm.example.com:8121/…`, the `show --label` one-liner, the login link).

```sh
./install-server.sh --domain pm.example.com --port 8121 \
    --lan-cidr 198.51.100.0/24 \
    --allow "203.0.113.7 203.0.113.64/26" --allow 2001:db8::/32 --skip-acme
# site file: PORT=8121   ALLOW_IPS="203.0.113.7 203.0.113.64/26"
```

- `--lan-cidr` (LAN): may reach SSH (22) and the service port(s).
- `--allow` / `ALLOW_IPS`: IPv4/IPv6 addresses or CIDRs that may reach the service port(s) only, not SSH. One value may hold several
  space-separated entries. The same list is enforced by nftables and by the service itself (web and agent channel); `127.0.0.1` and
  `::1` are always allowed by the service. An invalid entry (for example a CIDR with host bits set) stops the installer before
  anything is changed; an invalid list in the service configuration is a configuration error (exit 78).
- IPv6 entries: the installer disables IPv6 and drops all IPv6 traffic, so they have no effect until you enable IPv6 yourself (the
  installer prints a warning).
- Re-running the installer replaces the whole `inet passmanager` table and the service configuration: switching from
  `--web-port/--agent-port` to `--port` (or back) leaves no old rules or listeners behind.
- Already enrolled agents keep working after the port changes once their configuration points to the new port: either edit
  `port = 8121` in `~/.config/passmanager/remote.toml` (the pinned server fingerprint does not change), or enroll again with a new
  `passmanager show --label` text.

### 1.2 Limiting the web UI to some addresses

The web port also carries `/tang/` and the one-time agent setup (`/a/`), so a firewall rule cannot separate them from the
admin pages. `--admin-allow` limits the admin pages only:

```sh
passmanager init --admin-allow "198.51.100.10 198.51.100.12"   # restarts the service
passmanager init --admin-allow any                             # remove the limit
```

Other sources get a plain 404, including the server itself: open the login link from a listed address. Agents, `/tang/` and
`/a/` are not affected. The setting survives a re-run of the installer. An empty list is a configuration error, never
"everyone".

### 1.3 Certificates for other hosts (managed certificates)

The server already holds a Let's Encrypt account and a sealed Cloudflare token for its own certificate. It can issue
certificates for other hosts with the same account and token, and install them over SSH with a credential from the vault.
The other host never sees the Cloudflare token and needs no PassManager client. Root on the server:

```sh
passmanager cert add --domain lab.example.com --target root@198.51.100.23 --dir /root/pm-cert \
    --after 'pvenode cert set /root/pm-cert/lab.example.com.pem /root/pm-cert/lab.example.com.key --force --restart && systemctl reload caddy'
passmanager cert list
passmanager cert renew lab.example.com --wait     # issue and deliver now, wait for the result (5 minutes at most)
passmanager cert remove lab.example.com
```

- The domain's own DNS-01 challenge is written and removed with the server's Cloudflare token; the private key (P-384) is
  sealed with the device key under `tls/managed/<domain>/`; renewal happens in the same loop as the server's certificate
  (checked every 6 hours, renewed 30 days before expiry, exponential backoff after a failure).
- Delivery: the server opens an SSH session to `--target` with the vault entry bound to that host (same lookup as the `ssh`
  tool, including `jump>target`), creates `--dir` (mode 700), uploads `<domain>.pem` and `<domain>.key` (mode 600), runs the
  `--after` command, and deletes both files whether the command succeeded or not. A non-zero exit code is reported in
  `cert list` and `passmanager status`, and delivery is retried every 10 minutes until it succeeds.
- `cert add` refuses a target without a vault credential. The configuration lives in the encrypted vault (payload v5; older
  programs refuse to open a vault with managed certificates, as with aliases).

## 2. Web admin

From your own enrolled computer, one command opens it (no password, no copying a link):

```sh
passmanager web --ssh root@192.0.2.5      # first time: the server's SSH target, remembered afterwards
passmanager web --install                 # one-click button on the login page; enroll already does this
```

`passmanager web` logs in to the server through PassManager, runs `passmanager login --auto` and opens the browser, which
goes straight to the admin pages. The link never appears on a command line or in the output: it is written to a private file
for a few seconds. `--install` registers the `passmanager-web://` scheme (Linux desktop entry, macOS app in `~/Applications`,
Windows per-user registry key). The handler receives nothing from the link, so a web page can only start this one fixed
command. A link from `login --auto` logs in as soon as it is opened: never send one to anyone.


`ssh root@pm.example.com passmanager login` prints a one-time link (2 minutes, single use). Open it and click the button.
Stored keys are never shown by default: the list has no key information and the edit page shows each key as `••••••••` (delete only). "Show all" on an entry's edit page puts its values into editable fields (logged on the server, entry name only). New keys go into the same key area (multi-field entries take one `name=value` per line). Sessions expire after 2 h idle / 12 h absolute. After a login the newly opened tab closes itself and the page you were on returns to where it was. Clicking the one-click button switches that page to a waiting card at once (with "try again" and "back"; the help stays visible), so it never looks like the same login page; it returns within about half a second after the new tab closes.

## 3. Agents (any platform)

```sh
ssh root@pm.example.com passmanager show --label laptop --lang en   # Chinese is the default
ssh root@pm.example.com passmanager show --label laptop --url       # only the pm-enroll:// code (for a source-built client)
passmanager show                                                    # anywhere: the public guide without a code
```

`show --label` prints one block of text; give it to the AI agent on the agent machine (the web UI's "Agent 令牌" page shows the same
block). Without `--label`, or when not run by root on the server, `show` prints only the public guide (no code, no secret); on an
enrolled machine it also names the server. The block contains a one-time enrollment code (10 minutes, single use) and:

1. the command `sh -c "$(curl --proto '=https' --tlsv1.3 -fsSL https://pm.example.com/a/<code> || echo "exit $?")"`
   (`'=https'` is quoted because zsh expands an unquoted `=word`; unlike `curl … | sh` it exits with curl's error code when the
   download fails — 35 means the TLS handshake failed because the client's curl lacks X25519MLKEM768). The server returns a small POSIX sh
   script generated for that code; it downloads the client for the machine's OS/CPU from the server itself
   (`/a/<code>/bin/<target>`), verifies its SHA-256, installs it to `~/.local/bin` (no root), and runs `enroll`;
2. if that fails at the TLS handshake (curl without ML-KEM, e.g. macOS or older distributions) or on Windows: build the client
   from the release tag and commit pinned in the block (`cargo build --release -p passmanager`; needs Rust, cmake, a C compiler,
   libclang) and run its `enroll`. A development build of the server prints a note instead of a pin;
3. restart the agent so that it loads the PassManager MCP server; the MCP server instructions, tool descriptions, lookup's
   `how` and the `Next:` hint after an error are all the agent is told.

`enroll` verifies the pinned server key fingerprint, stores the token in a private file, writes the MCP config of detected
agents (without the token), writes nothing into their global instruction files (it removes the rules block that versions up to
0.3.11-rc.28 put between `<!-- passmanager:begin -->` / `<!-- passmanager:end -->`, without a backup; an enrolled
client does the same once on its first command after updating), and sets up git over HTTPS (`--no-git-proxy` skips
this): it installs `passmanager git-proxy` as a per-user service — `~/.config/systemd/user/passmanager-git-proxy.service`
(`systemctl --user enable` + restart; it tries `loginctl enable-linger` without prompting so the proxy starts at boot, otherwise
it starts at login and the output says to run `sudo loginctl enable-linger <user>`), a LaunchAgent
`~/Library/LaunchAgents/com.passmanager.git-proxy.plist` on macOS, printed `schtasks` steps on Windows — and writes one global
`url."http://127.0.0.1:7878/<path-token>/https/<host>/".insteadOf "https://<host>/"` per host of every entry with the `git` op
(GitHub, a self-hosted forge, … — all treated the same). The path token is stored persistently (0600) next to the token, so the
lines stay valid across restarts. The lines are only written once the service runs (without a systemd user instance, or on
Windows, git stays unchanged until the proxy runs and `--install` is re-run). Re-run `passmanager git-proxy --install` after adding git entries (it replaces, never duplicates);
`passmanager git-proxy --uninstall` removes the service and the lines. The PAT never reaches the agent machine.

Enrollment codes: 256-bit random, only their SHA-256 is kept (in memory), 10 minutes, single use (taking a code out and invalidating
it is one atomic step, so of concurrent attempts exactly one succeeds). Failed enrollments are rate-limited per source address
(10 failures in 10 minutes → 15 minutes lockout, during which even a valid code is refused and not consumed). The audit log records
only the label, the source address and the result, never the code. Fetching the script does not consume the code; `enroll` does.
Unknown or expired codes return 404; `/a/` requests are rate-limited, audited and, like the whole web port, only accepted from the
configured CIDRs. `passmanager unenroll` removes the configuration, MCP entries and the git-proxy service from the agent
machine; revoke the token in the web UI or with `passmanager token revoke <id>` (pending codes are listed by `token list` and can
be revoked the same way).

The installer copies its own binary into `/var/lib/passmanager/agent-bin/`; for other platforms pass
`--agent-bundle <dir>` with the release archives (`PassManager-<version>-<target>.tar.gz` / `.zip`) and the release's `SHA256SUMS`
(required); an archive for the server's own target never replaces the server's binary. The server never downloads anything at
request time.

`SHA256SUMS` in the agent-bin directory also enables step 2 of the setup text: machines whose curl cannot do X25519MLKEM768
(macOS, Windows, older Linux) get ready commands that download the release package for their platform from the GitHub release
page pinned to the server's tag and check the SHA-256 written into the command. To add or update the packages on a running server
without re-running the installer, download the release assets and `SHA256SUMS` of the server's version into one directory and run,
as root, `agent-bundle.sh <dir>` (it is in the server package next to `install-server.sh`). Only the packages of the server's own
version appear in the setup text.

`agent-bundle.sh` also writes `RELEASE` into the agent-bin directory: one line `<version> <target> <SHA-256 of the binary>` for
every package that matched `SHA256SUMS`; for the server's own target the package is checked too and recorded only when its binary
is byte-identical to the server's. Enrolled Linux and macOS clients update themselves from these binaries before running, and only
to the version the server itself runs when that is an official build. A binary whose hash no longer matches its line is not offered
and the server logs a warning. Run `agent-bundle.sh` again after every server update, otherwise the clients stay on their version.

### 3.1 Importing secrets (server, root)

```sh
passmanager import --name github --ops http --domain api.github.com < token.txt
passmanager import --name mail --ops http --fields username,password --domain mail.example.com < creds.txt   # one value per line
passmanager import --name deploy-key --ops ssh --kind ssh-key --domain db1.example.com:22 \
    --host-key "$(ssh-keyscan -t ecdsa db1.example.com 2>/dev/null)" < id_ecdsa       # unencrypted key
passmanager import --name github --replace --domain api.github.com < new-token.txt
passmanager import --name pin --ops http --interactive                                           # typed without echo
```

Every new entry needs `--ops` (`http`, `ssh`, `git`): an entry with no uses can do nothing, it never means "all uses".
`--replace` without `--ops` keeps the existing uses. Entries that an older version stored with no uses are rewritten
once, at unlock, to list every use explicitly (nothing changes for them), and `passmanager status` and the security page
point out wildcard bindings that allow every use and very wide network ranges.

Content is stored verbatim (one trailing newline stripped, 64 KiB max), never echoed or logged; the command prints only the
name, byte count and domain count. Entries without `--domain` are shown as "未绑定域名" (unbound) and unusable until a domain is
added in the web UI. Placeholders: `{{secret}}` (single-value entries), `{{name.field}}`, `{{field}}` (when exactly one entry matches
the host); `sudo` uses the `password` field. A confidential base URL (for example an AI gateway endpoint) goes into a `base_url`
field (`--fields base_url,api_key`); agents then use `{{ai.base_url}}/models` as the URL with `Authorization: Bearer {{ai.api_key}}`.

Bindings may be exact hosts, `*.example.com` (subdomains only, not the apex), IPs, or CIDR ranges such as `198.51.100.0/24`
(matched against literal IP targets only), each optionally with `:port`; the most specific matching entry wins. A default initial
SSH password for new machines, usable only for SSH and only after a stored key was rejected:

```sh
passmanager import --name init-pw --domain '*.example.com' --domain 198.51.100.0/24 --ops ssh < initial-password.txt
```

### 3.1.1 URL aliases

An alias hides an address from agents. Fill in the 别名 box of an entry in the web UI: the entry must be bound to one concrete
host and allow `http`, and clearing the box removes the alias. Deleting the entry removes it too. As root on the server, an alias
can also carry a base path:

```sh
passmanager alias add billing https://api.example.com:8443/v1 --note 'billing API'
passmanager alias list
passmanager alias remove billing
```

Agents write `alias://billing/items?q=1` in `http` (`lookup alias://billing` gives the exact form). The server fills in the
real address and the credential bound to that host; `{{secret}}` works as usual, and a request without a placeholder is
allowed. Agents cannot list aliases.

- **The whole host is closed to agents**, on every port and for every use: `http`, `ssh`, `scp`, git, `lookup` and the
  ssh-agent bridge all answer `ALIAS_ONLY`, and an `ssh` command that names the host is refused.
- **The real address is removed from everything sent to agents**: bodies, headers, redirects and error messages, in
  plain, percent, base64 and hex form, case-insensitively. It is replaced by `alias://<name>`.
- **The path cannot leave the alias**: `..`, `%2e`, `%2f` and `%5c` are refused, as are `Range` requests.
- An alias is one concrete `https` URL: no wildcards, placeholders, user info, query or fragment; one alias per host.

Limits, stated plainly. The check is on names: another hostname or the plain IP of the same server is a different target
unless it has its own alias. An agent with a shell on a host that can reach the server can build the address piece by
piece, and text filtering cannot see through a deliberate transformation such as `rev`; do not give such agents a route to
hosts that must stay hidden. A vault with aliases is written in a newer format that older versions refuse to open, which
is deliberate: an older program would ignore the alias. Remove the aliases before rolling back to a version without them.

### 3.1.2 Local programs: `passmanager run --http`

A program on an agent machine (an OpenAI-compatible SDK, a CLI, curl) can call an HTTPS API that needs a credential, for the
time of one command, without the credential ever reaching that machine. Root on the server gives the credential a relay
policy; without one it cannot be used this way:

```sh
passmanager relay set --name openrouter --allow 'POST /api/v1/chat/completions' --allow 'GET /api/v1/models' \
    --require 'json:model=@preset/gemma31b' --max-requests-day 2000
passmanager relay list
passmanager relay remove --name openrouter
```

The web UI edits the same policy: the Relay policy card on the edit page of an HTTP entry. Several values for one key
(several `--require 'json:model=…'` rules, or several lines under Allowed models) allow any one of them.

On the agent machine:

```sh
passmanager run --http https://openrouter.ai --env-url OPENAI_BASE_URL=/api/v1 --env-key OPENAI_API_KEY python3 app.py
```

The program gets `OPENAI_BASE_URL=http://127.0.0.1:<random port>/<one-time token>/api/v1` and a dummy `OPENAI_API_KEY` that is
useless outside the run. With several `--http` origins write `NAME=<origin>|<path>`; `--max-requests`, `--max-bytes` and
`--require` narrow the policy for this run only. `lookup` on the API's URL tells agents the exact command.

- **Policy** (set by root, never by the client): allowed `METHOD PATH` rules, either an exact path or a prefix ending in `/*`
  (no other wildcard); how the credential is sent (`--auth`, default `Authorization: Bearer {{secret}}`); JSON body rules
  (`json:key=value`; several values for one key mean "one of"; a body with duplicate keys is refused; requests without a body
  are not checked); ceilings per run and per 24 hours; extra response headers to pass. Paths with a segment such as `keys`,
  `auth`, `token`, `billing` or `account` are never allowed, whatever the policy says; paths are compared after
  percent-decoding, and `..` or an encoded `/` is refused.
- **Each request**: the relay answers 403 without contacting the server when the token is wrong. The server drops any credential
  the program sent (`Authorization`, `x-api-key`, `x-goog-api-key`, `api-key`, `Cookie`, a `key`/`api_key`/`access_token`
  query parameter), adds the real one, and takes the host, port and TLS name from the credential's binding. It follows a
  redirect only within the origin and the policy. A request outside the policy gets 403 and one past a limit 429; the
  upstream never sees either.
- **Each answer**: the server asks for `identity` and unpacks gzip/deflate if the upstream compresses anyway (other encodings
  are refused). Every secret in the vault, in every encoded form, and every alias address is replaced in the status line,
  headers and body (`[REDACTED:<name>]` or `alias://<name>`). Streams are scanned with a sliding window that holds back only
  bytes that could start a match, so each server-sent event arrives at once. Only a short list of response headers is passed.
- **Logs** hold origin, method, last path segment, status, byte counts, duration and the number of replacements; never
  headers, bodies, tokens or credentials. A request may run 30 minutes; when the program disconnects the server cancels the
  upstream request within 10 seconds.

Limits, stated plainly: during the run, any process of the same local user that can read the program's environment can use the
relay, within the policy and the limits; it still cannot read the credential. The 24-hour counters live in the server's memory
and start again after a restart. A vault with relay policies is written in a newer format; remove the policies before rolling
back to an older version.

### 3.2 ssh-agent bridge (agent machine, Linux / macOS)

```sh
PassManager ssh-agent &                       # prints SSH_AUTH_SOCK=… (socket mode 0600)
export SSH_AUTH_SOCK=…; ssh deploy@db1.example.com
```

Private keys never leave the server. It signs only publickey userauth requests and requires OpenSSH ≥ 8.9
`session-bind@openssh.com` proving the session belongs to a host key allowed for the entry (bound with `--host-key` / the web UI,
or a pinned fingerprint matching the entry's domains); 30 signatures per minute, each one audited.

### 3.3 git credential proxy (agent machine, any platform)

```sh
PassManager git-proxy --host github.com &     # listens on 127.0.0.1:7878 by default and prints the git config command
git config --global url."http://127.0.0.1:7878/<path-token>/https/github.com/".insteadOf "https://github.com/"
git clone https://github.com/owner/repo.git
```

The server needs an entry bound to that host: a single-value PAT, or a multi-field entry with `username` and `token`/`password`
(user name defaults to `x-access-token`). Only smart-HTTP (`info/refs`, `git-upload-pack`, `git-receive-pack`) over HTTPS to the
entry's domains is forwarded, redirects are not followed, and the token is injected on the server only. The path token is stored in
the config directory (0600) so other local programs cannot borrow the proxy.

### 3.4 SSH hosts reached through the client's network

Some hosts are out of the server's reach but reachable from the agent machine (for example, only on the agent machine's network).
For those, `ssh` and `scp` can use a TCP connection made by the requesting client: the MCP tools take `"via_client": true`, and the
CLI takes `passmanager ssh --via-client …` / `passmanager scp --via-client …`. Only such an explicit request goes through the
client, and agents ask for it only after the user explicitly agrees; a request without it is always connected by the server, and
fails if the server cannot reach the host, with no automatic fallback to the client.

The client connects to the target from its own network, opens a second double-encrypted connection to the server with the same
token and a single-use ticket, and copies bytes between the two. The SSH handshake, the host key check and authentication still
run end to end on the server; the client only relays SSH's own encrypted data and never sees passwords, key signatures or command
output. The client connects only to the request's own first hop (the jump host, or the target when there is none), so the server
cannot use it to reach other addresses. Host keys work as for direct connections: recorded on the first connection, refused when
they change (`HOST_KEY_CHANGED`, trusted on the Host fingerprints page). Because the first use is trusted automatically, a first
connection impersonated by someone on the client's network would receive the password of a password-login host; key logins never
expose the key. Hosts with an alias cannot be used this way. A client that cannot relay (a process older than the server) gets
`RELAY_UNAVAILABLE`.

## 4. TPM (L3)

`/dev/tpmrm0` is auto-detected. A software TPM exposed as a swtpm Unix socket can be configured with `--tpm-socket <path>`.
Then run `./install-server.sh --site-file site.local.env --skip-acme` (libraries, tss group) and `passmanager reseal`.
If the socket and its directory are only group-accessible (for example `nobody:tss 0660` in a `0750` directory), PassManager joins
those groups when running as root (also in `ExecStartPre=+`, which starts without supplementary groups) and the installer adds them
to the service's `SupplementaryGroups`; permissions are never changed. `journalctl -u passmanager` tells ENOENT, EACCES and
ECONNREFUSED apart if the TPM still cannot be reached.
Losing or clearing the TPM state, or moving to another host, makes the vault permanently unreadable — there is no recovery.

### 4.1 Network-bound encryption (Clevis + Tang)

Other machines without a TPM can bind keys to this server: Debian's `tang` (server) and `clevis`
(client) hold the keys and do the exchange, and PassManager is only the HTTPS front at `/tang/` on
the web port (the same source rules as the web pages, TLS 1.3 with the hybrid post-quantum group).

```sh
# Server (root). The listen address first: installing the package starts tangd.socket at once
# (on port 80 otherwise).
mkdir -p /etc/systemd/system/tangd.socket.d
printf '[Socket]\nListenStream=\nListenStream=127.0.0.1:7500\n' > /etc/systemd/system/tangd.socket.d/loopback.conf
apt-get install tang
systemctl daemon-reload && systemctl restart tangd.socket
curl -sf -o /dev/null http://127.0.0.1:7500/adv     # tangd makes its signing and exchange keys at the first request
tang-show-keys 7500                                 # the signing key's thumbprint (thp) for the clients
passmanager init --tang 127.0.0.1:7500              # /tang/ on the web port (restarts the service)

# Client (needs OpenSSL 3.5, e.g. Debian 13; its source must be in the LAN ranges or the allowlist)
echo test | clevis encrypt tang '{"url":"https://pm.example.com:8120/tang","thp":"<thumbprint>"}' | clevis decrypt
```

- Remote hosts (agents): an agent that can reach only PassManager calls `lookup tang` (MCP, or
  `passmanager lookup tang`). The server reads the current signing key from tangd and returns its pin
  (URL and thumbprint, delivered over the pinned agent channel) with the steps for a remote host:
  install and reachability checks, encrypt and verify, a boot unit that decrypts into `/run` and waits
  for this server, switching the original path to that copy, and undo. Without `--tang` the answer is
  `NO_TANG`; when tangd does not answer, `UPSTREAM_ERROR`.
- Allowing a remote host: add its address to `ALLOW_IPS` in the site file and re-run
  `./install-server.sh --site-file site.local.env --skip-acme` (firewall and service together).
  Removing it again stops new decryptions from that host; a copy already in its `/run` stays until it
  reboots.
- Tang's exchange (McCallum-Relyea over P-521) is not post-quantum by itself; the transport to the
  server is.
- While the server cannot be reached, bound keys do not decrypt: machines that need it at boot wait.
  Losing the keys in `/var/lib/tang` makes every binding undecryptable: back them up (snapshot)
  with PassManager's data.

## 5. Failures

Exit code 78 = configuration error (no restart); 75 = transient (retried). All files are written atomically and a damaged vault
falls back to `vault.pmv.bak`. A failed certificate renewal never blocks startup while the stored certificate is valid.
