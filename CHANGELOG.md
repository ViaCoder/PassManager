# Changelog

English | [简体中文](CHANGELOG.zh-CN.md)

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/).

## [0.3.11-rc.38] - 2026-12-26

### Fixed

- **The one-click login button works without a manual setup step.** `passmanager enroll` now registers the
  `passmanager-web://` protocol on computers with a desktop; before, the button did nothing until
  `passmanager web --install` had been run. Computers enrolled earlier get it the next time `passmanager web` logs in,
  and `passmanager unenroll` removes it. `enroll --no-mcp` does not register it.
- **Release builds for Linux arm64 work with Rust 1.101.** It passes a linker option that Zig rejects; cargo-zigbuild 0.25.1
  filters it.

## [0.3.11-rc.37] - 2026-12-12

### Added

- **Post-quantum SSH keys: `ssh-mldsa44-ed25519`.** SSH private-key entries may hold an ML-DSA-44 + Ed25519 composite
  key (OpenSSH 10.6 and later), and `passmanager ssh`/`scp` log in with it. The client also accepts this host-key type
  and now asks for it first, so a server that offers both an old and a post-quantum host key is pinned on the
  post-quantum one.

### Changed

- **TLS key exchange: SecP384r1MLKEM1024 first, X25519MLKEM768 as the fallback.** The web and agent ports offer only
  these two hybrid groups; SecP256r1MLKEM768 is gone. PassManager clients send a SecP384r1MLKEM1024 key share, so
  client-to-server connections use ML-KEM-1024. Browsers keep using X25519MLKEM768 (a rustls server takes the client's
  order). Older clients still connect with X25519MLKEM768.

### Security

- **russh 0.66.1 from crates.io.** It fixes RUSTSEC-2026-0495 and uses the final rsa 0.10.0 (Marvin fix,
  RUSTSEC-2023-0071), so the pinned russh git commit and its allowances in `deny.toml` and the release scan are gone.
- **Dependency fixes:** p521 0.14.1 (RUSTSEC-2026-0662), serde_json 1.0.157 (RUSTSEC-2026-0649, -0650, -0659),
  rustls 0.23.49, serde 1.0.230 (the 1.0.229 release was yanked). `cargo audit` and `cargo deny check` are clean.

## [0.3.11-rc.36] - 2026-12-05

### Added

- **sudo options through `passmanager ssh`.** With the sudo switch on, a command may start with `sudo -u USER`, `-g
  GROUP`, `-E`, `-H`, `--preserve-env[=VARS]` or `--` before the command; the options go to sudo, quoted one by one,
  and the command still reads `/dev/null`. `sudo -v`, `sudo -l` and `sudo -ll` on their own only check the password
  (nothing is cached). Before, any option-first form was run as a command and failed.

### Changed

- **Unsupported sudo forms are refused before connecting** (with the switch on): other options such as `-i`, `-s`,
  `-e` or `-b`, and sudo without a command, return `BAD_REQUEST` naming the option and the supported forms. Without a
  command, `-i` / `-s` would start a shell that could read the password line under NOPASSWD. The lookup `how` text
  lists the supported forms.

## [0.3.11-rc.35] - 2026-12-05

### Fixed

- **sudo through `passmanager ssh` works again.** rc.34 handed the password to `sudo -k -S -v` and then ran the command
  with `sudo -n`, but `-k` stops sudo from caching the authentication, so the second step always failed with "sudo: a
  password is required". The wrapper now calls sudo once: `sudo -k -S -p ''` reads the password from stdin and runs
  the command, whose own stdin is `/dev/null`, so the command still cannot read the password (also under NOPASSWD or as
  root). It no longer depends on the credential cache, works with `timestamp_timeout=0` and with sudo-rs 0.2.5 or newer (older sudo-rs lacks `-p`), and leaves no
  reusable sudo ticket behind. A new CI job checks it with real sudo and sudo-rs in throwaway Debian 13 and Ubuntu 24.04
  containers, with the rc.34 wrapper as a control that must fail.

### Added

- **A sudo password switch on the entry edit page.** Every entry with a password (or a `password` field) has a "sudo
  口令" card with three states that can be switched at any time: off, on (commands starting with `sudo ` get this
  entry's password when it is used to log in) and sudo-only (the entry is never used to log in; whichever credential
  logs in to a host it is bound to, `sudo` gets its password). A sudo-only entry wins over the login entry's own
  password, no longer makes lookup report AMBIGUOUS next to the login entry, and naming it as the login credential is
  refused with an explanation. The entries list shows the state, lookup mentions automatic sudo only when it will
  happen, and root can do the same with `passmanager sudo on|only|off <entry>`.

### Changed

- **Automatic sudo is off by default.** Existing password entries no longer hand their password to `sudo` until the
  switch is turned on (in rc.34 this did not work anyway).

### Compatibility

- The vault payload is written as v9 only while some entry has its sudo switch on; otherwise the earlier version is
  written as before. A v9 vault cannot be opened by rc.34 or older, so keep a backup before rolling back.

## [0.3.11-rc.34] - 2026-12-04

### Added

- **A relay on/off switch on the entry edit page, whether or not a policy was ever configured.** "打开中继" on an entry
  with no policy adds the HTTP use if needed and creates a policy with no path limits: any method and path on the
  entry's own domains is relayed, while credential, login, account and billing paths, encoded tricks and unsupported
  methods are still refused. "关闭中继" keeps the policy; switching on again restores it, and a run that is already open
  stops at its next request. Leaving "允许的请求" empty when saving a policy also means no path limits. The entries list
  shows the state, lookup tells agents about an open relay, and root can do the same with
  `passmanager relay on|off <entry or alias://name>`.

### Changed

- **Root on the server no longer sees alias addresses.** Everything the service returns to root commands goes through
  the same alias scrubbing as agent results, and `passmanager alias list` / `alias add` print only the alias name and
  note. The real address is shown only in the web UI.
- pin-project-lite 0.2.17 → 0.2.19: every earlier 0.2.x release was yanked from crates.io (no advisory).

### Compatibility

- The vault payload is written as v8 only while some entry has its relay switched off or open; otherwise the earlier
  version is written as before. A v8 vault cannot be opened by rc.33 or older, so keep a backup before rolling back.
  An open policy has no allow rules, so an older program reading it relays nothing.

## [0.3.11-rc.33] - 2026-11-30

### Changed

- **A tidier entry edit page.** On wide screens each card has two columns: the section title with its button or badge on
  the left ("全部显示", "未设置", "已启用"), and the inputs on the right filling the rest of the card, so half of every
  card is no longer empty. "保存 / 取消" stays at the bottom of the window while you scroll the entry form and stops
  before the relay policy card, which keeps its own "保存策略". The note box grows with its text. Narrow screens keep one
  column.
- **One button size on detail pages.** The entry edit page and the two-step verification account page use the standard
  button size everywhere; the small size is left to actions inside table rows.

### Security

- curve25519-dalek 5.0.0 → 5.1.0 (RUSTSEC-2026-0620, wrong results from scalar multiplication in the AVX-512 backend);
  it comes in through russh for SSH keys and key exchange.

## [0.3.11-rc.32] - 2026-11-28

### Changed

- **A loading spinner while one-click login waits.** The waiting card on the login page and the "正在进入" page in the new
  tab show a spinning ring made with CSS only (no script), and the waiting card is a `role="status"` region so screen
  readers announce it. With reduced motion turned on the ring stands still. The small inline script stays for what HTML
  cannot do (switching the card on click, closing the new tab, returning the original page at once); without JavaScript
  login still works.

## [0.3.11-rc.31] - 2026-11-28

### Changed

- **One-click login shows that it is waiting.** Clicking "一键登录" on the login page used to leave the same login page on
  screen while the browser asked to open PassManager, the client fetched a one-time link and a new tab flashed open and
  shut, so it looked as if nothing had happened. The card now switches at once to a waiting state ("等待你的电脑完成登录",
  with "再试一次" and "返回"; the tab title changes too), then to "登录成功" right before it returns to the original page.
  While waiting it checks every 0.5 seconds instead of 2, checks again when the tab regains focus, and the new tab tells it
  over a same-origin BroadcastChannel before closing, so the original page moves on within about half a second. The
  "按钮没有反应？" help stays visible while waiting. Without JavaScript the page works as before.

## [0.3.11-rc.30] - 2026-11-28

### Changed

- **No backup when the old rules block is removed.** Removing the PassManager block from an agent's global instruction
  file (on the first command after an update, on `enroll`, `unenroll`, `uninstall` or `show --rules --write`) no longer
  leaves a `*.passmanager.bak` copy; only PassManager's own block is removed and the rest of the file stays.

## [0.3.11-rc.29] - 2026-11-27

### Changed

- **Agents learn PassManager only from MCP.** Enrollment no longer writes a rules block into the agents' global instruction
  files (`~/.claude/CLAUDE.md`, `~/.codex/AGENTS.md`, `~/.gemini/GEMINI.md`, Windsurf `global_rules.md`). Standing rules
  there weighed on every task and made agents overly cautious. The block written by earlier versions is removed once,
  automatically, on an enrolled client's first command after it updates itself (or on `enroll`). Only the block goes, the
  rest of the file stays, and the previous file is kept as `*.passmanager.bak`. `show --rules` and `enroll
  --no-instructions` are still accepted but no longer do anything; `show --rules --write` removes the old blocks at once.
- **Minimal MCP prompts and factual error hints.** The MCP server instructions are two lines of basic usage (lookup, then
  make the call its `how` returns), and each tool description is one sentence plus an example; the feature entry points
  (alias://, tang, the jump-host form, `via_client`) keep the shortest mention, and the rest appears in lookup's `how` when
  it applies. The tool list shrank from 3404 to about 2230 bytes. The `Next:` hints now say what happened and how to fix it, without "do not retry", "retry once at most" or
  "do not try other names". With several matching credentials the agent picks one from context and asks the user only when
  it cannot tell. The server still enforces every limit.

## [0.3.11-rc.28] - 2026-11-26

### Changed

- **Web forms line up on one column.** In every form card the inputs, hints, group dividers and the controls at the top
  right of a card (such as "Show all" or the relay policy badge) share the same 40rem width. The upload area on the 2FA
  import page and the label and language fields on the Agent tokens page follow it too. Drop-downs are as tall as text
  inputs.
- **Relay policy card spacing.** The card's hint, the expanded "More rules and limits" section, the Save and Delete buttons
  and the main form's Save button above the card are spaced apart, and the four limits sit in two columns (one on narrow
  screens).

## [0.3.11-rc.27] - 2026-11-25

### Changed

- **SSH goes through the client only on an explicit request.** The MCP `ssh` and `scp` tools take `"via_client": true`, and
  `passmanager ssh` / `scp` take `--via-client`; agents set it only after the user explicitly agrees. Without it the server
  always connects itself. The protocol carries it as a `via_client` wrapper around the ssh, upload or download request.
- **Host keys seen through the client are trusted on first use**, the same as for direct connections, and a changed key is
  refused with `HOST_KEY_CHANGED` as before.

### Removed

- The web UI's list of hosts reached through the client (rc.26) and its confirmation step for first-seen host keys, with the
  `HOST_KEY_UNCONFIRMED` error code.

### Upgrading

- A vault in which rc.26 marked hosts still opens; the list is no longer used. Clients update themselves; an agent process
  older than the server gets `RELAY_UNAVAILABLE` for `via_client` requests until it restarts.

## [0.3.11-rc.26] - 2026-11-24

### Added

- **SSH through the client's network.** Hosts that the server cannot reach but an agent machine can are marked on the web
  UI's Host fingerprints page (`host` or `host:port`). For `ssh` and `scp` to such a host, the server asks the requesting client
  to connect to it: the client opens the TCP connection from its own network, opens a second double-encrypted connection to
  the server with the same token and a single-use ticket, and copies bytes between the two. The SSH handshake, the host key
  check and authentication still run end to end on the server, so the client only relays SSH's encrypted data and never sees
  passwords, key signatures or output. The client connects only to the request's own first hop. Only the web UI can mark
  hosts; root's command line, the TUI and agents cannot.
- New error codes `HOST_KEY_UNCONFIRMED` (a host reached through the client whose host key is not confirmed yet) and
  `RELAY_UNAVAILABLE` (the client cannot relay, for example an agent process older than the server).

### Changed

- **Host keys seen through a client are confirmed in the web UI, never trusted on first use.** The first connection only
  reads the host key and sends nothing; the fingerprint waits on the Host fingerprints page, marked as seen through the
  client. Trusting it records exactly the fingerprint shown. A changed key is handled the same way, and an entry's
  auto-accept option does not apply to such hosts. Directly reached hosts behave as before.

### Upgrading

- The vault is written as payload v7 only once a host is marked; without one it stays v6 and rc.25 can still open it.
  Clients must run this release to relay; older agent processes get `RELAY_UNAVAILABLE` for marked hosts until they restart.

## [0.3.11-rc.25] - 2026-11-22

### Added

- **Relay policies in the web UI.** The edit page of an HTTP entry has a Relay policy card: the allowed requests, the
  allowed models (one per line; each becomes a `json:model=` rule, and a request whose `model` is none of them is refused
  before it reaches the upstream), other request-body rules, the auth header, extra response headers and the four limits.
  Saving replaces the entry's policy, as `passmanager relay set` does; the policy can also be deleted there. The entries
  list marks entries that have a policy and names their allowed models. Before this a policy could only be read and
  changed with `passmanager relay` as root on the server.

### Security

- `url` 2.5.8 → 2.5.9 (RUSTSEC-2026-0592, stack overflow in `Url::origin()` on nested `blob:` URLs), with
  `form_urlencoded` 1.2.2 → 1.2.3, which it requires.

## [0.3.11-rc.24] - 2026-11-22

### Changed

- **A server and its enrolled clients have no TUI.** On a LAN server, `PassManager` without a subcommand and
  `PassManager trust` now refuse to start and point to the web UI (`passmanager login` as root). On an enrolled client,
  `PassManager`, `trust` and `unlock` do the same and point to `passmanager web`. Stand-alone installs keep the TUI.
  Before this change the server-side `trust` opened a TUI that asked for a password, which server mode never accepts, so it
  could not succeed.
- **Changed fingerprints are trusted only in the web UI in server mode.** The service accepts `TrustPins` only from a web
  session when it runs as a server; root's command line and old TUIs get `FORBIDDEN`. The `HOST_KEY_CHANGED` message and its
  `Next:` line now send the user to the Host fingerprints page of the web UI instead of `PassManager trust`.

### Upgrading

- Nothing to migrate. Clients from 0.3.11-rc.23 update themselves once the server runs this release and `agent-bundle.sh`
  has been rerun.

## [0.3.11-rc.23] - 2026-11-20

### Added

- **Clients update themselves before running** (Linux and macOS). Before `mcp`, `lookup`, `http`, `ssh`, `scp`, `run`,
  `git-proxy`, `ssh-agent` and `status`, an enrolled client sends the new `ClientUpdate` request at most every 10 minutes (the
  time of the last check is kept in `update-check` in the client configuration directory). The server answers with a binary only
  when it is an official build itself (release tag and commit), its version is newer than the client's (semantic versioning, so
  `0.3.11` is newer than `0.3.11-rc.23`), `agent-bin/RELEASE` lists that version for one of the client's targets (macOS asks for
  the universal binary first, then its own architecture) and the file's SHA-256 still matches the line. The binary travels base64
  encoded over the pinned double-encrypted channel. The client checks the version again, checks the SHA-256, writes the binary
  next to itself (mode 0755), runs its `build-info` and requires the same version and release tag, keeps the old binary as
  `.PassManager.previous`, renames the new one into place and re-executes itself with the same arguments. Development builds
  never check and are never replaced; `PASSMANAGER_NO_AUTO_UPDATE=1` turns the check off. A server that cannot be reached, that
  is older than this release or has nothing newer is silent; an update that arrived but could not be installed (for example a
  directory the user cannot write) prints one line on stderr and the command runs with the current version.
- `passmanager self-update` checks right away and says what happened.
- `agent-bundle.sh` writes `RELEASE` (`<version> <target> <SHA-256 of the binary>`) for every package that matched `SHA256SUMS`.
- `passmanager status` on a client shows the client version and whether it is an official build.

### Changed

- `agent-bundle.sh` now also checks the package for the server's own target against `SHA256SUMS` and records it only when its
  binary is byte-identical to the server's; it still never replaces the server's binary.
- Agent answers to `ClientUpdate` skip the alias scrubbing, which would otherwise scan the encoded binary (it is a public release
  binary and contains no aliases).

### Upgrading

- Clients older than this release do not know the request: update them by hand once. Run `agent-bundle.sh` again after every
  server update so that `RELEASE` matches the server's version.

## [0.3.11-rc.22] - 2026-11-20

### Added

- **Two-factor codes in the web UI** (new "Two-factor" tab). The list shows each account with its issuer initial; clicking one
  opens its page with the current code in large type, a countdown, click-to-copy, an automatic refresh at the end of each
  period while the tab is visible (at most 10 times, about 5 minutes, then the code is masked), and a warning when the browser
  clock is more than 5 seconds off the server. The account page also shows the details (issuer, account, type, algorithm,
  digits, period, import time) and lets you rename or delete the account.
- **Import** TOTP and Steam accounts from QR code images (PNG or JPEG, up to 10 per upload; pick them, drag them into the drop
  zone or paste a screenshot with Ctrl+V; Google Authenticator export codes that span several images can go in together),
  pasted `otpauth://` or `otpauth-migration://` links, and 2FAS Auth backups (schema 4 and older, plain or password-encrypted:
  PBKDF2-HMAC-SHA256 with 10,000 iterations and AES-256-GCM, as in the 2FAS source). Duplicates (same seed and parameters) are
  not imported twice; HOTP and MD5 accounts are listed as skipped.
- **Seeds stay hidden** until "Show secret" on the account page (a POST with the CSRF token), which shows the Base32 secret,
  the `otpauth://` link and a QR code to move the account to another authenticator; the next automatic refresh hides it again.
  Every code view and every secret view is logged with the account name only. Seeds live in the encrypted vault (payload v6,
  written only when two-factor accounts exist). Only the web session can use the two-factor requests; agents, the TUI and
  root's command line get `FORBIDDEN`.
- QR images are decoded in a child process (`PassManager qr-decode`, address space 1 GiB, 10 s CPU, no file writes, no core
  dumps, not traceable) so a decoder crash cannot take the server down (the server is built with `panic = abort`). Uploads stay
  in memory and are zeroed after use; the import page accepts 4 MiB, every other page still 64 KiB.
- New dependencies: `rqrr` (QR decoding, without the `image` crate), `png`, `zune-jpeg` (without SIMD code), `qrcode` (QR
  drawing as inline SVG, without image features), and `multer` through axum's `multipart` feature. HMAC, PBKDF2 and AES-GCM come
  from aws-lc-rs as before.

## [0.3.11-rc.21] - 2026-11-19

### Added

- **Managed certificates** (`passmanager cert add|list|remove|renew`, server root). The server issues Let's Encrypt
  certificates for other hosts with its own ACME account and sealed Cloudflare token (DNS-01), seals each private key with
  the device key under `tls/managed/<domain>/`, and renews them in the same loop as its own certificate (every 6 hours,
  30 days before expiry, exponential backoff). Delivery goes over the server's SSH session with the vault credential bound
  to the target (`user@host[:port]`, `jump>target` allowed): the directory is created with mode 700, `<domain>.pem` and
  `<domain>.key` are uploaded with mode 600, the `--after` command runs, and both files are removed whether it succeeded or
  not. The target never sees the Cloudflare token and needs no PassManager client. `cert renew --wait` waits for the
  result; `cert list` and `passmanager status` show expiry, delivery state and the last error. `cert add` refuses a target
  without a vault credential. Vault payload v5 (written only when a managed certificate exists).
### Changed

- `deny.toml` ignores RUSTSEC-2026-0543 (chrono unmaintained, an informational advisory, not a vulnerability): chrono is pulled
  in only by russh-sftp (file attribute timestamps), every russh-sftp release up to 3.0.1 depends on it, and PassManager's own
  code does not use chrono. The entry goes away when russh-sftp drops chrono.

## [0.3.11-rc.20] - 2026-11-14

### Security

- **russh 0.64.1 → 0.65.1** for RUSTSEC-2026-0495, which made the daily advisory check fail from 2026-11-12. That advisory is
  about russh's SSH agent server ignoring the confirm constraint; PassManager does not use that server. The update also fixes
  issues in the SSH client PassManager does use: a server could grow the client's memory without bound with EXT_INFO packets
  or stall a channel by declaring a maximum packet size of zero, and `kex_done` ran before the host key was verified.
- **rsa 0.10.0-rc.18 → 0.10.0** for RUSTSEC-2023-0071 (Marvin timing side channel). It applies to signing with a stored RSA
  private key. rsa 0.10.0 uses constant-time arithmetic and blinds every private-key operation. russh 0.65.1 still pins the
  release candidate, so russh is taken from the upstream commit that moves it to rsa 0.10 (`b541663a`, pinned by its full
  hash in `Cargo.toml` and `Cargo.lock`) until russh publishes a release with it. The advisory is no longer ignored:
  `deny.toml` ignores nothing.
- **RSA keys never sign with SHA-1.** When a server did not announce `server-sig-algs`, a stored RSA key logged in with SHA-1
  `ssh-rsa`. It now uses `rsa-sha2-512` unless the server asks for `rsa-sha2-256`. Servers that accept only `ssh-rsa`
  (OpenSSH before 7.2) reject the key; a password in the same entry is still tried.
- **rustix 1.1.5 → 1.1.6** for RUSTSEC-2026-0486 (xattr functions; PassManager does not call them).
- The minimum Rust version is now 1.89, which russh 0.65 needs.

## [0.3.11-rc.19] - 2026-11-10

### Changed

- **HTTP requests have no time limit.** The 180-second limit for a whole upstream HTTPS request is gone, so slow APIs (for
  example a long model response) are no longer cut off. Connecting still times out after 20 seconds. While a request waits,
  the agent client has no read timeout (other requests keep their 600 seconds), and both ends use TCP keepalive to notice a
  dead peer or network. When the agent disconnects or is cancelled, the server drops the request and closes the upstream
  connection, so nothing is left waiting on the server.

## [0.3.11-rc.18] - 2026-11-09

### Changed

- **A multi-line key is used one line at a time.** When a password/token entry or a field holds several lines (for example two
  interchangeable API keys added as two lines), each use picks one line at random (OS CSPRNG) instead of sending all lines
  joined by newlines. This applies to `{{...}}` placeholders in HTTP requests, the relay, git tokens and SSH passwords (one line
  per connection, shared by login and sudo). Blank lines are skipped; PEM private keys are always used whole. Every line of
  four or more characters is redacted on its own (before: eight).

## [0.3.11-rc.17] - 2026-11-08

### Changed

- **New keys are added, never overwrite.** A password/token entry now shows one masked row per stored line (two lines, two
  rows; nothing about the content); each row can be deleted, and what you type in the key area is appended as new lines. The
  web never sends or receives the stored value for this: the server deletes and appends lines itself and refuses if the line
  count changed meanwhile, and at least one line must remain. In a multi-field entry, a new field with the name of a kept field
  is refused instead of overwriting it: tick Delete on the old one first. An SSH key stays one masked row: tick Delete before
  adding a new key. After "Show all" the values can still be edited directly.

## [0.3.11-rc.16] - 2026-11-08

### Changed

- **Keys stay hidden until you ask.** The entries list no longer shows anything about stored keys (no summaries, field names or
  fingerprints, and no "updated" column). On the edit page all keys of the entry sit in one key area: stored keys show as
  `••••••••` (no prefix, suffix or length) and can be deleted but not edited; new keys are typed into the same area and stay
  fully visible until saved. "Show all" fills the stored keys into editable fields so they can be changed; "Hide" masks them
  again. The value summaries added in 0.3.11-rc.12 are gone. Help texts for domains and aliases are folded away.

## [0.3.11-rc.15] - 2026-11-08

### Fixed

- **Web UI layout on laptops, tablets and phones.** The entries table squeezed the description column to a few letters (the page
  wraps text "anywhere", which tables read as permission to shrink a column to one character) and clipped the Edit/Delete buttons
  between 720 and 1100 pixels. The description now sits under the entry name, long host names no longer break at hyphens, the
  list switches to cards below 1101 pixels, and on phones below 421 pixels the labels move above their values. Checked at twelve
  widths from 320 to 1920 pixels with no page or table overflow.
- **Editing an entry shows which key is stored** right above the "new value" box (summary, plus the public key fingerprint for SSH
  keys; SSH keys now also get a summary). The description is a two-line box so a long one is readable; line breaks become spaces.
  Existing fields keep their Delete box on the same line on phones.

## [0.3.11-rc.13] - 2026-11-08

### Changed

- CI and release builds on Windows arm64 cache the LLVM installer (`actions/cache` v6.1.0, pinned by commit; the SHA-256 is
  still checked every time). Downloading it from github.com on every run failed several times on 2026-11-08 with 504 Gateway
  Time-out; when the release download page fails, the build tries the GitHub API asset endpoint for the same file once.

## [0.3.11-rc.12] - 2026-11-08

### Added

- **Web UI: summaries and a Show button.** Stored values are shown as a short summary to tell them apart
  (`sk-or-…a1b2（48 字符）`; values of 16–23 characters show only the last 4, shorter passwords and multi-line values only the
  length; SSH keys keep their public key fingerprint). The edit page has a Show button that displays every value of that one
  entry (POST with CSRF, web sessions only, not cached); the server logs each show with the entry name only. Agents, the local
  TUI and the root CLI cannot show values.
- **Web UI: batch box for multi-field entries.** One `name=value` (or `name: value`) per line, as many as needed in one save;
  an existing name updates that field, new names are added, existing fields can be removed. A malformed line rejects the whole
  batch, names the line and never echoes values back.
- **One page after login.** A page whose session expired remembers where it was and polls once every 2 seconds; after the one-time
  link logs this browser in, it returns there, and the newly opened login tab closes itself (it was opened only through refresh
  redirects, so the browser lets it close; tested with Chrome 157). Without a waiting page the new tab goes back to the remembered
  page or the dashboard.

### Changed

- The CSP is no longer the same on every page: the login page and the post-login page each allow their one fixed inline script by
  its SHA-256 hash (the login page also `connect-src 'self'`). Every other page still has no script.

## [0.3.11-rc.11] - 2026-11-08

### Security

- **Placeholders go only where a credential belongs.** The `http` tool used to fill `{{secret}}` in anywhere: a request
  could put it into a chat prompt ("write this backwards"), a file name or a public title, and the upstream sent it back in
  a form redaction cannot recognise. Now a placeholder is accepted only in the value of a credential header
  (Authorization, Cookie, `*-key`, `*-token`, `*-secret`, ...), as the whole value of a credential query parameter or
  JSON/form field (or of the entry's own field name), or in the first path segment (`/bot{{secret}}/...`). Anything else is
  refused with `PLACEMENT` before a request is sent. This covers plain URLs, `{{entry.base_url}}` and `alias://`.
- **No calls to endpoints that create or manage keys.** A new key minted with a stored credential is not in the vault,
  so redaction cannot hide it. Paths with a segment such as `keys`, `tokens`, `credentials`, `oauth` or ending in
  `_keys` / `_tokens` (compared after percent-decoding) are refused with `FORBIDDEN`, and same-host redirects to them are
  not followed. The `run --http` relay applies the same suffix rule.
- **ssh commands never get credentials.** A placeholder that names a credential is refused with `PLACEMENT` (a remote
  command could print it reversed or in pieces); other `{{...}}` text such as `docker ps --format '{{.Names}}'` is passed
  through unchanged.
- **The sudo password reaches only sudo.** It is read by `sudo -k -S -v`; the command then runs with `sudo -n` and
  /dev/null as stdin, and `sudo -k` drops the cached authentication. Before, with passwordless sudo or a root login the
  password stayed on the command's stdin (`sudo rev` printed it reversed).
- **Redaction ignores ASCII case.** A secret that the upstream echoes in upper or lower case (for example a path in a 404
  page) is replaced as well.

## [0.3.11-rc.10] - 2026-11-08

### Added

- **`passmanager run --http <origin>`: local programs call HTTPS APIs without the credential.** An SDK, CLI or curl gets a
  loopback URL with a one-time token (`--env-url NAME=/path`) and a dummy key (`--env-key NAME`); each request goes through the
  server, which checks it against the credential's relay policy, adds the credential and streams the answer back. Server-sent
  events arrive one by one, a request may run 30 minutes, and the upstream request is cancelled when the program disconnects.
- **Relay policies** (`passmanager relay set/list/remove`, root): allowed `METHOD PATH` rules (exact, or a prefix ending in
  `/*`), how the credential is sent, JSON body rules, and ceilings per run and per 24 hours. Paths that manage keys, logins,
  accounts or billing are never allowed. `--max-requests`, `--max-bytes` and `--require` can only narrow a policy. `lookup`
  shows the `run --http` command for a credential that has a policy.
- **Streaming redaction:** answers are redacted with a sliding window that gives the same result as redacting the whole body,
  in every encoded form, and holds back only bytes that could start a match. Compressed answers are unpacked first.

### Changed

- A vault with relay policies is written in a new format (v4); vaults without them keep the older formats.
- CI and release builds run on `ubuntu-24.04` instead of `ubuntu-latest`. GitHub moved `ubuntu-latest` to 26.04, where the
  bindings that `oqs-sys` generates with the system libclang get a wrong struct size and the build fails.

## [0.3.11-rc.9] - 2026-11-06

### Fixed

- **Pasting an `https://` URL into an entry's domain box was refused** with `invalid port`, as if a port were required. A URL now works: only its host and port are kept. Other schemes get a clear error, and URLs with a user name are refused. The same fix applies to `--domain`.
- **An agent that only knows an entry's name could not reach it once the entry had an alias:** `lookup {{name}}` answered `ALIAS_ONLY` and stopped. It now returns the `alias://` form. The real address is still never returned, and the host is still refused directly.
- **The ssh-agent socket no longer changes the process umask.** It is created in a private directory and moved into place at mode 0600, so it is never reachable with wider permissions, and files created by other threads are no longer affected (this made tests fail at random).

## [0.3.11-rc.8] - 2026-11-06

### Changed

- **The URL alias is now one box on the entry form,** not a page of its own. Fill it in and the entry's host is reachable only through `alias://<name>`; clear it to go back. The limits are stated under the box, and the entry list shows the alias. `passmanager alias` stays for root.

## [0.3.11-rc.7] - 2026-11-06

### Security

- **Dependencies with new advisories updated:** rustls-webpki 0.103.16 (RUSTSEC-2026-0382, distrusted emSign intermediates), webpki-root-certs 1.0.11 (RUSTSEC-2026-0383), crypto-bigint 0.7.10 (RUSTSEC-2026-0387), ctutils 0.4.8 (RUSTSEC-2026-0385) and tokio 1.53.3 (RUSTSEC-2026-0386).
- **Compressed responses could bypass redaction.** An agent could ask for `Accept-Encoding: gzip`; the compressed bytes passed through redaction unseen, and the agent could unpack secrets from the result. Requests now always ask for `identity`, and a compressed response is refused instead of returned.
- **Lessons from OpenSSH's wildcard and principal fixes (10.3, 10.4, CVE-2026-35414):**
  - **An empty set no longer means everything.** An entry with no uses used to allow every use; it now allows none, and new entries need at least one use. Entries stored that way are rewritten once at unlock to list every use, so nothing stops working.
  - **Targets are data, not patterns.** `*`, commas, control characters and over-long names in a target no longer reach the matcher, so `*.example.com` as a target cannot match the binding `*.example.com`. SSH user names and hosts are checked against a strict character set and cannot start with `-`.
  - **Detection:** `passmanager status` and the security page point out wildcard bindings that allow every use and very wide network ranges.

### Added

- **URL aliases.** Set an alias in the web UI or with `passmanager alias add`. Agents use `alias://<name>/<path>`; the whole host is refused for direct use (`ALIAS_ONLY`) through http, ssh, scp, git, lookup and the ssh-agent bridge, and the real address is removed from everything sent to agents, including encoded forms. See `docs/DEPLOY-LAN.md` 3.1.1 for the limits.
- **One-click web login.** `passmanager web` opens the admin pages from your own computer: it logs in to the server through PassManager, gets a one-time link and goes straight in. `passmanager web --install` registers `passmanager-web://`, which drives the new button on the login page. The handler receives nothing from the link.
- **The login page helps when you are not logged in:** it offers one-click login first, says when a session has expired, and sends you to the home page if you are already logged in.
- **`passmanager init --admin-allow`** limits the web admin pages to given addresses without touching `/tang/`, agent setup or the agent channel. An empty list is a configuration error.
- **The Advisories workflow proposes its own fix.** When a new advisory appears, `scripts/advisory_fix.py` picks the smallest compatible fixed version from the advisory database, tests it, and opens a pull request. It never merges or releases.

### Changed

- **`passmanager import` needs `--ops` for a new entry.** `--replace` without `--ops` keeps the existing uses.
- **Agent rules v7:** one line about `alias://`. Run `passmanager show --rules --write` after upgrading.
- GitHub Actions that still ran on Node 20 moved to their Node 24 releases, except `mlugg/setup-zig`, which has none yet.

## [0.3.11-rc.6] - 2026-10-18

### Added

- **`lookup tang`: agents learn this server's Tang from the server itself.** An agent that can reach only PassManager, with no local notes, calls `lookup tang` (or this server's `https://…/tang` URL). The server reads tangd's current signing key, computes its thumbprint (RFC 7638, the same value as `tang-show-keys`) and returns the pin together with tested steps for a remote host: check OpenSSL and reachability, `clevis encrypt` and verify by SHA-256, a systemd unit that decrypts into `/run` at boot and waits until the server answers, switch the original path to that copy (owner and mode kept), and undo. Only the server needs the upgrade; older clients get the same answer.
  - The thumbprint arrives over the pinned agent channel, so the client does not have to trust a first download.
  - Without `--tang` the answer is `NO_TANG`; when tangd does not answer, `UPSTREAM_ERROR`.
- **Agent rules v6:** one line points to `lookup tang`, and the MCP `lookup` description mentions it. Run `passmanager show --rules --write` after upgrading.

### Documentation

- `docs/DEPLOY-LAN.md` 4.1: setting up tangd behind `/tang/`, allowing and removing a remote host, and what agents get from `lookup tang`.

## [0.3.11-rc.5] - 2026-10-18

### Added

- **Network-bound encryption (Clevis + Tang).** After `passmanager init --tang 127.0.0.1:<port>`, the web port forwards the two Clevis requests under `/tang/` (`GET /tang/adv[/<thp>]`, `POST /tang/rec/<kid>`) unchanged to tangd (Debian's `tang` package) on the loopback interface. Other machines bind a key to this server with `clevis encrypt tang '{"url":"https://pm.example.com:8120/tang","thp":"<thumbprint>"}'`: a disk image cannot be unlocked away from a network that reaches the server, without a TPM.
  - **Only mature implementations.** tangd holds the keys and does the exchange (McCallum-Relyea, so the server never sees the client's key); PassManager is only the HTTPS front.
  - **The same access rules as the web pages:** the source must be in the LAN ranges or the allowlist and the Host must be this site; the transport is TLS 1.3 with the hybrid post-quantum group.
  - **Only what belongs to Tang is forwarded:** thumbprints and key IDs must use tangd's own character set, an exchange request must be `application/jwk+json` and at most 8 KiB, and only tangd's two reply types are passed back (anything else is a 502). The tangd address must be a loopback address (otherwise a configuration error, exit code 78).
  - **Known limit:** Tang's exchange uses the P-521 elliptic curve and is not post-quantum by itself; the transport to the server is.

### Changed

- **`passmanager init --allow` says that the firewall does not change with it.** The allowlist firewall rules are written by `install-server.sh`; running only `init` updates the service's own source check, while the firewall keeps the old list (new sources time out).

## [0.3.11-rc.4] - 2026-10-18

### Added

- **Enrolling macOS, Windows and older Linux machines without building from source.** Their built-in curl and PowerShell cannot do the post-quantum TLS (X25519MLKEM768) that the server requires, so the one-line installer fails there with exit code 35 and the setup text used to send them to a source build. When the server has the `SHA256SUMS` of its own release in the agent-bin directory, `passmanager show --label <name>` now adds a step 2 with ready commands for each platform: download the release package from the GitHub release page pinned to the server's tag, check its SHA-256 (written into the command), unpack it and enroll. The source build moves to step 3. The server's TLS policy is unchanged; the SHA-256 reaches the agent machine through the setup text that the administrator copies from the server.
- **`scripts/agent-bundle.sh`** puts the release packages into the agent-bin directory of a running server without re-running the installer: it checks every package against `SHA256SUMS`, unpacks the Linux and macOS binaries, never replaces the server's own binary and copies `SHA256SUMS` for the setup text. `install-server.sh --agent-bundle` uses it.

### Changed

- **`--agent-bundle` requires `SHA256SUMS`.** A bundle directory without it (or with a symbolic link instead of a file) is refused before anything is installed.

## [0.3.11-rc.3] - 2026-10-17

### Added

- **SSH through a jump host.** Write the target as `jumpuser@jumphost>user@host` in the `ssh` and `scp` tools (for scp: `jumpuser@jumphost>user@host:/path`), or use `-J jumpuser@jumphost` with `passmanager ssh` / `passmanager scp`, as with OpenSSH. One jump host is supported.
  - **Each hop uses only its own stored credential.** The server logs in to the jump host with the credential bound to it, opens a `direct-tcpip` channel to the target, and runs the full SSH handshake and login with the target inside that channel. The jump host only relays ciphertext; it never sees the target's credential, and the target never sees the jump host's.
  - **Host keys are checked on both hops.** A changed key on either hop stops with `HOST_KEY_CHANGED` before any login data is sent to that hop; if the jump host's key changed, no forwarding is requested at all.
  - **`lookup` understands routes** and lists the credentials for both hops; its `how` contains the full route.
  - **Compatibility:** the route is part of the target string, so only the server needs the upgrade. Older clients pass it through unchanged, except for scp when the jump host has an explicit port (`jump:2222>…`), which needs this client.
- **`lookup` fills in a non-default port.** When the target has no port and nothing is bound to the default port, but the host is bound on exactly one other port (for example `git.example.com:8121`), `lookup` answers with that port. An explicit port is never changed, and two bound ports for the same host stay ambiguous.

### Changed

- Code adjusted for the lints of Rust 1.99 (`collapsible_match`, `needless_borrows_for_generic_args`); behaviour is unchanged.

## [0.3.11-rc.2] - 2026-10-16

### Fixed

- **`lookup` for git now matches agent rules v5.** Its `how` said to run plain git and, if git asked for credentials, to run `passmanager git-proxy --install`. It now says `passmanager run git <clone|fetch|pull|push|ls-remote> https://<host>/<owner>/<repo>.git`. Only the server needs the upgrade; clients are unchanged.

## [0.3.11-rc.1] - 2026-10-15

### Added

- **`passmanager run <command>`** forwards authentication for a single command, with nothing installed or configured (Unix).
  Examples: `passmanager run git push`, `passmanager run ssh user@host`, `passmanager run rsync …`.
  - **git over HTTPS:** a loopback relay on a random port with a one-time path token. The relay is handed to git only through `GIT_CONFIG_COUNT` / `GIT_CONFIG_KEY_n` / `GIT_CONFIG_VALUE_n`, so no git config file is written. Requests still go through the server, which adds the token.
  - **ssh, scp, rsync and git over SSH:** a temporary agent socket in a private directory, passed as `SSH_AUTH_SOCK`. The server still signs.
  - **Lifetime:** both are removed when the command exits. Ctrl-C goes to the command, and the exit code is the command's. Directories left behind by a crashed run are removed on the next run.

### Changed

- **Agent rules v5:** shell commands that need a login use `passmanager run` instead of `git-proxy --install` and `ssh-agent`. Run `passmanager show --rules --write` after upgrading.

### Security

- **`passmanager git-proxy` no longer prints its path token.** The configuration commands it prints read the token file with `$(cat …)`, so the token stays out of terminal output and out of the service journal.

## [0.3.10] - 2026-10-15

### Security

- **rustls 0.23.45 → 0.23.46** for RUSTSEC-2026-0349, RUSTSEC-2026-0346, RUSTSEC-2026-0347 and RUSTSEC-2026-0348, published after 0.3.9 was released.
  - The relevant one is RUSTSEC-2026-0349: an unauthenticated ServerHello could make later client connections fall back from the hybrid post-quantum key exchange to a classical one. PassManager's agent channel stayed confidential through its inner ML-KEM-1024 + Classic McEliece layer, but the outer TLS guarantee is restored.
  - RUSTSEC-2026-0346 is about `Debug` output of client session values. PassManager never prints them.
  - ECH (0347) and Brotli certificate decompression (0348) are not used.
- No other dependency changed.

### Maintenance

- A daily scheduled check of the RustSec advisories (`.github/workflows/advisories.yml`) reports new advisories before the next release instead of after it. Releases now go through a `release/X.Y.Z` branch that must pass CI before the tag is pushed.

## [0.3.9] - 2026-10-15

### Changed (breaking for agents)

- **Need-to-know discovery: `lookup` replaces `list`.** Agents no longer receive every entry with all domains, notes, fields and operations. `lookup` (MCP tool and `passmanager lookup TARGET [--use http|ssh|scp|git]`) takes the URL, `user@host` or host the agent is about to use (or `{{name}}` when a base URL is itself secret) and returns only the reference name(s), field names and `how`, a ready-to-copy `http` / `ssh` / `scp` call. It picks the entry with exactly the same rules as the real request. Notes are never shown to agents. `list` (MCP alias and CLI) and the protocol's `List` request now return `USE_LOOKUP` and disclose nothing.
- **Progressive, compact usage guidance** for weaker models, following Anthropic's tool-writing guidance and the MCP specification. `instructions` is at most five lines: lookup first, copy `how`, never reveal secrets, follow `Next:`. Each of the four tools has two or three sentences, one minimal JSON example and `readOnlyHint` / `destructiveHint` / `openWorldHint` annotations. A test caps the size of the tool list.
- **Every error ends with `Next:`** (CLI: a `next` field) saying exactly what to do, e.g. `NO_CREDENTIAL` → import it on the server without displaying it: `<command that prints the secret> | ssh root@<server> passmanager import …`; `DOMAIN_MISMATCH` → `passmanager update --name … --domain …`; `AMBIGUOUS` → ask the user which named credential to use. The texts live in `pm_proto::agent_text::next_step`.
- **Usage rules v4** (written to the agents' global instruction files): the lookup workflow, git and ssh-agent, the `Next:` rule, and how an agent with root SSH on the server adds or changes credentials. `passmanager show --rules --write` refreshes the block in place after an upgrade, without enrolling again.
- git-proxy host discovery uses the new token-only `git_hosts` request, which returns only the domains of entries with the `git` op.

### Added

- `passmanager update --name N [--domain D]… [--remove-domain D]… [--add-op OP]… [--remove-op OP]… [--note TEXT]` (root on the server): changes bindings, operations and the note without touching the secret. `--add-op` on an unrestricted entry changes nothing; `--remove-op` on an unrestricted entry keeps all other operations.
- `import` and `update` warn when a note looks like it contains a path, URL, account or token. A note should be one short purpose.

### Security

- Error messages no longer list the domains an entry is bound to (`DOMAIN_MISMATCH` now says only that the entry is not bound to the requested host) or the operations it allows (`OP_NOT_ALLOWED`), and `AMBIGUOUS` lists only the tied reference names.

### Upgrade

- Upgrade the server first, then each client (`passmanager show --rules --write` on each client).
- Clients up to 0.3.8 still work for `http`, `ssh`, `scp` and git, but their `list` returns `USE_LOOKUP`, and `git-proxy --install` cannot discover hosts until the client is upgraded. Existing `insteadOf` lines keep working.

## [0.3.8] - 2026-10-12

### Changed

- **One onboarding command: `passmanager show`.** `show --label NAME` (root on the server) creates the 10-minute single-use enrollment code and prints the complete guide for the AI agent — the one-liner `sh -c "$(curl --proto '=https' --tlsv1.3 -fsSL https://<origin>/a/<code> || echo "exit $?")"`, the fallback for machines whose curl lacks post-quantum TLS (exit code 35: build from the release source pinned to tag and commit, then `PassManager enroll '<pm-enroll://…>'`) and the rules. `show --label NAME --url` prints only the `pm-enroll://` code, `show --rules` only the rules block. Plain `show`, or any user who is not root on the server, gets the public guide without a code (on an enrolled machine it names the server). Chinese is the default; `--lang en` for English. The text still has a single source (`pm_proto::agent_text`).
- **Removed** `passmanager agent-setup`, `passmanager agent-instructions`, `passmanager token add` and `scripts/install-agent.sh`; use `show --label`, `show --rules`, `show --label --url` and the one-liner. `token list` / `token revoke`, `enroll` and `import` are unchanged.
- **Usage rules v3**: git over HTTPS uses plain `https://` URLs through the resident `git-proxy` service; `passmanager git-proxy --install` refreshes it.

### Added

- **git works after enrollment**, for every entry with the `git` op (GitHub, self-hosted forges, … treated identically): `enroll` — used by the one-liner and by the source-build fallback — installs `git-proxy` as a per-user service that starts at boot or login (systemd user unit `passmanager-git-proxy.service` with `loginctl enable-linger` attempted without prompting and documented when not permitted; LaunchAgent `com.passmanager.git-proxy` on macOS; printed `schtasks` steps on Windows) and writes one global `url."http://127.0.0.1:7878/<path-token>/https/<host>/".insteadOf "https://<host>/"` per git host. The path token is persistent (0600), so the lines survive restarts; re-running replaces and never duplicates; the lines are only written once the service runs, so a machine without a user service manager keeps a working git. The PAT never touches the agent machine. New options: `enroll --no-git-proxy`, `enroll --git-proxy-listen ADDR`, `git-proxy --install`, `git-proxy --uninstall`; `unenroll` removes the service and the lines.
- `git-proxy` without `--host` prints the configuration for the hosts of all entries with the `git` op (from the `list` call). Configuration errors (no remote configuration, non-loopback `--listen`) exit with 78 so the service manager does not restart it.

### Security

- **Enrollment codes**: failed redeems on the agent channel are now rate-limited per source address (10 failures in 10 minutes → 15 minutes lockout; during the lockout even a valid code is refused and not consumed). The audit log records label, source address and result of every redeem (`enroll: ok …`, `enroll: rejected …`), never the code. Verified unchanged: 256-bit random codes, only the SHA-256 kept in memory, 10-minute expiry, single use with take-out and invalidation in one atomic step.

### Tests

- clap parsing of every `show` form and the new `enroll` / `git-proxy` options, the removed commands are rejected; the public guide (no `--label`, not root) contains no `pm-enroll://` code and no `/a/<code>`; code strength and hash-only storage, expiry, reuse, 16 threads redeeming the same code (exactly one wins), per-source lockout; `agent_setup_e2e` switched to `show` (including concurrent `enroll` with one code and the lockout over the network); a new end-to-end test runs `show` → the bootstrap script in a temporary HOME with fake `systemctl` / `loginctl` → checks the unit file, the calls and the `insteadOf` lines (idempotent `git-proxy --install`), starts the proxy with the unit's `ExecStart`, `git push` / `git ls-remote` against a local git HTTP server succeed, no PAT anywhere in the temporary HOME or outputs, and after `token revoke` git fails; systemd unit / LaunchAgent generation and install sequences with fake service managers, `systemd-analyze verify`; real-git `insteadOf` replacement that keeps user entries; `shellcheck` on the generated bootstrap script; `install_scripts_test.sh` covers `git-proxy --install/--uninstall` with fake service managers.

## [0.3.7] - 2026-10-11

### Fixed

- **Stale cached stylesheet after upgrades**: pages referenced `/static/style.css` (and the favicon) under a fixed URL with `max-age=3600`, so after an upgrade the browser combined the new HTML with the old cached stylesheet (huge unstyled icons, visible skip link) until a hard reload. Static assets are now referenced as `/static/style.css?v=<hash>` / `/static/icon.svg?v=<hash>`, where the hash is the first 10 hex characters of the SHA-256 of the compiled-in file; a new build with different bytes gets a new URL. Requests with the current hash are served with `max-age=31536000, immutable`; requests without `v` or with an old/unknown `v` still get the current file with `max-age=3600` (stale pages never 404). Pages themselves stay `no-store`, so they always reference the current hash. Other headers (CSP, `nosniff`, CORP, Referrer-Policy) and the Host check are unchanged.

### Tests

- Hash function (known value, one changed byte changes the URL), `Cache-Control` selection, rendered pages contain the exact current hash for each asset, the static routes work with and without (current, old, malformed) `?v` and keep all security headers and the Host check.

## [0.3.6] - 2026-10-11

### Changed

- **Web admin UI redesign** (still server-rendered, no JavaScript, no external resources): consistent spacing and type scale; page headers with icon, description and primary action; navigation highlights the current page (`aria-current`) and wraps on narrow screens; status tiles and badges for vault lock state, seal level (L1/L2/L3), certificate expiry (days left; amber at ≤ 21 days, red at ≤ 7 days or expired), security-check result (failing checks are listed on the status page), token state (used / never used) and enrollment-code countdown; forms with separate labels, hints (`aria-describedby`), `:user-invalid` styling and an explicit "re-enter the secret" hint after a failed save; the entry form hides inputs that do not apply to the selected type via CSS `:has()` (everything stays visible without it; the server still ignores them); delete and revoke ask for confirmation through `<details>` (no script); empty states for entries, tokens, enrollment codes, pins and checks; tables become stacked cards below 720 px; skip link, `:focus-visible` outlines, `prefers-reduced-motion` and `forced-colors` support; light and dark palettes checked against WCAG AA (every text/background pair ≥ 5.8:1).
- **Icons**: a small stroke icon set (shield, key, lock/unlock, server, token, link, settings, warning, check, copy, trash, …) as an inline SVG sprite in the page; templates call `icon("name")`, which only accepts names from a fixed list. New same-origin favicon `/static/icon.svg`.
- **CSP tightened**: `img-src 'self' data:` → `img-src 'self'` (`data:` was never used; the favicon is same-origin). Other CSP directives unchanged.

### Fixed

- **Web forms were rejected in real browsers** (since the web UI was introduced): with `Referrer-Policy: no-referrer` browsers send `Origin: null` on form POSTs, which the request guard (correctly) rejects with 403 — login confirmation, saving entries, locking, etc. all failed. The policy is now `same-origin` (response header and `<meta>`): same-origin requests carry the real Origin/Referer, cross-origin requests still get no Referer. The guard is unchanged and still rejects `Origin: null`, foreign origins, wrong Host and cross-site Fetch Metadata. Verified end-to-end in Chrome (one-time-link login, entry create/edit/delete, token create/revoke, lock/unlock); the login-link token is only ever sent back to the same origin and is consumed by the POST.

### Tests

- Offline guarantee: templates, stylesheet and favicon must not reference external URLs (http/https, protocol-relative, `@import`, fonts, `data:`), contain `<script>`, event-handler attributes, `javascript:` URLs, embedding elements or inline styles; links, form actions and resources must be same-site paths or fragments.
- Favicon/CSP test: exact CSP string, favicon headers (`image/svg+xml`, `nosniff`, CORP `same-origin`, CSP), Host check also applies to static files, navigation highlight.
- Icon test (every used name is defined, unknown or injected names render nothing); the XSS injection test covers the new template variables (`nav`, `st.ready`, `st.issues`, `st.allow`) and the new branches (empty states, certificate expiry, seal levels).
- Referrer-Policy test: header and `<meta>` pinned to `same-origin`; the guard still rejects `Origin: null` and foreign origins; same-origin browser POSTs (`Origin: https://pm.test:8121`, `Sec-Fetch-Site: same-origin`, valid CSRF) succeed for login confirmation, entry save and lock, while the same requests with `Origin: null` are rejected without consuming the link.

## [0.3.5] - 2026-10-11

### Added

- **Single-port mode**: `install-server.sh --port N` (site file `PORT`, `passmanager init --port N`) serves the web UI and the agent channel on one TLS port and dispatches on the negotiated ALPN — only clients asking for `pm-inner/1` alone reach the agent channel (same inner handshake and TLS-exporter binding); `h2`, `http/1.1`, no ALPN and browser-style offers get the web UI. Every generated address carries the port (web origin, login link, agent-setup one-liner, bootstrap downloads, `pm-enroll://` codes) and the web Host/Origin checks require it. Equal web and agent ports now mean single-port mode. Two-port mode (443/8443) is unchanged and remains the default.
- **IP allowlist**: `--allow` (repeatable, several space-separated entries per value; site file `ALLOW_IPS`) adds IPv4/IPv6 addresses or CIDRs that may reach the service port(s) but not SSH; `--lan-cidr` keeps access to SSH and the service. nftables and the service's own source check (web and agent channel) use the same list; `127.0.0.1`/`::1` are always allowed by the service. Entries are validated by the service's parser before the installer changes anything (host bits must be zero); an invalid list in the configuration is a configuration error (exit 78). IPv6 entries are written before the IPv6 drop rule and the installer warns that they have no effect while IPv6 is disabled. Re-running the installer replaces the old rules and listeners.
- **Base-URL placeholders**: an http URL may start with `{{entry}}` / `{{entry.field}}` (for example `{{ai.base_url}}/models`): the stored value is used raw as the base URL (absolute https, no user info), the rest is appended, and the resulting host must be bound to that entry and to every other placeholder. The URL never appears in messages, logs or responses; URL values are also redacted by path. MCP tool description and agent rules (version 2) mention it.

### Fixed

- `passmanager init` rewrote the systemd unit with only the `tss` group, dropping the swtpm socket/directory groups the installer had added; it now computes the same groups.

## [0.3.4] - 2026-10-11

### Fixed

- **Agent setup one-liner in zsh**: the printed command used `curl --proto =https …`; zsh (the macOS default shell) expands an unquoted `=https` as a command path (`zsh: https not found`) and nothing ran. It is now `sh -c "$(curl --proto '=https' --tlsv1.3 -fsSL https://<domain>/a/<code> || echo "exit $?")"` everywhere (agent-setup text EN/ZH, web page, README, deployment guide).
- **Failures are no longer silent**: with `curl … | sh` a failed download gave `sh` empty input and exit status 0. The new form prints curl's error and exits with curl's exit code; the setup text tells the AI that exit code 35 (TLS handshake failure — the client's curl lacks X25519MLKEM768) means "use step 2 (build from the pinned source)", and that other errors (22 = code expired or used, 6/7 = server unreachable) must be reported to the user.
- Tests run the exact printed command through `sh -c`, `bash -c` and `zsh -c` against a local test server, check the failure exit codes (22 for a used code, 35 for a TLS handshake against the post-quantum-only server), and CI installs zsh.

## [0.3.3] - 2026-10-11

### Fixed

- **swtpm socket access from root without supplementary groups**: `service-prepare` (run by systemd as `ExecStartPre=+…`, i.e. root without supplementary groups) could not see a swtpm socket that is only accessible through its group (for example `nobody:tss 0660` in a `0750` directory in an unprivileged LXC, where root has no DAC override for the unmapped owner) and kept waiting ("TPM did not appear"), restarting forever. When running as root, PassManager now joins the group of the socket's directory and of the socket (and `tss`) before any TPM access — service-prepare, reseal, init/status probes — and `systemd-creds` children inherit them. File permissions are never changed.
- The wait now requires the socket to accept a connection and reports what actually failed: missing (ENOENT), permission denied (EACCES — reported as a permission problem, not as a missing TPM) or connection refused (swtpm not listening).
- `install-server.sh` adds the socket's and its directory's group to the service's `SupplementaryGroups` when they are only group-accessible (the service uses the socket for TPM randomness); `server-unit --tpm-group` accepts a space-separated list of validated group names.

## [0.3.2] - 2026-10-11

### Fixed

- `install-server.sh --agent-bundle`: the server's own binary now always serves its own target (for example `aarch64-unknown-linux-gnu` on arm64 servers) and a release archive for the same target no longer replaces it, so agents get exactly the server's version. Archives that do not match `SHA256SUMS` are still skipped with a warning. Previously an archive for the native target could overwrite the server's binary.
- The installer tests assumed an x86_64 host (they failed on arm64 CI runners); they now run the bundle logic for every simulated `uname -m` (`x86_64`, `amd64`, `aarch64`, `arm64`, and an unknown architecture) on any machine.

## [0.3.1] - 2026-10-11

### Fixed

- **Agent configuration location**: `enroll` now always writes the agent's remote configuration to `~/.config/passmanager` (Windows: `%APPDATA%\PassManager`) instead of following `XDG_CONFIG_HOME`, and later use looks there first (then in the `XDG_CONFIG_HOME` location used by 0.3.0 and earlier). Before, an agent enrolled from one environment (for example the `curl … | sh` terminal) could not find its configuration when started with a different `XDG_CONFIG_HOME` (for example as an MCP server, or on CI runners) and fell back to local mode (`NO_TOKEN`). `unenroll` cleans up both locations. `PASSMANAGER_CONFIG_DIR` still overrides everything.
- **CI / release on Windows arm64**: the LLVM installer is awaited (exit code checked) and its removal from `RUNNER_TEMP` is best-effort, so the setup no longer fails with "access denied" (v0.3.0 had no GitHub Release because of this).

## [0.3.0] - 2026-10-11

### Added

- **One-step agent onboarding**: `passmanager agent-setup [--label NAME] [--lang zh]` (root on the server; also on the web "Agent 令牌" page) creates a one-time enrollment code and prints one block of text for an AI agent: the command `curl --proto =https --tlsv1.3 -fsSL https://<domain>/a/<code> | sh` (a server-generated POSIX sh bootstrap that installs the matching client from the server, verifies its SHA-256, enrolls and configures MCP), a source-build fallback pinned to the server's release tag and commit (for clients without ML-KEM TLS and Windows; development builds print a note instead), and the usage rules. Fetching the script does not consume the code; unknown/expired codes return 404; `/a/` is GET/HEAD only, rate-limited, audited and CIDR-restricted.
- **Agent usage rules**: `passmanager agent-instructions [--lang zh]`; `enroll` writes them idempotently between `<!-- passmanager:begin -->` / `<!-- passmanager:end -->` into the global instruction files of detected agents (Claude Code, Codex, Gemini CLI, Windsurf) with a backup (`--no-instructions` skips); `passmanager unenroll` and `uninstall` remove them.
- `passmanager unenroll` removes the remote configuration, the MCP entries and the rules from an agent machine.
- `install-server.sh --agent-bundle DIR` provides client binaries for other platforms from release archives (checked against `SHA256SUMS`).

### Changed

- Workspace version 0.3.0. `passmanager token add` stays available but the documented way is `agent-setup`; the web token page shows the agent setup text.

## [0.2.0] - 2026-10-11

### Added

- **LAN server mode (online edition)**: run one PassManager server on your LAN and let agents on other machines use its credentials. MCP and CLI usage on the agent side is unchanged; `PassManager enroll` connects an agent with a one-time code (10 minutes, single use).
- **Double post-quantum agent channel**: TLS 1.3 restricted to X25519MLKEM768 / SecP256r1MLKEM768 + TLS_AES_256_GCM_SHA384 (no 0-RTT), plus an inner layer keyed by the server's static ML-KEM-1024 **and** Classic McEliece 6688128 keys, bound to the TLS exporter (relaying through another TLS connection fails), with per-direction ChaCha20-Poly1305 frames and counters (replay/reorder rejected). Agents pin the server key fingerprint (SHA-384) from the enrollment code. Over the network only token and enrollment handshakes are accepted, and only from the configured client CIDRs (IPv4).
- **Web admin UI**: server-rendered, no JavaScript, CSP `default-src 'none'`; entries (secrets are write-only), agent tokens and enrollment codes, host key pins, settings, lock/unlock, security status. No passwords: login only through a one-time link printed by `passmanager login` (root on the server, 2 minutes, GET confirms / POST consumes); sessions expire after 2 h idle / 12 h absolute; Host / Fetch Metadata / Origin / CSRF checks, `__Host-` cookie, rate limits.
- **Root commands** on the server: `passmanager init`, `login`, `token add|list|revoke`, `status`, `lock`, `unlock`, `reseal`, with Linux-style help and examples.
- **Passwordless vault mode** (device key only, no Argon2 — fits 1 GiB servers), with the mode in the authenticated header and in the KEK derivation (downgrade protection). The service unlocks automatically at start. Password (v1) vaults are unchanged.
- **TPM sealing and entropy**: `systemd-creds --with-key=host+tpm2` (L3) when a TPM works — `/dev/tpmrm0` or an optional swtpm Unix socket — otherwise host key (L2); `passmanager reseal` upgrades L2 → L3; no PCR binding. A health-tested `TPM2_GetRandom` source is mixed into the RNG when available.
- **Let's Encrypt DNS-01 via Cloudflare** (token supplied on stdin and sealed with the device key), automatic renewal with back-off; a stored certificate keeps being used while valid.
- **Robustness**: atomic writes with fsync for the vault, tokens, keys and certificates; `.bak` fallback for corrupt or truncated files; crash-injection tests; systemd unit with network-online ordering, a bounded TPM wait, `Restart=on-failure` with start limits, and exit code 78 only for real configuration errors.
- **One-step installers**: `scripts/install-server.sh` (no site defaults — `--domain` and `--lan-cidr` are required; nftables rules, IPv6 off, hardened unit) and `scripts/install-agent.sh`, both with a `DRY_RUN` test mode.
- **`passmanager import`** (root, server): import a secret from stdin — verbatim, one trailing newline stripped, 64 KiB limit, never echoed or logged; refuses a terminal unless `--interactive` (no echo); `--domain` (host or host:port, repeatable), `--note`, `--self-signed`, `--replace`. Entries without domains are allowed and shown as "未绑定域名" (unbound) until a domain is added.
- **SSH private-key entries** (`--kind ssh-key`): unencrypted OpenSSH / PEM keys (ECDSA P-384, Ed25519, RSA), encrypted keys rejected; only the public fingerprint is displayed; public-key auth is used for key entries; works with hardened sshd profiles (`mlkem768x25519-sha256` or `ecdh-sha2-nistp384`, AES-256-GCM, HMAC-SHA2-512-ETM, `AuthenticationMethods publickey`); host keys can be bound to an entry (`--host-key`).
- **Multi-field entries** (`--fields username,password`, one value per line, CRLF accepted): placeholders `{{name.field}}`, `{{field}}` (when exactly one entry matches the host) and `{{secret}}` (single-value entries) in HTTP URL / headers / body and SSH commands; `sudo` uses the `password` field; every field is redacted (all encodings, also line by line); MCP `list` shows field names only. Vaults from 0.1.0 are read and migrated transparently.
- **`PassManager ssh-agent`**: OpenSSH agent bridge on the agent machine; private keys stay on the server, which signs only `publickey` userauth requests bound (session-bind) to an allowed host key; rate-limited and audited.
- **`PassManager git-proxy`**: loopback git smart-HTTP proxy on the agent machine (path token, `insteadOf` config); the server injects the stored PAT for the entry's domains only (HTTPS only, no redirects, client `Authorization` dropped, token never returned); request and response bodies are streamed (packs larger than 64 MiB work).
- **Wildcard and CIDR bindings, specificity, op restriction**: `*.example.com` (subdomains only), CIDR ranges (`198.51.100.0/24`, IPv6 prefixes; literal IP targets only), IDNA-normalized names; the most specific matching entry wins (exact > longer wildcard > longer prefix); `--ops http,ssh,git` restricts what an entry may be used for (e.g. an initial SSH password that can never be injected into HTTP); for SSH a matching key entry is tried before a matching password entry, which is used only if the server still offers password authentication. The ssh-agent bridge uses the same matcher.
- The agent-side remote client, `enroll`, `ssh-agent` (Unix) and `git-proxy` build on Linux, macOS and Windows; server-only commands are Linux-only.
- `scripts/release_scan.py`: whitelist-based pre-release scan (tracked file types, high-entropy strings, PEM blocks, private IPv4 literals).

### Changed

- Workspace version 0.2.0; new crates `pm-net` and `pm-web`.
- **Behavior change**: `*.example.com` no longer matches `example.com` itself; add the apex as a separate domain where needed. Several entries matching the same target are no longer always ambiguous — the most specific one is used.

## [0.1.0] - 2026-10-06

First release.

### Added

- Password management for AI agents: agents ask PassManager over MCP or the CLI to use secrets on their behalf (HTTPS requests, SSH commands, SCP transfers). They never see the plaintext, and results are redacted automatically.
- Entries are just "secret + domains" (with an optional note). Write `{{secret}}` in an HTTP request and the secret for the target host is selected automatically.
- Two post-quantum layers: ML-KEM-1024 (aws-lc-rs) + Classic McEliece (liboqs), with AES-256-GCM + ChaCha20-Poly1305 and Argon2id; two random sources with health tests.
- Device key sealing: Linux systemd-creds (L3 with a TPM), Windows DPAPI (combined with the TPM when present), macOS System keychain.
- One-step install, account security checks with automatic hardening, a TUI (keyboard + mouse), and one-click agent setup (Claude Code, Codex, Cursor, Gemini CLI, VS Code, Windsurf).
- Release packages for Linux, macOS, and Windows on x64 and arm64.
- License: PolyForm Strict License 1.0.0 + PassManager Contribution Terms (noncommercial use only; no distribution or changed versions; contributions welcome through pull requests).
