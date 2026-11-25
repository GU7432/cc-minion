# cc-minion

Let Claude Code run commands (including as root) on servers that have no Claude Code,
no public IP and no VPN. Every server runs a small agent that dials **out** to a hub;
the client (Claude, or you) talks to the hub too.

```
 Claude Code ── minion (CLI / MCP) ──► minion-hub (public VPS) ◄── minion-agent (server A, B, C…)
                                   outbound WebSocket        outbound WebSocket
```

| Binary         | Runs on            | Role |
|----------------|--------------------|------|
| `minion-hub`   | a VPS with a public address | authenticates, keeps the host list, relays channels |
| `minion-agent` | each server        | single static binary, no install; executes commands |
| `minion`       | your machine       | CLI, and MCP server for Claude Code (`minion mcp`) |

## Build

```sh
cargo build --release --target x86_64-unknown-linux-musl    # static, runs on any x86_64 Linux
cargo build --release --target aarch64-unknown-linux-musl   # static, ARM64
```

Needs `rustup target add x86_64-unknown-linux-musl aarch64-unknown-linux-musl` and `clang`
(see `.cargo/config.toml`). Binaries land in `target/<target>/release/`.

## Usage

Three commands, no certificates, no config files to write by hand.

**1. Hub** (any machine both sides can reach, e.g. a small VPS):
```sh
./minion-hub
```
First start generates the agent and client tokens (kept in `~/.config/minion/hub.json`)
and prints the exact commands for steps 2 and 3. Pass `--public-addr 203.0.113.5:8443`
to have them filled in with the right address. Listens on `0.0.0.0:8443` (`--listen`).

**2. Client** (your machine, once):
```sh
minion init 203.0.113.5:8443 <client token>
```
Saves the config, creates this client's key, checks the hub, and prints the `--allow`
value for the agents.

**3. Agent** (each server; copy the binary over and run it, nothing to install):
```sh
sudo ./minion-agent --hub 203.0.113.5:8443 --token <agent token> --allow <client key>
```
Run it as root for root commands. Ctrl+C stops it; it reconnects by itself if the hub
goes away. `--name` defaults to the hostname. `--allow` can be repeated (or
comma-separated in `MINION_ALLOW`) for several clients. On first run it creates its key
in `~/.config/minion/agent.key` (`--key` to put it elsewhere) and logs its public key.

Then:
```sh
minion hosts
minion exec web1 -- systemctl status nginx
minion exec web1 -t 60 --cwd /var/log -- 'grep -i error syslog | tail'
cat nginx.conf | minion exec web1 --stdin -- 'cat > /etc/nginx/nginx.conf'
```
`exec` streams stdout/stderr and exits with the remote exit code (124 on timeout,
128+N if killed by signal N, 255 for minion's own errors). Default timeout is 600 s
(`-t 0` = none). Ctrl+C kills the remote command's whole process group.

## Security model

Security does not depend on the hub or on TLS. The hub is a dumb relay.

- **End-to-end encryption.** Every command runs in its own Noise
  `IK_25519_ChaChaPoly_BLAKE2s` session between client and agent, the same construction
  WireGuard uses: X25519 key agreement, ChaCha20-Poly1305 authenticated encryption,
  BLAKE2s hashing, ~128-bit security. Fresh ephemeral keys per command give forward
  secrecy: stealing a key later does not decrypt recorded traffic. The hub (or anyone on
  the network) sees only ciphertext.
- **Mutual authentication.** An agent only accepts clients whose public key it was given
  with `--allow`; the client only talks to the agent key it has pinned. Holding the hub,
  or both tokens, does not let anyone run commands or read output.
- **Tamper-proof stream.** Every message is authenticated and numbered: anything
  modified, reordered, replayed or dropped makes the session fail. No command runs before
  the handshake completes, so replayed traffic can't re-run anything. A command's stdin
  only reaches EOF through an authenticated end marker; if the stream is cut early the
  command is killed instead, so a truncated upload can't produce a half-written file.
- **Host keys.** The client pins each agent's key in `~/.config/minion/known_hosts` on
  first contact (like ssh). To rule out an impersonated first contact, pin by hand
  first: `minion trust web1 <key from the agent's startup log>`. A changed key is refused
  until `minion forget web1`.
- **Hub tokens** only keep strangers off the hub. On plain `ws://` they travel
  unencrypted; someone who captures them can see host names and register *new* hosts,
  but cannot take over an existing name: the hub binds each name to the first agent key
  that registers it (`minion-hub --unpin NAME` releases one after reinstalling an agent).
- Not protected against a future quantum computer recording traffic today (X25519 is not
  post-quantum), same as WireGuard and most of TLS today.

### Optional: TLS on the hub

Not needed for the guarantees above; it additionally hides tokens and host names from the
network and helps where only HTTPS gets through. Either put Caddy/nginx in front (they
handle certificates) and use `wss://` URLs, or give the hub a certificate directly:
`./minion-hub --tls-cert fullchain.pem --tls-key privkey.pem`.

For a self-signed setup, rustls refuses a certificate that is its own CA, so make a CA
plus a leaf:
```sh
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 3650 \
  -subj /CN=minion-ca -keyout ca.key -out ca.pem
openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -subj /CN=hub.example.com -keyout key.pem -out hub.csr
openssl x509 -req -in hub.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 3650 \
  -extfile <(printf 'subjectAltName=DNS:hub.example.com\nbasicConstraints=CA:FALSE') -out cert.pem
```
Hub uses `cert.pem`/`key.pem`; agents and clients pass `--ca ca.pem`.

## Claude Code (MCP)

```sh
claude mcp add minion -- /path/to/minion mcp          # this project only
claude mcp add -s user minion -- /path/to/minion mcp  # all projects
```
It reads the same `~/.config/minion/config`. Tools:

| Tool | What it does |
|------|--------------|
| `list_hosts` | connected servers, OS, arch, uid, key status |
| `exec` | run a shell command; exit code + stdout/stderr (long output keeps the first 8 KB and last 24 KB) |
| `read_file` | text file with line numbers, `offset` / `limit` in lines |
| `write_file` | create/overwrite (staged in a temp file, applied only when complete); an existing file keeps owner and mode; optional `mode`, `make_dirs` |
| `edit_file` | exact string replacement (must be unique unless `replace_all`) |
| `job_start` / `job_status` / `job_list` / `job_kill` | background commands that outlive the call and disconnects; state in `$HOME/.minion-jobs/` on the server |

File and job tools are small shell scripts run through `exec`, so they need nothing extra
on the server beyond POSIX `sh`, `sed`, `wc`, `tail` (busybox is enough).

## Deny rules and audit log (agent)

Built-in deny rules refuse commands that would wreck the host or cut it off for good,
since the agent does not restart by itself: `rm -rf /`, reboot / shutdown / poweroff /
`systemctl reboot` / `init 0|6` / sysrq, `mkfs` / `wipefs` / `dd` or `>` onto a disk
device, the classic fork bomb, and `pkill|killall … minion`. They catch accidents, not
intent: anyone allowed to run commands can rephrase around them.

- `--deny REGEX` adds rules (repeatable); `--no-default-deny` drops the built-in ones.
- Every exec, its result, refused commands and rejected clients are appended as JSON lines
  to `~/.config/minion/audit.log` (mode 600; `--audit-log PATH`, or `--no-audit`).

## Behaviour notes

- Commands run as `/bin/sh -c "<cmd>"` in their own process group.
- If the link to the hub drops mid-command, the command **keeps running** on the server
  (its output is lost); this avoids killing e.g. a package upgrade halfway.
- Processes a command leaves in the background (`foo &`) survive after it returns;
  only timeout / cancel kill the process group.

## Roadmap

- [x] **M1** hub routing, agent register/reconnect, CLI `hosts` / `exec`, TLS, static builds
- [x] **M2** end-to-end encryption client↔agent (hub only relays ciphertext), per-agent keys
- [x] **M3** MCP server mode (`minion mcp`): list_hosts, exec, read/write/edit file, background jobs
- [x] **M4** deny list for obvious accidents, audit log on the agent
- [ ] **M5** install script, optional systemd unit
