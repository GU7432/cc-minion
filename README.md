# cc-minion

Let Claude Code run commands (including as root) on servers that have no Claude Code,
no public IP and no VPN. Every server runs a small agent that dials **out** to a hub;
the client (Claude, or you) talks to the hub too.

```
 Claude Code ── minion (CLI / MCP) ──► minion-hub (public VPS) ◄── minion-agent (server A, B, C…)
                                   outbound WSS              outbound WSS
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

Pick two different random tokens (at least 16 characters), e.g. `openssl rand -hex 24`.

**Hub** (VPS):
```sh
export MINION_AGENT_TOKEN=... MINION_CLIENT_TOKEN=...
./minion-hub --listen 0.0.0.0:8443 --tls-cert fullchain.pem --tls-key privkey.pem
```
Without `--tls-cert/--tls-key` it serves plain `ws://`, only meant for local testing or
behind a reverse proxy that terminates TLS (Caddy, nginx).

**Client key** (your machine, once): `minion key` prints this client's public key
(created in `~/.config/minion/client.key` on first use).

**Agent** (each server; copy the binary over and run it, nothing to install):
```sh
sudo ./minion-agent --hub wss://hub.example.com:8443 --token "$AGENT_TOKEN" --name web1 \
     --allow <output of `minion key`>
```
Run it as root for root commands. Ctrl+C stops it. It reconnects on its own if the hub
goes away. `--name` defaults to the hostname. `--allow` can be repeated (or
comma-separated in `MINION_ALLOW`) for several clients. On first run it creates its key
in `~/.config/minion/agent.key` (`--key` to put it elsewhere) and logs its public key.

**Client** (your machine): put settings in `~/.config/minion/config`
```
hub = wss://hub.example.com:8443
token = <client token>
# ca = /path/to/ca.pem     # only for a hub with a private-CA certificate
```
then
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

- The hub authenticates agents and clients with two separate tokens, but it is **not
  trusted with commands**: each command runs in its own Noise IK session
  (X25519, ChaChaPoly, BLAKE2s) between client and agent. The hub relays ciphertext only.
- An agent only accepts clients whose public key it was given with `--allow`. A hub (or
  anyone holding the tokens) cannot run commands.
- The client pins each agent's public key in `~/.config/minion/known_hosts` on first
  contact (trust-on-first-use, like ssh). For a hub you don't fully trust, pin by hand
  before first use: `minion trust web1 <key from the agent's startup log>`. A key change
  is refused until `minion forget web1`.
- No command executes before the handshake completes, so replayed traffic can't
  re-run anything.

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
| `write_file` | create/overwrite; an existing file keeps owner and mode; optional `mode`, `make_dirs` |
| `edit_file` | exact string replacement (must be unique unless `replace_all`) |
| `job_start` / `job_status` / `job_list` / `job_kill` | background commands that outlive the call and disconnects; state in `$HOME/.minion-jobs/` on the server |

File and job tools are small shell scripts run through `exec`, so they need nothing extra
on the server beyond POSIX `sh`, `sed`, `wc`, `tail` (busybox is enough).

### Self-signed hub certificate

rustls refuses a certificate that is its own CA, so make a CA plus a leaf:
```sh
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 3650 \
  -subj /CN=minion-ca -keyout ca.key -out ca.pem
openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -subj /CN=hub.example.com -keyout key.pem -out hub.csr
openssl x509 -req -in hub.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 3650 \
  -extfile <(printf 'subjectAltName=DNS:hub.example.com\nbasicConstraints=CA:FALSE') -out cert.pem
```
Hub uses `cert.pem`/`key.pem`; agents and clients pass `--ca ca.pem`.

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
