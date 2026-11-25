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
| `minion`       | your machine       | CLI (MCP server mode comes in M3) |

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

**Agent** (each server; copy the binary over and run it, nothing to install):
```sh
sudo ./minion-agent --hub wss://hub.example.com:8443 --token "$AGENT_TOKEN" --name web1
```
Run it as root for root commands. Ctrl+C stops it. It reconnects on its own if the hub
goes away. `--name` defaults to the hostname.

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

## Behaviour notes

- Commands run as `/bin/sh -c "<cmd>"` in their own process group.
- If the link to the hub drops mid-command, the command **keeps running** on the server
  (its output is lost); this avoids killing e.g. a package upgrade halfway.
- Processes a command leaves in the background (`foo &`) survive after it returns;
  only timeout / cancel kill the process group.

## Roadmap

- [x] **M1** hub routing, agent register/reconnect, CLI `hosts` / `exec`, TLS, static builds
- [ ] **M2** end-to-end encryption client↔agent (hub only relays ciphertext), per-agent keys
- [ ] **M3** MCP server mode (`minion mcp`): list_hosts, exec, read/write file, background jobs
- [ ] **M4** deny list for obvious accidents, audit log on the agent
- [ ] **M5** install script, optional systemd unit
