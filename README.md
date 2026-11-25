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

Three steps, each one command; every step prints the next one. No certificates.

**1. Hub** (a machine both sides can reach, e.g. a small VPS):
```sh
./minion-hub --public-addr 203.0.113.5:8443
```
First start creates the hub's key and tokens (`~/.config/minion/hub.json`) and prints
`minion init …` for step 2 (only then, since it contains the tokens; `--show-invite`
prints it again). Listens on `0.0.0.0:8443` (`--listen`).

**2. Your machine** (once):
```sh
minion init 203.0.113.5:8443 mi1_…
```
Saves the config, creates this client's key and a master secret, and checks the hub.

**3. Each server**: on your machine run `minion join-code web1`; it prints the line for
server `web1` (one code per server). Copy the agent binary over and run that line:
```sh
echo 'mj1_…' | sudo ./minion-agent -
```
Piping the code in keeps it out of `ps` on that server (`sudo ./minion-agent` alone asks
for it; passing it as an argument works too but other local users can then read it).
If `minion init` used an address only your machine can reach (e.g. `127.0.0.1` because the
hub runs on the same machine), add `--hub <public address>` to `minion join-code`.
Run it as root for root commands. Ctrl+C stops it; it reconnects by itself if the hub
goes away. It registers under the name in its join code. Its key is created in
`~/.config/minion/agent.key` on first run (`--key` to put it elsewhere). To let several
clients use one agent, pass each client's join code for that server.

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

Two layers of encryption, no certificates. Both use Noise with X25519, ChaCha20-Poly1305
and BLAKE2s, the building blocks of WireGuard.

```
client ══[A: link to hub]══ hub ══[A: link to hub]══ agent
   ╚═══════════════[B: end-to-end, per command]═══════════╝
```

**A. Each connection to the hub** (Noise NK). The hub's public key is inside the invite
and join codes, so agents and clients verify they reach the real hub, and the network sees
nothing: not the tokens, not the host names, not the traffic pattern inside.

**B. Client to agent, per command** (Noise IKpsk2, the same pattern as WireGuard with a
pre-shared key). The hub relays only ciphertext.
- Mutual authentication: the agent accepts only clients whose join code it was started
  with; the client only talks to the agent key it has pinned. Owning the hub, or the
  tokens, does not let anyone run commands or read output.
- Fresh ephemeral keys per command (forward secrecy), plus a 256-bit pre-shared key derived
  from that host's secret. Symmetric keys are not threatened by quantum computers, so
  traffic recorded today stays confidential even if X25519 is broken one day.
- Every message is authenticated and numbered: modified, reordered, replayed or dropped
  data ends the session. Nothing runs before the handshake completes. stdin reaches EOF
  only through an authenticated end marker; if the stream is cut early the command is
  killed instead, so a truncated upload can't produce a half-written file.

**Per-host secrets.** The client keeps one master secret; each server's secret is derived
from it and the server's name, and only that value goes into its join code. One server's
secret reveals neither the master secret nor any other server's.

**Verifying agents on first contact.** Each agent proves its public key with a MAC keyed
by its host secret (which the hub never sees), so the client pins it on first use
without trusting the hub. A host without a valid proof is refused (`minion trust` pins one
by hand). A changed key is refused until `minion forget NAME`.

**Host names on the hub** are bound to the first agent key that registers them, so a
leaked agent token can't take over an existing host (`minion-hub --unpin NAME` after
reinstalling an agent).

What remains: the hub itself knows host names and who talks to whom, when and how much
(it routes), but not what. A compromised server exposes only itself: its secret can't
vouch for any other host name or decrypt other servers' traffic.

### Optional: TLS on the hub

Not needed for any of the above. Useful only where networks let nothing but HTTPS
through: put Caddy/nginx in front and use a `wss://` address, or run
`./minion-hub --tls-cert fullchain.pem --tls-key privkey.pem`.

## Claude Code (MCP)

```sh
claude mcp add minion -- /path/to/minion mcp          # this project only
claude mcp add -s user minion -- /path/to/minion mcp  # all projects
```
It uses the config written by `minion init`. Tools:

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

## Hardening details

- Hub: at most 8 unauthenticated connections per source address and 1024 overall, 10 s
  to finish the handshake, 4 MiB per message, 256 open channels per client.
- Agent: at most 256 channels at once; commands don't inherit `MINION_*` variables;
  background-job files live under the agent's `$HOME` and never fall back to `/tmp`.
- Text reported by agents (hostname, OS, …) and error messages from peers are stripped of
  control characters and length-capped before they are printed or handed to a model.
- Files holding secrets (`config`, `hub.json`, keys) are refused if other users can read them.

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
