# cc-minion

English | [繁體中文](README_zh.md)

Let Claude run commands (including as root) on servers you set up on the fly: one small
static binary, no install, nothing saved, encrypted.

```
 machine where Claude runs                         server (temporary)
┌───────────────────────────┐                     ┌────────────────────────┐
│ minion master  (daemon)   │◄─── encrypted TCP ──│ minion agent (as root) │
│   ▲ private unix socket   │   the agent dials   └────────────────────────┘
│ minion CLI / minion mcp   │
└───────────────────────────┘
```

The server only makes an outbound connection, so it needs no open port and no SSH setup.
The master must be reachable from the server (public IP or same network) on one TCP port.

## Use

```sh
# On the machine where Claude runs (keep it running, e.g. in tmux)
minion master --public-addr 203.0.113.5:8443

# For each server: prints the line to run there
minion join web1

# On the server (copy the binary over first)
echo 'mj2_…' | sudo ./minion agent -

# Then
minion hosts
minion exec web1 -- systemctl status nginx
cat app.conf | minion exec web1 --stdin -- 'cat > /etc/app.conf'
claude mcp add -s user minion -- /path/to/minion mcp      # for Claude Code
```

- `master --listen` defaults to `0.0.0.0:8443`. `--public-addr` is the address servers dial;
  it can also be given per server with `minion join web1 --addr HOST:PORT`.
- Piping the join code into the agent keeps it out of `ps` on the server
  (`sudo ./minion agent` alone asks for it).
- `exec` streams output and exits with the remote status (124 timeout, 128+N killed by
  signal N, 255 minion error). Default timeout 600 s (`-t 0` = none). Ctrl+C stops the
  remote command's whole process group.

## Nothing is saved

- The master generates its key at start and keeps it, and every join code it issued, in
  memory. **Restarting the master invalidates all join codes**; agents using an old one
  exit with a clear message.
- The agent writes no files. It creates a private (0700) temp directory for background
  jobs (`$MINION_TMP`) and deletes it when stopped (Ctrl+C or SIGTERM).
- If the connection drops, the agent reconnects by itself while the master is up.

## Encryption

Noise `NKpsk2_25519_ChaChaPoly_BLAKE2s` (X25519, ChaCha20-Poly1305, BLAKE2s, the
building blocks of WireGuard) between agent and master:

- The join code carries the master's public key: the agent only talks to that master.
- The join code also carries a random 256-bit key for that one server (PSK); completing
  the handshake proves the agent holds that code. Codes are per server name.
- Fresh ephemeral keys per connection (forward secrecy); the PSK keeps recorded traffic
  safe even if X25519 is broken one day.
- Every message is authenticated and numbered: tampered, replayed, reordered or dropped
  data ends the connection. A command's stdin only reaches EOF through an authenticated
  end marker; if the link is cut first, the command is stopped instead.
- On the master's machine, the CLI and MCP reach the daemon through a unix socket in a
  0700 directory (`$XDG_RUNTIME_DIR/minion/` or `/tmp/minion-<uid>/`; `MINION_SOCKET`
  overrides; the path must stay under 108 characters).

Limits that bound misuse: 8 unauthenticated connections per source address (256 total),
10 s to finish the handshake, 4 MiB per frame, 256 concurrent commands per agent. Text
reported by agents is stripped of control characters before it is printed or shown to
Claude.

Whoever can use the master (your user account on that machine) can run root commands on
every connected server. A join code is as sensitive as a password until the master
restarts.

## Claude Code tools (`minion mcp`)

| Tool | What it does |
|------|--------------|
| `list_hosts` | connected servers: OS, arch, uid |
| `exec` | shell command; exit code + stdout/stderr (long output keeps first 8 KB / last 24 KB) |
| `read_file` | text file with line numbers, `offset` / `limit` |
| `write_file` | create/overwrite via a temp file; existing owner and mode kept; `mode`, `make_dirs` |
| `edit_file` | exact string replacement (unique unless `replace_all`) |
| `job_start` / `job_status` / `job_list` / `job_kill` | background commands that outlive the call |

## Build

```sh
cargo build --release --target x86_64-unknown-linux-musl     # static, any x86_64 Linux
cargo build --release --target aarch64-unknown-linux-musl    # static, ARM64
```
Pure Rust: needs only `rustup target add …-musl`. Output: `target/<target>/release/minion`.
