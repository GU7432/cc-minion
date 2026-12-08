# cc-minion

English | [繁體中文](README_zh.md)

Let Claude run commands (including as root) on a server for a while: one small static
binary, no install, no daemon, nothing saved, encrypted.

```
 machine where Claude runs                 server (temporary)
┌─────────────────────────┐               ┌────────────────────────┐
│ minion exec HOST -- cmd │─encrypted TCP►│ minion agent (as root) │
└─────────────────────────┘               └────────────────────────┘
```

It works while `minion agent` is open on the server; stop it and it's over. The server
must be reachable from Claude's machine on one TCP port (8443 by default; open it in the
server's firewall, ideally only for your address). Claude's machine needs no open port.

## Use

```sh
# On the server (copy the binary over first): prints an access code
sudo ./minion agent

# On the machine where Claude runs, or paste this line to Claude
MINION_CODE=mc3_… minion exec 203.0.113.5 -- systemctl status nginx
```

To keep the code out of Claude's conversation, set it before starting Claude:

```sh
read -rs MINION_CODE && export MINION_CODE     # paste the code, press Enter
claude                                         # then: "use `minion exec 203.0.113.5 -- …`"
```

More examples (with `MINION_CODE` set):

```sh
cat app.conf | minion exec 203.0.113.5 --stdin -- 'cat > /etc/app.conf'
minion exec -t 0 203.0.113.5 -- apt-get -y upgrade     # no time limit; Claude can run
                                                       # this in a background shell
```

- Each agent has its own code; with several servers, set `MINION_CODE` per command.
- For another port: `agent --listen 0.0.0.0:9000`, then `minion exec HOST:9000 -- …`.
- `exec` streams output and exits with the remote status (124 timeout, 128+N killed by
  signal N, 255 minion error). Default timeout 600 s (`-t 0` = none).
- Several commands can run at once, each over its own connection.

## Watching commands, long commands

Every command the agent runs is a numbered job, and the agent keeps its last 1 MiB of
output in memory while it runs and for 30 minutes after.

```sh
minion watch 203.0.113.5            # for you, in another terminal: every command and its
                                    # output, live, each line tagged [JOB]; Ctrl+C to stop
minion watch 203.0.113.5 3          # only job 3, until it ends (exits with its status)
minion ps 203.0.113.5               # jobs, their state and last line of output

# For Claude (or any AI agent): start, return at once, check back
minion exec --detach 203.0.113.5 -- apt-get -y upgrade    # prints the job number, e.g. 3
minion logs 203.0.113.5 3 --wait 60  # output so far, after waiting up to 60 s for the end;
                                     # the last line says the state and the next --since
minion logs 203.0.113.5 3 --since 48213 --wait 60          # only what is new
minion kill 203.0.113.5 3
```

- Many programs (Python, most C programs) print in large blocks when their output isn't a
  terminal, so nothing shows up until they end. `exec --tty` gives the command a terminal
  as stdout, so they print line by line; stderr stays separate. It also sets
  `TERM=dumb` and `PAGER=cat` against colours and pagers. Not on Windows agents yet.
- A detached command runs until it ends, its timeout (`-t`, default 600 s) or `kill`, not
  until `exec` stops; it can't take `--stdin`.
- `watch`, `logs` and `ps` need the access code like `exec`, and only read.

## As MCP tools

`minion mcp` is an [MCP](https://modelcontextprotocol.io) (Model Context Protocol) server:
AI tools such as Claude Code and Antigravity (agy) get the tools `minion_exec`,
`minion_logs`, `minion_ps` and `minion_kill`, and use them without a shell.

### How it works

```
 your machine                                                  server
┌────────────────────────────────────────────────┐            ┌──────────────┐
│ Claude Code / agy                              │            │              │
│   │ ① stdin/stdout pipes: JSON-RPC, one        │            │              │
│   │   message per line                         │ ② encrypted│              │
│   ▼                                            │    TCP     │              │
│ minion mcp (started by the AI tool) ───────────┼───────────►│ minion agent │
└────────────────────────────────────────────────┘ one        └──────────────┘
                                                   connection
                                                   per call
```

- **You don't start `minion mcp`.** The AI tool runs it as a child process when it starts
  (it listens on no port) and it exits when the tool closes its stdin. Only `minion agent`
  on the server has to be running.
- ① The tool sends `initialize` (the server answers with usage notes for the model),
  `tools/list` (the four tools and their parameters), then a `tools/call` per use, e.g.
  `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"minion_exec","arguments":{"command":"uptime"}}}`;
  the answer carries the result as text.
- ② Each call dials the agent like `minion exec` does, with `MINION_CODE` from the
  environment `minion mcp` was started with.
- `minion_exec` starts the command as a detached job and waits up to `wait_secs` (60) for
  it. A longer command keeps running; the result says which job and `since` to pass to
  `minion_logs`, so no call runs into the tool's time limit. With `stdin` (e.g. to write a
  file), the call waits for the command to end.
- Output comes as plain text (no colours or progress bar redraws), at most 32 KiB per
  call, with directions for reading the rest. People can follow the same jobs with
  `minion watch`.

### Setup

Put `minion` on the `PATH` first, e.g. `cp target/release/minion ~/.local/bin/`. `--host`
names the agent used when a call names none.

**Claude Code** (once; `-s user` for every directory instead of just this one):

```sh
claude mcp add minion -- minion mcp --host 203.0.113.5
```

Then, each time (Claude Code passes its environment on to the server):

```sh
read -rs MINION_CODE && export MINION_CODE        # paste the agent's code
claude                                             # /mcp shows minion as connected
```

**Antigravity (agy)**: in the agent panel, … → MCP Servers → Manage MCP Servers → View raw
config (usually `~/.gemini/antigravity/mcp_config.json`), add:

```json
{
  "mcpServers": {
    "minion": {
      "command": "/home/you/.local/bin/minion",
      "args": ["mcp", "--host", "203.0.113.5"]
    }
  }
}
```

Started from a desktop icon, agy doesn't see a `MINION_CODE` exported in a terminal: start
it from that terminal (`agy`), or add `"env": {"MINION_CODE": "mc3_…"}` to the entry.

Other MCP clients take the same command and arguments.

- `minion mcp` reads the code when it starts: after the agent restarts (new code),
  export the new one and restart the AI tool.
- A code in a settings file (`"env"`, or `claude mcp add -e`) is saved there; it is
  useless once its agent stops, but treat the file like a password until then.

## Windows servers

The agent also runs on Windows (`minion.exe`). Start it from an elevated terminal
("Run as administrator") for administrator rights:

```powershell
.\minion.exe agent
New-NetFirewallRule -DisplayName minion -Direction Inbound -Protocol TCP -LocalPort 8443 -RemoteAddress YOUR_IP -Action Allow
```

- Commands run in Windows PowerShell (`powershell.exe`), not `/bin/sh`; tell Claude the
  server is Windows. Output is UTF-8. The exit status is that of the last failed program,
  1 if a PowerShell command failed, or what `exit N` gives.
- With `--stdin`, the data is in `$input`, e.g. `--stdin -- '$input | Set-Content C:\app.conf'`.
- A command and everything it starts share a job object, which is killed when the command
  is stopped (immediately: Windows has no SIGTERM for these), when the agent stops, and
  also when the agent dies abruptly.
- Closing the agent's window stops it.

## When something stops

- **Each command has its own connection.** If `minion exec` stops (Ctrl+C, killed, network
  lost), the agent stops that command's process group (unless it was started with
  `--detach`). `minion kill` stops any job. A silently dead network is
  noticed after about 60 s.
- **When the agent stops** (Ctrl+C, SIGTERM, terminal closed), so do the commands it is
  running. (`kill -9` on the agent gives it no chance to stop them.)
- What a finished command left in the background (`foo &`) keeps running, as do processes
  that moved to their own session (`setsid`, services).
- Nothing is saved: keys and job output live in the agent's memory, each start makes a
  new code, and neither side writes files. The agent prints the code to stderr; if you redirect that to
  a file, the file holds it.

## Security

Noise `NKpsk0_25519_ChaChaPoly_BLAKE2s` (X25519, ChaCha20-Poly1305, BLAKE2s, the building
blocks of WireGuard):

- The access code carries the agent's public key, so `exec` only talks to that agent, and
  a random 256-bit key (PSK): the agent hangs up, without answering, on anyone who lacks it.
- Replaying a recorded handshake doesn't help: the command itself must be encrypted with
  that connection's fresh keys, which also give forward secrecy.
- Every message is authenticated and numbered: tampered, replayed, reordered or dropped
  data ends the connection. A command's stdin only reaches EOF through an authenticated
  end marker; if the link is cut first, the command is stopped instead.
- Before authentication: at most 64 connections, 10 s each. Handshake messages are limited
  to 1 KiB, all others to 1 MiB. Flooding the port can keep you from connecting, but not
  run anything; restrict the port to your address if that matters.

Whoever has the code and can reach the port can run commands as the agent's user, usually
root: treat it like a password until the agent stops.

## Build

```sh
cargo build --release --target x86_64-unknown-linux-musl     # static, any x86_64 Linux
cargo build --release --target aarch64-unknown-linux-musl    # static, ARM64
```
Pure Rust: needs only `rustup target add …-musl`. Output: `target/<target>/release/minion`.

Windows, cross-built from Linux (needs mingw-w64, e.g. `pacman -S mingw-w64-gcc` or
`apt install gcc-mingw-w64-x86-64`, and `rustup target add x86_64-pc-windows-gnu`):

```sh
cargo build --release --target x86_64-pc-windows-gnu         # target/…/release/minion.exe
```
