//! `minion mcp`: a Model Context Protocol server on stdin/stdout, so AI tools (Claude Code,
//! Antigravity, …) can call minion as tools instead of through a shell.
//!
//! MCP over stdio is JSON-RPC 2.0, one message per line: the AI tool starts this process,
//! asks `initialize` and `tools/list`, then sends `tools/call` for each use. Every tool call
//! dials the agent like the CLI does (one connection each), with MINION_CODE from the
//! environment. Nothing but protocol messages may go to stdout.

use anyhow::{Result, anyhow, bail};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::mpsc;

use crate::client::{self, Input, describe};
use crate::wire::{self, JobState, ToAgent, ToClient};

/// Protocol versions this server speaks (the tools part hasn't changed between them).
const VERSIONS: &[&str] = &["2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25"];
/// Output returned per call by default, to spare the model's context.
const MAX_BYTES: u64 = 32 * 1024;
/// Default wait for a command to end before returning.
const WAIT_SECS: u64 = 60;

const INSTRUCTIONS: &str = "minion runs shell commands on remote servers through a `minion agent` \
running there, usually as root. minion_exec runs a command and waits up to wait_secs for it; a \
command still running then keeps running as a background job, which you follow with minion_logs \
using the job and since values the result gives. minion_ps lists jobs, minion_kill stops one. \
Commands run with /bin/sh -c on Linux agents and Windows PowerShell on Windows agents. A person \
may be watching the same commands live (`minion watch`).";

pub async fn serve(host: Option<String>) -> Result<i32> {
    let host = host.or_else(|| std::env::var("MINION_HOST").ok()).filter(|h| !h.trim().is_empty());
    let (out, mut replies) = mpsc::channel::<Value>(64);
    let writer = tokio::spawn(async move {
        let mut stdout = tokio::io::stdout();
        while let Some(v) = replies.recv().await {
            let mut line = serde_json::to_vec(&v).expect("serializable");
            line.push(b'\n');
            if stdout.write_all(&line).await.is_err() || stdout.flush().await.is_err() {
                break;
            }
        }
    });

    let mut lines = BufReader::new(tokio::io::stdin()).lines();
    while let Some(line) = lines.next_line().await? {
        if line.trim().is_empty() {
            continue;
        }
        let msg: Value = match serde_json::from_str(&line) {
            Ok(v) => v,
            Err(e) => {
                let _ = out.send(error(Value::Null, -32700, &format!("parse error: {e}"))).await;
                continue;
            }
        };
        // Notifications (no id) need no answer; nor do responses (we send no requests).
        let (Some(id), Some(method)) = (msg.get("id").cloned(), msg["method"].as_str().map(String::from)) else {
            continue;
        };
        // Calls can take a while: answer each on its own, in any order.
        let (out, host) = (out.clone(), host.clone());
        tokio::spawn(async move {
            let reply = match handle(&method, &msg["params"], host.as_deref()).await {
                Ok(result) => json!({ "jsonrpc": "2.0", "id": id, "result": result }),
                Err((code, message)) => error(id, code, &message),
            };
            let _ = out.send(reply).await;
        });
    }
    drop(out);
    let _ = writer.await;
    Ok(0)
}

fn error(id: Value, code: i64, message: &str) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } })
}

async fn handle(method: &str, params: &Value, host: Option<&str>) -> Result<Value, (i64, String)> {
    match method {
        "initialize" => {
            let asked = params["protocolVersion"].as_str().unwrap_or_default();
            let version = VERSIONS.iter().find(|v| **v == asked).unwrap_or(&VERSIONS[VERSIONS.len() - 1]);
            Ok(json!({
                "protocolVersion": version,
                "capabilities": { "tools": {} },
                "serverInfo": { "name": "minion", "version": env!("CARGO_PKG_VERSION") },
                "instructions": INSTRUCTIONS,
            }))
        }
        "ping" => Ok(json!({})),
        "tools/list" => Ok(json!({ "tools": tools(host) })),
        "tools/call" => {
            let name = params["name"].as_str().unwrap_or_default();
            let (text, failed) = match call(name, &params["arguments"], host).await {
                Ok(text) => (text, false),
                Err(e) => (format!("minion: {e:#}"), true),
            };
            Ok(json!({ "content": [{ "type": "text", "text": text }], "isError": failed }))
        }
        m => Err((-32601, format!("method not found: {m}"))),
    }
}

fn tools(default_host: Option<&str>) -> Value {
    let host = match default_host {
        Some(h) => json!({ "type": "string", "description": format!(
            "Agent address, HOST or HOST:PORT (default port 8443). Default: {}", wire::clean(h, 100)) }),
        None => json!({ "type": "string", "description": "Agent address, HOST or HOST:PORT (default port 8443)." }),
    };
    let need = |rest: &[&str]| -> Vec<String> {
        default_host.is_none().then_some("host").into_iter().chain(rest.iter().copied()).map(String::from).collect()
    };
    let max_bytes = json!({ "type": "integer", "minimum": 1, "description":
        format!("Most bytes of output to return (default {MAX_BYTES}).") });
    json!([
        {
            "name": "minion_exec",
            "title": "Run a command on a server",
            "description": "Run a shell command on a server through its minion agent (as the agent's user, \
usually root) and wait up to wait_secs for it to end. Returns its output (stdout and stderr together; \
the last max_bytes if longer) and how it ended. If it is still running then, it keeps running as a \
background job: the result says which job and the `since` to pass to minion_logs to follow it. \
Programs such as Python scripts may print nothing until they end unless tty is true.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "host": host,
                    "command": { "type": "string", "description": "Shell command (/bin/sh -c; Windows PowerShell on Windows agents)." },
                    "wait_secs": { "type": "integer", "minimum": 0, "description":
                        format!("Seconds to wait for the command to end before returning (default {WAIT_SECS}); it runs on either way.") },
                    "timeout_secs": { "type": "integer", "minimum": 0, "description": "Kill the command after this many seconds (default 600; 0 = no limit)." },
                    "cwd": { "type": "string", "description": "Working directory on the server." },
                    "tty": { "type": "boolean", "description": "Give the command a terminal as stdout so programs print line by line (sets TERM=dumb, PAGER=cat). Linux agents only." },
                    "stdin": { "type": "string", "description": "Text for the command's stdin, e.g. a file's content for `cat > /path`. The call then waits until the command ends (wait_secs doesn't apply)." },
                    "max_bytes": max_bytes,
                },
                "required": need(&["command"]),
            },
            "annotations": { "destructiveHint": true, "openWorldHint": true },
        },
        {
            "name": "minion_logs",
            "title": "Read a job's output",
            "description": "Output of a job started by minion_exec (or by anyone else on that agent), after \
waiting up to wait_secs for it to end. With since, only output from that byte on (results tell you the \
next since); without, the latest max_bytes. The agent keeps the last 1 MiB of each job, for 30 minutes \
after it ends.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "host": host,
                    "job": { "type": "integer", "minimum": 1, "description": "Job number." },
                    "since": { "type": "integer", "minimum": 0, "description": "Byte offset to read from, as given by the previous result." },
                    "wait_secs": { "type": "integer", "minimum": 0, "description":
                        format!("Seconds to wait for the job to end before returning (default {WAIT_SECS}).") },
                    "max_bytes": max_bytes,
                },
                "required": need(&["job"]),
            },
            "annotations": { "readOnlyHint": true, "openWorldHint": true },
        },
        {
            "name": "minion_ps",
            "title": "List jobs",
            "description": "List the agent's jobs: running ones and those that ended in the last 30 minutes, \
with their state and last line of output.",
            "inputSchema": { "type": "object", "properties": { "host": host }, "required": need(&[]) },
            "annotations": { "readOnlyHint": true, "openWorldHint": true },
        },
        {
            "name": "minion_kill",
            "title": "Stop a job",
            "description": "Stop a job and everything it started (SIGTERM, then SIGKILL after 3 s).",
            "inputSchema": {
                "type": "object",
                "properties": { "host": host, "job": { "type": "integer", "minimum": 1, "description": "Job number." } },
                "required": need(&["job"]),
            },
            "annotations": { "destructiveHint": true, "openWorldHint": true },
        },
    ])
}

async fn call(name: &str, args: &Value, default_host: Option<&str>) -> Result<String> {
    let host = match args["host"].as_str().filter(|h| !h.trim().is_empty()).or(default_host) {
        Some(h) => h.to_string(),
        None => bail!("no host given: pass `host` (or start the server with --host / MINION_HOST)"),
    };
    let max = num(args, "max_bytes")?.unwrap_or(MAX_BYTES).max(1) as usize;
    match name {
        "minion_exec" => exec(&host, args, max).await,
        "minion_logs" => {
            let job = num(args, "job")?.ok_or_else(|| anyhow!("`job` is required"))?;
            let wait = num(args, "wait_secs")?.unwrap_or(WAIT_SECS);
            logs(&host, job, num(args, "since")?, wait, max).await
        }
        "minion_ps" => {
            let jobs = client::list(&host).await?;
            Ok(if jobs.is_empty() { "no jobs".into() } else { client::jobs_table(&jobs) })
        }
        "minion_kill" => {
            let job = num(args, "job")?.ok_or_else(|| anyhow!("`job` is required"))?;
            let info = client::stop(&host, job).await?;
            Ok(format!("job {job} {}", describe(&info)))
        }
        _ => bail!("unknown tool {}", wire::clean(name, 100)),
    }
}

/// A non-negative integer argument (some clients send numbers as strings).
fn num(args: &Value, key: &str) -> Result<Option<u64>> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_u64()
            .or_else(|| v.as_str().and_then(|s| s.trim().parse().ok()))
            .map(Some)
            .ok_or_else(|| anyhow!("`{key}` must be a non-negative integer")),
    }
}

async fn exec(host: &str, args: &Value, max: usize) -> Result<String> {
    let cmd = args["command"].as_str().filter(|c| !c.trim().is_empty()).ok_or_else(|| anyhow!("`command` is required"))?;
    let timeout_secs = num(args, "timeout_secs")?.unwrap_or(600);
    let wait = num(args, "wait_secs")?.unwrap_or(WAIT_SECS);
    let cwd = args["cwd"].as_str().map(String::from);
    let tty = args["tty"].as_bool().unwrap_or(false);
    let stdin = args["stdin"].as_str();
    let first = ToAgent::Exec { cmd: cmd.into(), timeout_secs, cwd, stdin: stdin.is_some(), tty, detach: stdin.is_none() };
    let job = match stdin {
        // Detached: the command outlives this call if it takes longer than `wait`.
        None => {
            client::session(host, first, None, |m| match m {
                ToClient::Started { job } => Ok(Some(job)),
                m => client::unexpected(m),
            })
            .await?
        }
        // With input: run attached until it ends; the agent keeps the output for `logs`.
        Some(text) => {
            let input: Input = Box::new(std::io::Cursor::new(text.as_bytes().to_vec()));
            let mut job = 0;
            client::session(host, first, Some(input), |m| match m {
                ToClient::Started { job: j } => {
                    job = j;
                    Ok(None)
                }
                ToClient::Output { .. } => Ok(None),
                ToClient::Exit { .. } => Ok(Some(())),
                m => client::unexpected(m),
            })
            .await?;
            job
        }
    };
    logs(host, job, None, wait, max).await
}

/// A job's output and state, as text for a model.
async fn logs(host: &str, job: u64, since: Option<u64>, wait_secs: u64, max: usize) -> Result<String> {
    let mut data = Vec::new();
    let first = ToAgent::Logs { job, since, wait_secs };
    let (info, next, dropped) = client::session(host, first, None, |m| match m {
        ToClient::Output { data: d, .. } => {
            data.extend(wire::unb64(&d)?);
            Ok(None)
        }
        ToClient::LogsEnd { job, next, dropped } => Ok(Some((job, next, dropped))),
        m => client::unexpected(m),
    })
    .await?;
    let base = next - data.len() as u64;
    let mut notes = Vec::new();
    if dropped > 0 {
        notes.push(format!("{dropped} bytes of earlier output are no longer kept by the agent"));
    }
    let (shown, resume) = if data.len() <= max {
        (&data[..], next)
    } else if since.is_some() {
        // Reading on from a position: the first part, then continue from where it stops.
        // At the end of a line if there is one, else not inside a UTF-8 character.
        let mut cut = match data[..max].iter().rposition(|&b| b == b'\n') {
            Some(nl) => nl + 1,
            None => max,
        };
        while cut > 0 && data[cut] & 0xC0 == 0x80 {
            cut -= 1;
        }
        if cut == 0 {
            cut = max; // always make progress
        }
        notes.push(format!("{} more bytes of output follow", data.len() - cut));
        (&data[..cut], base + cut as u64)
    } else {
        // Latest view: the last part.
        let mut start = data.len() - max;
        // At the start of a line if one starts in what is left (not counting a final "\n").
        if data[start - 1] != b'\n'
            && let Some(nl) = data[start..data.len() - 1].iter().position(|&b| b == b'\n')
        {
            start += nl + 1;
        }
        while start < data.len() && data[start] & 0xC0 == 0x80 {
            start += 1;
        }
        notes.push(format!(
            "output bytes {base}..{} omitted (read them with minion_logs since={base})",
            base + start as u64
        ));
        (&data[start..], next)
    };
    let mut text = for_model(shown);
    if !text.is_empty() && !text.ends_with('\n') {
        text.push('\n');
    }
    for n in notes {
        text += &format!("--- [minion] {n}\n");
    }
    let state = describe(&info);
    text += &match info.state {
        JobState::Running => format!("--- [minion] job {job} is {state}; more output: minion_logs job={job} since={resume}"),
        _ if resume < next => format!("--- [minion] job {job} {state}; rest of the output: minion_logs job={job} since={resume}"),
        _ => format!("--- [minion] job {job} {state}"),
    };
    Ok(text)
}

/// Terminal output as plain text: no escape sequences, and a line rewritten with "\r"
/// (progress bars) only as it ended up.
fn for_model(b: &[u8]) -> String {
    let s = String::from_utf8_lossy(b);
    let (mut out, mut line) = (String::new(), String::new());
    let mut it = s.chars().peekable();
    while let Some(c) = it.next() {
        match c {
            '\x1b' => match it.next() {
                // CSI: ESC [ … final byte
                Some('[') => {
                    for c in it.by_ref() {
                        if ('@'..='~').contains(&c) {
                            break;
                        }
                    }
                }
                // OSC: ESC ] … BEL or ESC \
                Some(']') => {
                    while let Some(c) = it.next() {
                        if c == '\x07' {
                            break;
                        }
                        if c == '\x1b' {
                            it.next();
                            break;
                        }
                    }
                }
                _ => {}
            },
            '\r' if it.peek() == Some(&'\n') => {}
            '\r' => line.clear(),
            '\n' => {
                out += &line;
                out.push('\n');
                line.clear();
            }
            '\t' => line.push(c),
            c if c.is_control() => {}
            c => line.push(c),
        }
    }
    out + &line
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_for_model() {
        assert_eq!(for_model(b"\x1b[1;31mred\x1b[0m ok\r\n"), "red ok\n");
        assert_eq!(for_model(b"10%\r50%\r100%\ndone"), "100%\ndone");
        assert_eq!(for_model(b"\x1b]0;title\x07a\tb\x08"), "a\tb");
    }

    #[test]
    fn numbers() {
        let args = json!({ "a": 5, "b": "7", "c": -1, "d": null });
        assert_eq!(num(&args, "a").unwrap(), Some(5));
        assert_eq!(num(&args, "b").unwrap(), Some(7));
        assert!(num(&args, "c").is_err());
        assert_eq!(num(&args, "d").unwrap(), None);
        assert_eq!(num(&args, "e").unwrap(), None);
    }

    #[tokio::test]
    async fn protocol() {
        let init = handle("initialize", &json!({ "protocolVersion": "2025-06-18" }), None).await.unwrap();
        assert_eq!(init["protocolVersion"], "2025-06-18");
        let init = handle("initialize", &json!({ "protocolVersion": "1999-01-01" }), None).await.unwrap();
        assert_eq!(init["protocolVersion"], VERSIONS[VERSIONS.len() - 1]);
        let list = handle("tools/list", &json!({}), Some("10.0.0.5")).await.unwrap();
        assert_eq!(list["tools"].as_array().unwrap().len(), 4);
        assert_eq!(list["tools"][0]["inputSchema"]["required"], json!(["command"]));
        let r = handle("tools/call", &json!({ "name": "minion_ps", "arguments": {} }), None).await.unwrap();
        assert_eq!(r["isError"], true);
        assert!(handle("nope", &json!({}), None).await.is_err());
    }
}
