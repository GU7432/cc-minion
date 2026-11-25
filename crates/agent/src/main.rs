//! minion-agent: a single static binary you run on a server. It dials out to the hub
//! and executes commands from authorized clients. No install, no daemon setup.
//!
//! Every channel is end-to-end encrypted with Noise IK; only clients whose public key
//! was passed with `--allow` can complete the handshake.

mod policy;

use std::collections::HashMap;
use std::os::unix::process::ExitStatusExt;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Result, anyhow, bail};
use clap::Parser;
use futures_util::{SinkExt, StreamExt};
use policy::{Audit, Deny};
use proto::e2e::{self, Frame, Keypair};
use proto::setup::Join;
use serde_json::json;
use proto::{AgentToHub, Hello, HostInfo, HubToAgent, Request, Response, Stream};
use serde_json::Value;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;
use tokio::sync::{Notify, mpsc};
use tokio_tungstenite::tungstenite::Message;
use tracing::{error, info, warn};

#[derive(Parser)]
#[command(
    version,
    about = "minion agent: run on a server, connects out to a minion hub",
    after_help = "Usage: sudo ./minion-agent <join code printed by `minion join-code <name>`>"
)]
struct Args {
    /// Join code (mj1_...) printed by `minion join-code <name>`; the agent registers under
    /// that name. Several codes (from different clients of the same hub, for the same
    /// name) allow each of those clients. `-` or nothing: read the codes from stdin, which
    /// keeps them out of the process list (`ps`) where other local users could see them.
    #[arg(env = "MINION_JOIN", value_delimiter = ',', hide_env_values = true)]
    join: Vec<String>,
    /// Agent private key file; created on first run.
    /// [default: ~/.config/minion/agent.key]
    #[arg(long, env = "MINION_KEY")]
    key: Option<PathBuf>,
    /// Extra CA certificate (PEM) to trust for the hub's TLS certificate.
    #[arg(long, env = "MINION_CA")]
    ca: Option<String>,
    /// Extra regex; commands matching it are refused. Repeatable.
    #[arg(long = "deny", value_name = "REGEX")]
    deny: Vec<String>,
    /// Turn off the built-in rules (rm -rf /, reboot/shutdown, mkfs, dd to disks,
    /// fork bomb, killing the agent).
    #[arg(long)]
    no_default_deny: bool,
    /// Append-only JSON-lines log of every command.
    /// [default: ~/.config/minion/audit.log]
    #[arg(long, env = "MINION_AUDIT_LOG")]
    audit_log: Option<PathBuf>,
    /// Don't write an audit log.
    #[arg(long, conflicts_with = "audit_log")]
    no_audit: bool,
}

struct Ctx {
    key: Keypair,
    hub_url: String,
    hub_key: Vec<u8>,
    agent_token: String,
    allowed: Vec<e2e::AllowedClient>,
    deny: Deny,
    audit: Audit,
}

enum Inbound {
    Frame(Value),
    /// The client end of the channel went away (cancel / disconnect).
    Closed,
}

/// Messages to the hub, encrypted by the session loop.
type Out = AgentToHub;
type Chans = Arc<Mutex<HashMap<u64, mpsc::UnboundedSender<Inbound>>>>;

/// Channels (commands in flight or handshaking) allowed at once.
const MAX_CHANNELS: usize = 256;

static SESSION_OK: AtomicBool = AtomicBool::new(false);

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();
    let args = Args::parse();

    let codes = if args.join.is_empty() || args.join == ["-"] {
        read_codes_from_stdin()?
    } else {
        if std::env::var_os("MINION_JOIN").is_none() {
            warn!("join code given on the command line: other users on this machine can read it with `ps`; prefer: echo '<code>' | sudo ./minion-agent -");
        }
        args.join.clone()
    };
    let joins = codes.iter().map(|j| Join::decode(j)).collect::<Result<Vec<_>>>()?;
    proto::setup::ensure_same_hub(&joins)?;
    let key_path = match &args.key {
        Some(p) => p.clone(),
        None => proto::config_dir()?.join("agent.key"),
    };
    let (key, created) = e2e::load_or_create(&key_path)?;
    if created {
        info!("created new agent key {}", key_path.display());
    }
    let mut info = host_info();
    info.pubkey = key.public_b64();
    let name = joins[0].name.clone();
    let mut allowed = Vec::new();
    for j in &joins {
        let secret = proto::setup::parse_secret(&j.secret)?;
        allowed.push(e2e::AllowedClient { public: e2e::parse_pubkey(&j.client)?, psk: proto::setup::psk(&secret) });
        info.proofs.push(proto::setup::enrollment_proof(&secret, &name, &key.public));
    }
    let hub_url = joins[0].hub.clone();
    if info.uid != 0 {
        warn!("not running as root (uid {}): commands will run without root privileges", info.uid);
    }
    info!(%name, hub = %hub_url, allowed_clients = allowed.len(), "minion-agent {} starting", proto::VERSION);
    info!("agent public key: {}", info.pubkey);

    let deny = Deny::new(!args.no_default_deny, &args.deny)?;
    let audit = if args.no_audit {
        Audit::disabled()
    } else {
        let p = match &args.audit_log {
            Some(p) => p.clone(),
            None => proto::config_dir()?.join("audit.log"),
        };
        info!("audit log: {}", p.display());
        Audit::open(&p)?
    };
    info!("deny rules: {}", deny.len());
    audit.log(json!({"event": "start", "name": name, "hub": hub_url, "uid": info.uid, "version": proto::VERSION}));

    let ctx = Arc::new(Ctx {
        key,
        hub_key: e2e::parse_pubkey(&joins[0].hub_key)?,
        agent_token: joins[0].agent_token.clone(),
        hub_url,
        allowed,
        deny,
        audit,
    });
    let mut backoff = Duration::from_secs(1);
    loop {
        tokio::select! {
            res = session(&args, &name, &info, &ctx) => match res {
                Ok(()) => info!("disconnected from hub"),
                Err(e) if format!("{e:#}").contains("hub rejected us") => error!("{e:#}"),
                Err(e) => warn!("connection error: {e:#}"),
            },
            _ = tokio::signal::ctrl_c() => {
                info!("interrupted, exiting");
                return Ok(());
            }
        }
        if SESSION_OK.swap(false, Ordering::Relaxed) {
            backoff = Duration::from_secs(1);
        }
        info!("reconnecting in {}s", backoff.as_secs());
        tokio::select! {
            _ = tokio::time::sleep(backoff) => {}
            _ = tokio::signal::ctrl_c() => return Ok(()),
        }
        backoff = (backoff * 2).min(Duration::from_secs(30));
    }
}

async fn session(args: &Args, name: &str, info: &HostInfo, ctx: &Arc<Ctx>) -> Result<()> {
    let mut ws = proto::ws::connect(&ctx.hub_url, args.ca.as_deref()).await?;
    let (hub_version, mut ltx, mut lrx) = proto::ws::handshake(
        &mut ws,
        &ctx.hub_key,
        &Hello::Agent { token: ctx.agent_token.clone(), name: name.into(), info: info.clone() },
    )
    .await?;
    SESSION_OK.store(true, Ordering::Relaxed);
    info!(hub_version, "connected to hub as '{name}'");

    let (mut sink, mut stream) = ws.split();
    // Bounded: a command producing output faster than the link can carry is slowed
    // down through its pipe instead of buffering unboundedly in memory.
    let (out_tx, mut out_rx) = mpsc::channel::<Out>(256);
    let chans: Chans = Arc::default();
    let mut ping = tokio::time::interval(Duration::from_secs(proto::PING_INTERVAL_SECS));
    let idle = Duration::from_secs(proto::IDLE_TIMEOUT_SECS);
    let mut last_seen = Instant::now();

    loop {
        tokio::select! {
            Some(m) = out_rx.recv() => sink.send(ltx.encode(&m)).await?,
            inc = stream.next() => {
                let m = inc.ok_or_else(|| anyhow!("hub closed the connection"))??;
                last_seen = Instant::now();
                if let Message::Close(_) = m { return Ok(()); }
                let Some(msg) = lrx.decode::<HubToAgent>(&m)? else { continue };
                route(msg, &out_tx, &chans, ctx);
            }
            _ = ping.tick() => {
                if last_seen.elapsed() > idle { bail!("hub idle timeout"); }
                sink.send(Message::Ping(Default::default())).await?;
            }
        }
    }
    // Dropping `chans` here (on return) closes every channel's inbound queue; running
    // commands notice the link is gone but keep running to completion.
}

fn route(msg: HubToAgent, out: &mpsc::Sender<Out>, chans: &Chans, ctx: &Arc<Ctx>) {
    match msg {
        HubToAgent::FromClient { chan, payload } => {
            let mut map = chans.lock().unwrap();
            if !map.contains_key(&chan) && map.len() >= MAX_CHANNELS {
                warn!(chan, "too many open channels; refusing a new one");
                let out = out.clone();
                tokio::spawn(async move {
                    let _ = out.send(AgentToHub::Close { chan }).await;
                });
                return;
            }
            let tx = map.entry(chan).or_insert_with(|| {
                let (tx, rx) = mpsc::unbounded_channel();
                let (out, chans, ctx) = (out.clone(), chans.clone(), ctx.clone());
                tokio::spawn(async move {
                    channel(chan, rx, &out, &ctx).await;
                    chans.lock().unwrap().remove(&chan);
                    let _ = out.send(AgentToHub::Close { chan }).await;
                });
                tx
            });
            let _ = tx.send(Inbound::Frame(payload));
        }
        HubToAgent::Closed { chan } => {
            if let Some(tx) = chans.lock().unwrap().get(&chan) {
                let _ = tx.send(Inbound::Closed);
            }
        }
    }
}

async fn send_frame(out: &mpsc::Sender<Out>, chan: u64, f: Frame) {
    // If the hub link is gone the frame is dropped; any command keeps running.
    let _ = out
        .send(AgentToHub::ToClient { chan, payload: f.to_value() })
        .await;
}

/// One encrypted channel: handshake, then a single command.
async fn channel(chan: u64, mut rx: mpsc::UnboundedReceiver<Inbound>, out: &mpsc::Sender<Out>, ctx: &Ctx) {
    let Some(Inbound::Frame(first)) = rx.recv().await else { return };
    let (mut sess, client) = match e2e::respond(&ctx.key, first, &ctx.allowed) {
        Ok((s, client, reply)) => {
            send_frame(out, chan, reply).await;
            (s, client)
        }
        Err(e) => {
            warn!(chan, "rejected client: {e:#}");
            ctx.audit.log(json!({"event": "rejected", "chan": chan, "reason": format!("{e:#}")}));
            send_frame(out, chan, Frame::Error { message: format!("{e:#}") }).await;
            return;
        }
    };
    let client_key = client;
    let client = e2e::fingerprint(&client_key);
    let mut audit_entry = Value::Null;

    let (resp_tx, mut resp_rx) = mpsc::channel::<Response>(64);
    let mut resp_tx = Some(resp_tx);
    let mut stdin_tx: Option<mpsc::Sender<Vec<u8>>> = None;
    let cancel = Arc::new(Notify::new());
    let mut inbound_open = true;

    loop {
        tokio::select! {
            inb = rx.recv(), if inbound_open => match inb {
                Some(Inbound::Frame(v)) => {
                    let req = match sess.open::<Request>(v) {
                        Ok(r) => r,
                        Err(e) => {
                            warn!(chan, "dropping channel: {e:#}");
                            cancel.notify_one();
                            inbound_open = false;
                            if resp_tx.is_some() { return; }
                            continue;
                        }
                    };
                    match req {
                        Request::Exec { cmd, timeout_secs, cwd, stdin } => {
                            if resp_tx.is_none() {
                                warn!(chan, "second Exec on one channel ignored");
                                continue;
                            }
                            if let Some(rule) = ctx.deny.check(&cmd) {
                                warn!(chan, client, rule, "DENIED: {cmd}");
                                ctx.audit.log(json!({"event": "denied", "chan": chan, "client": client_key, "cmd": cmd, "rule": rule}));
                                let message = format!(
                                    "refused by the agent's deny rule '{rule}'. These rules guard against \
                                     accidents that would destroy the host or make it unreachable (the agent \
                                     does not restart by itself). If this is really intended, a human has to \
                                     do it, or restart the agent with --no-default-deny."
                                );
                                if let Ok(f) = sess.seal(&Response::Error { message }) {
                                    send_frame(out, chan, f).await;
                                }
                                return;
                            }
                            let tx = resp_tx.take().expect("checked above");
                            let stdin_rx = stdin.then(|| {
                                let (t, r) = mpsc::channel(16);
                                stdin_tx = Some(t);
                                r
                            });
                            info!(chan, client, cwd = cwd.as_deref().unwrap_or("-"), "exec: {cmd}");
                            audit_entry = json!({"chan": chan, "client": client_key, "cmd": cmd, "cwd": cwd, "stdin": stdin, "timeout_secs": timeout_secs});
                            let mut e = audit_entry.clone();
                            e["event"] = "exec".into();
                            ctx.audit.log(e);
                            let cancel = cancel.clone();
                            tokio::spawn(async move {
                                exec(cmd, timeout_secs, cwd, stdin_rx, &tx, cancel).await;
                            });
                        }
                        Request::Stdin { data_b64 } => {
                            if let (Some(t), Ok(d)) = (&stdin_tx, proto::b64dec(&data_b64)) {
                                let _ = t.send(d).await;
                            }
                        }
                        Request::StdinEnd => stdin_tx = None,
                        Request::Cancel => cancel.notify_one(),
                    }
                }
                Some(Inbound::Closed) => {
                    // Client cancelled or disconnected: kill the command.
                    // `stdin_tx` stays alive until we return, i.e. until the process is dead:
                    // EOF only ever comes from an authenticated StdinEnd, so a hub that drops
                    // the last chunks and closes the channel can't make `cat > file` write a
                    // truncated file.
                    cancel.notify_one();
                    inbound_open = false;
                    if resp_tx.is_some() { return; } // never started
                }
                None => {
                    // Our hub link dropped. A command whose stdin was complete keeps running
                    // (its output is lost); one still waiting for stdin is killed.
                    if stdin_tx.is_some() {
                        cancel.notify_one();
                    }
                    inbound_open = false;
                    if resp_tx.is_some() { return; }
                }
            },
            r = resp_rx.recv(), if resp_tx.is_none() => match r {
                Some(resp) => {
                    if let Response::Exit { .. } | Response::Error { .. } = &resp {
                        info!(chan, "done: {resp:?}");
                        let mut e = audit_entry.clone();
                        e["event"] = "done".into();
                        e["result"] = serde_json::to_value(&resp).unwrap_or_default();
                        ctx.audit.log(e);
                    }
                    match sess.seal(&resp) {
                        Ok(f) => send_frame(out, chan, f).await,
                        Err(e) => error!(chan, "seal failed: {e:#}"),
                    }
                }
                None => return, // command finished and all output sent
            },
        }
    }
}

async fn exec(
    cmd: String,
    timeout_secs: Option<u64>,
    cwd: Option<String>,
    stdin: Option<mpsc::Receiver<Vec<u8>>>,
    out: &mpsc::Sender<Response>,
    cancel: Arc<Notify>,
) {
    let mut c = Command::new("/bin/sh");
    c.arg("-c")
        .arg(&cmd)
        .stdin(if stdin.is_some() { Stdio::piped() } else { Stdio::null() })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        // Own process group, so timeout/cancel can kill everything the command started.
        .process_group(0)
        // The agent's own settings (join code, key path) are not the command's business.
        .env_remove("MINION_JOIN")
        .env_remove("MINION_KEY")
        .env_remove("MINION_CA")
        .env_remove("MINION_AUDIT_LOG")
        .kill_on_drop(true);
    if let Some(d) = &cwd {
        c.current_dir(d);
    }
    let start = Instant::now();
    let mut child = match c.spawn() {
        Ok(ch) => ch,
        Err(e) => {
            let _ = out.send(Response::Error { message: format!("spawn failed: {e}") }).await;
            return;
        }
    };
    let pid = child.id().unwrap_or(0);
    let _ = out.send(Response::Started { pid }).await;

    if let (Some(mut rx), Some(mut si)) = (stdin, child.stdin.take()) {
        tokio::spawn(async move {
            while let Some(chunk) = rx.recv().await {
                if si.write_all(&chunk).await.is_err() {
                    break;
                }
            }
            // dropping `si` closes the pipe -> EOF for the command
        });
    }
    let r_out = tokio::spawn(pipe(child.stdout.take().unwrap(), Stream::Stdout, out.clone()));
    let r_err = tokio::spawn(pipe(child.stderr.take().unwrap(), Stream::Stderr, out.clone()));

    let deadline = async {
        match timeout_secs.filter(|t| *t > 0) {
            Some(t) => tokio::time::sleep(Duration::from_secs(t)).await,
            None => std::future::pending().await,
        }
    };
    let mut timed_out = false;
    let status = tokio::select! {
        s = child.wait() => s,
        _ = deadline => {
            timed_out = true;
            warn!(pid, "timeout, killing process group");
            terminate(pid, &mut child).await
        }
        _ = cancel.notified() => {
            info!(pid, "cancelled, killing process group");
            terminate(pid, &mut child).await
        }
    };

    // Background processes (e.g. `foo &`) can keep the pipes open after the shell exits;
    // don't wait for them forever.
    for r in [r_out, r_err] {
        let abort = r.abort_handle();
        if tokio::time::timeout(Duration::from_secs(2), r).await.is_err() {
            abort.abort();
        }
    }

    let resp = match status {
        Ok(s) => Response::Exit {
            code: s.code(),
            signal: s.signal(),
            timed_out,
            duration_ms: start.elapsed().as_millis() as u64,
        },
        Err(e) => Response::Error { message: format!("wait failed: {e}") },
    };
    let _ = out.send(resp).await;
}

/// SIGTERM the whole process group, then SIGKILL after 3 seconds.
async fn terminate(pid: u32, child: &mut tokio::process::Child) -> std::io::Result<std::process::ExitStatus> {
    let pgid = pid as libc::pid_t;
    // SAFETY: plain kill(2) on the process group we created with process_group(0).
    unsafe { libc::kill(-pgid, libc::SIGTERM) };
    let res = match tokio::time::timeout(Duration::from_secs(3), child.wait()).await {
        Ok(s) => s,
        Err(_) => {
            unsafe { libc::kill(-pgid, libc::SIGKILL) };
            child.wait().await
        }
    };
    // Leftover members of the group (e.g. backgrounded children) go too.
    unsafe { libc::kill(-pgid, libc::SIGKILL) };
    res
}

async fn pipe(mut r: impl AsyncRead + Unpin, stream: Stream, out: mpsc::Sender<Response>) {
    let mut buf = vec![0u8; proto::CHUNK];
    loop {
        match r.read(&mut buf).await {
            Ok(0) | Err(_) => return,
            Ok(n) => {
                let resp = Response::Output { stream, data_b64: proto::b64enc(&buf[..n]) };
                if out.send(resp).await.is_err() {
                    return;
                }
            }
        }
    }
}

fn read_codes_from_stdin() -> Result<Vec<String>> {
    use std::io::{BufRead, IsTerminal};
    if std::io::stdin().is_terminal() {
        eprintln!("Paste the join code (mj1_...), then press Enter:");
    }
    let mut codes = Vec::new();
    for line in std::io::stdin().lock().lines() {
        let line = line?;
        codes.extend(line.split([',', ' ']).map(str::trim).filter(|c| !c.is_empty()).map(String::from));
        if std::io::stdin().is_terminal() && !codes.is_empty() {
            break;
        }
    }
    if codes.is_empty() {
        bail!("no join code given (pass it as an argument or on stdin)");
    }
    Ok(codes)
}

fn host_info() -> HostInfo {
    let hostname = std::fs::read_to_string("/proc/sys/kernel/hostname")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "unknown".into());
    let os = std::fs::read_to_string("/etc/os-release")
        .ok()
        .and_then(|s| {
            s.lines()
                .find_map(|l| l.strip_prefix("PRETTY_NAME="))
                .map(|v| v.trim_matches('"').to_string())
        })
        .unwrap_or_else(|| std::env::consts::OS.into());
    HostInfo {
        hostname,
        os,
        arch: std::env::consts::ARCH.into(),
        // SAFETY: geteuid has no preconditions.
        uid: unsafe { libc::geteuid() },
        agent_version: proto::VERSION.into(),
        pubkey: String::new(),
        proofs: Vec::new(),
    }
}
