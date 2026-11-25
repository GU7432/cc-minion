//! minion-agent: a single static binary you run on a server. It dials out to the hub
//! and executes commands from authorized clients. No install, no daemon setup.
//!
//! Every channel is end-to-end encrypted with Noise IK; only clients whose public key
//! was passed with `--allow` can complete the handshake.

use std::collections::HashMap;
use std::os::unix::process::ExitStatusExt;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use clap::Parser;
use futures_util::{SinkExt, StreamExt};
use proto::e2e::{self, Frame, Keypair};
use proto::{AgentToHub, Hello, HostInfo, HubToAgent, Request, Response, Stream};
use serde_json::Value;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;
use tokio::sync::{Notify, mpsc};
use tokio_tungstenite::tungstenite::Message;
use tracing::{error, info, warn};

#[derive(Parser)]
#[command(version, about = "minion agent: run on a server, connects out to a minion hub")]
struct Args {
    /// Hub URL, e.g. wss://hub.example.com:8443
    #[arg(long, env = "MINION_HUB")]
    hub: String,
    /// Agent enrollment token configured on the hub.
    #[arg(long, env = "MINION_AGENT_TOKEN", hide_env_values = true)]
    token: String,
    /// Client public key allowed to run commands (from `minion key`). Repeatable,
    /// or comma-separated in MINION_ALLOW.
    #[arg(long = "allow", env = "MINION_ALLOW", value_delimiter = ',', required = true)]
    allow: Vec<String>,
    /// Name this host registers under (default: system hostname).
    #[arg(long, env = "MINION_NAME")]
    name: Option<String>,
    /// Agent private key file; created on first run.
    /// [default: ~/.config/minion/agent.key]
    #[arg(long, env = "MINION_KEY")]
    key: Option<PathBuf>,
    /// Extra CA certificate (PEM) to trust for the hub's TLS certificate.
    #[arg(long, env = "MINION_CA")]
    ca: Option<String>,
}

struct Ctx {
    key: Keypair,
    allowed: Vec<Vec<u8>>,
}

enum Inbound {
    Frame(Value),
    /// The client end of the channel went away (cancel / disconnect).
    Closed,
}

type Chans = Arc<Mutex<HashMap<u64, mpsc::UnboundedSender<Inbound>>>>;

static SESSION_OK: AtomicBool = AtomicBool::new(false);

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();
    let args = Args::parse();

    let allowed = args
        .allow
        .iter()
        .map(|k| e2e::parse_pubkey(k))
        .collect::<Result<Vec<_>>>()
        .context("--allow")?;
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
    let name = args.name.clone().unwrap_or_else(|| info.hostname.clone());
    if info.uid != 0 {
        warn!("not running as root (uid {}): commands will run without root privileges", info.uid);
    }
    info!(%name, hub = %args.hub, allowed_clients = allowed.len(), "minion-agent {} starting", proto::VERSION);
    info!("agent public key: {}  (pin on the client: minion trust {name} {})", info.pubkey, info.pubkey);

    let ctx = Arc::new(Ctx { key, allowed });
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
    let mut ws = proto::ws::connect(&args.hub, args.ca.as_deref()).await?;
    let hub_version = proto::ws::handshake(
        &mut ws,
        &Hello::Agent { token: args.token.clone(), name: name.into(), info: info.clone() },
    )
    .await?;
    SESSION_OK.store(true, Ordering::Relaxed);
    info!(hub_version, "connected to hub as '{name}'");

    let (mut sink, mut stream) = ws.split();
    // Bounded: a command producing output faster than the link can carry is slowed
    // down through its pipe instead of buffering unboundedly in memory.
    let (out_tx, mut out_rx) = mpsc::channel::<Message>(256);
    let chans: Chans = Arc::default();
    let mut ping = tokio::time::interval(Duration::from_secs(proto::PING_INTERVAL_SECS));
    let idle = Duration::from_secs(proto::IDLE_TIMEOUT_SECS);
    let mut last_seen = Instant::now();

    loop {
        tokio::select! {
            Some(m) = out_rx.recv() => sink.send(m).await?,
            inc = stream.next() => {
                let m = inc.ok_or_else(|| anyhow!("hub closed the connection"))??;
                last_seen = Instant::now();
                if let Message::Close(_) = m { return Ok(()); }
                let Some(msg) = proto::ws::decode::<HubToAgent>(&m)? else { continue };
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

fn route(msg: HubToAgent, out: &mpsc::Sender<Message>, chans: &Chans, ctx: &Arc<Ctx>) {
    match msg {
        HubToAgent::FromClient { chan, payload } => {
            let mut map = chans.lock().unwrap();
            let tx = map.entry(chan).or_insert_with(|| {
                let (tx, rx) = mpsc::unbounded_channel();
                let (out, chans, ctx) = (out.clone(), chans.clone(), ctx.clone());
                tokio::spawn(async move {
                    channel(chan, rx, &out, &ctx).await;
                    chans.lock().unwrap().remove(&chan);
                    let _ = out.send(proto::ws::encode(&AgentToHub::Close { chan })).await;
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

async fn send_frame(out: &mpsc::Sender<Message>, chan: u64, f: Frame) {
    // If the hub link is gone the frame is dropped; any command keeps running.
    let _ = out
        .send(proto::ws::encode(&AgentToHub::ToClient { chan, payload: f.to_value() }))
        .await;
}

/// One encrypted channel: handshake, then a single command.
async fn channel(chan: u64, mut rx: mpsc::UnboundedReceiver<Inbound>, out: &mpsc::Sender<Message>, ctx: &Ctx) {
    let Some(Inbound::Frame(first)) = rx.recv().await else { return };
    let (mut sess, client) = match e2e::respond(&ctx.key, first, &ctx.allowed) {
        Ok((s, client, reply)) => {
            send_frame(out, chan, reply).await;
            (s, client)
        }
        Err(e) => {
            warn!(chan, "rejected client: {e:#}");
            send_frame(out, chan, Frame::Error { message: format!("{e:#}") }).await;
            return;
        }
    };
    let client = e2e::fingerprint(&client);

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
                            let Some(tx) = resp_tx.take() else {
                                warn!(chan, "second Exec on one channel ignored");
                                continue;
                            };
                            let stdin_rx = stdin.then(|| {
                                let (t, r) = mpsc::channel(16);
                                stdin_tx = Some(t);
                                r
                            });
                            info!(chan, client, cwd = cwd.as_deref().unwrap_or("-"), "exec: {cmd}");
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
                    cancel.notify_one();
                    inbound_open = false;
                    stdin_tx = None;
                    if resp_tx.is_some() { return; } // never started
                }
                None => {
                    // Our hub link dropped: let the command finish, output is lost.
                    inbound_open = false;
                    stdin_tx = None;
                    if resp_tx.is_some() { return; }
                }
            },
            r = resp_rx.recv(), if resp_tx.is_none() => match r {
                Some(resp) => {
                    if let Response::Exit { .. } | Response::Error { .. } = &resp {
                        info!(chan, "done: {resp:?}");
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
    }
}
