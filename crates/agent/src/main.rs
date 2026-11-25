//! minion-agent: a single static binary you run on a server. It dials out to the hub
//! and executes commands it receives. No install, no config files, no daemon setup.

use std::collections::HashMap;
use std::os::unix::process::ExitStatusExt;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Result, anyhow, bail};
use clap::Parser;
use futures_util::{SinkExt, StreamExt};
use proto::{AgentToHub, Hello, HostInfo, HubToAgent, Request, Response, Stream};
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
    /// Name this host registers under (default: system hostname).
    #[arg(long, env = "MINION_NAME")]
    name: Option<String>,
    /// Extra CA certificate (PEM) to trust for the hub's TLS certificate.
    #[arg(long, env = "MINION_CA")]
    ca: Option<String>,
}

type Running = Arc<Mutex<HashMap<u64, Arc<Notify>>>>;

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();
    let args = Args::parse();
    let info = host_info();
    let name = args.name.clone().unwrap_or_else(|| info.hostname.clone());
    if info.uid != 0 {
        warn!("not running as root (uid {}): commands will run without root privileges", info.uid);
    }
    info!(%name, hub = %args.hub, "minion-agent {} starting", proto::VERSION);

    let mut backoff = Duration::from_secs(1);
    loop {
        tokio::select! {
            res = session(&args, &name, &info) => match res {
                Ok(()) => info!("disconnected from hub"),
                Err(e) => {
                    if format!("{e:#}").contains("hub rejected us") {
                        error!("{e:#}");
                    } else {
                        warn!("connection error: {e:#}");
                    }
                }
            },
            _ = tokio::signal::ctrl_c() => {
                info!("interrupted, exiting");
                return Ok(());
            }
        }
        // `session` resets this to 1s after a successful handshake via the shared cell below.
        if SESSION_OK.swap(false, std::sync::atomic::Ordering::Relaxed) {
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

static SESSION_OK: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

async fn session(args: &Args, name: &str, info: &HostInfo) -> Result<()> {
    let mut ws = proto::ws::connect(&args.hub, args.ca.as_deref()).await?;
    let hub_version = proto::ws::handshake(
        &mut ws,
        &Hello::Agent { token: args.token.clone(), name: name.into(), info: info.clone() },
    )
    .await?;
    SESSION_OK.store(true, std::sync::atomic::Ordering::Relaxed);
    info!(hub_version, "connected to hub as '{name}'");

    let (mut sink, mut stream) = ws.split();
    // Bounded: a command producing output faster than the link can carry is slowed
    // down through its pipe instead of buffering unboundedly in memory.
    let (out_tx, mut out_rx) = mpsc::channel::<Message>(256);
    let running: Running = Arc::default();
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
                handle(msg, &out_tx, &running);
            }
            _ = ping.tick() => {
                if last_seen.elapsed() > idle { bail!("hub idle timeout"); }
                sink.send(Message::Ping(Default::default())).await?;
            }
        }
    }
}

fn handle(msg: HubToAgent, out: &mpsc::Sender<Message>, running: &Running) {
    match msg {
        HubToAgent::FromClient { chan, payload } => {
            let req: Request = match serde_json::from_value(payload) {
                Ok(r) => r,
                Err(e) => {
                    reply_and_close(out, chan, Response::Error { message: format!("bad request: {e}") });
                    return;
                }
            };
            match req {
                Request::Exec { cmd, timeout_secs, cwd, stdin_b64 } => {
                    let cancel = Arc::new(Notify::new());
                    {
                        let mut r = running.lock().unwrap();
                        if r.contains_key(&chan) {
                            drop(r);
                            reply_and_close(out, chan, Response::Error {
                                message: "channel already running a command".into(),
                            });
                            return;
                        }
                        r.insert(chan, cancel.clone());
                    }
                    let (out, running) = (out.clone(), running.clone());
                    tokio::spawn(async move {
                        exec(chan, cmd, timeout_secs, cwd, stdin_b64, &out, cancel).await;
                        running.lock().unwrap().remove(&chan);
                        let _ = out.send(proto::ws::encode(&AgentToHub::Close { chan })).await;
                    });
                }
                Request::Cancel => cancel(running, chan),
            }
        }
        HubToAgent::Closed { chan } => cancel(running, chan),
    }
}

fn cancel(running: &Running, chan: u64) {
    if let Some(n) = running.lock().unwrap().get(&chan) {
        n.notify_one();
    }
}

fn reply_and_close(out: &mpsc::Sender<Message>, chan: u64, resp: Response) {
    let out = out.clone();
    tokio::spawn(async move {
        send(&out, chan, resp).await;
        let _ = out.send(proto::ws::encode(&AgentToHub::Close { chan })).await;
    });
}

async fn send(out: &mpsc::Sender<Message>, chan: u64, resp: Response) {
    let payload = serde_json::to_value(resp).expect("serializable");
    // If the hub link is gone the output is dropped; the command keeps running.
    let _ = out.send(proto::ws::encode(&AgentToHub::ToClient { chan, payload })).await;
}

async fn exec(
    chan: u64,
    cmd: String,
    timeout_secs: Option<u64>,
    cwd: Option<String>,
    stdin_b64: Option<String>,
    out: &mpsc::Sender<Message>,
    cancel: Arc<Notify>,
) {
    let stdin = match stdin_b64.as_deref().map(proto::b64dec).transpose() {
        Ok(s) => s,
        Err(e) => return send(out, chan, Response::Error { message: format!("bad stdin: {e}") }).await,
    };
    info!(chan, cwd = cwd.as_deref().unwrap_or("-"), "exec: {cmd}");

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
        Err(e) => return send(out, chan, Response::Error { message: format!("spawn failed: {e}") }).await,
    };
    let pid = child.id().unwrap_or(0);
    send(out, chan, Response::Started { pid }).await;

    if let (Some(data), Some(mut si)) = (stdin, child.stdin.take()) {
        tokio::spawn(async move {
            let _ = si.write_all(&data).await;
            // dropping `si` closes the pipe -> EOF for the command
        });
    }
    let r_out = tokio::spawn(pipe(child.stdout.take().unwrap(), Stream::Stdout, chan, out.clone()));
    let r_err = tokio::spawn(pipe(child.stderr.take().unwrap(), Stream::Stderr, chan, out.clone()));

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
            warn!(chan, "timeout, killing process group {pid}");
            terminate(pid, &mut child).await
        }
        _ = cancel.notified() => {
            info!(chan, "cancelled, killing process group {pid}");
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
    info!(chan, "done: {resp:?}");
    send(out, chan, resp).await;
}

/// SIGTERM the whole process group, then SIGKILL after 3 seconds.
async fn terminate(pid: u32, child: &mut tokio::process::Child) -> std::io::Result<std::process::ExitStatus> {
    let pgid = pid as libc::pid_t;
    // SAFETY: plain kill(2) on the process group we created with process_group(0).
    unsafe { libc::kill(-pgid, libc::SIGTERM) };
    match tokio::time::timeout(Duration::from_secs(3), child.wait()).await {
        Ok(s) => {
            unsafe { libc::kill(-pgid, libc::SIGKILL) };
            s
        }
        Err(_) => {
            unsafe { libc::kill(-pgid, libc::SIGKILL) };
            child.wait().await
        }
    }
}

async fn pipe(mut r: impl AsyncRead + Unpin, stream: Stream, chan: u64, out: mpsc::Sender<Message>) {
    let mut buf = vec![0u8; 32 * 1024];
    loop {
        match r.read(&mut buf).await {
            Ok(0) | Err(_) => return,
            Ok(n) => {
                send(&out, chan, Response::Output { stream, data_b64: proto::b64enc(&buf[..n]) }).await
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
    }
}
