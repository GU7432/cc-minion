//! `minion agent`: runs on a server, dials the master and executes its commands.
//! Writes nothing to disk except a private temp directory (for background jobs) that is
//! removed on exit.

use std::collections::HashMap;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Result, anyhow, bail};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::process::Command;
use tokio::sync::{Notify, mpsc};

use crate::wire::{self, ExitStatus, HandshakeError, HostInfo, JoinCode, Stream, ToAgent, ToMaster};

macro_rules! log {
    ($($t:tt)*) => { eprintln!("[minion agent] {}", format!($($t)*)) };
}

enum StdinMsg {
    Data(Vec<u8>),
    End,
}

struct Running {
    cancel: Arc<Notify>,
    stdin: Option<mpsc::Sender<StdinMsg>>,
}

type RunningMap = Arc<Mutex<HashMap<u64, Running>>>;

pub async fn run(code: String) -> Result<()> {
    let code = read_code(code)?;
    let tmp = make_private_tmp()?;
    let result = tokio::select! {
        r = serve(&code, &tmp) => r,
        _ = shutdown_signal() => { log!("stopping"); Ok(()) }
    };
    let _ = std::fs::remove_dir_all(&tmp);
    result
}

fn read_code(arg: String) -> Result<JoinCode> {
    let text = if arg.is_empty() || arg == "-" {
        use std::io::{BufRead, IsTerminal};
        if std::io::stdin().is_terminal() {
            eprintln!("Paste the join code (mj2_...), then press Enter:");
        }
        let mut line = String::new();
        std::io::stdin().lock().read_line(&mut line)?;
        line
    } else {
        log!("note: a join code on the command line is visible to other users via `ps`; prefer: echo '<code>' | sudo ./minion agent -");
        arg
    };
    JoinCode::decode(&text)
}

/// A fresh 0700 directory; `create_dir` fails if the path exists, so nobody can plant it.
fn make_private_tmp() -> Result<PathBuf> {
    use std::os::unix::fs::DirBuilderExt;
    let dir = std::env::temp_dir().join(format!("minion-{}", wire::b64(&wire::random32())[..12].replace(['/', '+'], "x")));
    std::fs::DirBuilder::new().mode(0o700).create(&dir)?;
    Ok(dir)
}

async fn shutdown_signal() {
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).expect("signal");
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = term.recv() => {}
    }
}

async fn serve(code: &JoinCode, tmp: &Path) -> Result<()> {
    let info = host_info();
    if info.uid != 0 {
        log!("not running as root (uid {}): commands run without root privileges", info.uid);
    }
    log!("'{}' connecting to {}", code.name, code.addr);
    let mut backoff = Duration::from_secs(1);
    loop {
        match session(code, &info, tmp).await {
            Ok(()) => log!("disconnected from master"),
            Err(HandshakeError::Rejected(why)) => bail!("{why}"),
            Err(HandshakeError::Io(e)) => log!("connection error: {e:#}"),
        }
        if SESSION_OK.swap(false, std::sync::atomic::Ordering::Relaxed) {
            backoff = Duration::from_secs(1);
        }
        log!("reconnecting in {}s", backoff.as_secs());
        tokio::time::sleep(backoff).await;
        backoff = (backoff * 2).min(Duration::from_secs(30));
    }
}

static SESSION_OK: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

async fn session(code: &JoinCode, info: &HostInfo, tmp: &Path) -> Result<(), HandshakeError> {
    let io = HandshakeError::Io;
    let mut tcp = tokio::time::timeout(Duration::from_secs(10), TcpStream::connect(&code.addr))
        .await
        .map_err(|_| io(anyhow!("timed out connecting to {}", code.addr)))?
        .map_err(|e| io(anyhow!("connecting to {}: {e}", code.addr)))?;
    tcp.set_nodelay(true).ok();
    let (mut tx, mut rx) = tokio::time::timeout(Duration::from_secs(10), wire::agent_handshake(&mut tcp, code))
        .await
        .map_err(|_| io(anyhow!("handshake timed out")))??;
    SESSION_OK.store(true, std::sync::atomic::Ordering::Relaxed);
    log!("connected to master as '{}'", code.name);

    let (mut r, mut w) = tcp.into_split();
    // Bounded: output faster than the link is slowed through the command's pipe.
    let (out_tx, mut out_rx) = mpsc::channel::<ToMaster>(256);
    out_tx.send(ToMaster::Hello { info: info.clone() }).await.ok();
    let running: RunningMap = Arc::default();
    let idle = Duration::from_secs(wire::IDLE_SECS);

    let result: Result<()> = async {
        loop {
            tokio::select! {
                Some(m) = out_rx.recv() => wire::write_frame(&mut w, &tx.seal(&m)).await?,
                f = tokio::time::timeout(idle, wire::read_frame(&mut r)) => {
                    let body = f.map_err(|_| anyhow!("master silent for {}s", wire::IDLE_SECS))??;
                    let msg: ToAgent = rx.open(&body)?;
                    handle(msg, &out_tx, &running, tmp).await;
                }
            }
        }
    }
    .await;

    // Link gone: commands still waiting for stdin can't get the rest of it, so stop them
    // rather than let them see a truncated input; others run to completion.
    for r in running.lock().unwrap().values() {
        if r.stdin.is_some() {
            r.cancel.notify_one();
        }
    }
    result.map_err(io)
}

async fn handle(msg: ToAgent, out: &mpsc::Sender<ToMaster>, running: &RunningMap, tmp: &Path) {
    match msg {
        ToAgent::Ping => {
            let _ = out.send(ToMaster::Pong).await;
        }
        ToAgent::Exec { id, cmd, timeout_secs, cwd, stdin } => {
            let cancel = Arc::new(Notify::new());
            let (stdin_tx, stdin_rx) = if stdin {
                let (t, r) = mpsc::channel(16);
                (Some(t), Some(r))
            } else {
                (None, None)
            };
            let accepted = {
                let mut map = running.lock().unwrap();
                let ok = !map.contains_key(&id) && map.len() < 256;
                if ok {
                    map.insert(id, Running { cancel: cancel.clone(), stdin: stdin_tx });
                }
                ok
            };
            if !accepted {
                let _ = out.send(ToMaster::Error { id, message: "busy or duplicate id".into() }).await;
                return;
            }
            log!("exec #{id}: {cmd}");
            let (out, running, tmp) = (out.clone(), running.clone(), tmp.to_path_buf());
            tokio::spawn(async move {
                let msg = exec(id, &cmd, timeout_secs, cwd, stdin_rx, &out, cancel, &tmp).await;
                log!("done #{id}: {}", match &msg {
                    ToMaster::Exit { status, .. } => format!("status {}", status.status()),
                    ToMaster::Error { message, .. } => message.clone(),
                    _ => String::new(),
                });
                running.lock().unwrap().remove(&id);
                let _ = out.send(msg).await;
            });
        }
        ToAgent::Stdin { id, data } => {
            let tx = running.lock().unwrap().get(&id).and_then(|r| r.stdin.clone());
            if let (Some(tx), Ok(d)) = (tx, wire::unb64(&data)) {
                let _ = tx.send(StdinMsg::Data(d)).await;
            }
        }
        ToAgent::StdinEnd { id } => {
            let tx = running.lock().unwrap().get_mut(&id).and_then(|r| r.stdin.take());
            if let Some(tx) = tx {
                let _ = tx.send(StdinMsg::End).await;
            }
        }
        ToAgent::Cancel { id } => {
            if let Some(r) = running.lock().unwrap().get(&id) {
                r.cancel.notify_one();
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn exec(
    id: u64,
    cmd: &str,
    timeout_secs: Option<u64>,
    cwd: Option<String>,
    stdin: Option<mpsc::Receiver<StdinMsg>>,
    out: &mpsc::Sender<ToMaster>,
    cancel: Arc<Notify>,
    tmp: &Path,
) -> ToMaster {
    let mut c = Command::new("/bin/sh");
    c.arg("-c")
        .arg(cmd)
        .stdin(if stdin.is_some() { Stdio::piped() } else { Stdio::null() })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env("MINION_TMP", tmp)
        // own process group, so timeout/cancel can stop everything it started
        .process_group(0)
        .kill_on_drop(true);
    if let Some(d) = &cwd {
        c.current_dir(d);
    }
    let start = Instant::now();
    let mut child = match c.spawn() {
        Ok(ch) => ch,
        Err(e) => return ToMaster::Error { id, message: format!("spawn failed: {e}") },
    };
    let pid = child.id().unwrap_or(0);
    let _ = out.send(ToMaster::Started { id, pid }).await;

    // stdin: EOF only after an explicit End (which arrived authenticated); if the sender
    // goes away without it, keep the pipe open until the process is stopped.
    let writer = match (stdin, child.stdin.take()) {
        (Some(mut rx), Some(mut si)) => Some(tokio::spawn(async move {
            loop {
                match rx.recv().await {
                    Some(StdinMsg::Data(d)) => {
                        if si.write_all(&d).await.is_err() {
                            return;
                        }
                    }
                    Some(StdinMsg::End) => return, // drops `si`: EOF
                    None => std::future::pending::<()>().await,
                }
            }
        })),
        _ => None,
    };
    let r_out = tokio::spawn(pipe(child.stdout.take().unwrap(), Stream::Stdout, id, out.clone()));
    let r_err = tokio::spawn(pipe(child.stderr.take().unwrap(), Stream::Stderr, id, out.clone()));

    let deadline = async {
        match timeout_secs.filter(|t| *t > 0) {
            Some(t) => tokio::time::sleep(Duration::from_secs(t)).await,
            None => std::future::pending().await,
        }
    };
    let mut timed_out = false;
    let status = tokio::select! {
        s = child.wait() => s,
        _ = deadline => { timed_out = true; terminate(pid, &mut child).await }
        _ = cancel.notified() => terminate(pid, &mut child).await,
    };
    if let Some(w) = writer {
        w.abort();
    }
    // Background children (`foo &`) can keep the pipes open; don't wait on them forever.
    for r in [r_out, r_err] {
        let abort = r.abort_handle();
        if tokio::time::timeout(Duration::from_secs(2), r).await.is_err() {
            abort.abort();
        }
    }
    match status {
        Ok(s) => ToMaster::Exit {
            id,
            status: ExitStatus {
                code: s.code(),
                signal: s.signal(),
                timed_out,
                duration_ms: start.elapsed().as_millis() as u64,
            },
        },
        Err(e) => ToMaster::Error { id, message: format!("wait failed: {e}") },
    }
}

/// SIGTERM the process group, SIGKILL after 3 s.
async fn terminate(pid: u32, child: &mut tokio::process::Child) -> std::io::Result<std::process::ExitStatus> {
    let pg = -(pid as libc::pid_t);
    // SAFETY: kill(2) on the process group created with process_group(0).
    unsafe { libc::kill(pg, libc::SIGTERM) };
    let res = match tokio::time::timeout(Duration::from_secs(3), child.wait()).await {
        Ok(s) => s,
        Err(_) => {
            unsafe { libc::kill(pg, libc::SIGKILL) };
            child.wait().await
        }
    };
    unsafe { libc::kill(pg, libc::SIGKILL) };
    res
}

async fn pipe(mut r: impl AsyncRead + Unpin, stream: Stream, id: u64, out: mpsc::Sender<ToMaster>) {
    let mut buf = vec![0u8; wire::CHUNK];
    loop {
        match r.read(&mut buf).await {
            Ok(0) | Err(_) => return,
            Ok(n) => {
                if out.send(ToMaster::Output { id, stream, data: wire::b64(&buf[..n]) }).await.is_err() {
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
        .and_then(|s| s.lines().find_map(|l| l.strip_prefix("PRETTY_NAME=")).map(|v| v.trim_matches('"').to_string()))
        .unwrap_or_else(|| std::env::consts::OS.into());
    HostInfo {
        hostname,
        os,
        arch: std::env::consts::ARCH.into(),
        // SAFETY: geteuid has no preconditions.
        uid: unsafe { libc::geteuid() },
        version: wire::VERSION.into(),
    }
}
