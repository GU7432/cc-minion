//! `minion agent`: runs on a server and executes commands until it is stopped. Each
//! connection runs one command; when the connection or the agent goes away, so does the
//! command. Keys live in memory only (each start makes a new access code) and nothing is
//! written to disk.

use std::net::SocketAddr;
use std::os::unix::process::ExitStatusExt;
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::process::{Child, ChildStdin, Command};
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::{Semaphore, mpsc, watch};

use crate::wire::{self, AgentKeys, ExitStatus, Rx, Stream, ToAgent, ToClient, Tx};

macro_rules! log {
    ($($t:tt)*) => { eprintln!("[minion agent] {}", format!($($t)*)) };
}

/// Unauthenticated connections allowed at once.
const UNAUTHED_MAX: usize = 64;
const AUTH_DEADLINE: Duration = Duration::from_secs(10);

pub async fn run(listen: SocketAddr) -> Result<()> {
    let tcp = TcpListener::bind(listen).await.with_context(|| format!("binding {listen}"))?;
    let keys = Arc::new(AgentKeys::generate()?);
    print_instructions(&keys, tcp.local_addr()?);
    tokio::select! {
        _ = accept(tcp, keys) => {}
        r = shutdown_signal() => r?,
    }
    log!("stopping");
    Ok(())
}

fn print_instructions(keys: &AgentKeys, listen: SocketAddr) {
    // SAFETY: geteuid has no preconditions.
    let uid = unsafe { libc::geteuid() };
    if uid != 0 {
        log!("not running as root (uid {uid}): commands run without root privileges");
    }
    log!("listening on {listen}; Ctrl+C to stop");
    let addr = match (listen.ip().is_unspecified(), listen.port()) {
        (true, wire::PORT) => "SERVER_ADDRESS".to_string(),
        (true, port) => format!("SERVER_ADDRESS:{port}"),
        (false, _) => listen.to_string(),
    };
    eprintln!(
        "\nOn the machine where Claude runs:\n\n    \
         MINION_CODE={} minion exec {addr} -- uname -a\n\n\
         Keep the code private: it lets its holder run commands here as uid {uid} until \
         this agent stops.\n",
        keys.code().encode(),
    );
}

async fn shutdown_signal() -> Result<()> {
    let mut int = signal(SignalKind::interrupt())?;
    let mut term = signal(SignalKind::terminate())?;
    // Closing the terminal stops the agent, unless it was started with nohup.
    let mut hup = if hangup_ignored() { None } else { Some(signal(SignalKind::hangup())?) };
    tokio::select! {
        _ = int.recv() => {}
        _ = term.recv() => {}
        _ = async { hup.as_mut().unwrap().recv().await }, if hup.is_some() => {}
    }
    Ok(())
}

fn hangup_ignored() -> bool {
    // SAFETY: only reads the current SIGHUP action into a valid struct.
    unsafe {
        let mut old: libc::sigaction = std::mem::zeroed();
        libc::sigaction(libc::SIGHUP, std::ptr::null(), &mut old) == 0 && old.sa_sigaction == libc::SIG_IGN
    }
}

// ------------------------------------------------------------------ connections

async fn accept(tcp: TcpListener, keys: Arc<AgentKeys>) {
    let unauthed = Arc::new(Semaphore::new(UNAUTHED_MAX));
    loop {
        let (s, addr) = match tcp.accept().await {
            Ok(c) => c,
            Err(e) => {
                // e.g. out of file descriptors; must not take the agent down
                log!("accept: {e}");
                tokio::time::sleep(Duration::from_millis(500)).await;
                continue;
            }
        };
        let Ok(permit) = unauthed.clone().try_acquire_owned() else { continue }; // drops the socket
        let keys = keys.clone();
        tokio::spawn(async move {
            let authed = tokio::time::timeout(AUTH_DEADLINE, authenticate(s, &keys)).await;
            drop(permit);
            match authed {
                Ok(Ok((s, tx, rx, first))) => {
                    if let Err(e) = serve(s, tx, rx, first, addr).await {
                        log!("{addr}: {e:#}");
                    }
                }
                Ok(Err(e)) => log!("rejected {addr}: {e:#}"),
                Err(_) => log!("rejected {addr}: handshake timed out"),
            }
        });
    }
}

async fn authenticate(mut s: TcpStream, keys: &AgentKeys) -> Result<(TcpStream, Tx, Rx, ToAgent)> {
    s.set_nodelay(true).ok();
    let (tx, mut rx) = wire::agent_handshake(&mut s, keys).await?;
    // This message decrypting proves a live client, not a replayed handshake.
    let body = wire::read_frame(&mut s, wire::FRAME_MAX).await?;
    let first = rx.open(&body)?;
    Ok((s, tx, rx, first))
}

/// Run the one command of an authenticated connection.
async fn serve(s: TcpStream, tx: Tx, mut rx: Rx, first: ToAgent, addr: SocketAddr) -> Result<()> {
    let ToAgent::Exec { cmd, timeout_secs, cwd, stdin } = first else { bail!("expected a command") };
    log!("{addr} runs: {cmd}");
    let (mut r, w) = s.into_split();
    // Bounded: output faster than the link is slowed through the command's pipe.
    let (out, out_rx) = mpsc::channel(64);
    let writer = tokio::spawn(send_all(w, tx, out_rx));

    let last = exec(&cmd, timeout_secs, cwd, stdin, &out, &mut r, &mut rx).await;
    match &last {
        ToClient::Exit { status } => log!("{addr} done: status {}", status.status()),
        ToClient::Error { message } => log!("{addr} failed: {message}"),
        _ => {}
    }
    let _ = out.send(last).await;
    drop(out); // the writer finishes once everything is sent
    let _ = writer.await;

    // Closing with unread input would reset the connection and could destroy the result
    // before the client has read it, so wait for the client to close first.
    let mut buf = vec![0u8; wire::CHUNK];
    let drain = async { while let Ok(1..) = r.read(&mut buf).await {} };
    let _ = tokio::time::timeout(Duration::from_secs(5), drain).await;
    Ok(())
}

async fn send_all(mut w: OwnedWriteHalf, mut tx: Tx, mut out: mpsc::Receiver<ToClient>) {
    let mut ping = tokio::time::interval(wire::PING);
    loop {
        let msg = tokio::select! {
            m = out.recv() => match m {
                Some(m) => m,
                None => return,
            },
            _ = ping.tick() => ToClient::Ping,
        };
        if wire::write_frame(&mut w, &tx.seal(&msg)).await.is_err() {
            return; // closes `out`, which `exec` notices
        }
    }
}

// ------------------------------------------------------------------ commands

/// Kills a command's process group when dropped (e.g. because the agent is stopping),
/// unless the command ended by itself: then what it left in the background may live on.
struct Group {
    pgid: libc::pid_t,
    armed: bool,
}

impl Group {
    fn kill(&self, sig: i32) {
        if self.pgid > 0 {
            // SAFETY: kill(2) on the process group created with process_group(0).
            unsafe { libc::kill(-self.pgid, sig) };
        }
    }
}

impl Drop for Group {
    fn drop(&mut self) {
        if self.armed {
            self.kill(libc::SIGKILL);
        }
    }
}

async fn exec(
    cmd: &str,
    timeout_secs: u64,
    cwd: Option<String>,
    stdin: bool,
    out: &mpsc::Sender<ToClient>,
    r: &mut OwnedReadHalf,
    rx: &mut Rx,
) -> ToClient {
    let mut c = Command::new("/bin/sh");
    c.arg("-c")
        .arg(cmd)
        .stdin(if stdin { Stdio::piped() } else { Stdio::null() })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env_remove("MINION_CODE")
        // own process group, so everything it started can be stopped together
        .process_group(0)
        .kill_on_drop(true);
    if let Some(d) = &cwd {
        c.current_dir(d);
    }
    let mut child = match c.spawn() {
        Ok(ch) => ch,
        Err(e) => return ToClient::Error { message: format!("cannot start the command: {e}") },
    };
    // Held until the command has ended: on a lost connection it must be stopped, not see
    // EOF and act on truncated input.
    let mut input = child.stdin.take();
    let mut group = Group { pgid: child.id().unwrap_or(0) as libc::pid_t, armed: true };
    let (exited_tx, exited) = watch::channel(false);
    let r_out = tokio::spawn(pipe(child.stdout.take().unwrap(), Stream::Stdout, out.clone(), exited.clone()));
    let r_err = tokio::spawn(pipe(child.stderr.take().unwrap(), Stream::Stderr, out.clone(), exited));

    let deadline = async {
        match timeout_secs {
            0 => std::future::pending().await,
            t => tokio::time::sleep(Duration::from_secs(t)).await,
        }
    };
    let mut timed_out = false;
    let mut lost = None;
    let mut status = tokio::select! {
        s = child.wait() => Some(s),
        _ = deadline => { timed_out = true; None }
        e = receive(r, rx, &mut input) => { lost = Some(e); None }
        _ = out.closed() => { lost = Some(anyhow!("cannot send")); None }
    };
    if status.is_none() {
        status = Some(terminate(&group, &mut child).await);
    }
    group.armed = false;
    let _ = exited_tx.send(true);
    if let Some(e) = lost {
        // Nobody is left to read the output.
        r_out.abort();
        r_err.abort();
        return ToClient::Error { message: format!("client gone, command stopped: {e:#}") };
    }
    let _ = tokio::join!(r_out, r_err);
    match status.unwrap() {
        Ok(s) => ToClient::Exit {
            status: ExitStatus { code: s.code(), signal: s.signal(), timed_out },
        },
        Err(e) => ToClient::Error { message: format!("wait failed: {e}") },
    }
}

/// Feed incoming stdin to the command; returns only when the connection fails. EOF is
/// passed on only for an explicit `StdinEnd` (which arrived authenticated).
async fn receive(r: &mut OwnedReadHalf, rx: &mut Rx, input: &mut Option<ChildStdin>) -> anyhow::Error {
    let result: Result<std::convert::Infallible> = async {
        loop {
            let body = wire::read_frame_or_idle(r).await?;
            match rx.open(&body)? {
                ToAgent::Stdin { data } => {
                    let data = wire::unb64(&data)?;
                    if let Some(si) = input
                        && si.write_all(&data).await.is_err()
                    {
                        *input = None; // the command closed its stdin
                    }
                }
                ToAgent::StdinEnd => *input = None,
                ToAgent::Ping => {}
                ToAgent::Exec { .. } => bail!("unexpected second command"),
            }
        }
    }
    .await;
    match result {
        Err(e) => e,
        Ok(never) => match never {},
    }
}

/// SIGTERM the process group, SIGKILL after 3 s.
async fn terminate(group: &Group, child: &mut Child) -> std::io::Result<std::process::ExitStatus> {
    group.kill(libc::SIGTERM);
    let ended = tokio::time::timeout(Duration::from_secs(3), child.wait()).await;
    group.kill(libc::SIGKILL);
    match ended {
        Ok(s) => s,
        Err(_) => child.wait().await,
    }
}

/// Forward output until EOF. Background children (`foo &`) can keep the pipe open after
/// the command exits; from then on only forward what is already in the pipe. Waiting for
/// a slow client doesn't count, so its output isn't cut short.
async fn pipe(
    mut r: impl AsyncRead + Unpin,
    stream: Stream,
    out: mpsc::Sender<ToClient>,
    mut exited: watch::Receiver<bool>,
) {
    let mut buf = vec![0u8; wire::CHUNK];
    let mut done = false;
    let mut wait = Duration::from_millis(500);
    let mut left = 1usize << 20; // the largest usual pipe size
    while left > 0 {
        let n = if done {
            let t = Instant::now();
            let Ok(n) = tokio::time::timeout(wait, r.read(&mut buf)).await else { return };
            wait = wait.saturating_sub(t.elapsed());
            n
        } else {
            tokio::select! {
                n = r.read(&mut buf) => n,
                _ = exited.changed() => { done = true; continue }
            }
        };
        let Ok(n @ 1..) = n else { return };
        if out.send(ToClient::Output { stream, data: wire::b64(&buf[..n]) }).await.is_err() {
            return;
        }
        if done {
            left = left.saturating_sub(n);
        }
    }
}
