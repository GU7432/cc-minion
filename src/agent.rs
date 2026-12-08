//! `minion agent`: runs on a server and executes commands until it is stopped. Each
//! connection runs one command; when the connection or the agent goes away, so does the
//! command. Keys live in memory only (each start makes a new access code) and nothing is
//! written to disk.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::process::ChildStdin;
use tokio::sync::{Semaphore, broadcast, mpsc, watch};

use crate::jobs::{self, Event, Job, Jobs};
use crate::sys::{self, Group};
use crate::wire::{self, AgentKeys, ExitStatus, JobState, Rx, Stream, ToAgent, ToClient, Tx};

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
        _ = accept(tcp, keys, Arc::new(Jobs::new())) => {}
        r = sys::shutdown_signal() => r?,
    }
    log!("stopping");
    Ok(())
}

fn print_instructions(keys: &AgentKeys, listen: SocketAddr) {
    let (warning, who) = sys::identity();
    if let Some(w) = warning {
        log!("{w}");
    }
    log!("listening on {listen}; Ctrl+C to stop");
    let addr = match (listen.ip().is_unspecified(), listen.port()) {
        (true, wire::PORT) => "SERVER_ADDRESS".to_string(),
        (true, port) => format!("SERVER_ADDRESS:{port}"),
        (false, _) => listen.to_string(),
    };
    let shell = if cfg!(windows) { "\nCommands run in Windows PowerShell.\n" } else { "" };
    eprintln!(
        "\nOn the machine where Claude runs:\n\n    \
         MINION_CODE={} minion exec {addr} -- whoami\n{shell}\n\
         To watch what runs, live (with MINION_CODE set):  minion watch {addr}\n\n\
         Keep the code private: it lets its holder run commands here as {who} until \
         this agent stops.\n",
        keys.code().encode(),
    );
}

// ------------------------------------------------------------------ connections

async fn accept(tcp: TcpListener, keys: Arc<AgentKeys>, jobs: Arc<Jobs>) {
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
        let (keys, jobs) = (keys.clone(), jobs.clone());
        tokio::spawn(async move {
            let authed = tokio::time::timeout(AUTH_DEADLINE, authenticate(s, &keys)).await;
            drop(permit);
            match authed {
                Ok(Ok((s, tx, rx, first))) => {
                    if let Err(e) = serve(s, tx, rx, first, addr, jobs).await {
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

/// Answer the one request of an authenticated connection.
async fn serve(s: TcpStream, tx: Tx, mut rx: Rx, first: ToAgent, addr: SocketAddr, jobs: Arc<Jobs>) -> Result<()> {
    let (mut r, w) = s.into_split();
    // Bounded: output faster than the link is slowed through the command's pipe.
    let (out, out_rx) = mpsc::channel(64);
    let writer = tokio::spawn(send_all(w, tx, out_rx));

    // Errors go to the client as the last message.
    let last: Result<Option<ToClient>> = async { Ok(match first {
        ToAgent::Exec { cmd, timeout_secs, cwd, stdin, tty, detach } => {
            if detach && stdin {
                bail!("--stdin and --detach don't go together");
            }
            let job = jobs.create(cmd.clone(), detach, tty);
            let how = if detach { " (detached)" } else { "" };
            log!("{addr} runs job {}{how}: {cmd}", job.id);
            let _ = out.send(ToClient::Started { job: job.id }).await;
            let spec = Spec { cmd, timeout_secs, cwd, stdin, tty };
            if detach {
                tokio::spawn(async move {
                    let end = run_job(&job, spec, None).await;
                    finish(&job, end);
                });
                None
            } else {
                let end = run_job(&job, spec, Some(Link { out: &out, r: &mut r, rx: &mut rx })).await;
                finish(&job, end.clone());
                Some(match end {
                    JobState::Exited { status } => ToClient::Exit { status },
                    JobState::Failed { message } => ToClient::Error { message },
                    JobState::Running => unreachable!(),
                })
            }
        }
        ToAgent::List => Some(ToClient::Jobs { jobs: jobs.all().iter().map(|j| j.info()).collect() }),
        ToAgent::Logs { job, since, wait_secs } => {
            let job = find(&jobs, job)?;
            let mut no_input = None;
            tokio::select! {
                _ = job.wait_done(Duration::from_secs(wait_secs)) => {}
                e = receive(&mut r, &mut rx, &mut no_input) => return Err(e),
            }
            let v = job.view(since);
            for c in v.chunks {
                if out.send(ToClient::Output { stream: c.stream, data: wire::b64(&c.data) }).await.is_err() {
                    break;
                }
            }
            Some(ToClient::LogsEnd { job: job.info(), next: v.next, dropped: v.dropped })
        }
        ToAgent::Watch { job } => {
            log!("{addr} watches {}", job.map_or("all jobs".into(), |j| format!("job {j}")));
            let mut no_input = None;
            tokio::select! {
                r = watch(&jobs, job, &out) => r.err().map(|e| ToClient::Error { message: format!("{e:#}") }),
                _ = receive(&mut r, &mut rx, &mut no_input) => None,
            }
        }
        ToAgent::Kill { job } => {
            let job = find(&jobs, job)?;
            if !job.kill() {
                bail!("job {} has already ended", job.id);
            }
            log!("{addr} stops job {}", job.id);
            job.wait_done(Duration::from_secs(10)).await;
            Some(ToClient::Killed { job: job.info() })
        }
        _ => bail!("expected a request"),
    }) }
    .await;
    let last = last.unwrap_or_else(|e| {
        log!("{addr}: {e:#}");
        Some(ToClient::Error { message: format!("{e:#}") })
    });
    if let Some(last) = last {
        let _ = out.send(last).await;
    }
    drop(out); // the writer finishes once everything is sent
    let _ = writer.await;

    // Closing with unread input would reset the connection and could destroy the result
    // before the client has read it, so wait for the client to close first.
    let mut buf = vec![0u8; wire::CHUNK];
    let drain = async { while let Ok(1..) = r.read(&mut buf).await {} };
    let _ = tokio::time::timeout(Duration::from_secs(5), drain).await;
    Ok(())
}

fn find(jobs: &Jobs, id: u64) -> Result<Arc<Job>> {
    jobs.get(id).ok_or_else(|| {
        anyhow!("no job {id} on this agent (ended jobs are forgotten after {} minutes)", jobs::KEEP_ENDED.as_secs() / 60)
    })
}

fn finish(job: &Arc<Job>, end: JobState) {
    match &end {
        JobState::Exited { status } => log!("job {} done: status {}", job.id, status.status()),
        JobState::Failed { message } => log!("job {} failed: {message}", job.id),
        JobState::Running => {}
    }
    job.finish(end);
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

/// Send what jobs do: first what is going on now, then events as they come. With `only`,
/// just that job, until it ends.
async fn watch(jobs: &Jobs, only: Option<u64>, out: &mpsc::Sender<ToClient>) -> Result<()> {
    let send = |m| async { out.send(m).await.map_err(|_| anyhow!("client gone")) };
    let mut events = jobs.subscribe();
    let list = match only {
        Some(id) => vec![find(jobs, id)?],
        None => jobs.all(),
    };
    // Where each job stood when we looked, so events from before then aren't sent twice.
    let mut seen = HashMap::new();
    for job in list {
        let v = job.view(None);
        seen.insert(job.id, (v.next, v.ended));
        if v.ended && only.is_none() {
            continue;
        }
        send(ToClient::JobStart { job: job.info() }).await?;
        for c in v.chunks {
            send(ToClient::JobOutput { job: job.id, stream: c.stream, data: wire::b64(&c.data) }).await?;
        }
        if v.ended {
            return send(ToClient::JobEnd { job: job.info() }).await;
        }
    }
    let wanted = |id: u64| only.is_none_or(|o| o == id);
    loop {
        match events.recv().await {
            Ok(Event::Start(job)) if wanted(job.id) && !seen.contains_key(&job.id) => {
                send(ToClient::JobStart { job: job.info() }).await?;
            }
            Ok(Event::Output { job, chunk }) if wanted(job) && seen.get(&job).is_none_or(|s| chunk.offset >= s.0) => {
                send(ToClient::JobOutput { job, stream: chunk.stream, data: wire::b64(&chunk.data) }).await?;
            }
            Ok(Event::End(job)) if wanted(job.id) && !seen.get(&job.id).is_some_and(|s| s.1) => {
                send(ToClient::JobEnd { job: job.info() }).await?;
                if only.is_some() {
                    return Ok(());
                }
            }
            Ok(_) => {}
            Err(broadcast::error::RecvError::Lagged(n)) => send(ToClient::Lagged { events: n }).await?,
            Err(broadcast::error::RecvError::Closed) => return Ok(()),
        }
    }
}

// ------------------------------------------------------------------ commands

struct Spec {
    cmd: String,
    timeout_secs: u64,
    cwd: Option<String>,
    stdin: bool,
    tty: bool,
}

/// The connection of a command that isn't detached: it gets the output and feeds stdin,
/// and the command is stopped when it goes away.
struct Link<'a> {
    out: &'a mpsc::Sender<ToClient>,
    r: &'a mut OwnedReadHalf,
    rx: &'a mut Rx,
}

async fn run_job(job: &Arc<Job>, spec: Spec, link: Option<Link<'_>>) -> JobState {
    let failed = |message| JobState::Failed { message };
    let (stdout, terminal) = if spec.tty {
        match sys::pty() {
            Ok((slave, master)) => (slave, Some(master)),
            Err(e) => return failed(format!("cannot make a terminal: {e:#}")),
        }
    } else {
        (Stdio::piped(), None)
    };
    // `c` holds our copy of the terminal's command side; it must close for EOF to come.
    let mut child = {
        let mut c = sys::shell(&spec.cmd);
        c.stdin(if spec.stdin { Stdio::piped() } else { Stdio::null() })
            .stdout(stdout)
            .stderr(Stdio::piped())
            .env_remove("MINION_CODE")
            .kill_on_drop(true);
        if spec.tty {
            // No colours, progress bars or pagers waiting for a key.
            for (k, v) in [("TERM", "dumb"), ("PAGER", "cat"), ("GIT_PAGER", "cat"), ("SYSTEMD_PAGER", "cat")] {
                c.env(k, v);
            }
        }
        if let Some(d) = &spec.cwd {
            c.current_dir(d);
        }
        match c.spawn() {
            Ok(ch) => ch,
            Err(e) => return failed(format!("cannot start the command: {e}")),
        }
    };
    let stdout: Box<dyn AsyncRead + Unpin + Send> = match terminal {
        Some(t) => t,
        None => Box::new(child.stdout.take().unwrap()),
    };
    // Held until the command has ended: on a lost connection it must be stopped, not see
    // EOF and act on truncated input.
    let mut input = child.stdin.take();
    let mut group = Group::new(&child);
    let (exited_tx, exited) = watch::channel(false);
    let out = link.as_ref().map(|l| l.out.clone());
    let r_out = tokio::spawn(pipe(stdout, Stream::Stdout, job.clone(), out.clone(), exited.clone()));
    let r_err = tokio::spawn(pipe(child.stderr.take().unwrap(), Stream::Stderr, job.clone(), out, exited));

    let deadline = async {
        match spec.timeout_secs {
            0 => std::future::pending().await,
            t => tokio::time::sleep(Duration::from_secs(t)).await,
        }
    };
    let mut kill = job.kill_requested();
    let killed = async {
        let _ = kill.wait_for(|k| *k).await;
    };
    let client = async {
        match link {
            Some(l) => tokio::select! {
                e = receive(l.r, l.rx, &mut input) => e,
                _ = l.out.closed() => anyhow!("cannot send"),
            },
            None => std::future::pending().await,
        }
    };
    let (mut timed_out, mut stopped, mut lost) = (false, false, None);
    let mut status = tokio::select! {
        s = child.wait() => Some(s),
        _ = deadline => { timed_out = true; None }
        _ = killed => { stopped = true; None }
        e = client => { lost = Some(e); None }
    };
    if status.is_none() {
        status = Some(group.terminate(&mut child).await);
    }
    group.disarm();
    let _ = exited_tx.send(true);
    if let Some(e) = lost {
        // Nobody is left to read the output.
        r_out.abort();
        r_err.abort();
        return failed(format!("client gone, command stopped: {e:#}"));
    }
    let _ = tokio::join!(r_out, r_err);
    match status.unwrap() {
        Ok(s) => JobState::Exited {
            status: ExitStatus { code: s.code(), signal: sys::signal_of(&s), timed_out, killed: stopped },
        },
        Err(e) => failed(format!("wait failed: {e}")),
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
                _ => bail!("unexpected second request"),
            }
        }
    }
    .await;
    match result {
        Err(e) => e,
        Ok(never) => match never {},
    }
}

/// Keep and forward output until EOF. Background children (`foo &`) can keep the pipe open after
/// the command exits; from then on only forward what is already in the pipe. Waiting for
/// a slow client doesn't count, so its output isn't cut short.
async fn pipe(
    mut r: impl AsyncRead + Unpin,
    stream: Stream,
    job: Arc<Job>,
    mut out: Option<mpsc::Sender<ToClient>>,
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
        job.append(stream, &buf[..n]);
        if let Some(o) = &out
            && o.send(ToClient::Output { stream, data: wire::b64(&buf[..n]) }).await.is_err()
        {
            out = None;
        }
        if done {
            left = left.saturating_sub(n);
        }
    }
}
