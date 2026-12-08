//! The commands that dial an agent: `exec`, `ps`, `logs`, `watch`, `kill`. Each makes one
//! connection, sends one request and prints the answers. `session` is also what the MCP
//! server uses.

use std::io::{IsTerminal, Write};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::net::TcpStream;

use crate::wire::{self, AccessCode, ExitStatus, JobInfo, JobState, Rx, Stream, ToAgent, ToClient, Tx};

/// Time for connecting plus the handshake.
const DIAL_DEADLINE: Duration = Duration::from_secs(10);

pub async fn exec(
    host: &str,
    cmd: String,
    timeout_secs: u64,
    cwd: Option<String>,
    stdin: bool,
    tty: bool,
    detach: bool,
) -> Result<i32> {
    let first = ToAgent::Exec { cmd, timeout_secs, cwd, stdin, tty, detach };
    let input = stdin.then(|| Box::new(tokio::io::stdin()) as Input);
    let status = session(host, first, input, |m| match m {
        ToClient::Started { job } if detach => {
            let h = wire::clean(host, 100);
            println!("{job}");
            eprintln!(
                "minion: job {job} started. Output: `minion logs {h} {job} --wait 60`; \
                 stop it: `minion kill {h} {job}`"
            );
            Ok(Some(None))
        }
        ToClient::Started { .. } => Ok(None),
        ToClient::Output { stream, data } => output(stream, &data).map(|_| None),
        ToClient::Exit { status } => Ok(Some(Some(status))),
        m => unexpected(m),
    })
    .await?;
    let Some(status) = status else { return Ok(0) };
    if status.timed_out {
        eprintln!("minion: remote command timed out and was killed");
    } else if status.killed {
        eprintln!("minion: remote command was stopped by `minion kill`");
    }
    Ok(status.status().into())
}

pub async fn ps(host: &str) -> Result<i32> {
    let jobs = list(host).await?;
    if jobs.is_empty() {
        eprintln!("minion: no jobs");
    }
    print!("{}", jobs_table(&jobs));
    Ok(0)
}

pub(crate) async fn list(host: &str) -> Result<Vec<JobInfo>> {
    session(host, ToAgent::List, None, |m| match m {
        ToClient::Jobs { jobs } => Ok(Some(jobs)),
        m => unexpected(m),
    })
    .await
}

/// One line per job, plus its last line of output.
pub(crate) fn jobs_table(jobs: &[JobInfo]) -> String {
    let mut t = String::new();
    for j in jobs {
        let mut flags = String::new();
        if j.detached {
            flags.push_str(" [detached]");
        }
        if j.tty {
            flags.push_str(" [tty]");
        }
        t += &format!("{:>4}  {:<36}  {}{flags}\n", j.id, describe(j), command(&j.cmd, 200));
        if !j.last_line.is_empty() {
            t += &format!("      > {}\n", wire::clean(&j.last_line, 200));
        }
    }
    t
}

pub async fn logs(host: &str, job: u64, since: Option<u64>, wait_secs: u64) -> Result<i32> {
    let first = ToAgent::Logs { job, since, wait_secs };
    let (info, next, dropped) = session(host, first, None, |m| match m {
        ToClient::Output { stream, data } => output(stream, &data).map(|_| None),
        ToClient::LogsEnd { job, next, dropped } => Ok(Some((job, next, dropped))),
        m => unexpected(m),
    })
    .await?;
    if dropped > 0 {
        eprintln!("minion: {dropped} bytes of earlier output are no longer kept");
    }
    if let JobState::Running = info.state {
        let h = wire::clean(host, 100);
        eprintln!(
            "minion: job {job} is {}; more output: `minion logs {h} {job} --since {next} --wait 60`",
            describe(&info)
        );
    } else {
        eprintln!("minion: job {job} {}", describe(&info));
    }
    Ok(0)
}

pub async fn watch(host: &str, job: Option<u64>) -> Result<i32> {
    let mut p = Printer::new(job.is_none());
    let end = session(host, ToAgent::Watch { job }, None, |m| match m {
        ToClient::JobStart { job } => {
            p.line(job.id, &format!("$ {}  ({})", command(&job.cmd, 1000), describe(&job)));
            Ok(None)
        }
        ToClient::JobOutput { job, stream, data } => p.output(job, stream, &wire::unb64(&data)?).map(|_| None),
        ToClient::JobEnd { job: info } => {
            p.line(info.id, &describe(&info));
            Ok(job.map(|_| info.state))
        }
        ToClient::Lagged { events } => {
            p.note(&format!("fell behind: {events} events of output skipped"));
            Ok(None)
        }
        m => unexpected(m),
    })
    .await?;
    // Following one job ends like `exec`: with its status.
    Ok(match end {
        JobState::Exited { status } => status.status().into(),
        _ => 255,
    })
}

pub async fn kill(host: &str, job: u64) -> Result<i32> {
    let info = stop(host, job).await?;
    eprintln!("minion: job {job} {}", describe(&info));
    Ok(0)
}

/// Stop a job; returns how it ended.
pub(crate) async fn stop(host: &str, job: u64) -> Result<JobInfo> {
    session(host, ToAgent::Kill { job }, None, |m| match m {
        ToClient::Killed { job } => Ok(Some(job)),
        m => unexpected(m),
    })
    .await
}

// ------------------------------------------------------------------ connection

/// Data for a command's stdin.
pub(crate) type Input = Box<dyn AsyncRead + Unpin + Send>;

/// Dial, send `first`, and hand each answer to `on` until it returns a result. Pings go
/// out meanwhile, and so does `input` if given (then `first` must ask for stdin).
pub(crate) async fn session<T>(
    host: &str,
    first: ToAgent,
    input: Option<Input>,
    mut on: impl FnMut(ToClient) -> Result<Option<T>>,
) -> Result<T> {
    let code = std::env::var("MINION_CODE")
        .map_err(|_| anyhow!("set MINION_CODE to the access code printed by `minion agent` on the server"))?;
    let code = AccessCode::decode(&code)?;
    let addr = wire::dial_addr(host)?;
    let (tcp, mut tx, mut rx) = tokio::time::timeout(DIAL_DEADLINE, dial(&addr, &code))
        .await
        .map_err(|_| anyhow!("timed out (is the agent running and its port open in the firewall?)"))
        .flatten()
        .with_context(|| addr.clone())?;

    let (mut r, mut w) = tcp.into_split();
    wire::write_frame(&mut w, &tx.seal(&first)).await?;

    // Reading and writing are separate loops, so a write never interrupts a half-read frame.
    let write = async {
        let mut ping = tokio::time::interval(wire::PING);
        let mut input = input;
        let mut buf = vec![0u8; wire::CHUNK];
        loop {
            let msg = tokio::select! {
                n = async { input.as_mut().unwrap().read(&mut buf).await }, if input.is_some() => {
                    match n {
                        Ok(0) => { input = None; ToAgent::StdinEnd }
                        Ok(n) => ToAgent::Stdin { data: wire::b64(&buf[..n]) },
                        Err(e) => return anyhow!("reading stdin: {e}"),
                    }
                }
                _ = ping.tick() => ToAgent::Ping,
            };
            if wire::write_frame(&mut w, &tx.seal(&msg)).await.is_err() {
                // The request may be answered already; let the read side find out.
                std::future::pending::<()>().await;
            }
        }
    };
    let read = async {
        loop {
            let body = wire::read_frame_or_idle(&mut r)
                .await
                .context("connection to the agent lost")?;
            match rx.open::<ToClient>(&body)? {
                ToClient::Ping => {}
                ToClient::Error { message } => bail!("{}", wire::clean(&message, 1000)),
                m => {
                    if let Some(t) = on(m)? {
                        return Ok(t);
                    }
                }
            }
        }
    };
    tokio::select! {
        r = read => r,
        e = write => Err(e),
    }
}

async fn dial(addr: &str, code: &AccessCode) -> Result<(TcpStream, Tx, Rx)> {
    let mut tcp = TcpStream::connect(addr).await.context("cannot connect")?;
    tcp.set_nodelay(true).ok();
    let (tx, rx) = wire::client_handshake(&mut tcp, code).await?;
    Ok((tcp, tx, rx))
}

pub(crate) fn unexpected<T>(m: ToClient) -> Result<T> {
    bail!("unexpected answer from the agent: {}", wire::clean(&format!("{m:?}"), 100))
}

// ------------------------------------------------------------------ printing

fn output(stream: Stream, data: &str) -> Result<()> {
    let data = wire::unb64(data)?;
    match stream {
        Stream::Stdout => write_out(std::io::stdout().lock(), &data),
        Stream::Stderr => write_out(std::io::stderr().lock(), &data),
    }
}

fn write_out(mut to: impl Write, data: &[u8]) -> Result<()> {
    to.write_all(data)?;
    to.flush()?;
    Ok(())
}

/// A command on one line, safe to print.
pub(crate) fn command(cmd: &str, max: usize) -> String {
    wire::clean(&cmd.trim().replace('\n', " ↵ "), max)
}

/// A job's state in words, e.g. "running for 2m13s" or "exited with status 0 after 12s".
pub(crate) fn describe(j: &JobInfo) -> String {
    let t = duration(j.secs);
    match &j.state {
        JobState::Running => format!("running for {t}"),
        JobState::Exited { status: s @ ExitStatus { timed_out: true, .. } } => {
            format!("timed out after {t} (status {})", s.status())
        }
        JobState::Exited { status: s @ ExitStatus { killed: true, .. } } => {
            format!("stopped by `minion kill` after {t} (status {})", s.status())
        }
        JobState::Exited { status } => format!("exited with status {} after {t}", status.status()),
        JobState::Failed { message } => format!("failed after {t}: {}", wire::clean(message, 200)),
    }
}

fn duration(secs: u64) -> String {
    match secs {
        s if s < 60 => format!("{s}s"),
        s if s < 3600 => format!("{}m{:02}s", s / 60, s % 60),
        s => format!("{}h{:02}m", s / 3600, s % 3600 / 60),
    }
}

/// Prints what `watch` gets. Following all jobs, each line starts with its job number;
/// following one, output goes to stdout and stderr as with `exec`.
struct Printer {
    prefix: bool,
    color: bool,
    /// Job of the last output, and whether that ended a line.
    last: Option<u64>,
    at_line_start: bool,
}

impl Printer {
    fn new(prefix: bool) -> Self {
        Self { prefix, color: std::io::stdout().is_terminal(), last: None, at_line_start: true }
    }

    fn tag(&self, job: u64) -> String {
        if self.color {
            let c = [36, 33, 35, 32, 34, 31][(job % 6) as usize];
            format!("\x1b[1;{c}m[{job}]\x1b[0m ")
        } else {
            format!("[{job}] ")
        }
    }

    fn output(&mut self, job: u64, stream: Stream, data: &[u8]) -> Result<()> {
        if !self.prefix {
            return match stream {
                Stream::Stdout => write_out(std::io::stdout().lock(), data),
                Stream::Stderr => write_out(std::io::stderr().lock(), data),
            };
        }
        let mut o = std::io::stdout().lock();
        // Another job's output arrives in the middle of a line: start a new one.
        if self.last != Some(job) && !self.at_line_start {
            o.write_all(b"\n")?;
            self.at_line_start = true;
        }
        self.last = Some(job);
        for piece in data.split_inclusive(|&b| b == b'\n') {
            if self.at_line_start {
                o.write_all(self.tag(job).as_bytes())?;
            }
            o.write_all(piece)?;
            self.at_line_start = piece.ends_with(b"\n");
        }
        o.flush()?;
        Ok(())
    }

    /// A line about a job (started, ended).
    fn line(&mut self, job: u64, text: &str) {
        if self.prefix {
            let mut o = std::io::stdout().lock();
            if !self.at_line_start {
                let _ = o.write_all(b"\n");
            }
            let (on, off) = if self.color { ("\x1b[2m", "\x1b[0m") } else { ("", "") };
            let _ = writeln!(o, "{}{on}── {text}{off}", self.tag(job));
            let _ = o.flush();
            self.at_line_start = true;
        } else {
            eprintln!("minion: job {job}: {text}");
        }
    }

    fn note(&mut self, text: &str) {
        if self.prefix && !self.at_line_start {
            println!();
            self.at_line_start = true;
        }
        eprintln!("minion: {text}");
    }
}
