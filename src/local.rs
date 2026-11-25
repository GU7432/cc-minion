//! Talking to the master daemon on this machine through a unix socket that only the
//! current user can reach (its directory is mode 0700). One request per connection,
//! newline-delimited JSON.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tokio::sync::mpsc;

use crate::wire::{self, ExitStatus, HostInfo, Stream};

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Req {
    Hosts,
    Join { name: String, addr: Option<String> },
    /// Followed, on the same connection, by `In` lines.
    Exec { host: String, cmd: String, timeout_secs: Option<u64>, cwd: Option<String>, stdin: bool },
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum In {
    Stdin { data: String },
    StdinEnd,
    Cancel,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostEntry {
    pub name: String,
    pub info: HostInfo,
    pub addr: String,
    pub connected_secs: u64,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "ev", rename_all = "snake_case")]
pub enum Ev {
    Hosts { hosts: Vec<HostEntry> },
    Join { code: String },
    Started { pid: u32 },
    Output { stream: Stream, data: String },
    Exit { status: ExitStatus },
    Error { message: String },
}

/// `$MINION_SOCKET`, else `$XDG_RUNTIME_DIR/minion/master.sock`, else `/tmp/minion-<uid>/master.sock`.
pub fn socket_path() -> PathBuf {
    if let Some(p) = std::env::var_os("MINION_SOCKET") {
        return PathBuf::from(p);
    }
    let base = match std::env::var_os("XDG_RUNTIME_DIR").filter(|v| !v.is_empty()) {
        Some(d) => PathBuf::from(d).join("minion"),
        // SAFETY: getuid has no preconditions.
        None => std::env::temp_dir().join(format!("minion-{}", unsafe { libc::getuid() })),
    };
    base.join("master.sock")
}

/// Create the socket's directory as 0700, or check that an existing one is ours and private.
pub fn prepare_socket_dir(sock: &Path) -> Result<()> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
    let dir = sock.parent().ok_or_else(|| anyhow!("bad socket path"))?;
    match std::fs::DirBuilder::new().mode(0o700).create(dir) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let m = std::fs::symlink_metadata(dir)?;
            // SAFETY: getuid has no preconditions.
            if !m.is_dir() || m.uid() != unsafe { libc::getuid() } || m.permissions().mode() & 0o077 != 0 {
                bail!("{} must be a directory owned by you with mode 700", dir.display());
            }
            Ok(())
        }
        Err(e) => Err(e).with_context(|| format!("creating {}", dir.display())),
    }
}

pub struct Conn {
    lines: tokio::io::Lines<BufReader<OwnedReadHalf>>,
    w: OwnedWriteHalf,
}

impl Conn {
    pub async fn open(req: &Req) -> Result<Self> {
        let path = socket_path();
        let s = UnixStream::connect(&path)
            .await
            .map_err(|_| anyhow!("no master running (socket {}); start one with `minion master`", path.display()))?;
        let (r, w) = s.into_split();
        let mut c = Self { lines: BufReader::new(r).lines(), w };
        c.send(req).await?;
        Ok(c)
    }

    pub async fn send<T: Serialize>(&mut self, msg: &T) -> Result<()> {
        let mut line = serde_json::to_vec(msg)?;
        line.push(b'\n');
        self.w.write_all(&line).await?;
        Ok(())
    }

    pub async fn next(&mut self) -> Result<Ev> {
        let line = self.lines.next_line().await?.ok_or_else(|| anyhow!("master closed the connection"))?;
        Ok(serde_json::from_str(&line)?)
    }
}

pub async fn hosts() -> Result<Vec<HostEntry>> {
    match Conn::open(&Req::Hosts).await?.next().await? {
        Ev::Hosts { hosts } => Ok(hosts),
        Ev::Error { message } => bail!("{message}"),
        _ => bail!("unexpected reply"),
    }
}

pub async fn join(name: &str, addr: Option<String>) -> Result<String> {
    match Conn::open(&Req::Join { name: name.into(), addr }).await?.next().await? {
        Ev::Join { code } => Ok(code),
        Ev::Error { message } => bail!("{message}"),
        _ => bail!("unexpected reply"),
    }
}

pub struct ExecOpts {
    pub host: String,
    pub cmd: String,
    pub timeout_secs: u64,
    pub cwd: Option<String>,
}

/// Run a command. `stdin` chunks are sent as they come (channel closed = EOF); a message
/// on `cancel` stops the command. Output goes to `on_output` as it arrives.
pub async fn exec(
    o: ExecOpts,
    mut stdin: Option<mpsc::Receiver<Vec<u8>>>,
    mut cancel: mpsc::Receiver<()>,
    mut on_output: impl FnMut(Stream, Vec<u8>) -> Result<()>,
) -> Result<ExitStatus> {
    let req = Req::Exec { host: o.host, cmd: o.cmd, timeout_secs: Some(o.timeout_secs), cwd: o.cwd, stdin: stdin.is_some() };
    let mut c = Conn::open(&req).await?;
    let mut cancel_open = true;
    loop {
        tokio::select! {
            ev = c.next() => match ev? {
                Ev::Started { .. } => {}
                Ev::Output { stream, data } => on_output(stream, wire::unb64(&data)?)?,
                Ev::Exit { status } => return Ok(status),
                Ev::Error { message } => bail!("{message}"),
                _ => {}
            },
            chunk = async { stdin.as_mut().unwrap().recv().await }, if stdin.is_some() => match chunk {
                Some(d) => c.send(&In::Stdin { data: wire::b64(&d) }).await?,
                None => { stdin = None; c.send(&In::StdinEnd).await?; }
            },
            x = cancel.recv(), if cancel_open => match x {
                Some(()) => c.send(&In::Cancel).await?,
                None => cancel_open = false,
            },
        }
    }
}

/// Collects output with bounded memory: keeps the first `head` and last `tail` bytes.
pub struct Capture {
    head_cap: usize,
    tail_cap: usize,
    head: Vec<u8>,
    tail: Vec<u8>,
    total: usize,
}

impl Capture {
    pub fn new(head_cap: usize, tail_cap: usize) -> Self {
        Self { head_cap, tail_cap, head: Vec::new(), tail: Vec::new(), total: 0 }
    }

    pub fn push(&mut self, mut data: &[u8]) {
        self.total += data.len();
        if self.head.len() < self.head_cap {
            let n = (self.head_cap - self.head.len()).min(data.len());
            self.head.extend_from_slice(&data[..n]);
            data = &data[n..];
        }
        self.tail.extend_from_slice(data);
        if self.tail.len() > 2 * self.tail_cap {
            self.tail.drain(..self.tail.len() - self.tail_cap);
        }
    }

    pub fn total(&self) -> usize {
        self.total
    }

    /// Whole output if nothing was dropped.
    pub fn complete(&self) -> Option<Vec<u8>> {
        (self.head.len() + self.tail.len() == self.total).then(|| [&self.head[..], &self.tail[..]].concat())
    }

    pub fn render(&self) -> String {
        if let Some(all) = self.complete() {
            return String::from_utf8_lossy(&all).into_owned();
        }
        let tail = &self.tail[self.tail.len().saturating_sub(self.tail_cap)..];
        let dropped = self.total - self.head.len() - tail.len();
        format!(
            "{}\n[... {dropped} bytes omitted ...]\n{}",
            String::from_utf8_lossy(&self.head),
            String::from_utf8_lossy(tail)
        )
    }
}

/// Quote a string for /bin/sh.
pub fn sq(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capture_and_quote() {
        let mut c = Capture::new(4, 4);
        for chunk in [b"abcdef".as_slice(), b"ghij", b"klmnop"] {
            c.push(chunk);
        }
        assert!(c.render().starts_with("abcd\n[... 8 bytes omitted ...]\nmnop"));
        let mut c = Capture::new(4, 100);
        c.push(b"hello world");
        assert_eq!(c.complete().unwrap(), b"hello world");
        assert_eq!(sq("it's"), r"'it'\''s'");
    }
}
