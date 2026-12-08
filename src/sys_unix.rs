//! The agent's Unix side: commands run by `/bin/sh -c` in their own process group.

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::process::ExitStatusExt;
use std::pin::Pin;
use std::process::Stdio;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use anyhow::{Context as _, Result};
use tokio::io::unix::AsyncFd;
use tokio::io::{AsyncRead, ReadBuf};
use tokio::process::{Child, Command};
use tokio::signal::unix::{SignalKind, signal};

/// What the agent runs as: a warning if unprivileged, and how to name it.
pub fn identity() -> (Option<String>, String) {
    // SAFETY: geteuid has no preconditions.
    let uid = unsafe { libc::geteuid() };
    let warn = (uid != 0).then(|| format!("not running as root (uid {uid}): commands run without root privileges"));
    (warn, format!("uid {uid}"))
}

/// A shell command, in its own process group so everything it starts can be stopped together.
pub fn shell(cmd: &str) -> Command {
    let mut c = Command::new("/bin/sh");
    c.arg("-c").arg(cmd).process_group(0);
    c
}

pub fn signal_of(s: &std::process::ExitStatus) -> Option<i32> {
    s.signal()
}

pub async fn shutdown_signal() -> Result<()> {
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

/// Kills a command's process group when dropped (e.g. because the agent is stopping),
/// unless disarmed because the command ended by itself: then what it left in the
/// background may live on.
pub struct Group {
    pgid: libc::pid_t,
    armed: bool,
}

impl Group {
    pub fn new(child: &Child) -> Self {
        Self { pgid: child.id().unwrap_or(0) as libc::pid_t, armed: true }
    }

    pub fn disarm(&mut self) {
        self.armed = false;
    }

    fn kill(&self, sig: i32) {
        if self.pgid > 0 {
            // SAFETY: kill(2) on the process group created with process_group(0).
            unsafe { libc::kill(-self.pgid, sig) };
        }
    }

    /// SIGTERM the process group, SIGKILL after 3 s.
    pub async fn terminate(&self, child: &mut Child) -> std::io::Result<std::process::ExitStatus> {
        self.kill(libc::SIGTERM);
        let ended = tokio::time::timeout(Duration::from_secs(3), child.wait()).await;
        self.kill(libc::SIGKILL);
        match ended {
            Ok(s) => s,
            Err(_) => child.wait().await,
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

// ------------------------------------------------------------------ terminal

/// A pseudo-terminal for a command's stdout: what it writes there is read from the
/// returned reader. Programs then write line by line instead of in large blocks. It is not
/// the command's controlling terminal, so nothing can wait for keyboard input on it.
pub fn pty() -> Result<(Stdio, Box<dyn AsyncRead + Unpin + Send>)> {
    fn check(r: libc::c_int) -> io::Result<libc::c_int> {
        if r < 0 { Err(io::Error::last_os_error()) } else { Ok(r) }
    }
    // SAFETY: plain libc calls on descriptors opened here (close-on-exec from the start,
    // so commands started meanwhile by other connections don't inherit them).
    unsafe {
        let flags = libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC;
        let master = OwnedFd::from_raw_fd(check(libc::posix_openpt(flags | libc::O_NONBLOCK))?);
        check(libc::grantpt(master.as_raw_fd()))?;
        check(libc::unlockpt(master.as_raw_fd()))?;
        let mut name = [0 as libc::c_char; 128];
        let r = libc::ptsname_r(master.as_raw_fd(), name.as_mut_ptr(), name.len());
        if r != 0 {
            return Err(io::Error::from_raw_os_error(r).into());
        }
        let slave = OwnedFd::from_raw_fd(check(libc::open(name.as_ptr(), flags))?);
        // "\n" stays "\n" (not "\r\n"); a wide terminal, so lines aren't cut short.
        let mut t: libc::termios = std::mem::zeroed();
        check(libc::tcgetattr(slave.as_raw_fd(), &mut t))?;
        t.c_oflag &= !libc::OPOST;
        check(libc::tcsetattr(slave.as_raw_fd(), libc::TCSANOW, &t))?;
        let size = libc::winsize { ws_row: 50, ws_col: 200, ws_xpixel: 0, ws_ypixel: 0 };
        check(libc::ioctl(slave.as_raw_fd(), libc::TIOCSWINSZ, &size))?;
        // `master` stays open for as long as the AsyncFd owns it.
        let reader = PtyReader(AsyncFd::register(master).map_err(io::Error::from).context("pseudo-terminal")?);
        Ok((Stdio::from(slave), Box::new(reader)))
    }
}

struct PtyReader(AsyncFd<OwnedFd>);

impl AsyncRead for PtyReader {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        loop {
            let mut guard = ready!(self.0.poll_read_ready(cx))?;
            let space = buf.initialize_unfilled();
            // SAFETY: reads into initialized memory of the given length.
            let r = guard.try_io(|fd| {
                let n = unsafe { libc::read(fd.as_raw_fd(), space.as_mut_ptr().cast(), space.len()) };
                if n < 0 { Err(io::Error::last_os_error()) } else { Ok(n as usize) }
            });
            match r {
                Ok(Ok(n)) => {
                    buf.advance(n);
                    return Poll::Ready(Ok(()));
                }
                // Linux reports EIO once every process has closed the other end: EOF.
                Ok(Err(e)) if e.raw_os_error() == Some(libc::EIO) => return Poll::Ready(Ok(())),
                Ok(Err(e)) => return Poll::Ready(Err(e)),
                Err(_would_block) => continue,
            }
        }
    }
}
