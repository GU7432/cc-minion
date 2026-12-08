//! The agent's Unix side: commands run by `/bin/sh -c` in their own process group.

use std::os::unix::process::ExitStatusExt;
use std::time::Duration;

use anyhow::Result;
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
