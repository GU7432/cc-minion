//! The agent's Windows side: commands run by Windows PowerShell in a job object, so
//! everything they start can be stopped together.

use std::ffi::c_void;
use std::process::Stdio;
use std::ptr::null;

use anyhow::{Result, bail};
use tokio::io::AsyncRead;
use tokio::process::{Child, Command};
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
use windows_sys::Win32::Security::{GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation, SetInformationJobObject,
    TerminateJobObject,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use crate::wire;

/// What the agent runs as: a warning if not elevated, and how to name it.
pub fn identity() -> (Option<String>, String) {
    if elevated() {
        (None, "an elevated administrator".into())
    } else {
        let warn = "not running as administrator: commands run without administrator rights \
                    (start the agent from an elevated terminal for those)";
        (Some(warn.into()), "the current user (not elevated)".into())
    }
}

fn elevated() -> bool {
    // SAFETY: the token handle is checked and closed; the struct is the right size.
    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut e = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut len = 0u32;
        let size = size_of::<TOKEN_ELEVATION>() as u32;
        let ok = GetTokenInformation(token, TokenElevation, &mut e as *mut _ as *mut c_void, size, &mut len);
        CloseHandle(token);
        ok != 0 && e.TokenIsElevated != 0
    }
}

/// Run before the command: UTF-8 in and out (instead of the console's code page), no
/// progress bars on stderr.
const PRELUDE: &str = "$ProgressPreference='SilentlyContinue'; try { $__minion = New-Object System.Text.UTF8Encoding $false; \
     [Console]::OutputEncoding = $__minion; [Console]::InputEncoding = $__minion; $OutputEncoding = $__minion } catch {}; \
     Remove-Variable __minion -ErrorAction SilentlyContinue\n";
/// Run after it: PowerShell's own exit code is only 0 or 1, so pass on a failed
/// program's code, like a Unix shell would.
const EPILOGUE: &str = "\nif ($?) { exit 0 } elseif ($LASTEXITCODE) { exit $LASTEXITCODE } else { exit 1 }";

/// A PowerShell command. It is passed base64-encoded, so no quoting can go wrong.
pub fn shell(cmd: &str) -> Command {
    let script = format!("{PRELUDE}{cmd}{EPILOGUE}");
    let utf16: Vec<u8> = script.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let mut c = Command::new("powershell.exe");
    c.args(["-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand"])
        .arg(wire::b64(&utf16));
    c
}

/// Not available on Windows agents yet.
pub fn pty() -> Result<(Stdio, Box<dyn AsyncRead + Unpin + Send>)> {
    bail!("--tty is not supported by Windows agents")
}

pub fn signal_of(_: &std::process::ExitStatus) -> Option<i32> {
    None
}

pub async fn shutdown_signal() -> Result<()> {
    use tokio::signal::windows::{ctrl_break, ctrl_c, ctrl_close, ctrl_shutdown};
    let (mut c, mut b, mut cl, mut sd) = (ctrl_c()?, ctrl_break()?, ctrl_close()?, ctrl_shutdown()?);
    // Closing the window stops the agent too.
    tokio::select! {
        _ = c.recv() => {}
        _ = b.recv() => {}
        _ = cl.recv() => {}
        _ = sd.recv() => {}
    }
    Ok(())
}

/// A job object holding a command and everything it starts. Dropping it kills them all
/// (e.g. because the agent is stopping), unless disarmed because the command ended by
/// itself: then what it left in the background may live on. If the agent dies abruptly,
/// Windows closes the handle and kills them anyway.
pub struct Group {
    job: HANDLE,
    armed: bool,
}

// SAFETY: a job handle may be used from any thread.
unsafe impl Send for Group {}
unsafe impl Sync for Group {}

impl Group {
    /// Processes the command starts before it is put in the job (in practice none:
    /// PowerShell takes far longer to start than this) are not in it.
    pub fn new(child: &Child) -> Self {
        // SAFETY: handles are checked; the info struct is the right type and size.
        unsafe {
            let job = CreateJobObjectW(null(), null());
            if job.is_null() {
                return Self { job, armed: false };
            }
            let g = Self { job, armed: true };
            g.set_kill_on_close(true);
            if let Some(h) = child.raw_handle() {
                AssignProcessToJobObject(job, h as HANDLE);
            }
            g
        }
    }

    fn set_kill_on_close(&self, on: bool) {
        // SAFETY: as above.
        unsafe {
            let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
            if on {
                info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            }
            SetInformationJobObject(
                self.job,
                JobObjectExtendedLimitInformation,
                &info as *const _ as *const c_void,
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            );
        }
    }

    pub fn disarm(&mut self) {
        if self.armed {
            self.set_kill_on_close(false);
            self.armed = false;
        }
    }

    fn kill(&self) {
        if !self.job.is_null() {
            // SAFETY: a valid job handle.
            unsafe { TerminateJobObject(self.job, 1) };
        }
    }

    /// Windows has no polite "please stop" for console programs without a console, so
    /// this kills at once.
    pub async fn terminate(&self, child: &mut Child) -> std::io::Result<std::process::ExitStatus> {
        self.kill();
        let _ = child.start_kill(); // in case it never made it into the job
        child.wait().await
    }
}

impl Drop for Group {
    fn drop(&mut self) {
        if self.armed {
            self.kill();
        }
        if !self.job.is_null() {
            // SAFETY: closed exactly once.
            unsafe { CloseHandle(self.job) };
        }
    }
}
