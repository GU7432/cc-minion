//! minion: let Claude run commands (as root) on a server, over one encrypted connection
//! per command. One binary, nothing resident on Claude's machine, nothing saved:
//!
//!   sudo ./minion agent                                 on the server, while needed
//!                                                       (Windows: from an elevated terminal)
//!   MINION_CODE=mc3_… minion exec HOST -- COMMAND       on Claude's machine

mod agent;
mod client;
#[cfg_attr(unix, path = "sys_unix.rs")]
#[cfg_attr(windows, path = "sys_windows.rs")]
mod sys;
mod wire;

use std::net::SocketAddr;

use anyhow::Result;
use clap::{Parser, Subcommand};

/// Exit status for failures of minion itself (not the remote command).
const EXIT_MINION: i32 = 255;

#[derive(Parser)]
#[command(version, about = "Run commands on a server from Claude")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run on the server: prints an access code and runs commands until stopped.
    Agent {
        /// Address to listen on.
        #[arg(long, default_value_t = SocketAddr::from(([0, 0, 0, 0], wire::PORT)))]
        listen: SocketAddr,
    },
    /// Run a shell command on a server; exits with the remote command's status.
    ///
    /// The access code is read from the MINION_CODE environment variable. Stopping this
    /// process (e.g. Ctrl+C) stops the remote command too.
    ///
    /// Example: MINION_CODE=mc3_… minion exec 203.0.113.5 -- systemctl status nginx
    Exec {
        /// HOST or HOST:PORT of the agent (default port 8443).
        host: String,
        /// Kill the command after this many seconds (0 = no limit).
        #[arg(short, long, default_value_t = 600)]
        timeout: u64,
        /// Working directory on the server.
        #[arg(long)]
        cwd: Option<String>,
        /// Stream this process's stdin to the command.
        #[arg(long)]
        stdin: bool,
        /// The command; words are joined with spaces and run by /bin/sh -c (by PowerShell
        /// on a Windows agent).
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<String>,
    },
}

#[tokio::main]
async fn main() {
    let status = run(Cli::parse().cmd).await.unwrap_or_else(|e| {
        eprintln!("minion: {e:#}");
        EXIT_MINION
    });
    if status != 0 {
        std::process::exit(status);
    }
}

async fn run(cmd: Cmd) -> Result<i32> {
    match cmd {
        // Returning normally drops the agent's tasks, which stops running commands.
        Cmd::Agent { listen } => agent::run(listen).await.map(|_| 0),
        Cmd::Exec { host, timeout, cwd, stdin, command } => {
            let status = client::exec(&host, command.join(" "), timeout, cwd, stdin).await?;
            if status.timed_out {
                eprintln!("minion: remote command timed out and was killed");
            }
            // Exit right here: a blocked read of our stdin would hold up a normal return.
            std::process::exit(status.status().into())
        }
    }
}
