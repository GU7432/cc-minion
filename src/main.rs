//! minion: let Claude run commands (as root) on a server, over one encrypted connection
//! per command. One binary, nothing resident on Claude's machine, nothing saved:
//!
//!   sudo ./minion agent                                 on the server, while needed
//!                                                       (Windows: from an elevated terminal)
//!   MINION_CODE=mc3_… minion exec HOST -- COMMAND       on Claude's machine
//!   MINION_CODE=mc3_… minion watch HOST                 to see what runs, live

mod agent;
mod client;
mod jobs;
mod mcp;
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
        /// Give the command a terminal as stdout, so programs print line by line instead of
        /// in blocks (also: TERM=dumb, no pagers). Not on Windows agents.
        #[arg(long)]
        tty: bool,
        /// Start the command and return at once with its job number; it runs on after this
        /// process ends (still until its timeout). See `logs`, `watch`, `kill`.
        #[arg(long, conflicts_with = "stdin")]
        detach: bool,
        /// The command; words are joined with spaces and run by /bin/sh -c (by PowerShell
        /// on a Windows agent).
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<String>,
    },
    /// List the agent's jobs: running ones and those that ended in the last 30 minutes.
    Ps {
        /// HOST or HOST:PORT of the agent.
        host: String,
    },
    /// Print a job's output (the last 1 MiB is kept), then a line about its state.
    ///
    /// For new output only, pass the --since value that the previous call suggested.
    Logs {
        /// HOST or HOST:PORT of the agent.
        host: String,
        /// Job number (see `ps`).
        job: u64,
        /// Only output after this many bytes.
        #[arg(long)]
        since: Option<u64>,
        /// First wait up to this many seconds for the job to end.
        #[arg(short, long, default_value_t = 0)]
        wait: u64,
    },
    /// Show live what commands run on the agent and what they print, for people to watch.
    ///
    /// Without JOB: all jobs, until stopped (Ctrl+C), each line tagged with its job number.
    /// With JOB: that job's output until it ends, then exit with its status.
    Watch {
        /// HOST or HOST:PORT of the agent.
        host: String,
        /// Only this job.
        job: Option<u64>,
    },
    /// Stop a job (and everything it started), whoever started it.
    Kill {
        /// HOST or HOST:PORT of the agent.
        host: String,
        /// Job number (see `ps`).
        job: u64,
    },
    /// Serve the Model Context Protocol on stdin/stdout, for AI tools such as Claude Code.
    ///
    /// Gives them the tools minion_exec, minion_logs, minion_ps and minion_kill. The access
    /// code comes from MINION_CODE, as for the other commands. Example:
    /// claude mcp add minion -- minion mcp --host 203.0.113.5
    Mcp {
        /// Agent the tools use when a call names none (also: MINION_HOST).
        #[arg(long)]
        host: Option<String>,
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
        Cmd::Exec { host, timeout, cwd, stdin, tty, detach, command } => {
            let status = client::exec(&host, command.join(" "), timeout, cwd, stdin, tty, detach).await?;
            // Exit right here: a blocked read of our stdin would hold up a normal return.
            std::process::exit(status)
        }
        Cmd::Ps { host } => client::ps(&host).await,
        Cmd::Logs { host, job, since, wait } => client::logs(&host, job, since, wait).await,
        Cmd::Watch { host, job } => client::watch(&host, job).await,
        Cmd::Kill { host, job } => client::kill(&host, job).await,
        Cmd::Mcp { host } => mcp::serve(host).await,
    }
}
