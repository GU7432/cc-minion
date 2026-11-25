//! minion: let Claude run commands (as root) on servers, over an encrypted link from each
//! server's agent to a master on the machine where Claude runs. One binary:
//!
//!   minion master                      on Claude's machine; agents dial in
//!   minion join web1                   prints the command for server web1
//!   echo 'mj2_…' | sudo ./minion agent -   on the server
//!   minion hosts | exec | mcp          use it (CLI, or MCP server for Claude Code)
//!
//! Nothing is written to disk: the master's key and the join codes live in its memory;
//! the agent keeps only a private temp directory that it removes on exit.

mod agent;
mod local;
mod master;
mod mcp;
mod wire;

use std::net::SocketAddr;
use std::process::ExitCode;

use anyhow::Result;
use clap::{Parser, Subcommand};
use tokio::io::AsyncReadExt;
use tokio::sync::mpsc;

/// Exit status for failures of minion itself (not the remote command).
const EXIT_MINION: u8 = 255;

#[derive(Parser)]
#[command(version, about = "Run commands on servers from Claude through a master/agent link")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the master (on the machine where Claude runs). Keep it running.
    Master {
        /// Address to listen on for agents.
        #[arg(long, default_value = "0.0.0.0:8443")]
        listen: SocketAddr,
        /// HOST:PORT servers use to reach this machine (put into join codes).
        #[arg(long)]
        public_addr: Option<String>,
    },
    /// Print the command that connects server NAME to the running master.
    Join {
        name: String,
        /// HOST:PORT the server should dial, if not the master's --public-addr.
        #[arg(long)]
        addr: Option<String>,
    },
    /// Run the agent on a server: `echo '<join code>' | sudo ./minion agent -`.
    Agent {
        /// The join code, or `-` / nothing to read it from stdin (keeps it out of `ps`).
        #[arg(default_value = "-")]
        code: String,
    },
    /// List connected servers.
    Hosts {
        #[arg(long)]
        json: bool,
    },
    /// Run a shell command on a server; exits with the remote command's status.
    ///
    /// Example: minion exec web1 -- systemctl status nginx
    Exec {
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
        /// The command; words are joined with spaces and run by /bin/sh -c.
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<String>,
    },
    /// MCP server on stdio for Claude Code: `claude mcp add minion -- minion mcp`.
    Mcp,
}

#[tokio::main]
async fn main() -> ExitCode {
    match run(Cli::parse()).await {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            eprintln!("minion: {e:#}");
            ExitCode::from(EXIT_MINION)
        }
    }
}

async fn run(cli: Cli) -> Result<u8> {
    match cli.cmd {
        Cmd::Master { listen, public_addr } => master::run(listen, public_addr).await.map(|_| 0),
        Cmd::Agent { code } => agent::run(code).await.map(|_| 0),
        Cmd::Mcp => mcp::serve().await.map(|_| 0),
        Cmd::Join { name, addr } => {
            let code = local::join(&name, addr).await?;
            println!(
                "On '{name}', copy this binary over and run:\n\n    echo '{code}' | sudo ./minion agent -\n\n\
                 Keep this line private: it lets a machine connect as '{name}'. It stops working \
                 when the master restarts."
            );
            Ok(0)
        }
        Cmd::Hosts { json } => {
            let hosts = local::hosts().await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&hosts)?);
            } else if hosts.is_empty() {
                println!("(no agents connected)");
            } else {
                println!("{:<16} {:<22} {:<8} {:<5} {:<8} OS", "NAME", "FROM", "ARCH", "UID", "UPTIME");
                for h in hosts {
                    println!(
                        "{:<16} {:<22} {:<8} {:<5} {:<8} {}",
                        h.name, h.addr, h.info.arch, h.info.uid, fmt_secs(h.connected_secs), h.info.os
                    );
                }
            }
            Ok(0)
        }
        Cmd::Exec { host, timeout, cwd, stdin, command } => {
            let stdin_rx = stdin.then(spawn_stdin_reader);
            let (cancel_tx, cancel_rx) = mpsc::channel(4);
            tokio::spawn(async move {
                // First Ctrl+C cancels the remote command, the second gives up.
                if tokio::signal::ctrl_c().await.is_ok() {
                    eprintln!("minion: cancelling remote command (Ctrl+C again to quit)");
                    let _ = cancel_tx.send(()).await;
                    if tokio::signal::ctrl_c().await.is_ok() {
                        std::process::exit(EXIT_MINION.into());
                    }
                }
            });
            let opts = local::ExecOpts { host, cmd: command.join(" "), timeout_secs: timeout, cwd };
            let status = local::exec(opts, stdin_rx, cancel_rx, |stream, data| {
                use std::io::Write;
                match stream {
                    wire::Stream::Stdout => {
                        let mut o = std::io::stdout().lock();
                        o.write_all(&data)?;
                        o.flush()?;
                    }
                    wire::Stream::Stderr => {
                        let mut e = std::io::stderr().lock();
                        e.write_all(&data)?;
                        e.flush()?;
                    }
                }
                Ok(())
            })
            .await?;
            if status.timed_out {
                eprintln!("minion: remote command timed out and was killed");
            }
            Ok(status.status())
        }
    }
}

fn spawn_stdin_reader() -> mpsc::Receiver<Vec<u8>> {
    let (tx, rx) = mpsc::channel(4);
    tokio::spawn(async move {
        let mut si = tokio::io::stdin();
        let mut buf = vec![0u8; wire::CHUNK];
        while let Ok(n @ 1..) = si.read(&mut buf).await {
            if tx.send(buf[..n].to_vec()).await.is_err() {
                return;
            }
        }
    });
    rx
}

fn fmt_secs(s: u64) -> String {
    match s {
        0..60 => format!("{s}s"),
        60..3600 => format!("{}m", s / 60),
        3600..86400 => format!("{}h{}m", s / 3600, s % 3600 / 60),
        _ => format!("{}d{}h", s / 86400, s % 86400 / 3600),
    }
}
