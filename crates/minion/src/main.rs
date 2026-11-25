//! minion: client for a minion hub. CLI, plus an MCP server mode for Claude Code.
//!
//! Settings come from flags, then env vars, then `~/.config/minion/config`
//! (lines of `key = value`, keys: hub, token, ca).
//! Also in that directory: `client.key` (this client's private key, auto-created) and
//! `known_hosts` (pinned agent public keys, `name pubkey` per line).

mod client;
mod mcp;

use std::process::ExitCode;

use anyhow::{Result, bail};
use clap::{Parser, Subcommand};
use client::{Client, Conf, ExecOpts, KnownHosts};
use proto::Stream;
use proto::e2e;
use serde_json::Value;
use tokio::io::AsyncReadExt;
use tokio::sync::mpsc;

/// Exit status used for failures of minion itself (not the remote command).
const EXIT_MINION: u8 = 255;

#[derive(Parser)]
#[command(version, about = "Run commands on remote hosts through a minion hub")]
struct Cli {
    /// Hub URL, e.g. wss://hub.example.com:8443
    #[arg(long, env = "MINION_HUB", global = true)]
    hub: Option<String>,
    /// Client token configured on the hub.
    #[arg(long, env = "MINION_CLIENT_TOKEN", hide_env_values = true, global = true)]
    token: Option<String>,
    /// Extra CA certificate (PEM) to trust for the hub.
    #[arg(long, env = "MINION_CA", global = true)]
    ca: Option<String>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// List connected hosts.
    Hosts {
        #[arg(long)]
        json: bool,
    },
    /// Run a shell command on a host. Exit status is the remote command's.
    ///
    /// Example: minion exec web1 -- systemctl status nginx
    Exec {
        host: String,
        /// Kill the command after this many seconds (0 = no limit).
        #[arg(short, long, default_value_t = 600)]
        timeout: u64,
        /// Working directory on the remote host.
        #[arg(long)]
        cwd: Option<String>,
        /// Stream this process's stdin to the remote command.
        #[arg(long)]
        stdin: bool,
        /// The command; multiple words are joined with spaces and run by /bin/sh -c.
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<String>,
    },
    /// Save hub address and client token (as printed by minion-hub) to the config file,
    /// create this client's key and check the connection.
    Init {
        /// Hub address, e.g. 203.0.113.5:8443 or ws://hub.example.com:8443
        hub: String,
        token: String,
    },
    /// Run as an MCP server on stdio (for Claude Code: `claude mcp add minion -- minion mcp`).
    Mcp,
    /// Print this client's public key (pass it to `minion-agent --allow`).
    Key,
    /// Pin a host's public key (as printed by minion-agent at startup).
    Trust { host: String, pubkey: String },
    /// Remove a host's pinned key (after the agent's key legitimately changed).
    Forget { host: String },
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli).await {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            eprintln!("minion: {e:#}");
            ExitCode::from(EXIT_MINION)
        }
    }
}

async fn run(cli: Cli) -> Result<u8> {
    let conf = || Conf::load(cli.hub.clone(), cli.token.clone(), cli.ca.clone());
    match cli.cmd {
        Cmd::Key => {
            println!("{}", client::client_key()?.public_b64());
            Ok(0)
        }
        Cmd::Trust { ref host, ref pubkey } => {
            e2e::parse_pubkey(pubkey)?;
            let mut kh = KnownHosts::load()?;
            kh.map.insert(host.clone(), pubkey.trim().to_string());
            kh.save()?;
            eprintln!("pinned {host} = {}", pubkey.trim());
            Ok(0)
        }
        Cmd::Forget { ref host } => {
            let mut kh = KnownHosts::load()?;
            if kh.map.remove(host).is_none() {
                bail!("{host} is not in {}", kh.path.display());
            }
            kh.save()?;
            eprintln!("forgot {host}");
            Ok(0)
        }
        Cmd::Init { ref hub, ref token } => {
            use std::io::Write;
            use std::os::unix::fs::OpenOptionsExt;
            let hub = proto::normalize_hub_url(hub);
            let dir = proto::config_dir()?;
            std::fs::create_dir_all(&dir)?;
            let path = dir.join("config");
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&path)?;
            writeln!(f, "hub = {hub}\ntoken = {}", token.trim())?;
            eprintln!("wrote {}", path.display());
            let key = client::client_key()?.public_b64();
            let conf = Conf::load(None, None, cli.ca.clone())?;
            match Client::connect(&conf).await {
                Ok(mut c) => eprintln!("hub reachable, {} host(s) connected", c.hosts().await?.len()),
                Err(e) => eprintln!("warning: could not reach the hub yet: {e:#}"),
            }
            println!("\nStart agents with:  --allow {key}");
            Ok(0)
        }
        Cmd::Mcp => {
            // Config errors are reported per tool call, so the server always starts.
            mcp::serve(conf()).await?;
            Ok(0)
        }
        Cmd::Hosts { json } => {
            let hosts = Client::connect(&conf()?).await?.hosts().await?;
            let known = KnownHosts::load()?;
            if json {
                let v: Vec<Value> = hosts
                    .iter()
                    .map(|h| {
                        let mut v = serde_json::to_value(h).unwrap();
                        v["key_status"] = known.status(h).into();
                        v
                    })
                    .collect();
                println!("{}", serde_json::to_string_pretty(&v)?);
            } else if hosts.is_empty() {
                println!("(no hosts connected)");
            } else {
                println!(
                    "{:<16} {:<22} {:<8} {:<5} {:<8} {:<22} OS",
                    "NAME", "ADDR", "ARCH", "UID", "UPTIME", "KEY"
                );
                for h in &hosts {
                    let key = format!("{} {}", e2e::fingerprint(&h.info.pubkey), known.status(h));
                    println!(
                        "{:<16} {:<22} {:<8} {:<5} {:<8} {:<22} {}",
                        h.name, h.remote_addr, h.info.arch, h.info.uid,
                        fmt_secs(h.connected_secs), key, h.info.os
                    );
                }
            }
            Ok(0)
        }
        Cmd::Exec { ref host, timeout, ref cwd, stdin, ref command } => {
            let mut client = Client::connect(&conf()?).await?;
            let stdin_rx = stdin.then(spawn_stdin_reader);
            let (cancel_tx, cancel_rx) = mpsc::channel(4);
            tokio::spawn(async move {
                // First Ctrl+C cancels the remote command, the second gives up.
                if tokio::signal::ctrl_c().await.is_ok() {
                    eprintln!("minion: cancelling remote command (Ctrl+C again to quit)");
                    let _ = cancel_tx.send(()).await;
                    if tokio::signal::ctrl_c().await.is_ok() {
                        eprintln!("minion: giving up (remote command may still be dying)");
                        std::process::exit(EXIT_MINION.into());
                    }
                }
            });
            let opts = ExecOpts { cmd: command.join(" "), timeout_secs: timeout, cwd: cwd.clone() };
            let out = client
                .exec(host, opts, stdin_rx, cancel_rx, |stream, data| {
                    use std::io::Write;
                    match stream {
                        Stream::Stdout => { let mut o = std::io::stdout().lock(); o.write_all(&data)?; o.flush()?; }
                        Stream::Stderr => { let mut e = std::io::stderr().lock(); e.write_all(&data)?; e.flush()?; }
                    }
                    Ok(())
                })
                .await?;
            if out.timed_out {
                eprintln!("minion: remote command timed out and was killed");
            }
            Ok(out.status())
        }
    }
}

fn spawn_stdin_reader() -> mpsc::Receiver<Vec<u8>> {
    let (tx, rx) = mpsc::channel(4);
    tokio::spawn(async move {
        let mut si = tokio::io::stdin();
        let mut buf = vec![0u8; proto::CHUNK];
        while let Ok(n @ 1..) = si.read(&mut buf).await {
            if tx.send(buf[..n].to_vec()).await.is_err() {
                return;
            }
        }
        // dropping tx = EOF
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
