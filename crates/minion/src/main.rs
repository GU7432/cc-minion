//! minion: client for a minion hub. CLI, plus an MCP server mode for Claude Code.
//!
//! Set up once with `minion init <hub address> <invite>`, which writes
//! `~/.config/minion/config`. Also in that directory: `client.key` (this client's private
//! key) and `known_hosts` (pinned agent public keys, `name pubkey` per line).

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
    /// Extra CA certificate (PEM) to trust, only for a hub using TLS with a private CA.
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
    /// Set up this machine with the line printed by minion-hub.
    Init {
        /// Hub address, e.g. 203.0.113.5:8443 (or a ws:// / wss:// URL)
        hub: String,
        /// Invite printed by minion-hub (mi1_...)
        invite: String,
    },
    /// Print the command that starts the agent on server NAME (one code per server).
    JoinCode {
        /// Name the server will have, e.g. web1
        name: String,
        /// Hub address the server should dial, if different from the one given to
        /// `minion init` (e.g. init used 127.0.0.1 because the hub runs on this machine)
        #[arg(long)]
        hub: Option<String>,
    },
    /// Run as an MCP server on stdio (for Claude Code: `claude mcp add minion -- minion mcp`).
    Mcp,
    /// Print this client's public key.
    Key,
    /// Pin a host's public key by hand (as printed by minion-agent at startup).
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
    let conf = || Conf::load(cli.ca.clone());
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
        Cmd::Init { ref hub, ref invite } => {
            let inv = proto::setup::Invite::decode(invite)?;
            let secret = match Conf::existing_secret() {
                Some(s) => s, // keep: agents set up earlier rely on it
                None => proto::setup::new_secret(),
            };
            let c = Conf {
                hub: proto::normalize_hub_url(hub),
                hub_key: e2e::parse_pubkey(&inv.hub_key)?,
                token: inv.client_token,
                agent_token: inv.agent_token,
                secret: proto::setup::parse_secret(&secret)?,
                ca: cli.ca.clone(),
            };
            c.save()?;
            eprintln!("saved {}", Conf::path()?.display());
            match Client::connect(&c).await {
                Ok(mut cl) => eprintln!("hub OK ({} host(s) connected)", cl.hosts().await?.len()),
                Err(e) => eprintln!("warning: could not reach the hub yet: {e:#}"),
            }
            println!(
                "\nNext, for each server run here:  minion join-code <name for that server>\n\
                 It prints the command to run on that server."
            );
            Ok(0)
        }
        Cmd::JoinCode { ref name, ref hub } => {
            let c = conf()?;
            let addr = hub.as_deref().map(proto::normalize_hub_url).unwrap_or_else(|| c.hub.clone());
            if is_local_address(&addr) {
                eprintln!(
                    "warning: this code makes the server dial {addr}, which only works on this \
                     machine. For other servers add --hub <public address of the hub>.\n"
                );
            }
            println!(
                "On server '{name}', copy minion-agent over and run:\n\n    echo '{}' | sudo ./minion-agent -\n\n\
                 This line is for '{name}' only; keep it private. (Piping it in keeps the code out \
                 of the process list on that server.)",
                c.join_code(name, hub.as_deref())?
            );
            Ok(0)
        }
        Cmd::Mcp => {
            // Config errors are reported per tool call, so the server always starts.
            mcp::serve(conf()).await?;
            Ok(0)
        }
        Cmd::Hosts { json } => {
            let c = conf()?;
            let hosts = Client::connect(&c).await?.hosts().await?;
            let known = KnownHosts::load()?;
            if json {
                let v: Vec<Value> = hosts
                    .iter()
                    .map(|h| {
                        let mut v = serde_json::to_value(h).unwrap();
                        v["key_status"] = known.status(h, &c.secret).into();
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
                    let key = format!("{} {}", e2e::fingerprint(&h.info.pubkey), known.status(h, &c.secret));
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

fn is_local_address(url: &str) -> bool {
    let host = url.split("://").nth(1).unwrap_or(url).split(['/', ':']).next().unwrap_or("");
    host == "localhost" || host.starts_with("127.") || host == "[" || host == "0.0.0.0"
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
