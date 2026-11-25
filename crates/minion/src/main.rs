//! minion: client CLI. Lists hosts and runs commands on them through the hub.
//!
//! Settings come from flags, then env vars, then `~/.config/minion/config`
//! (lines of `key = value`, keys: hub, token, ca).

use std::collections::HashMap;
use std::process::ExitCode;

use anyhow::{Context, Result, anyhow, bail};
use clap::{Parser, Subcommand};
use futures_util::{SinkExt, StreamExt};
use proto::{ClientToHub, Hello, HubToClient, Request, Response, Stream};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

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
        /// Send this process's stdin to the remote command.
        #[arg(long)]
        stdin: bool,
        /// The command; multiple words are joined with spaces and run by /bin/sh -c.
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<String>,
    },
}

struct Conf {
    hub: String,
    token: String,
    ca: Option<String>,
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

fn load_conf(cli: &Cli) -> Result<Conf> {
    let mut file = HashMap::new();
    if let Some(home) = std::env::var_os("HOME") {
        let path = std::path::Path::new(&home).join(".config/minion/config");
        if let Ok(text) = std::fs::read_to_string(&path) {
            for line in text.lines() {
                let line = line.trim();
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }
                let (k, v) = line
                    .split_once('=')
                    .ok_or_else(|| anyhow!("{}: bad line: {line}", path.display()))?;
                file.insert(k.trim().to_string(), v.trim().to_string());
            }
        }
    }
    let pick = |flag: &Option<String>, key: &str| flag.clone().or_else(|| file.get(key).cloned());
    Ok(Conf {
        hub: pick(&cli.hub, "hub").context("no hub URL: use --hub, MINION_HUB or the config file")?,
        token: pick(&cli.token, "token")
            .context("no token: use --token, MINION_CLIENT_TOKEN or the config file")?,
        ca: pick(&cli.ca, "ca"),
    })
}

async fn run(cli: Cli) -> Result<u8> {
    let conf = load_conf(&cli)?;
    let mut ws = proto::ws::connect(&conf.hub, conf.ca.as_deref()).await?;
    proto::ws::handshake(&mut ws, &Hello::Client { token: conf.token.clone() }).await?;

    match cli.cmd {
        Cmd::Hosts { json } => {
            ws.send(proto::ws::encode(&ClientToHub::ListHosts { req: 1 })).await?;
            while let Some(m) = ws.next().await {
                if let Some(HubToClient::Hosts { hosts, .. }) = proto::ws::decode(&m?)? {
                    if json {
                        println!("{}", serde_json::to_string_pretty(&hosts)?);
                    } else if hosts.is_empty() {
                        println!("(no hosts connected)");
                    } else {
                        println!("{:<20} {:<24} {:<8} {:<6} {:<10} OS", "NAME", "ADDR", "ARCH", "UID", "UPTIME");
                        for h in hosts {
                            println!(
                                "{:<20} {:<24} {:<8} {:<6} {:<10} {}",
                                h.name, h.remote_addr, h.info.arch, h.info.uid,
                                fmt_secs(h.connected_secs), h.info.os
                            );
                        }
                    }
                    return Ok(0);
                }
            }
            bail!("hub closed the connection")
        }
        Cmd::Exec { host, timeout, cwd, stdin, command } => {
            let stdin_b64 = if stdin {
                let mut buf = Vec::new();
                tokio::io::stdin().read_to_end(&mut buf).await?;
                Some(proto::b64enc(&buf))
            } else {
                None
            };
            let req = Request::Exec {
                cmd: command.join(" "),
                timeout_secs: Some(timeout),
                cwd,
                stdin_b64,
            };
            exec(&mut ws, host, req).await
        }
    }
}

async fn exec(ws: &mut proto::ws::Ws, host: String, req: Request) -> Result<u8> {
    const CHAN: u64 = 1;
    let to_agent = |payload: Request| ClientToHub::ToAgent {
        host: host.clone(),
        chan: CHAN,
        payload: serde_json::to_value(payload).expect("serializable"),
    };
    ws.send(proto::ws::encode(&to_agent(req))).await?;

    let mut stdout = tokio::io::stdout();
    let mut stderr = tokio::io::stderr();
    let mut cancelled = false;
    loop {
        let m = tokio::select! {
            m = ws.next() => m.ok_or_else(|| anyhow!("hub closed the connection"))??,
            _ = tokio::signal::ctrl_c() => {
                if cancelled {
                    bail!("interrupted again, giving up (remote command may still be dying)");
                }
                cancelled = true;
                eprintln!("minion: cancelling remote command (Ctrl+C again to quit)");
                ws.send(proto::ws::encode(&to_agent(Request::Cancel))).await?;
                continue;
            }
        };
        let Some(msg) = proto::ws::decode::<HubToClient>(&m)? else { continue };
        match msg {
            HubToClient::FromAgent { payload, .. } => {
                match serde_json::from_value::<Response>(payload).context("bad response from agent")? {
                    Response::Started { .. } => {}
                    Response::Output { stream, data_b64 } => {
                        let data = proto::b64dec(&data_b64)?;
                        match stream {
                            Stream::Stdout => { stdout.write_all(&data).await?; stdout.flush().await?; }
                            Stream::Stderr => { stderr.write_all(&data).await?; stderr.flush().await?; }
                        }
                    }
                    Response::Exit { code, signal, timed_out, .. } => {
                        if timed_out {
                            eprintln!("minion: remote command timed out and was killed");
                            return Ok(124);
                        }
                        return Ok(match (code, signal) {
                            (Some(c), _) => c as u8,
                            (None, Some(s)) => 128u8.wrapping_add(s as u8),
                            _ => EXIT_MINION,
                        });
                    }
                    Response::Error { message } => bail!("agent: {message}"),
                }
            }
            HubToClient::Closed { reason, .. } => bail!("{reason}"),
            HubToClient::Hosts { .. } => {}
        }
    }
}

fn fmt_secs(s: u64) -> String {
    match s {
        0..60 => format!("{s}s"),
        60..3600 => format!("{}m", s / 60),
        3600..86400 => format!("{}h{}m", s / 3600, s % 3600 / 60),
        _ => format!("{}d{}h", s / 86400, s % 86400 / 3600),
    }
}
