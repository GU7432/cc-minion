//! minion: client CLI. Lists hosts and runs commands on them through the hub.
//!
//! Settings come from flags, then env vars, then `~/.config/minion/config`
//! (lines of `key = value`, keys: hub, token, ca).
//! Also in that directory: `client.key` (this client's private key, auto-created) and
//! `known_hosts` (pinned agent public keys, `name pubkey` per line).

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{Context, Result, anyhow, bail};
use clap::{Parser, Subcommand};
use futures_util::{SinkExt, StreamExt};
use proto::e2e::{self, Initiator, Keypair, Session};
use proto::{ClientToHub, Hello, HostEntry, HubToClient, Request, Response, Stream};
use serde_json::Value;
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
        /// Stream this process's stdin to the remote command.
        #[arg(long)]
        stdin: bool,
        /// The command; multiple words are joined with spaces and run by /bin/sh -c.
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<String>,
    },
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

struct Conf {
    hub: String,
    token: String,
    ca: Option<String>,
}

fn load_conf(cli: &Cli) -> Result<Conf> {
    let path = proto::config_dir()?.join("config");
    let mut file = BTreeMap::new();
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
    let pick = |flag: &Option<String>, key: &str| flag.clone().or_else(|| file.get(key).cloned());
    Ok(Conf {
        hub: pick(&cli.hub, "hub").context("no hub URL: use --hub, MINION_HUB or the config file")?,
        token: pick(&cli.token, "token")
            .context("no token: use --token, MINION_CLIENT_TOKEN or the config file")?,
        ca: pick(&cli.ca, "ca"),
    })
}

fn client_key() -> Result<Keypair> {
    let path = proto::config_dir()?.join("client.key");
    let (kp, created) = e2e::load_or_create(&path)?;
    if created {
        eprintln!("minion: created client key {}", path.display());
    }
    Ok(kp)
}

// ------------------------------------------------------------------ known_hosts

struct KnownHosts {
    path: PathBuf,
    map: BTreeMap<String, String>,
}

impl KnownHosts {
    fn load() -> Result<Self> {
        let path = proto::config_dir()?.join("known_hosts");
        let mut map = BTreeMap::new();
        if let Ok(text) = std::fs::read_to_string(&path) {
            for line in text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
                if let Some((n, k)) = line.split_once(char::is_whitespace) {
                    map.insert(n.to_string(), k.trim().to_string());
                }
            }
        }
        Ok(Self { path, map })
    }

    fn save(&self) -> Result<()> {
        if let Some(d) = self.path.parent() {
            std::fs::create_dir_all(d)?;
        }
        let text: String = self.map.iter().map(|(n, k)| format!("{n} {k}\n")).collect();
        let tmp = self.path.with_extension("tmp");
        std::fs::write(&tmp, text)?;
        std::fs::rename(&tmp, &self.path)?;
        Ok(())
    }
}

/// Key status of a host as reported by the hub, compared with known_hosts.
fn key_status(known: &KnownHosts, h: &HostEntry) -> &'static str {
    match known.map.get(&h.name) {
        Some(k) if *k == h.info.pubkey => "pinned",
        Some(_) => "MISMATCH",
        None => "new",
    }
}

// ------------------------------------------------------------------ commands

async fn run(cli: Cli) -> Result<u8> {
    match &cli.cmd {
        Cmd::Key => {
            println!("{}", client_key()?.public_b64());
            return Ok(0);
        }
        Cmd::Trust { host, pubkey } => {
            e2e::parse_pubkey(pubkey)?;
            let mut kh = KnownHosts::load()?;
            kh.map.insert(host.clone(), pubkey.trim().to_string());
            kh.save()?;
            eprintln!("pinned {host} = {}", pubkey.trim());
            return Ok(0);
        }
        Cmd::Forget { host } => {
            let mut kh = KnownHosts::load()?;
            if kh.map.remove(host).is_none() {
                bail!("{host} is not in {}", kh.path.display());
            }
            kh.save()?;
            eprintln!("forgot {host}");
            return Ok(0);
        }
        _ => {}
    }

    let conf = load_conf(&cli)?;
    let mut ws = proto::ws::connect(&conf.hub, conf.ca.as_deref()).await?;
    proto::ws::handshake(&mut ws, &Hello::Client { token: conf.token.clone() }).await?;

    match cli.cmd {
        Cmd::Hosts { json } => {
            let hosts = list_hosts(&mut ws).await?;
            let known = KnownHosts::load()?;
            if json {
                let v: Vec<Value> = hosts
                    .iter()
                    .map(|h| {
                        let mut v = serde_json::to_value(h).unwrap();
                        v["key_status"] = key_status(&known, h).into();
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
                    let key = format!("{} {}", e2e::fingerprint(&h.info.pubkey), key_status(&known, h));
                    println!(
                        "{:<16} {:<22} {:<8} {:<5} {:<8} {:<22} {}",
                        h.name, h.remote_addr, h.info.arch, h.info.uid,
                        fmt_secs(h.connected_secs), key, h.info.os
                    );
                }
            }
            Ok(0)
        }
        Cmd::Exec { host, timeout, cwd, stdin, command } => {
            let agent_pub = resolve_host_key(&mut ws, &host).await?;
            let req = Request::Exec { cmd: command.join(" "), timeout_secs: Some(timeout), cwd, stdin };
            exec(&mut ws, &host, &agent_pub, req, stdin).await
        }
        Cmd::Key | Cmd::Trust { .. } | Cmd::Forget { .. } => unreachable!(),
    }
}

async fn list_hosts(ws: &mut proto::ws::Ws) -> Result<Vec<HostEntry>> {
    ws.send(proto::ws::encode(&ClientToHub::ListHosts { req: 1 })).await?;
    while let Some(m) = ws.next().await {
        if let Some(HubToClient::Hosts { hosts, .. }) = proto::ws::decode(&m?)? {
            return Ok(hosts);
        }
    }
    bail!("hub closed the connection")
}

/// The agent public key to use for `host`: the pinned one, or (first contact) the one the
/// hub reports, which then gets pinned.
async fn resolve_host_key(ws: &mut proto::ws::Ws, host: &str) -> Result<Vec<u8>> {
    let hosts = list_hosts(ws).await?;
    let entry = hosts
        .iter()
        .find(|h| h.name == host)
        .ok_or_else(|| anyhow!("host '{host}' is not connected"))?;
    let mut kh = KnownHosts::load()?;
    match kh.map.get(host) {
        Some(k) if *k == entry.info.pubkey => {}
        Some(k) => bail!(
            "host key for '{host}' CHANGED.\n  pinned:   {k}\n  reported: {}\n\
             Either the agent's key file was replaced, or someone (the hub?) is impersonating it.\n\
             If the change is expected: minion forget {host}",
            entry.info.pubkey
        ),
        None => {
            e2e::parse_pubkey(&entry.info.pubkey).context("hub reported a malformed key")?;
            kh.map.insert(host.to_string(), entry.info.pubkey.clone());
            kh.save()?;
            eprintln!(
                "minion: pinned new host key for '{host}': {} (compare with the agent's startup log)",
                entry.info.pubkey
            );
        }
    }
    e2e::parse_pubkey(&kh.map[host])
}

async fn exec(ws: &mut proto::ws::Ws, host: &str, agent_pub: &[u8], req: Request, with_stdin: bool) -> Result<u8> {
    const CHAN: u64 = 1;
    let to_agent = |payload: Value| ClientToHub::ToAgent { host: host.to_string(), chan: CHAN, payload };

    // Handshake.
    let (ini, m1) = Initiator::start(&client_key()?, agent_pub)?;
    ws.send(proto::ws::encode(&to_agent(m1.to_value()))).await?;
    let mut sess: Session = loop {
        let m = ws.next().await.ok_or_else(|| anyhow!("hub closed the connection"))??;
        match proto::ws::decode::<HubToClient>(&m)? {
            Some(HubToClient::FromAgent { payload, .. }) => break ini.finish(payload)?,
            Some(HubToClient::Closed { reason, .. }) => bail!("{reason}"),
            _ => {}
        }
    };
    let send = async |ws: &mut proto::ws::Ws, sess: &mut Session, r: &Request| -> Result<()> {
        let f = sess.seal(r)?;
        ws.send(proto::ws::encode(&to_agent(f.to_value()))).await?;
        Ok(())
    };
    send(ws, &mut sess, &req).await?;

    // Local stdin is read in chunks by a separate task.
    let (stdin_tx, mut stdin_rx) = tokio::sync::mpsc::channel::<Option<Vec<u8>>>(4);
    let mut stdin_open = with_stdin;
    if with_stdin {
        tokio::spawn(async move {
            let mut si = tokio::io::stdin();
            let mut buf = vec![0u8; proto::CHUNK];
            loop {
                match si.read(&mut buf).await {
                    Ok(0) | Err(_) => {
                        let _ = stdin_tx.send(None).await;
                        return;
                    }
                    Ok(n) => {
                        if stdin_tx.send(Some(buf[..n].to_vec())).await.is_err() {
                            return;
                        }
                    }
                }
            }
        });
    }

    let mut stdout = tokio::io::stdout();
    let mut stderr = tokio::io::stderr();
    let mut cancelled = false;
    loop {
        let m = tokio::select! {
            m = ws.next() => m.ok_or_else(|| anyhow!("hub closed the connection"))??,
            chunk = stdin_rx.recv(), if stdin_open => {
                let r = match chunk.flatten() {
                    Some(d) => Request::Stdin { data_b64: proto::b64enc(&d) },
                    None => { stdin_open = false; Request::StdinEnd }
                };
                send(ws, &mut sess, &r).await?;
                continue;
            }
            _ = tokio::signal::ctrl_c() => {
                if cancelled {
                    bail!("interrupted again, giving up (remote command may still be dying)");
                }
                cancelled = true;
                eprintln!("minion: cancelling remote command (Ctrl+C again to quit)");
                send(ws, &mut sess, &Request::Cancel).await?;
                continue;
            }
        };
        let Some(msg) = proto::ws::decode::<HubToClient>(&m)? else { continue };
        match msg {
            HubToClient::FromAgent { payload, .. } => match sess.open::<Response>(payload)? {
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
            },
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
