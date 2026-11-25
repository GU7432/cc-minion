//! `minion master`: runs where Claude runs. Agents dial in over TCP; the CLI and the MCP
//! server talk to it through a private unix socket. Its key and the join codes it issued
//! live in memory only: restarting the master invalidates every join code.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream, UnixListener, UnixStream};
use tokio::sync::mpsc;

use crate::local::{self, Ev, HostEntry, In, Req};
use crate::wire::{self, HostInfo, JoinCode, Keypair, ToAgent, ToMaster};

macro_rules! log {
    ($($t:tt)*) => { eprintln!("[minion master] {}", format!($($t)*)) };
}

/// Unauthenticated agent connections allowed at once, per source address and in total.
const PENDING_PER_IP: usize = 8;
const PENDING_TOTAL: usize = 256;
const HANDSHAKE_DEADLINE: Duration = Duration::from_secs(10);

type EvTx = mpsc::Sender<Ev>;

struct Agent {
    conn: u64,
    tx: mpsc::Sender<ToAgent>,
    info: HostInfo,
    addr: SocketAddr,
    since: Instant,
    /// exec id -> the local client waiting for its events
    pending: Arc<Mutex<HashMap<u64, EvTx>>>,
}

struct Master {
    key: Keypair,
    public_addr: Option<String>,
    psks: Mutex<HashMap<String, [u8; 32]>>,
    agents: Mutex<HashMap<String, Agent>>,
    next: AtomicU64,
    pending_conns: Mutex<HashMap<IpAddr, usize>>,
}

pub async fn run(listen: SocketAddr, public_addr: Option<String>) -> Result<()> {
    let public_addr = public_addr.or_else(|| (!listen.ip().is_unspecified()).then(|| listen.to_string()));
    let m = Arc::new(Master {
        key: wire::generate_keypair()?,
        public_addr,
        psks: Mutex::default(),
        agents: Mutex::default(),
        next: AtomicU64::new(1),
        pending_conns: Mutex::default(),
    });

    let sock = local::socket_path();
    local::prepare_socket_dir(&sock)?;
    if UnixStream::connect(&sock).await.is_ok() {
        bail!("a master is already running (socket {})", sock.display());
    }
    let _ = std::fs::remove_file(&sock);
    let unix = UnixListener::bind(&sock).with_context(|| format!("binding {}", sock.display()))?;
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o600))?;
    }
    let tcp = TcpListener::bind(listen).await.with_context(|| format!("binding {listen}"))?;

    log!("listening for agents on {listen}");
    match &m.public_addr {
        Some(a) => log!("agents will dial {a}"),
        None => log!("no --public-addr: pass --addr to `minion join` (the address agents can reach)"),
    }
    log!("next: minion join <name>   (prints the command for that server)");

    let (m1, m2) = (m.clone(), m.clone());
    tokio::select! {
        r = accept_agents(tcp, m1) => r?,
        r = accept_local(unix, m2) => r?,
        _ = tokio::signal::ctrl_c() => log!("stopping"),
    }
    let _ = std::fs::remove_file(&sock);
    Ok(())
}

// ------------------------------------------------------------------ agents

async fn accept_agents(tcp: TcpListener, m: Arc<Master>) -> Result<()> {
    loop {
        let (s, addr) = tcp.accept().await?;
        {
            let mut p = m.pending_conns.lock().unwrap();
            let total: usize = p.values().sum();
            let n = p.entry(addr.ip()).or_default();
            if *n >= PENDING_PER_IP || total >= PENDING_TOTAL {
                continue; // drops the socket
            }
            *n += 1;
        }
        let m = m.clone();
        tokio::spawn(async move {
            if let Err(e) = agent_conn(s, addr, &m).await {
                log!("{addr}: {e:#}");
            }
        });
    }
}

fn release_pending(m: &Master, ip: IpAddr) {
    let mut p = m.pending_conns.lock().unwrap();
    if let Some(n) = p.get_mut(&ip) {
        *n -= 1;
        if *n == 0 {
            p.remove(&ip);
        }
    }
}

async fn agent_conn(mut s: TcpStream, addr: SocketAddr, m: &Arc<Master>) -> Result<()> {
    s.set_nodelay(true).ok();
    let authed = tokio::time::timeout(HANDSHAKE_DEADLINE, async {
        let (name, tx, mut rx) =
            wire::master_handshake(&mut s, &m.key, |n| m.psks.lock().unwrap().get(n).copied()).await?;
        // The first message decrypting proves the agent holds this name's PSK.
        let body = wire::read_frame(&mut s).await?;
        match rx.open::<ToMaster>(&body)? {
            ToMaster::Hello { info } => Ok::<_, anyhow::Error>((name, tx, rx, info.cleaned())),
            _ => bail!("expected hello"),
        }
    })
    .await;
    release_pending(m, addr.ip());
    let (name, mut tx, mut rx, info) = authed.map_err(|_| anyhow!("handshake timed out"))??;

    let conn = m.next.fetch_add(1, Ordering::Relaxed);
    let (out_tx, mut out_rx) = mpsc::channel::<ToAgent>(256);
    let pending: Arc<Mutex<HashMap<u64, EvTx>>> = Arc::default();
    let old = m.agents.lock().unwrap().insert(
        name.clone(),
        Agent { conn, tx: out_tx.clone(), info: info.clone(), addr, since: Instant::now(), pending: pending.clone() },
    );
    if let Some(old) = old {
        fail_pending(&old.pending, "agent reconnected; output of commands in flight was lost");
    }
    log!("'{name}' online from {addr} ({}, uid {})", info.hostname, info.uid);

    let (mut r, mut w) = s.into_split();
    let mut ping = tokio::time::interval(Duration::from_secs(wire::PING_SECS));
    let idle = Duration::from_secs(wire::IDLE_SECS);
    let res: Result<()> = async {
        loop {
            tokio::select! {
                Some(msg) = out_rx.recv() => wire::write_frame(&mut w, &tx.seal(&msg)).await?,
                _ = ping.tick() => wire::write_frame(&mut w, &tx.seal(&ToAgent::Ping)).await?,
                f = tokio::time::timeout(idle, wire::read_frame(&mut r)) => {
                    let body = f.map_err(|_| anyhow!("agent silent for {}s", wire::IDLE_SECS))??;
                    route(rx.open::<ToMaster>(&body)?, &pending).await;
                }
            }
        }
    }
    .await;

    let mut agents = m.agents.lock().unwrap();
    if agents.get(&name).is_some_and(|a| a.conn == conn) {
        agents.remove(&name);
        log!("'{name}' offline");
    }
    drop(agents);
    fail_pending(&pending, "agent disconnected");
    res
}

async fn route(msg: ToMaster, pending: &Arc<Mutex<HashMap<u64, EvTx>>>) {
    let (id, ev, done) = match msg {
        ToMaster::Started { id, pid } => (id, Ev::Started { pid }, false),
        ToMaster::Output { id, stream, data } => (id, Ev::Output { stream, data }, false),
        ToMaster::Exit { id, status } => (id, Ev::Exit { status }, true),
        ToMaster::Error { id, message } => (id, Ev::Error { message: wire::clean(&message, 1000) }, true),
        ToMaster::Hello { .. } | ToMaster::Pong => return,
    };
    let tx = {
        let mut p = pending.lock().unwrap();
        if done { p.remove(&id) } else { p.get(&id).cloned() }
    };
    if let Some(tx) = tx {
        let _ = tx.send(ev).await;
    }
}

fn fail_pending(pending: &Arc<Mutex<HashMap<u64, EvTx>>>, why: &str) {
    for (_, tx) in pending.lock().unwrap().drain() {
        let _ = tx.try_send(Ev::Error { message: why.into() });
    }
}

// ------------------------------------------------------------------ local clients

async fn accept_local(unix: UnixListener, m: Arc<Master>) -> Result<()> {
    loop {
        let (s, _) = unix.accept().await?;
        let m = m.clone();
        tokio::spawn(async move {
            if let Err(e) = local_conn(s, &m).await {
                log!("local client: {e:#}");
            }
        });
    }
}

async fn local_conn(s: UnixStream, m: &Arc<Master>) -> Result<()> {
    let (r, mut w) = s.into_split();
    let mut lines = BufReader::new(r).lines();
    let Some(first) = lines.next_line().await? else { return Ok(()) };
    let reply = |ev: Ev| {
        let mut l = serde_json::to_vec(&ev).expect("json");
        l.push(b'\n');
        l
    };
    match serde_json::from_str::<Req>(&first)? {
        Req::Hosts => {
            let mut hosts: Vec<HostEntry> = m
                .agents
                .lock()
                .unwrap()
                .iter()
                .map(|(n, a)| HostEntry {
                    name: n.clone(),
                    info: a.info.clone(),
                    addr: a.addr.to_string(),
                    connected_secs: a.since.elapsed().as_secs(),
                })
                .collect();
            hosts.sort_by(|a, b| a.name.cmp(&b.name));
            w.write_all(&reply(Ev::Hosts { hosts })).await?;
        }
        Req::Join { name, addr } => {
            let ev = match issue_join(m, &name, addr) {
                Ok(code) => Ev::Join { code },
                Err(e) => Ev::Error { message: format!("{e:#}") },
            };
            w.write_all(&reply(ev)).await?;
        }
        Req::Exec { host, cmd, timeout_secs, cwd, stdin } => {
            let agent = m.agents.lock().unwrap().get(&host).map(|a| (a.tx.clone(), a.pending.clone()));
            let Some((atx, pending)) = agent else {
                w.write_all(&reply(Ev::Error { message: format!("host '{}' is not connected", wire::clean(&host, 70)) })).await?;
                return Ok(());
            };
            let id = m.next.fetch_add(1, Ordering::Relaxed);
            let (ev_tx, mut ev_rx) = mpsc::channel::<Ev>(256);
            pending.lock().unwrap().insert(id, ev_tx);
            log!("exec on '{host}' #{id}: {cmd}");
            atx.send(ToAgent::Exec { id, cmd, timeout_secs, cwd, stdin }).await.map_err(|_| anyhow!("agent gone"))?;
            let mut client_open = true;
            loop {
                tokio::select! {
                    ev = ev_rx.recv() => {
                        let Some(ev) = ev else { break };
                        let done = matches!(ev, Ev::Exit { .. } | Ev::Error { .. });
                        if w.write_all(&reply(ev)).await.is_err() {
                            let _ = atx.send(ToAgent::Cancel { id }).await;
                            break;
                        }
                        if done { break; }
                    }
                    line = lines.next_line(), if client_open => match line {
                        Ok(Some(l)) => match serde_json::from_str::<In>(&l) {
                            Ok(In::Stdin { data }) => { let _ = atx.send(ToAgent::Stdin { id, data }).await; }
                            Ok(In::StdinEnd) => { let _ = atx.send(ToAgent::StdinEnd { id }).await; }
                            Ok(In::Cancel) => { let _ = atx.send(ToAgent::Cancel { id }).await; }
                            Err(_) => {}
                        },
                        // Client went away: stop the command (its stdin never gets EOF).
                        _ => { client_open = false; let _ = atx.send(ToAgent::Cancel { id }).await; }
                    },
                }
            }
            pending.lock().unwrap().remove(&id);
        }
    }
    Ok(())
}

fn issue_join(m: &Master, name: &str, addr: Option<String>) -> Result<String> {
    wire::check_name(name)?;
    let addr = addr
        .or_else(|| m.public_addr.clone())
        .ok_or_else(|| anyhow!("which address should the server dial? pass --addr HOST:PORT (or start the master with --public-addr)"))?;
    let addr = addr.strip_prefix("tcp://").unwrap_or(&addr).to_string();
    if !addr.contains(':') {
        bail!("address must be HOST:PORT, got '{addr}'");
    }
    let psk = *m.psks.lock().unwrap().entry(name.to_string()).or_insert_with(wire::random32);
    Ok(JoinCode { addr, key: wire::b64(&m.key.public), name: name.into(), psk: wire::b64(&psk) }.encode())
}
