//! minion-hub: the relay that agents and clients both dial out to.
//!
//! It authenticates connections, keeps the table of connected agents, and forwards
//! channel payloads between a client and an agent without looking inside them.

use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use clap::Parser;
use futures_util::{SinkExt, StreamExt};
use proto::{
    AgentToHub, ClientToHub, Hello, HostEntry, HostInfo, HubToAgent, HubToClient, Welcome, ct_eq,
};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::WebSocketStream;
use proto::link::{LinkRx, LinkTx};
use tokio_tungstenite::tungstenite::Message;
use tracing::{info, warn};

#[derive(Parser)]
#[command(version, about = "minion relay hub. Just run it: tokens are generated on first start.")]
struct Args {
    /// Address to listen on.
    #[arg(long, env = "MINION_LISTEN", default_value = "0.0.0.0:8443")]
    listen: SocketAddr,
    /// Token agents must present (default: generated once, kept in the state file).
    #[arg(long, env = "MINION_AGENT_TOKEN", hide_env_values = true)]
    agent_token: Option<String>,
    /// Token clients must present (default: generated once, kept in the state file).
    #[arg(long, env = "MINION_CLIENT_TOKEN", hide_env_values = true)]
    client_token: Option<String>,
    /// State file: tokens and host-name -> agent-key pins.
    /// [default: ~/.config/minion/hub.json]
    #[arg(long, env = "MINION_HUB_STATE")]
    state: Option<PathBuf>,
    /// How agents/clients reach this hub (host:port or URL); only used in the
    /// printed setup commands.
    #[arg(long)]
    public_addr: Option<String>,
    /// Optional TLS. Not needed for security: commands are end-to-end encrypted between
    /// client and agent either way. TLS additionally hides tokens and host names.
    #[arg(long, requires = "tls_key")]
    tls_cert: Option<String>,
    #[arg(long, requires = "tls_cert")]
    tls_key: Option<String>,
    /// Print the `minion init` line again. It is printed on the first start only, because
    /// it contains both tokens and stdout often ends up in system logs.
    #[arg(long)]
    show_invite: bool,
    /// Release a host name pinned to an agent key (after reinstalling that agent), then exit.
    #[arg(long, value_name = "NAME")]
    unpin: Option<String>,
}

// ------------------------------------------------------------------ persistent state

#[derive(Default, proto::serde::Serialize, proto::serde::Deserialize)]
#[serde(crate = "proto::serde")]
struct HubFile {
    /// Hub's private key (base64); its public half is in every invite / join code.
    #[serde(default)]
    hub_key: String,
    agent_token: String,
    client_token: String,
    /// host name -> agent public key, fixed at first registration
    #[serde(default)]
    pins: BTreeMap<String, String>,
}

impl HubFile {
    fn read(path: &Path) -> Result<Option<Self>> {
        proto::check_private(path)?;
        match std::fs::read_to_string(path) {
            Ok(t) => Ok(Some(serde_json::from_str(&t).with_context(|| format!("parsing {}", path.display()))?)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
        }
    }

    fn write(&self, path: &Path) -> Result<()> {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        if let Some(d) = path.parent() {
            std::fs::create_dir_all(d)?;
        }
        let tmp = path.with_extension("tmp");
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(serde_json::to_string_pretty(self)?.as_bytes())?;
        f.sync_all()?;
        std::fs::rename(&tmp, path)?;
        Ok(())
    }
}

struct Store {
    /// The state file was created or its tokens changed on this start.
    created: bool,
    path: PathBuf,
    hub_key: proto::e2e::Keypair,
    agent_token: String,
    client_token: String,
    pins: Mutex<BTreeMap<String, String>>,
}

impl Store {
    fn open(path: PathBuf, agent_token: Option<String>, client_token: Option<String>) -> Result<Self> {
        let mut f = HubFile::read(&path)?.unwrap_or_default();
        let mut changed = false;
        for (slot, flag) in [(&mut f.agent_token, agent_token), (&mut f.client_token, client_token)] {
            match flag {
                Some(t) if *slot != t => { *slot = t; changed = true; }
                Some(_) => {}
                None if slot.is_empty() => { *slot = proto::random_hex(24); changed = true; }
                None => {}
            }
        }
        if f.hub_key.is_empty() {
            f.hub_key = proto::b64enc(&proto::e2e::generate()?.private);
            changed = true;
        }
        let hub_key = proto::e2e::keypair_from_private(&proto::b64dec(&f.hub_key)?)?;
        if f.agent_token.len() < 16 || f.client_token.len() < 16 {
            bail!("tokens must be at least 16 characters");
        }
        if f.agent_token == f.client_token {
            bail!("agent token and client token must differ");
        }
        if changed {
            f.write(&path)?;
        }
        Ok(Self {
            created: changed, path, hub_key, agent_token: f.agent_token, client_token: f.client_token, pins: Mutex::new(f.pins) })
    }

    fn save_pins(&self, pins: &BTreeMap<String, String>) -> Result<()> {
        let mut f = HubFile::read(&self.path)?.unwrap_or_default();
        f.hub_key = proto::b64enc(&self.hub_key.private);
        f.agent_token.clone_from(&self.agent_token);
        f.client_token.clone_from(&self.client_token);
        f.pins = pins.clone();
        f.write(&self.path)
    }

    /// A host name belongs to the first agent key that registers it, so a leaked agent
    /// token can't be used to take over an existing host's name.
    fn check_pin(&self, name: &str, key: &str) -> Result<(), String> {
        if proto::e2e::parse_pubkey(key).is_err() {
            return Err("malformed agent public key".into());
        }
        let mut pins = self.pins.lock().unwrap();
        if pins.get(name).is_some_and(|k| k != key) {
            // Pick up a manual `--unpin` done while we were running.
            if let Ok(Some(f)) = HubFile::read(&self.path) {
                *pins = f.pins;
            }
        }
        match pins.get(name) {
            Some(k) if k == key => Ok(()),
            Some(_) => Err(format!(
                "host name '{name}' is registered to a different agent key. If this agent was \
                 reinstalled, run on the hub: minion-hub --unpin {name}"
            )),
            None => {
                pins.insert(name.to_string(), key.to_string());
                if let Err(e) = self.save_pins(&pins) {
                    warn!("saving pins: {e:#}");
                }
                info!(host = name, "pinned host name to agent key {}", proto::e2e::fingerprint(key));
                Ok(())
            }
        }
    }
}

struct AgentConn {
    id: u64,
    tx: Out,
    info: HostInfo,
    addr: SocketAddr,
    since: Instant,
}

struct Route {
    client_id: u64,
    client_chan: u64,
    agent_name: String,
    agent_id: u64,
}

#[derive(Default)]
struct State {
    next_id: u64,
    agents: HashMap<String, AgentConn>,
    clients: HashMap<u64, Out>,
    /// hub-wide channel id -> route
    routes: HashMap<u64, Route>,
    /// (client id, client's chan id) -> hub-wide channel id
    by_client: HashMap<(u64, u64), u64>,
}

impl State {
    fn alloc(&mut self) -> u64 {
        self.next_id += 1;
        self.next_id
    }

    fn remove_route(&mut self, gid: u64) -> Option<Route> {
        let r = self.routes.remove(&gid)?;
        self.by_client.remove(&(r.client_id, r.client_chan));
        Some(r)
    }
}

type Shared = Arc<Mutex<State>>;
/// Slot held by a connection until it has authenticated (or failed to).
struct Permit {
    pending: Arc<Pending>,
    ip: std::net::IpAddr,
    _global: tokio::sync::OwnedSemaphorePermit,
}

#[derive(Default)]
struct Pending(Mutex<HashMap<std::net::IpAddr, usize>>);

impl Pending {
    fn admit(self: &Arc<Self>, ip: std::net::IpAddr, global: &Arc<tokio::sync::Semaphore>) -> Option<Permit> {
        let mut m = self.0.lock().unwrap();
        let n = m.entry(ip).or_default();
        if *n >= MAX_UNAUTHENTICATED_PER_IP {
            return None;
        }
        let g = global.clone().try_acquire_owned().ok()?;
        *n += 1;
        Some(Permit { pending: self.clone(), ip, _global: g })
    }
}

impl Drop for Permit {
    fn drop(&mut self) {
        let mut m = self.pending.0.lock().unwrap();
        if let Some(n) = m.get_mut(&self.ip) {
            *n -= 1;
            if *n == 0 {
                m.remove(&self.ip);
            }
        }
    }
}

/// Connections that have not authenticated yet: per source address and in total. Keeps
/// one source from exhausting the slots that legitimate agents and clients need.
const MAX_UNAUTHENTICATED_PER_IP: usize = 8;
const MAX_UNAUTHENTICATED: usize = 1024;
/// Everything before authentication (TLS, websocket, link handshake, hello) must finish
/// within this time.
const HANDSHAKE_DEADLINE: Duration = Duration::from_secs(10);
/// Largest websocket message accepted. Real messages stay under ~100 KB (output and
/// stdin travel in 32 KB chunks); the cap stops a peer from making the hub buffer huge ones.
const MAX_MESSAGE: usize = 4 << 20;
/// Channels one client may have open at once.
const MAX_CHANNELS_PER_CLIENT: usize = 256;
/// Queue of plaintext JSON messages for one connection; its pump encrypts them.
type Out = mpsc::UnboundedSender<Vec<u8>>;
type Link = (LinkTx, LinkRx);

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();
    let args = Args::parse();
    let state_path = match &args.state {
        Some(p) => p.clone(),
        None => proto::config_dir()?.join("hub.json"),
    };

    if let Some(name) = &args.unpin {
        let mut f = HubFile::read(&state_path)?.ok_or_else(|| anyhow!("no state file at {}", state_path.display()))?;
        if f.pins.remove(name).is_none() {
            bail!("'{name}' is not pinned");
        }
        f.write(&state_path)?;
        println!("unpinned '{name}'; the next agent registering that name claims it");
        return Ok(());
    }

    let store = Arc::new(Store::open(state_path, args.agent_token.clone(), args.client_token.clone())?);
    let tls = match (&args.tls_cert, &args.tls_key) {
        (Some(c), Some(k)) => Some(load_tls(c, k)?),
        _ => None,
    };

    let listener = TcpListener::bind(args.listen)
        .await
        .with_context(|| format!("binding {}", args.listen))?;
    print_setup(&args, &store, tls.is_some());

    let state: Shared = Arc::default();
    // Bounds the memory and CPU strangers can tie up with connections that haven't
    // authenticated yet (each holds a socket for up to ~20 s of handshake timeouts).
    let unauthenticated = Arc::new(tokio::sync::Semaphore::new(MAX_UNAUTHENTICATED));
    let pending: Arc<Pending> = Arc::default();
    loop {
        let (tcp, addr) = listener.accept().await?;
        let Some(permit) = pending.admit(addr.ip(), &unauthenticated) else {
            warn!(%addr, "too many unauthenticated connections; dropping");
            continue;
        };
        let (state, store, tls) = (state.clone(), store.clone(), tls.clone());
        tokio::spawn(async move {
            if let Err(e) = accept(tcp, addr, state, store, tls, permit).await {
                info!(%addr, "connection ended: {e:#}");
            }
        });
    }
}

fn print_setup(args: &Args, store: &Store, tls: bool) {
    let hub = match &args.public_addr {
        Some(a) if a.contains("://") => a.clone(),
        Some(a) if tls => format!("wss://{a}"),
        Some(a) => a.clone(),
        None if tls => format!("wss://<this-server-address>:{}", args.listen.port()),
        None => format!("<this-server-address>:{}", args.listen.port()),
    };
    if !(store.created || args.show_invite) {
        println!(
            "\nminion-hub {} listening on {}{}\nstate: {}\n(run with --show-invite to print the `minion init` line again)\n",
            proto::VERSION,
            args.listen,
            if tls { " with TLS" } else { "" },
            store.path.display(),
        );
        return;
    }
    let invite = proto::setup::Invite {
        hub_key: store.hub_key.public_b64(),
        client_token: store.client_token.clone(),
        agent_token: store.agent_token.clone(),
    }
    .encode();
    println!(
        "\nminion-hub {} listening on {}{}\nstate: {}\n\n\
         Next, on your own machine run:\n\n    minion init {hub} {invite}\n\n\
         (It prints the command to start agents on your servers.)\n",
        proto::VERSION,
        args.listen,
        if tls { " with TLS" } else { "" },
        store.path.display(),
    );
}

fn load_tls(cert: &str, key: &str) -> Result<TlsAcceptor> {
    let certs = CertificateDer::pem_file_iter(cert)
        .with_context(|| format!("reading {cert}"))?
        .collect::<Result<Vec<_>, _>>()?;
    let key = PrivateKeyDer::from_pem_file(key).with_context(|| format!("reading {key}"))?;
    let provider = Arc::new(tokio_rustls::rustls::crypto::ring::default_provider());
    let cfg = tokio_rustls::rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    Ok(TlsAcceptor::from(Arc::new(cfg)))
}

async fn accept(
    tcp: TcpStream,
    addr: SocketAddr,
    state: Shared,
    store: Arc<Store>,
    tls: Option<TlsAcceptor>,
    permit: Permit,
) -> Result<()> {
    tcp.set_nodelay(true)?;
    let deadline = tokio::time::Instant::now() + HANDSHAKE_DEADLINE;
    match tls {
        Some(acc) => {
            let s = tokio::time::timeout_at(deadline, acc.accept(tcp)).await??;
            serve(s, addr, state, store, permit, deadline).await
        }
        None => serve(tcp, addr, state, store, permit, deadline).await,
    }
}

async fn serve<S>(
    stream: S,
    addr: SocketAddr,
    state: Shared,
    store: Arc<Store>,
    permit: Permit,
    deadline: tokio::time::Instant,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let cfg = tokio_tungstenite::tungstenite::protocol::WebSocketConfig::default()
        .max_message_size(Some(MAX_MESSAGE))
        .max_frame_size(Some(MAX_MESSAGE));
    let mut ws =
        tokio::time::timeout_at(deadline, tokio_tungstenite::accept_async_with_config(stream, Some(cfg))).await??;

    let (mut ltx, mut lrx) =
        tokio::time::timeout_at(deadline, proto::link::accept(&mut ws, &store.hub_key)).await??;
    let hello = tokio::time::timeout_at(deadline, async {
        loop {
            let msg = ws.next().await.ok_or_else(|| anyhow!("closed before hello"))??;
            if let Some(h) = lrx.decode::<Hello>(&msg)? {
                return Ok::<_, anyhow::Error>(h);
            }
        }
    })
    .await??;
    drop(permit); // authenticated below or rejected right away

    match hello {
        Hello::Agent { token, name, mut info } => {
            // Shown to clients (and through MCP to a model): keep it printable and short.
            info.hostname = proto::clean(&info.hostname, 64);
            info.os = proto::clean(&info.os, 64);
            info.arch = proto::clean(&info.arch, 16);
            info.agent_version = proto::clean(&info.agent_version, 16);
            info.proofs.truncate(16);
            info.proofs.retain(|p| p.len() <= 64);
            if !ct_eq(&token, &store.agent_token) {
                return reject(ws, &mut ltx, addr, "bad agent token").await;
            }
            if name.is_empty() || name.len() > 64 || !name.chars().all(valid_name_char) {
                return reject(ws, &mut ltx, addr, "host name must be 1-64 chars of [A-Za-z0-9._-]").await;
            }
            if let Err(reason) = store.check_pin(&name, &info.pubkey) {
                return reject(ws, &mut ltx, addr, &reason).await;
            }
            ws.send(ltx.encode(&Welcome::Ok { hub_version: proto::VERSION.into() })).await?;
            run_agent(ws, (ltx, lrx), addr, name, info, state).await
        }
        Hello::Client { token } => {
            if !ct_eq(&token, &store.client_token) {
                return reject(ws, &mut ltx, addr, "bad client token").await;
            }
            ws.send(ltx.encode(&Welcome::Ok { hub_version: proto::VERSION.into() })).await?;
            run_client(ws, (ltx, lrx), addr, state).await
        }
    }
}

fn valid_name_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')
}

async fn reject<S>(mut ws: WebSocketStream<S>, ltx: &mut LinkTx, addr: SocketAddr, reason: &str) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    warn!(%addr, "rejected: {reason}");
    // Slow down token guessing a little.
    tokio::time::sleep(Duration::from_secs(1)).await;
    ws.send(ltx.encode(&Welcome::Rejected { reason: reason.into() })).await?;
    let _ = ws.close(None).await;
    Ok(())
}

/// Drive one websocket: messages from `rx` are encrypted and sent, incoming frames are
/// decrypted and handed to `on_msg`. Sends keepalive pings and drops the link after
/// `IDLE_TIMEOUT_SECS` of silence.
async fn pump<S, F>(
    ws: WebSocketStream<S>,
    (mut ltx, mut lrx): Link,
    mut rx: mpsc::UnboundedReceiver<Vec<u8>>,
    mut on_msg: F,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
    F: FnMut(Vec<u8>) -> Result<()>,
{
    let (mut sink, mut stream) = ws.split();
    let mut ping = tokio::time::interval(Duration::from_secs(proto::PING_INTERVAL_SECS));
    let idle = Duration::from_secs(proto::IDLE_TIMEOUT_SECS);
    let mut last_seen = Instant::now();
    loop {
        tokio::select! {
            out = rx.recv() => match out {
                Some(m) => sink.send(ltx.seal(&m)?).await?,
                None => return Ok(()), // replaced or shut down
            },
            inc = stream.next() => {
                let m = inc.ok_or_else(|| anyhow!("closed"))??;
                last_seen = Instant::now();
                if let Message::Close(_) = m { return Ok(()); }
                if let Some(plain) = lrx.open(&m)? { on_msg(plain)?; }
            }
            _ = ping.tick() => {
                if last_seen.elapsed() > idle { bail!("idle timeout"); }
                sink.send(Message::Ping(Default::default())).await?;
            }
        }
    }
}

fn send_json<T: proto::serde::Serialize>(tx: &Out, msg: &T) {
    let _ = tx.send(serde_json::to_vec(msg).expect("serializable"));
}

async fn run_agent<S>(
    ws: WebSocketStream<S>,
    link: Link,
    addr: SocketAddr,
    name: String,
    info: HostInfo,
    state: Shared,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (tx, rx) = mpsc::unbounded_channel();
    let id = {
        let mut st = state.lock().unwrap();
        let id = st.alloc();
        let conn = AgentConn { id, tx, info: info.clone(), addr, since: Instant::now() };
        if let Some(old) = st.agents.insert(name.clone(), conn) {
            warn!(host = %name, old = %old.addr, "replacing existing agent with same name");
            drop_agent_routes(&mut st, &name, old.id, "agent reconnected");
        }
        id
    };
    info!(host = %name, %addr, hostname = %info.hostname, uid = info.uid, "agent online");

    let res = pump(ws, link, rx, |m| {
        let msg: AgentToHub = serde_json::from_slice(&m)?;
        let mut st = state.lock().unwrap();
        match msg {
            AgentToHub::ToClient { chan, payload } => {
                if let Some(r) = st.routes.get(&chan).filter(|r| r.agent_id == id)
                    && let Some(ctx) = st.clients.get(&r.client_id) {
                        send_json(ctx, &HubToClient::FromAgent { chan: r.client_chan, payload });
                    }
            }
            AgentToHub::Close { chan } => {
                if st.routes.get(&chan).is_some_and(|r| r.agent_id == id) {
                    st.remove_route(chan);
                }
            }
        }
        Ok(())
    })
    .await;

    let mut st = state.lock().unwrap();
    if st.agents.get(&name).is_some_and(|a| a.id == id) {
        st.agents.remove(&name);
        drop_agent_routes(&mut st, &name, id, "agent disconnected");
        info!(host = %name, "agent offline");
    }
    res
}

fn drop_agent_routes(st: &mut State, name: &str, agent_id: u64, reason: &str) {
    let gids: Vec<u64> = st
        .routes
        .iter()
        .filter(|(_, r)| r.agent_name == name && r.agent_id == agent_id)
        .map(|(g, _)| *g)
        .collect();
    for g in gids {
        if let Some(r) = st.remove_route(g)
            && let Some(ctx) = st.clients.get(&r.client_id) {
                send_json(ctx, &HubToClient::Closed { chan: r.client_chan, reason: reason.into() });
            }
    }
}

async fn run_client<S>(ws: WebSocketStream<S>, link: Link, addr: SocketAddr, state: Shared) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (tx, rx) = mpsc::unbounded_channel();
    let id = {
        let mut st = state.lock().unwrap();
        let id = st.alloc();
        st.clients.insert(id, tx.clone());
        id
    };
    info!(%addr, client = id, "client connected");

    let res = pump(ws, link, rx, |m| {
        let msg: ClientToHub = serde_json::from_slice(&m)?;
        let mut st = state.lock().unwrap();
        match msg {
            ClientToHub::ListHosts { req } => {
                let mut hosts: Vec<HostEntry> = st
                    .agents
                    .iter()
                    .map(|(n, a)| HostEntry {
                        name: n.clone(),
                        info: a.info.clone(),
                        remote_addr: a.addr.to_string(),
                        connected_secs: a.since.elapsed().as_secs(),
                    })
                    .collect();
                hosts.sort_by(|a, b| a.name.cmp(&b.name));
                send_json(&tx, &HubToClient::Hosts { req, hosts });
            }
            ClientToHub::ToAgent { host, chan, payload } => {
                let gid = match st.by_client.get(&(id, chan)) {
                    Some(g) => *g,
                    None => {
                        if st.by_client.keys().filter(|(c, _)| *c == id).count() >= MAX_CHANNELS_PER_CLIENT {
                            send_json(&tx, &HubToClient::Closed {
                                chan,
                                reason: "too many open channels on this connection".into(),
                            });
                            return Ok(());
                        }
                        let Some(agent_id) = st.agents.get(&host).map(|a| a.id) else {
                            send_json(&tx, &HubToClient::Closed {
                                chan,
                                reason: format!("host '{host}' is not connected"),
                            });
                            return Ok(());
                        };
                        let g = st.alloc();
                        st.routes.insert(g, Route {
                            client_id: id,
                            client_chan: chan,
                            agent_name: host.clone(),
                            agent_id,
                        });
                        st.by_client.insert((id, chan), g);
                        g
                    }
                };
                let r = &st.routes[&gid];
                if r.agent_name != host {
                    send_json(&tx, &HubToClient::Closed {
                        chan,
                        reason: "channel already bound to another host".into(),
                    });
                    return Ok(());
                }
                if let Some(a) = st.agents.get(&host) {
                    send_json(&a.tx, &HubToAgent::FromClient { chan: gid, payload });
                }
            }
            ClientToHub::Close { chan } => {
                if let Some(g) = st.by_client.get(&(id, chan)).copied() {
                    close_toward_agent(&mut st, g);
                }
            }
        }
        Ok(())
    })
    .await;

    let mut st = state.lock().unwrap();
    st.clients.remove(&id);
    let gids: Vec<u64> =
        st.routes.iter().filter(|(_, r)| r.client_id == id).map(|(g, _)| *g).collect();
    for g in gids {
        close_toward_agent(&mut st, g);
    }
    info!(%addr, client = id, "client disconnected");
    res
}

fn close_toward_agent(st: &mut State, gid: u64) {
    if let Some(r) = st.remove_route(gid)
        && let Some(a) = st.agents.get(&r.agent_name).filter(|a| a.id == r.agent_id) {
            send_json(&a.tx, &HubToAgent::Closed { chan: gid });
        }
}
