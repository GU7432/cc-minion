//! Everything that crosses the network between `minion exec` and the agent: the access code, the
//! encrypted handshake, framing and the messages.
//!
//! The client dials; the agent listens; one connection per command. Crypto: Noise `NKpsk0_25519_ChaChaPoly_BLAKE2s`.
//! - The client knows the agent's public key (from the access code), so it can tell the
//!   real agent from an impostor.
//! - The access code also holds a 32-byte pre-shared key (PSK), mixed in from the first
//!   message on: the agent doesn't answer anyone who lacks the code.
//! - A recorded first message can be replayed, but the replayer can't derive the session
//!   keys, so the agent trusts a connection only once a later message decrypts.
//! - Fresh ephemeral keys per connection give forward secrecy; the PSK keeps recorded
//!   traffic safe even if X25519 is broken later.
//!
//! Framing on the TCP stream: `u32 length || body`; a body is one or more
//! `u16 length || Noise message` chunks whose plaintexts concatenate into one JSON message.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use base64::Engine;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use snow::StatelessTransportState;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

const PARAMS: &str = "Noise_NKpsk0_25519_ChaChaPoly_BLAKE2s";
const PROLOGUE: &[u8] = b"minion/4";
const NOISE_MAX: usize = 65535;
const PLAIN_MAX: usize = NOISE_MAX - 16;
/// Port agents listen on by default.
pub const PORT: u16 = 8443;
/// Largest frame accepted from a peer that has not proven it holds the access code.
pub const HANDSHAKE_FRAME_MAX: usize = 1024;
/// Largest frame either side accepts after that.
pub const FRAME_MAX: usize = 1 << 20;
/// Raw bytes per output / stdin chunk.
pub const CHUNK: usize = 32 * 1024;
/// Both sides send a ping this often, independently of what they receive...
pub const PING: Duration = Duration::from_secs(20);
/// ...and give up on a peer that has been silent for this long.
const IDLE: Duration = Duration::from_secs(60);

// ------------------------------------------------------------------ helpers

pub fn b64(data: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(data)
}

pub fn unb64(s: &str) -> Result<Vec<u8>> {
    Ok(base64::engine::general_purpose::STANDARD.decode(s.trim())?)
}

pub fn random32() -> [u8; 32] {
    let mut b = [0u8; 32];
    getrandom::fill(&mut b).expect("OS random number generator unavailable");
    b
}

/// Make a string from another machine safe to print or hand to a model: no control
/// characters (terminal escapes, newlines), bounded length.
pub fn clean(s: &str, max: usize) -> String {
    let kept: Vec<char> = s.chars().filter(|c| !c.is_control()).collect();
    let mut out: String = kept.iter().take(max).collect();
    if kept.len() > max {
        out.push('…');
    }
    out
}

/// `HOST`, `HOST:PORT`, `IPv6` or `[IPv6]:PORT` -> an address to dial (default port 8443).
pub fn dial_addr(addr: &str) -> Result<String> {
    let addr = addr.trim();
    if let Ok(ip) = addr.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, PORT).to_string());
    }
    if addr.parse::<SocketAddr>().is_ok() {
        return Ok(addr.into());
    }
    if let Some(Ok(ip)) = addr.strip_prefix('[').and_then(|a| a.strip_suffix(']')).map(str::parse::<IpAddr>) {
        return Ok(SocketAddr::new(ip, PORT).to_string());
    }
    let (host, port) = match addr.rsplit_once(':') {
        Some((h, p)) => (h, p.parse::<u16>().ok()),
        None => (addr, Some(PORT)),
    };
    match port {
        Some(port) if !host.is_empty() && !host.contains([':', '[', ']', '/']) => Ok(format!("{host}:{port}")),
        _ => bail!("address must be HOST or HOST:PORT, got '{}'", clean(addr, 100)),
    }
}

// ------------------------------------------------------------------ access code

const CODE_PREFIX: &str = "mc3_";

/// What an agent prints at start and `minion exec` needs.
#[derive(Clone)]
pub struct AccessCode {
    /// agent public key
    key: [u8; 32],
    /// pre-shared key
    psk: [u8; 32],
}

impl AccessCode {
    pub fn encode(&self) -> String {
        let raw = [self.key, self.psk].concat();
        format!("{CODE_PREFIX}{}", base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw))
    }

    pub fn decode(s: &str) -> Result<Self> {
        let body = s
            .trim()
            .strip_prefix(CODE_PREFIX)
            .ok_or_else(|| anyhow!("not an access code (should start with {CODE_PREFIX})"))?;
        let damaged = "damaged access code (copied incompletely?)";
        let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(body).context(damaged)?;
        if raw.len() != 64 {
            bail!("{damaged}");
        }
        Ok(Self { key: raw[..32].try_into()?, psk: raw[32..].try_into()? })
    }
}

// ------------------------------------------------------------------ keys

/// The agent's side of its access code, held in memory only.
pub struct AgentKeys {
    private: Vec<u8>,
    code: AccessCode,
}

impl AgentKeys {
    pub fn generate() -> Result<Self> {
        let kp = snow::Builder::new(PARAMS.parse()?).generate_keypair()?;
        let key = kp.public[..].try_into()?;
        Ok(Self { private: kp.private.to_vec(), code: AccessCode { key, psk: random32() } })
    }

    pub fn code(&self) -> &AccessCode {
        &self.code
    }
}

// ------------------------------------------------------------------ framing

pub async fn write_frame<W: AsyncWrite + Unpin>(w: &mut W, body: &[u8]) -> Result<()> {
    if body.len() > FRAME_MAX {
        bail!("message too large ({} bytes)", body.len());
    }
    w.write_all(&(body.len() as u32).to_be_bytes()).await?;
    w.write_all(body).await?;
    w.flush().await?;
    Ok(())
}

/// Not cancellation safe: dropping it midway loses the part already read.
pub async fn read_frame<R: AsyncRead + Unpin>(r: &mut R, max: usize) -> Result<Vec<u8>> {
    let mut len = [0u8; 4];
    r.read_exact(&mut len).await?;
    let len = u32::from_be_bytes(len) as usize;
    if len > max {
        bail!("frame too large ({len} bytes)");
    }
    let mut body = vec![0u8; len];
    r.read_exact(&mut body).await?;
    Ok(body)
}

/// `read_frame` that fails when the peer has gone silent.
pub async fn read_frame_or_idle<R: AsyncRead + Unpin>(r: &mut R) -> Result<Vec<u8>> {
    tokio::time::timeout(IDLE, read_frame(r, FRAME_MAX))
        .await
        .map_err(|_| anyhow!("no data for {}s", IDLE.as_secs()))?
}

// ------------------------------------------------------------------ session

pub struct Tx {
    st: Arc<StatelessTransportState>,
    n: u64,
    buf: Vec<u8>,
}

pub struct Rx {
    st: Arc<StatelessTransportState>,
    n: u64,
    buf: Vec<u8>,
}

impl Tx {
    /// Encrypt one message into a frame body.
    pub fn seal<T: Serialize>(&mut self, msg: &T) -> Vec<u8> {
        let plain = serde_json::to_vec(msg).expect("serializable");
        let chunks: Vec<&[u8]> = if plain.is_empty() { vec![&[]] } else { plain.chunks(PLAIN_MAX).collect() };
        let mut out = Vec::with_capacity(plain.len() + chunks.len() * 18);
        for c in chunks {
            let len = self.st.write_message(self.n, c, &mut self.buf).expect("encrypt");
            self.n += 1;
            out.extend_from_slice(&(len as u16).to_be_bytes());
            out.extend_from_slice(&self.buf[..len]);
        }
        out
    }
}

impl Rx {
    /// Decrypt a frame body. Any tampering, reordering, replay or loss fails here.
    pub fn open<T: DeserializeOwned>(&mut self, body: &[u8]) -> Result<T> {
        let mut plain = Vec::new();
        let mut rest = body;
        while !rest.is_empty() {
            if rest.len() < 2 {
                bail!("truncated frame");
            }
            let len = u16::from_be_bytes([rest[0], rest[1]]) as usize;
            let ct = rest.get(2..2 + len).ok_or_else(|| anyhow!("truncated frame"))?;
            let n = self
                .st
                .read_message(self.n, ct, &mut self.buf)
                .map_err(|_| anyhow!("decryption failed (tampered or out-of-order data)"))?;
            self.n += 1;
            plain.extend_from_slice(&self.buf[..n]);
            rest = &rest[2 + len..];
        }
        serde_json::from_slice(&plain).context("bad message")
    }
}

fn split(st: StatelessTransportState) -> (Tx, Rx) {
    let st = Arc::new(st);
    (
        Tx { st: st.clone(), n: 0, buf: vec![0; NOISE_MAX] },
        Rx { st, n: 0, buf: vec![0; NOISE_MAX] },
    )
}

/// Client side: prove we hold the access code and check we reached its agent.
pub async fn client_handshake<S: AsyncRead + AsyncWrite + Unpin>(s: &mut S, code: &AccessCode) -> Result<(Tx, Rx)> {
    let mut hs = snow::Builder::new(PARAMS.parse()?)
        .prologue(PROLOGUE)?
        .remote_public_key(&code.key)?
        .psk(0, &code.psk)?
        .build_initiator()?;
    let mut buf = vec![0u8; NOISE_MAX];
    let n = hs.write_message(&[], &mut buf)?;
    write_frame(s, &buf[..n]).await?;
    // The agent hangs up without answering when the code is wrong.
    let reply = read_frame(s, HANDSHAKE_FRAME_MAX)
        .await
        .context("no valid answer: wrong access code (the agent makes a new one each time it starts), or not a minion agent")?;
    hs.read_message(&reply, &mut buf)
        .map_err(|_| anyhow!("handshake failed: this is not the agent the access code belongs to"))?;
    Ok(split(hs.into_stateless_transport_mode()?))
}

/// Agent side (listens): answers only a peer that holds the access code. The first
/// message may be a replay, so the caller must still see one message decrypt before
/// trusting the peer.
pub async fn agent_handshake<S: AsyncRead + AsyncWrite + Unpin>(s: &mut S, keys: &AgentKeys) -> Result<(Tx, Rx)> {
    let mut hs = snow::Builder::new(PARAMS.parse()?)
        .prologue(PROLOGUE)?
        .local_private_key(&keys.private)?
        .psk(0, &keys.code.psk)?
        .build_responder()?;
    let mut buf = vec![0u8; NOISE_MAX];
    let first = read_frame(s, HANDSHAKE_FRAME_MAX).await?;
    hs.read_message(&first, &mut buf).map_err(|_| anyhow!("wrong access code"))?;
    let n = hs.write_message(&[], &mut buf)?;
    write_frame(s, &buf[..n]).await?;
    Ok(split(hs.into_stateless_transport_mode()?))
}

// ------------------------------------------------------------------ messages

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Stream {
    Stdout,
    Stderr,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum ToAgent {
    /// First message: run `cmd` with `/bin/sh -c`, or PowerShell on Windows (`timeout_secs` 0 = no limit). With
    /// `stdin`, data follows as `Stdin` + `StdinEnd`. With `tty`, the command's stdout is a
    /// terminal. With `detach`, the agent answers `Started` and the command runs on without
    /// this connection.
    Exec { cmd: String, timeout_secs: u64, cwd: Option<String>, stdin: bool, tty: bool, detach: bool },
    Stdin { data: String },
    StdinEnd,
    Ping,
    /// First message: list the jobs (answer: `Jobs`).
    List,
    /// First message: a job's output from byte `since` on (`None`: all that is kept), after
    /// waiting up to `wait_secs` for the job to end (answer: `Output`s, then `LogsEnd`).
    Logs { job: u64, since: Option<u64>, wait_secs: u64 },
    /// First message: follow what all jobs do, or one until it ends (answer: `Job*` events).
    Watch { job: Option<u64> },
    /// First message: stop a job (answer: `Killed`).
    Kill { job: u64 },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExitStatus {
    pub code: Option<i32>,
    pub signal: Option<i32>,
    pub timed_out: bool,
    /// Stopped by `minion kill`.
    #[serde(default)]
    pub killed: bool,
}

impl ExitStatus {
    /// Shell-style status: 124 on timeout, 128+N if killed by signal N.
    pub fn status(&self) -> u8 {
        if self.timed_out {
            return 124;
        }
        match (self.code, self.signal) {
            (Some(c), _) => c as u8,
            (None, Some(s)) => 128u8.wrapping_add(s as u8),
            _ => 255,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum JobState {
    Running,
    Exited { status: ExitStatus },
    /// Could not run, or stopped because its client went away.
    Failed { message: String },
}

/// What `ps` shows about a job. Strings come from the agent: clean them before printing.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobInfo {
    pub id: u64,
    pub cmd: String,
    pub detached: bool,
    pub tty: bool,
    /// Seconds it has run, or ran.
    pub secs: u64,
    /// Output so far, in bytes.
    pub bytes: u64,
    pub state: JobState,
    pub last_line: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum ToClient {
    Output { stream: Stream, data: String },
    /// Last message: how the command ended, or why it could not run.
    Exit { status: ExitStatus },
    Error { message: String },
    Ping,
    /// First answer to `Exec`: the command's job number.
    Started { job: u64 },
    Jobs { jobs: Vec<JobInfo> },
    /// After a job's `Output`s: `next` is the `since` that continues from here; `dropped`
    /// bytes before what was sent are no longer kept.
    LogsEnd { job: JobInfo, next: u64, dropped: u64 },
    Killed { job: JobInfo },
    JobStart { job: JobInfo },
    JobOutput { job: u64, stream: Stream, data: String },
    JobEnd { job: JobInfo },
    /// A watcher fell behind and missed this many events.
    Lagged { events: u64 },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn handshake_and_tamper() {
        let keys = AgentKeys::generate().unwrap();
        let code = AccessCode::decode(&keys.code().encode()).unwrap();

        // good handshake
        let (mut a, mut m) = tokio::io::duplex(1 << 16);
        let (ra, rm) = tokio::join!(agent_handshake(&mut a, &keys), client_handshake(&mut m, &code));
        let ((mut atx, mut arx), (mut mtx, mut mrx)) = (ra.unwrap(), rm.unwrap());
        let f = atx.seal(&ToClient::Ping);
        assert!(matches!(mrx.open::<ToClient>(&f).unwrap(), ToClient::Ping));
        let f = mtx.seal(&ToAgent::Ping);
        assert!(matches!(arx.open::<ToAgent>(&f).unwrap(), ToAgent::Ping));
        // replaying a frame fails
        assert!(arx.open::<ToAgent>(&f).is_err());
        // a flipped bit fails
        let mut g = mtx.seal(&ToAgent::Ping);
        let last = g.len() - 1;
        g[last] ^= 1;
        assert!(arx.open::<ToAgent>(&g).is_err());
    }

    #[tokio::test]
    async fn wrong_code_gets_no_answer() {
        let keys = AgentKeys::generate().unwrap();
        let other = AgentKeys::generate().unwrap();
        // right public key but wrong PSK, and right PSK but wrong public key
        for bad in [
            AccessCode { key: keys.code.key, psk: other.code.psk },
            AccessCode { key: other.code.key, psk: keys.code.psk },
        ] {
            let (mut a, mut m) = tokio::io::duplex(1 << 16);
            let agent = async {
                let failed = agent_handshake(&mut a, &keys).await.is_err();
                a.shutdown().await.unwrap();
                failed
            };
            let (agent_failed, client) = tokio::join!(agent, client_handshake(&mut m, &bad));
            assert!(agent_failed);
            assert!(format!("{:#}", client.err().unwrap()).contains("no valid answer"));
        }
    }

    #[tokio::test]
    async fn replayed_first_message_gives_no_session() {
        let keys = AgentKeys::generate().unwrap();
        let (mut a, mut m) = tokio::io::duplex(1 << 16);
        let code = keys.code().clone();
        let client = tokio::spawn(async move { client_handshake(&mut m, &code).await.map(|_| ()) });
        let first = read_frame(&mut a, HANDSHAKE_FRAME_MAX).await.unwrap();
        client.abort();

        // Two sessions from the same recorded message don't share keys, so data
        // recorded from one can't be replayed into the other.
        let mut sessions = Vec::new();
        for _ in 0..2 {
            let (mut a, mut m) = tokio::io::duplex(1 << 16);
            write_frame(&mut m, &first).await.unwrap();
            sessions.push(agent_handshake(&mut a, &keys).await.unwrap());
        }
        let f = sessions[0].0.seal(&ToClient::Ping);
        let g = sessions[1].0.seal(&ToClient::Ping);
        assert_ne!(f, g);
        assert!(sessions[1].1.open::<ToAgent>(&f).is_err());
    }

    #[tokio::test]
    async fn oversized_handshake_is_refused() {
        let (mut a, mut m) = tokio::io::duplex(1 << 16);
        m.write_all(&(FRAME_MAX as u32).to_be_bytes()).await.unwrap();
        assert!(agent_handshake(&mut a, &AgentKeys::generate().unwrap()).await.is_err());
    }

    #[test]
    fn addresses_and_codes() {
        for (given, want) in [
            ("web1.example.com", "web1.example.com:8443"),
            ("web1:9000", "web1:9000"),
            ("10.0.0.5", "10.0.0.5:8443"),
            ("10.0.0.5:22", "10.0.0.5:22"),
            ("fd00::1", "[fd00::1]:8443"),
            ("[fd00::1]", "[fd00::1]:8443"),
            ("[fd00::1]:9000", "[fd00::1]:9000"),
        ] {
            assert_eq!(dial_addr(given).unwrap(), want);
        }
        for bad in ["", ":8443", "web1:", "web1:99999", "http://web1", "[web1", "a:b:1"] {
            assert!(dial_addr(bad).is_err(), "{bad}");
        }
        let code = AgentKeys::generate().unwrap().code().encode();
        assert!(AccessCode::decode(&format!("  {code}\n")).is_ok());
        assert!(AccessCode::decode(&code[..code.len() - 4]).is_err());
        assert!(AccessCode::decode("mj2_abc").is_err());
    }

    #[test]
    fn cleaning() {
        assert_eq!(clean("ok\x1b[31m\n", 10), "ok[31m");
        assert_eq!(clean("abcdef", 3), "abc…");
    }
}
