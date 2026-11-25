//! Everything that crosses the network between master and agent: the join code, the
//! encrypted handshake, framing and the messages.
//!
//! Crypto: Noise `NKpsk2_25519_ChaChaPoly_BLAKE2s`.
//! - The agent knows the master's public key (from the join code), so it can tell the
//!   real master from an impostor.
//! - The master knows the agent only by the 32-byte pre-shared key (PSK) it put into that
//!   agent's join code; completing the handshake proves the agent holds the code.
//! - Fresh ephemeral keys per connection give forward secrecy; the PSK keeps recorded
//!   traffic safe even if X25519 is broken later.
//!
//! Framing on the TCP stream: `u32 length || body`; a body is one or more
//! `u16 length || Noise message` chunks whose plaintexts concatenate into one JSON message.

use std::sync::Arc;

use anyhow::{Context, Result, anyhow, bail};
use base64::Engine;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use snow::StatelessTransportState;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
const PARAMS: &str = "Noise_NKpsk2_25519_ChaChaPoly_BLAKE2s";
const PROLOGUE: &[u8] = b"minion/2";
const NOISE_MAX: usize = 65535;
const PLAIN_MAX: usize = NOISE_MAX - 16;
/// Largest frame either side accepts.
pub const FRAME_MAX: usize = 4 << 20;
/// Raw bytes per output / stdin chunk.
pub const CHUNK: usize = 32 * 1024;
pub const PING_SECS: u64 = 20;
pub const IDLE_SECS: u64 = 60;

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

/// Host names: 1-64 characters of `[A-Za-z0-9._-]`.
pub fn check_name(name: &str) -> Result<()> {
    let ok = !name.is_empty()
        && name.len() <= 64
        && name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
    if !ok {
        bail!("host name must be 1-64 characters of A-Z a-z 0-9 . _ - (got '{}')", clean(name, 70));
    }
    Ok(())
}

// ------------------------------------------------------------------ join code

const JOIN_PREFIX: &str = "mj2_";

/// What `minion join NAME` prints for one agent.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JoinCode {
    /// host:port the agent dials
    pub addr: String,
    /// master public key
    pub key: String,
    pub name: String,
    /// pre-shared key for this agent
    pub psk: String,
}

impl JoinCode {
    pub fn encode(&self) -> String {
        let json = serde_json::to_vec(self).expect("serializable");
        format!("{JOIN_PREFIX}{}", base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(json))
    }

    pub fn decode(s: &str) -> Result<Self> {
        let body = s
            .trim()
            .strip_prefix(JOIN_PREFIX)
            .ok_or_else(|| anyhow!("not a join code (should start with {JOIN_PREFIX})"))?;
        let json = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(body)
            .context("damaged join code (copied incompletely?)")?;
        let j: Self = serde_json::from_slice(&json).context("damaged join code")?;
        check_name(&j.name)?;
        key32(&j.key).context("join code: master key")?;
        key32(&j.psk).context("join code: psk")?;
        Ok(j)
    }
}

pub fn key32(s: &str) -> Result<[u8; 32]> {
    unb64(s)?.try_into().map_err(|_| anyhow!("expected 32 bytes"))
}

// ------------------------------------------------------------------ keys

pub struct Keypair {
    pub private: Vec<u8>,
    pub public: Vec<u8>,
}

/// A fresh master key, held in memory only.
pub fn generate_keypair() -> Result<Keypair> {
    let kp = snow::Builder::new(PARAMS.parse()?).generate_keypair()?;
    Ok(Keypair { private: kp.private.to_vec(), public: kp.public.to_vec() })
}

// ------------------------------------------------------------------ framing

pub async fn write_frame<W: AsyncWrite + Unpin>(w: &mut W, body: &[u8]) -> Result<()> {
    w.write_all(&(body.len() as u32).to_be_bytes()).await?;
    w.write_all(body).await?;
    w.flush().await?;
    Ok(())
}

pub async fn read_frame<R: AsyncRead + Unpin>(r: &mut R) -> Result<Vec<u8>> {
    let mut len = [0u8; 4];
    r.read_exact(&mut len).await?;
    let len = u32::from_be_bytes(len) as usize;
    if len > FRAME_MAX {
        bail!("frame too large ({len} bytes)");
    }
    let mut body = vec![0u8; len];
    r.read_exact(&mut body).await?;
    Ok(body)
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

/// Why an agent's handshake failed; decides whether reconnecting can help.
#[derive(Debug)]
pub enum HandshakeError {
    /// The master is not the one in the join code, or no longer knows this code
    /// (e.g. it was restarted). Retrying won't help.
    Rejected(String),
    /// Network trouble; worth retrying.
    Io(anyhow::Error),
}

/// Agent side: prove we hold the join code and check we reached the right master.
pub async fn agent_handshake<S: AsyncRead + AsyncWrite + Unpin>(
    s: &mut S,
    code: &JoinCode,
) -> Result<(Tx, Rx), HandshakeError> {
    let io = |e: anyhow::Error| HandshakeError::Io(e);
    let master = key32(&code.key).map_err(io)?;
    let psk = key32(&code.psk).map_err(io)?;
    let mut hs = snow::Builder::new(PARAMS.parse().map_err(|e| io(anyhow!("{e}")))?)
        .prologue(PROLOGUE)
        .and_then(|b| b.remote_public_key(&master))
        .and_then(|b| b.psk(2, &psk))
        .and_then(|b| b.build_initiator())
        .map_err(|e| io(anyhow!("{e}")))?;
    let mut buf = vec![0u8; NOISE_MAX];
    // msg 1 carries our name, encrypted to the master's key.
    let n = hs.write_message(code.name.as_bytes(), &mut buf).map_err(|e| io(anyhow!("{e}")))?;
    write_frame(s, &buf[..n]).await.map_err(io)?;
    let reply = match read_frame(s).await {
        Ok(r) => r,
        // The master hangs up after msg 1 when it doesn't know the name or code.
        Err(_) => {
            return Err(HandshakeError::Rejected(
                "the master does not accept this join code (was it restarted? get a new code with `minion join`)".into(),
            ));
        }
    };
    hs.read_message(&reply, &mut buf).map_err(|_| {
        HandshakeError::Rejected(
            "handshake failed: this is not the master from the join code, or the code is outdated".into(),
        )
    })?;
    Ok(split(hs.into_stateless_transport_mode().map_err(|e| io(anyhow!("{e}")))?))
}

/// Master side: read the agent's name, look up its PSK, answer. Returns the name and the
/// session; the caller must still see one message decrypt before trusting the agent.
pub async fn master_handshake<S: AsyncRead + AsyncWrite + Unpin>(
    s: &mut S,
    key: &Keypair,
    psk_for: impl FnOnce(&str) -> Option<[u8; 32]>,
) -> Result<(String, Tx, Rx)> {
    let mut hs = snow::Builder::new(PARAMS.parse()?)
        .prologue(PROLOGUE)?
        .local_private_key(&key.private)?
        .build_responder()?;
    let mut buf = vec![0u8; NOISE_MAX];
    let first = read_frame(s).await?;
    let n = hs.read_message(&first, &mut buf).map_err(|_| anyhow!("bad handshake (wrong master key?)"))?;
    let name = String::from_utf8(buf[..n].to_vec()).map_err(|_| anyhow!("bad name"))?;
    check_name(&name)?;
    let psk = psk_for(&name).ok_or_else(|| anyhow!("no join code issued for '{name}'"))?;
    hs.set_psk(2, &psk)?;
    let n = hs.write_message(&[], &mut buf)?;
    write_frame(s, &buf[..n]).await?;
    let (tx, rx) = split(hs.into_stateless_transport_mode()?);
    Ok((name, tx, rx))
}

// ------------------------------------------------------------------ messages

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostInfo {
    pub hostname: String,
    pub os: String,
    pub arch: String,
    pub uid: u32,
    pub version: String,
}

impl HostInfo {
    pub fn cleaned(mut self) -> Self {
        self.hostname = clean(&self.hostname, 64);
        self.os = clean(&self.os, 64);
        self.arch = clean(&self.arch, 16);
        self.version = clean(&self.version, 16);
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Stream {
    Stdout,
    Stderr,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum ToAgent {
    /// Run `cmd` with `/bin/sh -c`. With `stdin`, data follows as `Stdin` + `StdinEnd`.
    Exec { id: u64, cmd: String, timeout_secs: Option<u64>, cwd: Option<String>, stdin: bool },
    Stdin { id: u64, data: String },
    StdinEnd { id: u64 },
    Cancel { id: u64 },
    Ping,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExitStatus {
    pub code: Option<i32>,
    pub signal: Option<i32>,
    pub timed_out: bool,
    pub duration_ms: u64,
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

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum ToMaster {
    Hello { info: HostInfo },
    Started { id: u64, pid: u32 },
    Output { id: u64, stream: Stream, data: String },
    Exit { id: u64, status: ExitStatus },
    Error { id: u64, message: String },
    Pong,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn handshake_and_tamper() {
        let key = generate_keypair().unwrap();
        let psk = random32();
        let code = JoinCode { addr: "x:1".into(), key: b64(&key.public), name: "web1".into(), psk: b64(&psk) };
        let code = JoinCode::decode(&code.encode()).unwrap();

        // good handshake
        let (mut a, mut m) = tokio::io::duplex(1 << 16);
        let c2 = code.clone();
        let agent = tokio::spawn(async move { agent_handshake(&mut a, &c2).await.map(|s| (s, a)) });
        let (name, mut mtx, mut mrx) = master_handshake(&mut m, &key, |n| (n == "web1").then_some(psk)).await.unwrap();
        assert_eq!(name, "web1");
        let ((mut atx, mut arx), _a) = agent.await.unwrap().unwrap();
        let f = atx.seal(&ToMaster::Pong);
        assert!(matches!(mrx.open::<ToMaster>(&f).unwrap(), ToMaster::Pong));
        let f = mtx.seal(&ToAgent::Ping);
        assert!(matches!(arx.open::<ToAgent>(&f).unwrap(), ToAgent::Ping));
        // replaying a frame fails
        assert!(arx.open::<ToAgent>(&f).is_err());
        // a flipped bit fails
        let mut g = mtx.seal(&ToAgent::Ping);
        let last = g.len() - 1;
        g[last] ^= 1;
        assert!(arx.open::<ToAgent>(&g).is_err());

        // wrong PSK on the master side: the agent rejects the master
        let (mut a, mut m) = tokio::io::duplex(1 << 16);
        let c2 = code.clone();
        let agent = tokio::spawn(async move { agent_handshake(&mut a, &c2).await.err() });
        let _ = master_handshake(&mut m, &key, |_| Some([0u8; 32])).await;
        assert!(matches!(agent.await.unwrap(), Some(HandshakeError::Rejected(_))));

        // an impostor master (different key) can't even read the name
        let other = generate_keypair().unwrap();
        let (mut a, mut m) = tokio::io::duplex(1 << 16);
        let c2 = code.clone();
        let agent = tokio::spawn(async move { agent_handshake(&mut a, &c2).await.err() });
        assert!(master_handshake(&mut m, &other, |_| Some(psk)).await.is_err());
        drop(m);
        assert!(matches!(agent.await.unwrap(), Some(HandshakeError::Rejected(_))));
    }

    #[test]
    fn clean_and_names() {
        assert_eq!(clean("ok\x1b[31m\n", 10), "ok[31m");
        assert_eq!(clean("abcdef", 3), "abc…");
        assert!(check_name("web-1.prod").is_ok());
        assert!(check_name("a b").is_err());
    }
}
