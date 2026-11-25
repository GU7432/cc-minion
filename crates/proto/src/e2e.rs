//! End-to-end encryption between client and agent (Noise IKpsk2, as in WireGuard). The hub
//! only sees `Frame`s whose contents it cannot read or forge. The pre-shared key comes from
//! the enrollment secret (see `setup`) and keeps sessions confidential even if X25519 is
//! broken in the future.
//!
//! Per channel:
//! 1. client -> agent  `Frame::Noise` handshake msg 1 (client static key, encrypted)
//! 2. agent  -> client `Frame::Noise` handshake msg 2   (or `Frame::Error` if not allowed)
//! 3. both directions: `Frame::Noise` transport messages carrying `Request` / `Response` JSON
//!
//! The first `Request` is sent only after msg 2, under keys mixed with the agent's fresh
//! ephemeral key, so a replayed msg 1 can never make the agent execute anything.

use std::path::Path;

use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::Value;

const PARAMS: &str = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
const PROLOGUE: &[u8] = b"cc-minion/e2e/2";
const MAX_MSG: usize = 65535;
/// Largest plaintext that fits one Noise message (16-byte AEAD tag).
pub const MAX_PLAINTEXT: usize = MAX_MSG - 16;

/// What travels in the hub's `payload` field.
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Frame {
    Noise { data: String },
    /// Unauthenticated error (only used before a session exists).
    Error { message: String },
}

impl Frame {
    pub fn to_value(&self) -> Value {
        serde_json::to_value(self).expect("serializable")
    }
}

pub struct Keypair {
    pub private: Vec<u8>,
    pub public: Vec<u8>,
}

impl Keypair {
    pub fn public_b64(&self) -> String {
        crate::b64enc(&self.public)
    }
}

fn params() -> snow::params::NoiseParams {
    PARAMS.parse().expect("valid noise params")
}

pub fn generate() -> Result<Keypair> {
    let kp = snow::Builder::new("Noise_NN_25519_ChaChaPoly_BLAKE2s".parse().expect("params")).generate_keypair()?;
    Ok(Keypair { private: kp.private.to_vec(), public: kp.public.to_vec() })
}

/// Load a private key (base64) from `path`, creating it (mode 0600) if missing.
/// Returns the keypair and whether it was freshly created.
pub fn load_or_create(path: &Path) -> Result<(Keypair, bool)> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    match std::fs::read_to_string(path) {
        Ok(s) => {
            let mode = std::fs::metadata(path)?.permissions().mode();
            if mode & 0o077 != 0 {
                bail!("{} is accessible by other users (mode {:o}); chmod 600 it", path.display(), mode & 0o777);
            }
            let private = crate::b64dec(s.trim()).with_context(|| format!("parsing {}", path.display()))?;
            if private.len() != 32 {
                bail!("{}: not a 32-byte key", path.display());
            }
            let public = x25519_public(&private)?;
            Ok((Keypair { private, public }, false))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if let Some(dir) = path.parent() {
                std::fs::create_dir_all(dir)?;
            }
            let kp = generate()?;
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)
                .with_context(|| format!("creating {}", path.display()))?;
            use std::io::Write;
            writeln!(f, "{}", crate::b64enc(&kp.private))?;
            Ok((kp, true))
        }
        Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
    }
}

fn x25519_public(private: &[u8]) -> Result<Vec<u8>> {
    let sk: [u8; 32] = private.try_into().map_err(|_| anyhow!("private key must be 32 bytes"))?;
    Ok(x25519_dalek::x25519(sk, x25519_dalek::X25519_BASEPOINT_BYTES).to_vec())
}

pub fn keypair_from_private(private: &[u8]) -> Result<Keypair> {
    Ok(Keypair { private: private.to_vec(), public: x25519_public(private)? })
}

pub fn parse_pubkey(s: &str) -> Result<Vec<u8>> {
    let k = crate::b64dec(s.trim()).with_context(|| format!("bad public key '{s}'"))?;
    if k.len() != 32 {
        bail!("bad public key '{s}': expected 32 bytes");
    }
    Ok(k)
}

/// Short human-comparable form of a public key.
pub fn fingerprint(pubkey_b64: &str) -> String {
    pubkey_b64.chars().take(12).collect()
}

/// Established transport session.
pub struct Session {
    t: snow::TransportState,
    buf: Vec<u8>,
}

impl Session {
    pub fn seal<T: Serialize>(&mut self, msg: &T) -> Result<Frame> {
        let plain = serde_json::to_vec(msg)?;
        if plain.len() > MAX_PLAINTEXT {
            bail!("message too large for one frame ({} bytes)", plain.len());
        }
        let n = self.t.write_message(&plain, &mut self.buf)?;
        Ok(Frame::Noise { data: crate::b64enc(&self.buf[..n]) })
    }

    pub fn open<T: DeserializeOwned>(&mut self, frame: Value) -> Result<T> {
        match serde_json::from_value::<Frame>(frame).context("bad frame")? {
            Frame::Noise { data } => {
                let ct = crate::b64dec(&data)?;
                let n = self.t.read_message(&ct, &mut self.buf).map_err(|_| anyhow!("decryption failed"))?;
                Ok(serde_json::from_slice(&self.buf[..n]).context("bad decrypted message")?)
            }
            Frame::Error { message } => Err(anyhow!("peer error: {}", crate::clean(&message, 300))),
        }
    }
}

/// Client side: start a handshake to an agent whose public key we know.
pub struct Initiator(snow::HandshakeState);

impl Initiator {
    pub fn start(local: &Keypair, agent_pub: &[u8], psk: &[u8; 32]) -> Result<(Self, Frame)> {
        let mut hs = snow::Builder::new(params())
            .prologue(PROLOGUE)?
            .local_private_key(&local.private)?
            .remote_public_key(agent_pub)?
            .psk(2, psk)?
            .build_initiator()?;
        let mut buf = vec![0u8; MAX_MSG];
        let n = hs.write_message(&[], &mut buf)?;
        Ok((Self(hs), Frame::Noise { data: crate::b64enc(&buf[..n]) }))
    }

    pub fn finish(mut self, reply: Value) -> Result<Session> {
        match serde_json::from_value::<Frame>(reply).context("bad frame")? {
            Frame::Noise { data } => {
                let mut buf = vec![0u8; MAX_MSG];
                self.0.read_message(&crate::b64dec(&data)?, &mut buf).map_err(|_| {
                    anyhow!("handshake failed: agent key or pre-shared key does not match (agent started with another client's join code?)")
                })?;
                Ok(Session { t: self.0.into_transport_mode()?, buf })
            }
            Frame::Error { message } => Err(anyhow!("agent refused: {}", crate::clean(&message, 300))),
        }
    }
}

/// An allowed client: its public key and the pre-shared key for its sessions.
pub struct AllowedClient {
    pub public: Vec<u8>,
    pub psk: [u8; 32],
}

/// Agent side: answer a handshake if the client's static key is allowed.
/// Returns the session and the client's public key (base64).
pub fn respond(local: &Keypair, first: Value, allowed: &[AllowedClient]) -> Result<(Session, String, Frame)> {
    let Frame::Noise { data } = serde_json::from_value::<Frame>(first).context("bad frame")? else {
        bail!("expected handshake");
    };
    let mut hs = snow::Builder::new(params())
        .prologue(PROLOGUE)?
        .local_private_key(&local.private)?
        .build_responder()?;
    let mut buf = vec![0u8; MAX_MSG];
    hs.read_message(&crate::b64dec(&data)?, &mut buf)
        .map_err(|_| anyhow!("handshake failed (client used a different key for this agent?)"))?;
    let client = hs.get_remote_static().ok_or_else(|| anyhow!("no client key"))?.to_vec();
    let client_b64 = crate::b64enc(&client);
    let Some(ac) = allowed.iter().find(|a| a.public == client) else {
        bail!("client key {client_b64} is not allowed on this agent (start it with that client's join code)");
    };
    hs.set_psk(2, &ac.psk)?;
    let n = hs.write_message(&[], &mut buf)?;
    let reply = Frame::Noise { data: crate::b64enc(&buf[..n]) };
    Ok((Session { t: hs.into_transport_mode()?, buf }, client_b64, reply))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_auth() {
        let (c, a) = (generate().unwrap(), generate().unwrap());
        let psk = [7u8; 32];
        let allowed = [AllowedClient { public: c.public.clone(), psk }];
        let (ini, m1) = Initiator::start(&c, &a.public, &psk).unwrap();
        let (mut sa, ck, m2) = respond(&a, m1.to_value(), &allowed).unwrap();
        assert_eq!(ck, c.public_b64());
        let mut sc = ini.finish(m2.to_value()).unwrap();
        let f = sc.seal(&"hi").unwrap();
        assert_eq!(sa.open::<String>(f.to_value()).unwrap(), "hi");
        let f = sa.seal(&42u32).unwrap();
        assert_eq!(sc.open::<u32>(f.to_value()).unwrap(), 42);

        // not allowed
        let (_, m1) = Initiator::start(&c, &a.public, &psk).unwrap();
        assert!(respond(&a, m1.to_value(), &[]).is_err());
        // wrong agent key pinned
        let other = generate().unwrap();
        let (_, m1) = Initiator::start(&c, &other.public, &psk).unwrap();
        assert!(respond(&a, m1.to_value(), &allowed).is_err());
        // wrong pre-shared key: the client must reject the agent's reply
        let (ini, m1) = Initiator::start(&c, &a.public, &[8u8; 32]).unwrap();
        let (_, _, m2) = respond(&a, m1.to_value(), &allowed).unwrap();
        assert!(ini.finish(m2.to_value()).is_err());
    }

    #[test]
    fn replayed_session_runs_nothing() {
        // A hub records a whole session and replays it: the agent answers the replayed
        // handshake with a fresh ephemeral key, so the recorded command can't be decrypted.
        let (c, a) = (generate().unwrap(), generate().unwrap());
        let psk = [3u8; 32];
        let allowed = [AllowedClient { public: c.public.clone(), psk }];
        let (ini, m1) = Initiator::start(&c, &a.public, &psk).unwrap();
        let (mut sa, _, m2) = respond(&a, m1.to_value(), &allowed).unwrap();
        let mut sc = ini.finish(m2.to_value()).unwrap();
        let cmd = sc.seal(&"rm important").unwrap().to_value();
        assert_eq!(sa.open::<String>(cmd.clone()).unwrap(), "rm important");
        // replay both messages against a new agent-side session
        let (mut sa2, _, _) = respond(&a, m1.to_value(), &allowed).unwrap();
        assert!(sa2.open::<String>(cmd.clone()).is_err());
        // and replaying the command inside the original session fails too (nonce reuse)
        assert!(sa.open::<String>(cmd).is_err());
    }

    #[test]
    fn public_from_private() {
        let k = generate().unwrap();
        assert_eq!(x25519_public(&k.private).unwrap(), k.public);
    }
}
