//! Setup strings people copy between machines, and what is derived from the enrollment
//! secret they carry.
//!
//! - **invite** (`mi1_…`), printed by the hub for the client: hub public key + both tokens.
//! - **join** (`mj1_…`), printed by `minion join-code <name>` for ONE agent: hub address and
//!   key, agent token, the host name, the client's public key and that host's secret.
//!
//! The client keeps one master secret. Each host gets its own secret derived from the
//! master secret and its name (`host_secret`); a host's join code carries only that value,
//! from which neither the master secret nor any other host's secret can be computed. So a
//! compromised server can't vouch for other host names or learn other hosts' keys.
//!
//! From a host secret both sides derive
//! - a 256-bit pre-shared key mixed into every client<->agent Noise session (`IKpsk2`), so
//!   recorded traffic stays safe even if X25519 is broken later (e.g. by a quantum computer);
//! - a MAC key with which the agent proves its public key to the client through the hub,
//!   so the client can pin it on first contact without having to trust the hub.

use anyhow::{Context, Result, anyhow, bail};
use base64::Engine;
use serde::{Deserialize, Serialize};

const INVITE_PREFIX: &str = "mi1_";
const JOIN_PREFIX: &str = "mj1_";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Invite {
    pub hub_key: String,
    pub client_token: String,
    pub agent_token: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Join {
    pub hub: String,
    pub hub_key: String,
    pub agent_token: String,
    /// Host name this code is for; the agent registers under it.
    pub name: String,
    /// Client public key allowed to use this agent.
    pub client: String,
    /// This host's secret (32 bytes, base64), see `host_secret`.
    pub secret: String,
}

fn encode<T: Serialize>(prefix: &str, v: &T) -> String {
    let json = serde_json::to_vec(v).expect("serializable");
    format!("{prefix}{}", base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(json))
}

fn decode<T: for<'de> Deserialize<'de>>(prefix: &str, what: &str, s: &str) -> Result<T> {
    let body = s
        .trim()
        .strip_prefix(prefix)
        .ok_or_else(|| anyhow!("not a {what} (should start with {prefix})"))?;
    let json = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(body)
        .with_context(|| format!("damaged {what} (copied incompletely?)"))?;
    serde_json::from_slice(&json).with_context(|| format!("damaged {what}"))
}

impl Invite {
    pub fn encode(&self) -> String {
        encode(INVITE_PREFIX, self)
    }
    pub fn decode(s: &str) -> Result<Self> {
        let v: Self = decode(INVITE_PREFIX, "hub invite", s)?;
        crate::e2e::parse_pubkey(&v.hub_key)?;
        Ok(v)
    }
}

impl Join {
    pub fn encode(&self) -> String {
        encode(JOIN_PREFIX, self)
    }
    pub fn decode(s: &str) -> Result<Self> {
        let v: Self = decode(JOIN_PREFIX, "join code", s)?;
        check_name(&v.name)?;
        crate::e2e::parse_pubkey(&v.hub_key)?;
        crate::e2e::parse_pubkey(&v.client)?;
        parse_secret(&v.secret)?;
        Ok(v)
    }
}

/// Host names: 1-64 characters of `[A-Za-z0-9._-]` (the hub enforces the same).
pub fn check_name(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > 64 || !name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')) {
        bail!("host name must be 1-64 characters of A-Z a-z 0-9 . _ - (got '{name}')");
    }
    Ok(())
}

/// The secret for host `name`, derived from the client's master secret.
pub fn host_secret(master: &[u8; 32], name: &str) -> [u8; 32] {
    let key = blake3::derive_key("cc-minion 2026 host secret v1", master);
    *blake3::keyed_hash(&key, name.as_bytes()).as_bytes()
}

pub fn new_secret() -> String {
    let mut b = [0u8; 32];
    getrandom::fill(&mut b).expect("OS random number generator unavailable");
    crate::b64enc(&b)
}

pub fn parse_secret(s: &str) -> Result<[u8; 32]> {
    crate::b64dec(s.trim())?
        .try_into()
        .map_err(|_| anyhow!("enrollment secret must be 32 bytes"))
}

/// Pre-shared key for client<->agent sessions.
pub fn psk(secret: &[u8; 32]) -> [u8; 32] {
    blake3::derive_key("cc-minion 2026 e2e psk v1", secret)
}

/// Proof that the agent `name` with public key `agent_pub` was set up with this secret.
pub fn enrollment_proof(secret: &[u8; 32], name: &str, agent_pub: &[u8]) -> String {
    let key = blake3::derive_key("cc-minion 2026 enrollment mac v1", secret);
    let mut msg = Vec::with_capacity(name.len() + 1 + agent_pub.len());
    msg.extend_from_slice(name.as_bytes());
    msg.push(0);
    msg.extend_from_slice(agent_pub);
    crate::b64enc(blake3::keyed_hash(&key, &msg).as_bytes())
}

/// Does any of `proofs` show that (`name`, `agent_pub`) was enrolled with `secret`?
pub fn verify_enrollment(secret: &[u8; 32], name: &str, agent_pub: &[u8], proofs: &[String]) -> bool {
    let want = enrollment_proof(secret, name, agent_pub);
    proofs.iter().any(|p| crate::ct_eq(p, &want))
}

pub fn ensure_same_hub(joins: &[Join]) -> Result<()> {
    if let Some(first) = joins.first() {
        for j in &joins[1..] {
            if j.hub != first.hub || j.hub_key != first.hub_key || j.agent_token != first.agent_token {
                bail!("all join codes must be for the same hub");
            }
            if j.name != first.name {
                bail!("all join codes must be for the same host name ('{}' vs '{}')", first.name, j.name);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_proofs() {
        let k = crate::e2e::generate().unwrap();
        let j = Join {
            hub: "ws://1.2.3.4:8443".into(),
            hub_key: k.public_b64(),
            agent_token: "t".into(),
            name: "web1".into(),
            client: k.public_b64(),
            secret: new_secret(),
        };
        let back = Join::decode(&j.encode()).unwrap();
        assert_eq!(back.secret, j.secret);
        assert!(Invite::decode(&j.encode()).is_err());

        let s = parse_secret(&j.secret).unwrap();
        let other = parse_secret(&new_secret()).unwrap();
        let p = enrollment_proof(&s, "web1", &k.public);
        assert!(verify_enrollment(&s, "web1", &k.public, &[p.clone()]));
        assert!(!verify_enrollment(&s, "web2", &k.public, &[p.clone()]));
        assert!(!verify_enrollment(&other, "web1", &k.public, &[p]));
        assert_ne!(psk(&s), psk(&other));
    }

    #[test]
    fn host_secrets_are_independent() {
        let m = parse_secret(&new_secret()).unwrap();
        let (a, b) = (host_secret(&m, "web1"), host_secret(&m, "web2"));
        assert_ne!(a, b);
        assert_eq!(a, host_secret(&m, "web1"));
        assert_ne!(a, m);
        let k = crate::e2e::generate().unwrap();
        // web1's secret can't produce a proof that verifies for web2
        let p = enrollment_proof(&a, "web2", &k.public);
        assert!(!verify_enrollment(&b, "web2", &k.public, &[p]));
        assert!(check_name("db-1.prod").is_ok());
        assert!(check_name("a b").is_err());
    }
}
