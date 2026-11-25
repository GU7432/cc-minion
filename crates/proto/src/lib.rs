//! Wire protocol shared by minion-hub, minion-agent and the minion client.
//!
//! Two layers:
//! - The *routing* layer (`Hello`, `AgentToHub`, `HubToAgent`, `ClientToHub`, `HubToClient`)
//!   is what the hub reads. It only knows host names and channel ids.
//! - The *payload* layer (`Request`, `Response`) travels inside `payload` fields and is
//!   opaque to the hub: it is wrapped in Noise encryption between client and agent
//!   (see `e2e`).

pub use serde;
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub mod e2e;
pub mod link;
pub mod setup;
pub mod ws;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Seconds between keepalive pings, and how long silence is tolerated before a link is dropped.
pub const PING_INTERVAL_SECS: u64 = 20;
pub const IDLE_TIMEOUT_SECS: u64 = 60;

/// Raw bytes per Output/Stdin chunk; base64 + JSON must stay under `e2e::MAX_PLAINTEXT`.
pub const CHUNK: usize = 32 * 1024;

// ---------------------------------------------------------------- routing layer

/// First message on every connection.
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Hello {
    Agent { token: String, name: String, info: HostInfo },
    Client { token: String },
}

/// Hub's answer to `Hello`.
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Welcome {
    Ok { hub_version: String },
    Rejected { reason: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostInfo {
    pub hostname: String,
    pub os: String,
    pub arch: String,
    pub uid: u32,
    pub agent_version: String,
    /// Agent's Noise static public key (base64).
    pub pubkey: String,
    /// Enrollment proofs (see `setup::enrollment_proof`), one per join code the agent was
    /// started with. Lets a client pin `pubkey` on first contact without trusting the hub.
    #[serde(default)]
    pub proofs: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostEntry {
    pub name: String,
    pub info: HostInfo,
    pub remote_addr: String,
    pub connected_secs: u64,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AgentToHub {
    ToClient { chan: u64, payload: Value },
    /// Agent is done with this channel.
    Close { chan: u64 },
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum HubToAgent {
    FromClient { chan: u64, payload: Value },
    /// The client side of this channel went away.
    Closed { chan: u64 },
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ClientToHub {
    ListHosts { req: u64 },
    /// `chan` is chosen by the client and is unique per client connection.
    ToAgent { host: String, chan: u64, payload: Value },
    Close { chan: u64 },
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum HubToClient {
    Hosts { req: u64, hosts: Vec<HostEntry> },
    FromAgent { chan: u64, payload: Value },
    /// Channel ended without the agent finishing it (host unknown, agent disconnected, ...).
    Closed { chan: u64, reason: String },
}

// ---------------------------------------------------------------- payload layer

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Request {
    /// Run `cmd` with `/bin/sh -c`.
    Exec {
        cmd: String,
        #[serde(default)]
        timeout_secs: Option<u64>,
        #[serde(default)]
        cwd: Option<String>,
        /// If true, stdin follows as `Stdin` chunks ended by `StdinEnd`;
        /// otherwise stdin is /dev/null.
        #[serde(default)]
        stdin: bool,
    },
    Stdin { data_b64: String },
    StdinEnd,
    /// Kill the running command on this channel.
    Cancel,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Stream {
    Stdout,
    Stderr,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Response {
    Started { pid: u32 },
    Output { stream: Stream, data_b64: String },
    Exit {
        code: Option<i32>,
        signal: Option<i32>,
        timed_out: bool,
        duration_ms: u64,
    },
    Error { message: String },
}

/// Compare secrets without leaking the position of the first mismatch.
pub fn ct_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

pub fn b64enc(data: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(data)
}

pub fn b64dec(s: &str) -> anyhow::Result<Vec<u8>> {
    use base64::Engine;
    Ok(base64::engine::general_purpose::STANDARD.decode(s)?)
}

/// `$XDG_CONFIG_HOME/minion` or `~/.config/minion`.
pub fn config_dir() -> anyhow::Result<std::path::PathBuf> {
    if let Some(x) = std::env::var_os("XDG_CONFIG_HOME").filter(|x| !x.is_empty()) {
        return Ok(std::path::PathBuf::from(x).join("minion"));
    }
    let home = std::env::var_os("HOME").ok_or_else(|| anyhow::anyhow!("HOME is not set"))?;
    Ok(std::path::PathBuf::from(home).join(".config/minion"))
}

/// `n` random bytes from the OS CSPRNG, hex encoded.
pub fn random_hex(n: usize) -> String {
    let mut buf = vec![0u8; n];
    getrandom::fill(&mut buf).expect("OS random number generator unavailable");
    buf.iter().map(|b| format!("{b:02x}")).collect()
}

/// Accept `host:port` as shorthand for `ws://host:port`.
pub fn normalize_hub_url(url: &str) -> String {
    if url.contains("://") { url.to_string() } else { format!("ws://{url}") }
}

/// Make a string from another machine safe to print or hand to a model: drop control
/// characters (terminal escape sequences, newlines) and cap the length.
pub fn clean(s: &str, max_chars: usize) -> String {
    let mut out: String = s.chars().filter(|c| !c.is_control()).take(max_chars).collect();
    if s.chars().filter(|c| !c.is_control()).count() > max_chars {
        out.push('…');
    }
    out
}

/// Refuse to use a file holding secrets if other users can read it.
pub fn check_private(path: &std::path::Path) -> anyhow::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    if let Ok(m) = std::fs::metadata(path) {
        let mode = m.permissions().mode();
        if mode & 0o077 != 0 {
            anyhow::bail!(
                "{} holds secrets but is accessible by other users (mode {:o}); run: chmod 600 {}",
                path.display(),
                mode & 0o777,
                path.display()
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn clean_strips_escapes() {
        assert_eq!(super::clean("ok\x1b[31mred\x07\nnext", 100), "ok[31mrednext");
        assert_eq!(super::clean("abcdef", 3), "abc…");
    }
}
