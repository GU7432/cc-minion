//! Wire protocol shared by minion-hub, minion-agent and the minion client.
//!
//! Two layers:
//! - The *routing* layer (`Hello`, `AgentToHub`, `HubToAgent`, `ClientToHub`, `HubToClient`)
//!   is what the hub reads. It only knows host names and channel ids.
//! - The *payload* layer (`Request`, `Response`) travels inside `payload` fields and is
//!   opaque to the hub. In M2 it becomes end-to-end ciphertext; the hub code stays the same.

pub use serde;
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub mod ws;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Seconds between keepalive pings, and how long silence is tolerated before a link is dropped.
pub const PING_INTERVAL_SECS: u64 = 20;
pub const IDLE_TIMEOUT_SECS: u64 = 60;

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
        /// Whole stdin, base64. `None` means stdin is /dev/null.
        #[serde(default)]
        stdin_b64: Option<String>,
    },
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
