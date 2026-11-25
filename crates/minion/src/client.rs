//! Connection to the hub plus end-to-end encrypted exec, shared by the CLI and MCP mode.

use std::collections::BTreeMap;
use std::path::PathBuf;

use anyhow::{Context, Result, anyhow, bail};
use futures_util::{SinkExt, StreamExt};
use proto::e2e::{self, Initiator, Keypair, Session};
use proto::link::{LinkRx, LinkTx};
use proto::setup::{host_secret, verify_enrollment};
use proto::{ClientToHub, Hello, HostEntry, HubToClient, Request, Response, Stream};
use serde_json::Value;
use tokio::sync::mpsc;

/// Client settings, written by `minion init` to `~/.config/minion/config`.
#[derive(Clone)]
pub struct Conf {
    pub hub: String,
    pub hub_key: Vec<u8>,
    pub token: String,
    /// Kept so `minion join-code` can build join codes for agents.
    pub agent_token: String,
    /// Master secret; each host's secret is derived from it (see `proto::setup`).
    pub secret: [u8; 32],
    pub ca: Option<String>,
}

impl Conf {
    pub fn path() -> Result<PathBuf> {
        Ok(proto::config_dir()?.join("config"))
    }

    fn read_file() -> Result<BTreeMap<String, String>> {
        let path = Self::path()?;
        proto::check_private(&path)?;
        let mut file = BTreeMap::new();
        if let Ok(text) = std::fs::read_to_string(&path) {
            for line in text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
                let (k, v) = line
                    .split_once('=')
                    .ok_or_else(|| anyhow!("{}: bad line: {line}", path.display()))?;
                file.insert(k.trim().to_string(), v.trim().to_string());
            }
        }
        Ok(file)
    }

    /// `ca` (from --ca / MINION_CA) overrides the file.
    pub fn load(ca: Option<String>) -> Result<Self> {
        let f = Self::read_file()?;
        let get = |k: &str| {
            f.get(k).cloned().ok_or_else(|| {
                anyhow!("minion is not set up (no '{k}' in its config): run `minion init <hub address> <invite>` with the invite printed by minion-hub")
            })
        };
        Ok(Conf {
            hub: get("hub")?,
            hub_key: e2e::parse_pubkey(&get("hub_key")?)?,
            token: get("token")?,
            agent_token: get("agent_token")?,
            secret: proto::setup::parse_secret(&get("secret")?)?,
            ca: ca.or_else(|| f.get("ca").cloned()),
        })
    }

    /// The enrollment secret already in the config file, if any: re-running `minion init`
    /// must keep it, or every agent set up before would stop accepting this client.
    pub fn existing_secret() -> Option<String> {
        Self::read_file().ok()?.get("secret").cloned()
    }

    pub fn save(&self) -> Result<()> {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let path = Self::path()?;
        if let Some(d) = path.parent() {
            std::fs::create_dir_all(d)?;
        }
        let tmp = path.with_extension("tmp");
        let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&tmp)?;
        writeln!(f, "# written by `minion init`; keep private (contains the enrollment secret)")?;
        writeln!(f, "hub = {}", self.hub)?;
        writeln!(f, "hub_key = {}", proto::b64enc(&self.hub_key))?;
        writeln!(f, "token = {}", self.token)?;
        writeln!(f, "agent_token = {}", self.agent_token)?;
        writeln!(f, "secret = {}", proto::b64enc(&self.secret))?;
        if let Some(ca) = &self.ca {
            writeln!(f, "ca = {ca}")?;
        }
        f.sync_all()?;
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))?;
        }
        std::fs::rename(&tmp, &path)?;
        Ok(())
    }

    /// Join code for the agent on host `name`; `hub` overrides the address agents dial.
    pub fn join_code(&self, name: &str, hub: Option<&str>) -> Result<String> {
        proto::setup::check_name(name)?;
        Ok(proto::setup::Join {
            hub: hub.map(proto::normalize_hub_url).unwrap_or_else(|| self.hub.clone()),
            hub_key: proto::b64enc(&self.hub_key),
            agent_token: self.agent_token.clone(),
            name: name.to_string(),
            client: client_key()?.public_b64(),
            secret: proto::b64enc(&host_secret(&self.secret, name)),
        }
        .encode())
    }
}

pub fn client_key() -> Result<Keypair> {
    let path = proto::config_dir()?.join("client.key");
    let (kp, created) = e2e::load_or_create(&path)?;
    if created {
        eprintln!("minion: created client key {}", path.display());
    }
    Ok(kp)
}

// ------------------------------------------------------------------ known_hosts

pub struct KnownHosts {
    pub path: PathBuf,
    pub map: BTreeMap<String, String>,
}

impl KnownHosts {
    pub fn load() -> Result<Self> {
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

    pub fn save(&self) -> Result<()> {
        if let Some(d) = self.path.parent() {
            std::fs::create_dir_all(d)?;
        }
        let text: String = self.map.iter().map(|(n, k)| format!("{n} {k}\n")).collect();
        let tmp = self.path.with_extension("tmp");
        std::fs::write(&tmp, text)?;
        std::fs::rename(&tmp, &self.path)?;
        Ok(())
    }

    /// Key status of a host reported by the hub: "pinned", "new" (verified by enrollment
    /// proof, pinned on first use), "unverified" (no valid proof) or "MISMATCH".
    pub fn status(&self, h: &HostEntry, secret: &[u8; 32]) -> &'static str {
        match self.map.get(&h.name) {
            Some(k) if *k == h.info.pubkey => "pinned",
            Some(_) => "MISMATCH",
            None => {
                let ok = e2e::parse_pubkey(&h.info.pubkey)
                    .is_ok_and(|k| verify_enrollment(&host_secret(secret, &h.name), &h.name, &k, &h.info.proofs));
                if ok { "new" } else { "unverified" }
            }
        }
    }
}

// ------------------------------------------------------------------ client

pub struct ExecOpts {
    pub cmd: String,
    pub timeout_secs: u64,
    pub cwd: Option<String>,
}

#[derive(Debug)]
pub struct Outcome {
    pub code: Option<i32>,
    pub signal: Option<i32>,
    pub timed_out: bool,
    pub duration_ms: u64,
}

impl Outcome {
    /// Shell-style exit status.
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

pub struct Client {
    ws: proto::ws::Ws,
    tx: LinkTx,
    rx: LinkRx,
    secret: [u8; 32],
}

impl Client {
    pub async fn connect(conf: &Conf) -> Result<Self> {
        let mut ws = proto::ws::connect(&conf.hub, conf.ca.as_deref()).await?;
        let (_, tx, rx) =
            proto::ws::handshake(&mut ws, &conf.hub_key, &Hello::Client { token: conf.token.clone() }).await?;
        Ok(Self { ws, tx, rx, secret: conf.secret })
    }

    /// Connected hosts. Everything but the name/key check is as reported via the hub, so
    /// text fields are cleaned of control characters before anyone prints them.
    pub async fn hosts(&mut self) -> Result<Vec<HostEntry>> {
        self.ws.send(self.tx.encode(&ClientToHub::ListHosts { req: 1 })).await?;
        while let Some(m) = self.ws.next().await {
            if let Some(HubToClient::Hosts { mut hosts, .. }) = self.rx.decode(&m?)? {
                hosts.retain(|h| proto::setup::check_name(&h.name).is_ok());
                for h in &mut hosts {
                    h.info.hostname = proto::clean(&h.info.hostname, 64);
                    h.info.os = proto::clean(&h.info.os, 64);
                    h.info.arch = proto::clean(&h.info.arch, 16);
                    h.info.agent_version = proto::clean(&h.info.agent_version, 16);
                    h.remote_addr = proto::clean(&h.remote_addr, 64);
                }
                return Ok(hosts);
            }
        }
        bail!("hub closed the connection")
    }

    /// The agent public key for `host`: the pinned one, or on first contact the one the
    /// hub reports, which then gets pinned.
    async fn host_key(&mut self, host: &str) -> Result<Vec<u8>> {
        let hosts = self.hosts().await?;
        let entry = hosts
            .iter()
            .find(|h| h.name == host)
            .ok_or_else(|| anyhow!("host '{host}' is not connected"))?;
        let mut kh = KnownHosts::load()?;
        let reported = e2e::parse_pubkey(&entry.info.pubkey).context("hub reported a malformed key")?;
        let enrolled = verify_enrollment(&host_secret(&self.secret, host), host, &reported, &entry.info.proofs);
        match kh.map.get(host) {
            Some(k) if *k == entry.info.pubkey => {}
            Some(k) => bail!(
                "host key for '{host}' CHANGED.\n  pinned:   {k}\n  reported: {}\n{}\
                 If the change is expected: minion forget {host}",
                entry.info.pubkey,
                if enrolled {
                    "The new key carries a valid proof from your join code, so this is most likely \
                     the agent having been reinstalled or its key file replaced.\n"
                } else {
                    "The new key has NO valid proof from your join code: treat this as an \
                     impersonation attempt unless you know why.\n"
                }
            ),
            None if enrolled => {
                kh.map.insert(host.to_string(), entry.info.pubkey.clone());
                kh.save()?;
            }
            None => bail!(
                "host '{host}' was not started with this client's join code for '{host}' (no valid \
                 enrollment proof), so its identity can't be verified. Start it with the code from \
                 `minion join-code {host}`, or if you trust it anyway: minion trust {host} <key from the agent's log>"
            ),
        }
        e2e::parse_pubkey(&kh.map[host])
    }

    /// Run a command. `stdin`: chunks to feed the command, the channel closing means EOF;
    /// `None` means no stdin at all. Every message on `cancel` asks the agent to kill
    /// the command. Output is handed to `on_output` as it arrives.
    pub async fn exec(
        &mut self,
        host: &str,
        opts: ExecOpts,
        mut stdin: Option<mpsc::Receiver<Vec<u8>>>,
        mut cancel: mpsc::Receiver<()>,
        mut on_output: impl FnMut(Stream, Vec<u8>) -> Result<()> + Send,
    ) -> Result<Outcome> {
        const CHAN: u64 = 1;
        let agent_pub = self.host_key(host).await?;
        let ws = &mut self.ws;

        let (tx, rx) = (&mut self.tx, &mut self.rx);
        let (ini, m1) = Initiator::start(&client_key()?, &agent_pub, &proto::setup::psk(&host_secret(&self.secret, host)))?;
        ws.send(tx.encode(&to_agent(host, CHAN, m1.to_value()))).await?;
        let mut sess: Session = loop {
            let m = ws.next().await.ok_or_else(|| anyhow!("hub closed the connection"))??;
            match rx.decode::<HubToClient>(&m)? {
                Some(HubToClient::FromAgent { payload, .. }) => break ini.finish(payload)?,
                Some(HubToClient::Closed { reason, .. }) => bail!("{}", proto::clean(&reason, 300)),
                _ => {}
            }
        };
        async fn send(ws: &mut proto::ws::Ws, tx: &mut LinkTx, sess: &mut Session, host: &str, r: &Request) -> Result<()> {
            let f = sess.seal(r)?;
            ws.send(tx.encode(&to_agent(host, CHAN, f.to_value()))).await?;
            Ok(())
        }
        let req = Request::Exec {
            cmd: opts.cmd,
            timeout_secs: Some(opts.timeout_secs),
            cwd: opts.cwd,
            stdin: stdin.is_some(),
        };
        send(ws, tx, &mut sess, host, &req).await?;

        let mut cancel_open = true;
        loop {
            let m = tokio::select! {
                m = ws.next() => m.ok_or_else(|| anyhow!("hub closed the connection"))??,
                chunk = async { stdin.as_mut().unwrap().recv().await }, if stdin.is_some() => {
                    let r = match chunk {
                        Some(d) => Request::Stdin { data_b64: proto::b64enc(&d) },
                        None => { stdin = None; Request::StdinEnd }
                    };
                    send(ws, tx, &mut sess, host, &r).await?;
                    continue;
                }
                c = cancel.recv(), if cancel_open => {
                    match c {
                        Some(()) => send(ws, tx, &mut sess, host, &Request::Cancel).await?,
                        None => cancel_open = false,
                    }
                    continue;
                }
            };
            let Some(msg) = rx.decode::<HubToClient>(&m)? else { continue };
            match msg {
                HubToClient::FromAgent { payload, .. } => match sess.open::<Response>(payload)? {
                    Response::Started { .. } => {}
                    Response::Output { stream, data_b64 } => on_output(stream, proto::b64dec(&data_b64)?)?,
                    Response::Exit { code, signal, timed_out, duration_ms } => {
                        return Ok(Outcome { code, signal, timed_out, duration_ms });
                    }
                    Response::Error { message } => bail!("agent: {}", proto::clean(&message, 1000)),
                },
                HubToClient::Closed { reason, .. } => bail!("{}", proto::clean(&reason, 300)),
                HubToClient::Hosts { .. } => {}
            }
        }
    }
}

fn to_agent(host: &str, chan: u64, payload: Value) -> ClientToHub {
    ClientToHub::ToAgent { host: host.to_string(), chan, payload }
}

/// Collects output with bounded memory: keeps the first `head` and last `tail` bytes.
pub struct Capture {
    head_cap: usize,
    tail_cap: usize,
    head: Vec<u8>,
    tail: Vec<u8>,
    total: usize,
}

impl Capture {
    pub fn new(head_cap: usize, tail_cap: usize) -> Self {
        Self { head_cap, tail_cap, head: Vec::new(), tail: Vec::new(), total: 0 }
    }

    pub fn push(&mut self, mut data: &[u8]) {
        self.total += data.len();
        if self.head.len() < self.head_cap {
            let n = (self.head_cap - self.head.len()).min(data.len());
            self.head.extend_from_slice(&data[..n]);
            data = &data[n..];
        }
        self.tail.extend_from_slice(data);
        if self.tail.len() > 2 * self.tail_cap {
            self.tail.drain(..self.tail.len() - self.tail_cap);
        }
    }

    pub fn total(&self) -> usize {
        self.total
    }

    /// Whole output if nothing was dropped.
    pub fn complete(&self) -> Option<Vec<u8>> {
        (self.head.len() + self.tail.len() == self.total).then(|| [&self.head[..], &self.tail[..]].concat())
    }

    pub fn render(&self) -> String {
        if let Some(all) = self.complete() {
            return String::from_utf8_lossy(&all).into_owned();
        }
        let tail = &self.tail[self.tail.len().saturating_sub(self.tail_cap)..];
        let dropped = self.total - self.head.len() - tail.len();
        format!(
            "{}\n[... {dropped} bytes omitted ...]\n{}",
            String::from_utf8_lossy(&self.head),
            String::from_utf8_lossy(tail)
        )
    }
}

/// Quote a string for /bin/sh.
pub fn sq(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capture_keeps_head_and_tail() {
        let mut c = Capture::new(4, 4);
        for chunk in [b"abcdef".as_slice(), b"ghij", b"klmnop"] {
            c.push(chunk);
        }
        assert_eq!(c.total(), 16);
        assert!(c.complete().is_none());
        let r = c.render();
        assert!(r.starts_with("abcd\n[... 8 bytes omitted ...]\nmnop"), "{r}");

        let mut c = Capture::new(4, 100);
        c.push(b"hello world");
        assert_eq!(c.complete().unwrap(), b"hello world");
    }

    #[test]
    fn shell_quote() {
        assert_eq!(sq("a b"), "'a b'");
        assert_eq!(sq("it's"), r"'it'\''s'");
    }
}
