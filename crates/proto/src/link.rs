//! Encryption of each agent/client <-> hub connection (Noise NK): the connecting side
//! knows the hub's public key from its invite or join code, so this works like TLS with
//! a pinned key: no certificates, and nobody on the network can read tokens or host names
//! or pretend to be the hub.
//!
//! This layer only protects the hop to the hub. Commands are additionally end-to-end
//! encrypted between client and agent (`e2e`), which the hub cannot read.
//!
//! Wire format: after a two-message handshake in binary frames, every websocket binary
//! frame is a sequence of `u16 length || Noise transport message`; their plaintexts
//! concatenated form one JSON message.

use std::sync::Arc;

use anyhow::{Result, anyhow, bail};
use futures_util::{SinkExt, StreamExt};
use serde::{Serialize, de::DeserializeOwned};
use snow::StatelessTransportState;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;

use crate::e2e::Keypair;

const PARAMS: &str = "Noise_NK_25519_ChaChaPoly_BLAKE2s";
const PROLOGUE: &[u8] = b"cc-minion/hub/1";
const MAX_MSG: usize = 65535;
const MAX_PLAIN: usize = MAX_MSG - 16;

pub struct LinkTx {
    st: Arc<StatelessTransportState>,
    n: u64,
    buf: Vec<u8>,
}

pub struct LinkRx {
    st: Arc<StatelessTransportState>,
    n: u64,
    buf: Vec<u8>,
}

impl LinkTx {
    pub fn seal(&mut self, plain: &[u8]) -> Result<Message> {
        let chunks: Vec<&[u8]> = if plain.is_empty() { vec![&[]] } else { plain.chunks(MAX_PLAIN).collect() };
        let mut out = Vec::with_capacity(plain.len() + chunks.len() * 18);
        for c in chunks {
            let len = self.st.write_message(self.n, c, &mut self.buf)?;
            self.n += 1;
            out.extend_from_slice(&(len as u16).to_be_bytes());
            out.extend_from_slice(&self.buf[..len]);
        }
        Ok(Message::Binary(out.into()))
    }

    pub fn encode<T: Serialize>(&mut self, msg: &T) -> Message {
        self.seal(&serde_json::to_vec(msg).expect("protocol types always serialize"))
            .expect("encryption with a valid session cannot fail")
    }
}

impl LinkRx {
    /// Decrypt a frame. `Ok(None)` for control frames the caller can ignore.
    pub fn open(&mut self, msg: &Message) -> Result<Option<Vec<u8>>> {
        let data = match msg {
            Message::Binary(b) => b,
            Message::Text(_) => bail!("unexpected unencrypted frame"),
            Message::Close(_) => bail!("connection closed"),
            _ => return Ok(None),
        };
        let mut plain = Vec::new();
        let mut rest = &data[..];
        while !rest.is_empty() {
            if rest.len() < 2 {
                bail!("truncated frame");
            }
            let len = u16::from_be_bytes([rest[0], rest[1]]) as usize;
            let ct = rest.get(2..2 + len).ok_or_else(|| anyhow!("truncated frame"))?;
            let n = self
                .st
                .read_message(self.n, ct, &mut self.buf)
                .map_err(|_| anyhow!("link decryption failed (tampered or out-of-order data)"))?;
            self.n += 1;
            plain.extend_from_slice(&self.buf[..n]);
            rest = &rest[2 + len..];
        }
        Ok(Some(plain))
    }

    pub fn decode<T: DeserializeOwned>(&mut self, msg: &Message) -> Result<Option<T>> {
        match self.open(msg)? {
            Some(p) => Ok(Some(serde_json::from_slice(&p).map_err(|e| anyhow!("bad message: {e}"))?)),
            None => Ok(None),
        }
    }
}

fn split(st: StatelessTransportState) -> (LinkTx, LinkRx) {
    let st = Arc::new(st);
    (
        LinkTx { st: st.clone(), n: 0, buf: vec![0; MAX_MSG] },
        LinkRx { st, n: 0, buf: vec![0; MAX_MSG] },
    )
}

async fn next_binary<S>(ws: &mut WebSocketStream<S>) -> Result<Vec<u8>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    loop {
        match ws.next().await.ok_or_else(|| anyhow!("connection closed during handshake"))?? {
            Message::Binary(b) => return Ok(b.to_vec()),
            Message::Ping(_) | Message::Pong(_) => continue,
            Message::Close(_) => bail!("connection closed during handshake"),
            _ => bail!("unexpected frame during handshake (peer is an older minion version?)"),
        }
    }
}

/// Agent/client side.
pub async fn connect<S>(ws: &mut WebSocketStream<S>, hub_pub: &[u8]) -> Result<(LinkTx, LinkRx)>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut hs = snow::Builder::new(PARAMS.parse()?)
        .prologue(PROLOGUE)?
        .remote_public_key(hub_pub)?
        .build_initiator()?;
    let mut buf = vec![0u8; MAX_MSG];
    let n = hs.write_message(&[], &mut buf)?;
    ws.send(Message::Binary(buf[..n].to_vec().into())).await?;
    let reply = next_binary(ws).await.map_err(|e| {
        anyhow!(
            "hub authentication failed: the hub at this address does not have the key from your \
             invite/join code (different hub, or reinstalled hub state?) [{e}]"
        )
    })?;
    hs.read_message(&reply, &mut buf).map_err(|_| {
        anyhow!("hub authentication failed: this hub does not have the key from your invite/join code")
    })?;
    Ok(split(hs.into_stateless_transport_mode()?))
}

/// Hub side.
pub async fn accept<S>(ws: &mut WebSocketStream<S>, hub_key: &Keypair) -> Result<(LinkTx, LinkRx)>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut hs = snow::Builder::new(PARAMS.parse()?)
        .prologue(PROLOGUE)?
        .local_private_key(&hub_key.private)?
        .build_responder()?;
    let mut buf = vec![0u8; MAX_MSG];
    let first = next_binary(ws).await?;
    hs.read_message(&first, &mut buf)
        .map_err(|_| anyhow!("link handshake failed (client has a different hub key)"))?;
    let n = hs.write_message(&[], &mut buf)?;
    ws.send(Message::Binary(buf[..n].to_vec().into())).await?;
    Ok(split(hs.into_stateless_transport_mode()?))
}
