//! WebSocket helpers shared by the agent and the client.

use std::sync::Arc;

use anyhow::{Context, Result, anyhow, bail};
use futures_util::{SinkExt, StreamExt};
use rustls_pki_types::{CertificateDer, pem::PemObject};
use serde::{Serialize, de::DeserializeOwned};
use tokio::net::TcpStream;
use tokio_tungstenite::{Connector, MaybeTlsStream, WebSocketStream, tungstenite::Message};

pub type Ws = WebSocketStream<MaybeTlsStream<TcpStream>>;

/// Connect to a hub URL (`ws://` or `wss://`).
///
/// For `wss://` the bundled Mozilla roots are trusted, plus every certificate in
/// `extra_ca_pem` if given (for a hub with a self-signed / private CA certificate).
pub async fn connect(url: &str, extra_ca_pem: Option<&str>) -> Result<Ws> {
    let url = &crate::normalize_hub_url(url);
    let connector = if url.starts_with("wss://") {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        if let Some(path) = extra_ca_pem {
            for cert in CertificateDer::pem_file_iter(path)
                .with_context(|| format!("reading CA file {path}"))?
            {
                roots.add(cert.with_context(|| format!("parsing CA file {path}"))?)?;
            }
        }
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth();
        Some(Connector::Rustls(Arc::new(cfg)))
    } else if url.starts_with("ws://") {
        None
    } else {
        bail!("hub URL must start with ws:// or wss://, got {url}");
    };
    let (ws, _) = tokio_tungstenite::connect_async_tls_with_config(url, None, false, connector)
        .await
        .with_context(|| format!("connecting to {url}"))?;
    Ok(ws)
}

pub fn encode<T: Serialize>(msg: &T) -> Message {
    Message::text(serde_json::to_string(msg).expect("protocol types always serialize"))
}

/// Parse a text frame. Returns `Ok(None)` for control frames the caller can ignore.
pub fn decode<T: DeserializeOwned>(msg: &Message) -> Result<Option<T>> {
    match msg {
        Message::Text(t) => Ok(Some(serde_json::from_str(t.as_str()).context("bad message")?)),
        Message::Binary(_) => Err(anyhow!("unexpected binary frame")),
        Message::Close(_) => Err(anyhow!("connection closed")),
        _ => Ok(None),
    }
}

/// Send `hello`, wait for the hub's `Welcome`.
pub async fn handshake<T: Serialize>(ws: &mut Ws, hello: &T) -> Result<String> {
    ws.send(encode(hello)).await?;
    loop {
        let msg = ws
            .next()
            .await
            .ok_or_else(|| anyhow!("hub closed the connection during handshake"))??;
        if let Some(w) = decode::<crate::Welcome>(&msg)? {
            return match w {
                crate::Welcome::Ok { hub_version } => Ok(hub_version),
                crate::Welcome::Rejected { reason } => Err(anyhow!("hub rejected us: {reason}")),
            };
        }
    }
}
