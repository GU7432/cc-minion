//! `minion exec`: dial the agent, run one command, exit.

use std::io::Write;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;

use crate::wire::{self, AccessCode, ExitStatus, Rx, Stream, ToAgent, ToClient, Tx};

/// Time for connecting plus the handshake.
const DIAL_DEADLINE: Duration = Duration::from_secs(10);

pub async fn exec(host: &str, cmd: String, timeout_secs: u64, cwd: Option<String>, stdin: bool) -> Result<ExitStatus> {
    let code = std::env::var("MINION_CODE")
        .map_err(|_| anyhow!("set MINION_CODE to the access code printed by `minion agent` on the server"))?;
    let code = AccessCode::decode(&code)?;
    let addr = wire::dial_addr(host)?;
    let (tcp, mut tx, mut rx) = tokio::time::timeout(DIAL_DEADLINE, dial(&addr, &code))
        .await
        .map_err(|_| anyhow!("timed out (is the agent running and its port open in the firewall?)"))
        .flatten()
        .with_context(|| addr.clone())?;

    let (mut r, mut w) = tcp.into_split();
    let exec = ToAgent::Exec { cmd, timeout_secs, cwd, stdin };
    wire::write_frame(&mut w, &tx.seal(&exec)).await?;

    // Reading and writing are separate loops, so a write never interrupts a half-read frame.
    let write = async {
        let mut ping = tokio::time::interval(wire::PING);
        let mut input = stdin.then(tokio::io::stdin);
        let mut buf = vec![0u8; wire::CHUNK];
        loop {
            let msg = tokio::select! {
                n = async { input.as_mut().unwrap().read(&mut buf).await }, if input.is_some() => {
                    match n {
                        Ok(0) => { input = None; ToAgent::StdinEnd }
                        Ok(n) => ToAgent::Stdin { data: wire::b64(&buf[..n]) },
                        Err(e) => return anyhow!("reading stdin: {e}"),
                    }
                }
                _ = ping.tick() => ToAgent::Ping,
            };
            if wire::write_frame(&mut w, &tx.seal(&msg)).await.is_err() {
                // The command may have finished already; let the read side find out.
                std::future::pending::<()>().await;
            }
        }
    };
    let read = async {
        loop {
            let body = wire::read_frame_or_idle(&mut r)
                .await
                .context("connection to the agent lost")?;
            match rx.open::<ToClient>(&body)? {
                ToClient::Output { stream: Stream::Stdout, data } => print(std::io::stdout().lock(), &data)?,
                ToClient::Output { stream: Stream::Stderr, data } => print(std::io::stderr().lock(), &data)?,
                ToClient::Exit { status } => return Ok(status),
                ToClient::Error { message } => bail!("{}", wire::clean(&message, 1000)),
                ToClient::Ping => {}
            }
        }
    };
    tokio::select! {
        r = read => r,
        e = write => Err(e),
    }
}

async fn dial(addr: &str, code: &AccessCode) -> Result<(TcpStream, Tx, Rx)> {
    let mut tcp = TcpStream::connect(addr).await.context("cannot connect")?;
    tcp.set_nodelay(true).ok();
    let (tx, rx) = wire::client_handshake(&mut tcp, code).await?;
    Ok((tcp, tx, rx))
}

fn print(mut to: impl Write, data: &str) -> Result<()> {
    to.write_all(&wire::unb64(data)?)?;
    to.flush()?;
    Ok(())
}
