#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::sync::Arc;

use anyhow::Result;
use kestrel_core::ipc::{default_ipc_endpoint, DaemonRequest, DaemonResponse};
#[cfg(target_os = "windows")]
use kestrel_daemon::client::{ensure_or_create_token, read_auth_token};
use kestrel_daemon::TunnelManager;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
#[cfg(target_os = "windows")]
use tracing::error;
use tracing::info;

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "kestrel_daemon=info".into()),
        )
        .init();

    let manager = TunnelManager::with_default_paths()?;
    let endpoint = default_ipc_endpoint();
    info!(endpoint = %endpoint, "Starting kestreld privileged IPC daemon");

    #[cfg(not(target_os = "windows"))]
    {
        use tokio::net::UnixListener;
        let _ = std::fs::remove_file(&endpoint);
        let listener = UnixListener::bind(&endpoint)?;
        loop {
            let (stream, _) = listener.accept().await?;
            let mgr = Arc::clone(&manager);
            tokio::spawn(async move {
                let (read_half, mut write_half) = stream.into_split();
                let mut reader = BufReader::new(read_half);
                let mut line = String::new();
                while let Ok(n) = reader.read_line(&mut line).await {
                    if n == 0 {
                        break;
                    }
                    let resp = match serde_json::from_str::<DaemonRequest>(&line) {
                        Ok(req) => mgr.handle_request(req).await,
                        Err(e) => DaemonResponse::Error {
                            message: format!("invalid request: {e}"),
                        },
                    };
                    if let Ok(mut out) = serde_json::to_string(&resp) {
                        out.push('\n');
                        if write_half.write_all(out.as_bytes()).await.is_err() {
                            break;
                        }
                    }
                    line.clear();
                }
            });
        }
    }

    #[cfg(target_os = "windows")]
    {
        use tokio::net::TcpListener;
        let token = ensure_or_create_token()?;
        let _ = read_auth_token();
        let listener = TcpListener::bind(&endpoint).await?;
        loop {
            let (stream, _) = listener.accept().await?;
            let mgr = Arc::clone(&manager);
            let expected_token = token.clone();
            tokio::spawn(async move {
                let (read_half, mut write_half) = stream.into_split();
                let mut reader = BufReader::new(read_half);
                let mut line = String::new();
                while let Ok(n) = reader.read_line(&mut line).await {
                    if n == 0 {
                        break;
                    }
                    let resp = if let Some((tok, json_part)) = line.trim().split_once('|') {
                        if tok != expected_token {
                            DaemonResponse::Error {
                                message: "unauthorized IPC client".into(),
                            }
                        } else {
                            match serde_json::from_str::<DaemonRequest>(json_part) {
                                Ok(req) => mgr.handle_request(req).await,
                                Err(e) => DaemonResponse::Error {
                                    message: format!("invalid request: {e}"),
                                },
                            }
                        }
                    } else {
                        DaemonResponse::Error {
                            message: "missing IPC token".into(),
                        }
                    };
                    if let Ok(mut out) = serde_json::to_string(&resp) {
                        out.push('\n');
                        if let Err(e) = write_half.write_all(out.as_bytes()).await {
                            error!(?e, "ipc write error");
                            break;
                        }
                    }
                    line.clear();
                }
            });
        }
    }
}
