use std::path::PathBuf;

use anyhow::{Context, Result};
use directories::ProjectDirs;
use kestrel_core::ipc::{default_ipc_endpoint, DaemonRequest, DaemonResponse};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use uuid::Uuid;

use crate::TunnelManager;

fn token_file_path() -> Result<PathBuf> {
    let proj = ProjectDirs::from("io", "kestrel", "KestrelVPN")
        .context("failed to resolve Kestrel data dir")?;
    Ok(proj.data_local_dir().join("daemon.token"))
}

pub fn ensure_or_create_token() -> Result<String> {
    let path = token_file_path()?;
    if let Ok(existing) = std::fs::read_to_string(&path) {
        let trimmed = existing.trim().to_string();
        if !trimmed.is_empty() {
            return Ok(trimmed);
        }
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let token = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    std::fs::write(&path, &token)?;
    Ok(token)
}

pub fn read_auth_token() -> Option<String> {
    let path = token_file_path().ok()?;
    std::fs::read_to_string(path)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Send a request to a running privileged `kestreld` daemon over IPC if available,
/// otherwise execute it against the provided fallback `TunnelManager`.
pub async fn send_or_local(
    fallback: &TunnelManager,
    req: DaemonRequest,
) -> Result<DaemonResponse> {
    if let Ok(resp) = try_send_ipc(&req).await {
        return Ok(resp);
    }
    Ok(fallback.handle_request(req).await)
}

pub async fn try_send_ipc(req: &DaemonRequest) -> Result<DaemonResponse> {
    let endpoint = default_ipc_endpoint();

    #[cfg(not(target_os = "windows"))]
    {
        let stream = tokio::net::UnixStream::connect(&endpoint).await?;
        let (read_half, mut write_half) = stream.into_split();
        let mut payload = serde_json::to_string(req)?;
        payload.push('\n');
        write_half.write_all(payload.as_bytes()).await?;
        let mut reader = BufReader::new(read_half);
        let mut line = String::new();
        reader.read_line(&mut line).await?;
        return Ok(serde_json::from_str(&line)?);
    }

    #[cfg(target_os = "windows")]
    {
        let token = read_auth_token().context("daemon token not found")?;
        let stream = tokio::net::TcpStream::connect(&endpoint).await?;
        let (read_half, mut write_half) = stream.into_split();
        let json_str = serde_json::to_string(req)?;
        let payload = format!("{token}|{json_str}\n");
        write_half.write_all(payload.as_bytes()).await?;
        let mut reader = BufReader::new(read_half);
        let mut line = String::new();
        reader.read_line(&mut line).await?;
        Ok(serde_json::from_str(&line)?)
    }
}
