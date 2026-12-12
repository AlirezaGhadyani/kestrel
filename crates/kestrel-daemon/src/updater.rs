use std::path::Path;
#[cfg(all(
    target_os = "windows",
    not(any(target_os = "android", target_os = "ios"))
))]
use std::path::PathBuf;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
use std::time::Duration;

#[cfg(not(any(target_os = "android", target_os = "ios")))]
use anyhow::bail;
use anyhow::Result;
use kestrel_core::{EngineKind, EngineUpdateInfo};

#[cfg(all(
    target_os = "windows",
    not(any(target_os = "android", target_os = "ios"))
))]
use crate::platform::hidden_std_command;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
use crate::platform::{
    check_binary_health, invalidate_binary_health_cache, managed_engine_dir, read_binary_version,
};

pub fn parse_semver_tuple(raw: &str) -> Option<(u64, u64, u64)> {
    for token in raw.split(|c: char| !(c.is_ascii_alphanumeric() || c == '.')) {
        let trimmed = token.trim_start_matches('v').trim();
        let parts: Vec<&str> = trimmed.split('.').collect();
        if parts.len() == 3 {
            if let (Ok(maj), Ok(min), Ok(pat)) = (
                parts[0].parse::<u64>(),
                parts[1].parse::<u64>(),
                parts[2].parse::<u64>(),
            ) {
                return Some((maj, min, pat));
            }
        }
    }
    None
}

pub fn format_semver(tuple: (u64, u64, u64)) -> String {
    format!("{}.{}.{}", tuple.0, tuple.1, tuple.2)
}

pub fn is_newer_version(installed: Option<&str>, latest: Option<&str>) -> bool {
    let Some(lat) = latest.and_then(parse_semver_tuple) else {
        return false;
    };
    match installed.and_then(parse_semver_tuple) {
        Some(cur) => lat > cur,
        None => true,
    }
}

pub fn singbox_target_asset_for(os: &str, arch: &str, tag: &str) -> Option<String> {
    let ver = tag.trim_start_matches('v').trim();
    if ver.is_empty() {
        return None;
    }
    match (os, arch) {
        ("windows", "x86_64") => Some(format!("sing-box-{ver}-windows-amd64.zip")),
        ("windows", "aarch64") => Some(format!("sing-box-{ver}-windows-arm64.zip")),
        ("linux", "x86_64") => Some(format!("sing-box-{ver}-linux-amd64.tar.gz")),
        ("linux", "aarch64") => Some(format!("sing-box-{ver}-linux-arm64.tar.gz")),
        ("macos", "x86_64") => Some(format!("sing-box-{ver}-darwin-amd64.tar.gz")),
        ("macos", "aarch64") => Some(format!("sing-box-{ver}-darwin-arm64.tar.gz")),
        _ => None,
    }
}

#[cfg(any(target_os = "android", target_os = "ios"))]
pub async fn check_engine_updates() -> Vec<EngineUpdateInfo> {
    Vec::new()
}

#[cfg(any(target_os = "android", target_os = "ios"))]
pub async fn update_engine(_engine: EngineKind) -> Result<EngineUpdateInfo> {
    anyhow::bail!("Engine updates on mobile are delivered with the application package.")
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
#[derive(serde::Deserialize)]
struct GithubRelease {
    tag_name: String,
    #[serde(default)]
    assets: Vec<GithubAsset>,
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
#[derive(serde::Deserialize)]
struct GithubAsset {
    name: String,
    browser_download_url: String,
    size: u64,
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
#[derive(serde::Deserialize)]
struct GithubTag {
    name: String,
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
fn http_client() -> Result<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .user_agent(concat!("Kestrel-VPN/", env!("CARGO_PKG_VERSION")))
        .timeout(Duration::from_secs(20))
        .build()?)
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
fn engine_error_info(
    engine: EngineKind,
    installed_version: Option<String>,
    source: String,
    message: impl Into<String>,
) -> EngineUpdateInfo {
    EngineUpdateInfo {
        engine,
        installed_version,
        latest_version: None,
        update_available: false,
        source,
        asset_name: None,
        download_url: None,
        download_size: None,
        can_auto_update: false,
        status_message: Some(message.into()),
    }
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub async fn check_engine_updates() -> Vec<EngineUpdateInfo> {
    let (sb, ov) = tokio::join!(check_singbox_update(), check_openvpn_update());
    vec![sb, ov]
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub async fn check_singbox_update() -> EngineUpdateInfo {
    let health = check_binary_health();
    let installed = health
        .sing_box_version
        .as_deref()
        .and_then(parse_semver_tuple)
        .map(format_semver);
    let source = health
        .sing_box_source
        .clone()
        .unwrap_or_else(|| "missing".to_string());

    let client = match http_client() {
        Ok(c) => c,
        Err(e) => return engine_error_info(EngineKind::SingBox, installed, source, format!("HTTP client error: {e}")),
    };

    let rel: GithubRelease = match client
        .get("https://api.github.com/repos/SagerNet/sing-box/releases/latest")
        .send()
        .await
    {
        Ok(resp) if resp.status().is_success() => match resp.json().await {
            Ok(r) => r,
            Err(e) => return engine_error_info(EngineKind::SingBox, installed, source, format!("Invalid GitHub release payload: {e}")),
        },
        Ok(resp) => return engine_error_info(EngineKind::SingBox, installed, source, format!("GitHub returned HTTP {}", resp.status())),
        Err(e) => return engine_error_info(EngineKind::SingBox, installed, source, format!("Network check failed: {e}")),
    };

    let latest_ver = parse_semver_tuple(&rel.tag_name)
        .map(format_semver)
        .unwrap_or_else(|| rel.tag_name.trim_start_matches('v').to_string());
    let target_asset =
        singbox_target_asset_for(std::env::consts::OS, std::env::consts::ARCH, &rel.tag_name);
    let matched_asset = target_asset
        .as_deref()
        .and_then(|name| rel.assets.iter().find(|a| a.name == name));
    let update_available = is_newer_version(installed.as_deref(), Some(&latest_ver));

    EngineUpdateInfo {
        engine: EngineKind::SingBox,
        installed_version: installed,
        latest_version: Some(latest_ver),
        update_available,
        source,
        asset_name: matched_asset.map(|a| a.name.clone()),
        download_url: matched_asset.map(|a| a.browser_download_url.clone()),
        download_size: matched_asset.map(|a| a.size),
        can_auto_update: matched_asset.is_some(),
        status_message: if matched_asset.is_none() {
            Some("No prebuilt sing-box binary matched this OS/architecture.".to_string())
        } else if update_available {
            Some("New sing-box release available for automatic in-app update.".to_string())
        } else {
            Some("sing-box is up to date.".to_string())
        },
    }
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub async fn check_openvpn_update() -> EngineUpdateInfo {
    let health = check_binary_health();
    let installed = health
        .openvpn_version
        .as_deref()
        .and_then(parse_semver_tuple)
        .map(format_semver);
    let source = health
        .openvpn_source
        .clone()
        .unwrap_or_else(|| "missing".to_string());

    let client = match http_client() {
        Ok(c) => c,
        Err(e) => return engine_error_info(EngineKind::OpenVpn, installed, source, format!("HTTP client error: {e}")),
    };

    let tags: Vec<GithubTag> = match client
        .get("https://api.github.com/repos/OpenVPN/openvpn/tags?per_page=20")
        .send()
        .await
    {
        Ok(resp) if resp.status().is_success() => resp.json().await.unwrap_or_default(),
        Ok(resp) => return engine_error_info(EngineKind::OpenVpn, installed, source, format!("GitHub tag lookup returned HTTP {}", resp.status())),
        Err(e) => return engine_error_info(EngineKind::OpenVpn, installed, source, format!("Network check failed: {e}")),
    };

    let latest_tuple = tags
        .iter()
        .filter(|t| {
            let l = t.name.to_ascii_lowercase();
            !l.contains("alpha") && !l.contains("beta") && !l.contains("rc")
        })
        .filter_map(|t| parse_semver_tuple(&t.name))
        .max();
    let latest_ver = latest_tuple.map(format_semver);
    let update_available = is_newer_version(installed.as_deref(), latest_ver.as_deref());

    let mut download_url = None;
    let mut asset_name = None;
    let mut download_size = None;
    let mut can_auto_update = false;

    if cfg!(target_os = "windows") {
        if let Some(ref ver) = latest_ver {
            let arch_suffix = if std::env::consts::ARCH == "aarch64" {
                "arm64"
            } else {
                "amd64"
            };
            for build_id in ["I001", "I002", "I601", "I602"] {
                let name = format!("OpenVPN-{ver}-{build_id}-{arch_suffix}.msi");
                let url = format!("https://swupdate.openvpn.org/community/releases/{name}");
                if let Ok(resp) = client.head(&url).send().await {
                    if resp.status().is_success() {
                        download_size = resp
                            .headers()
                            .get(reqwest::header::CONTENT_LENGTH)
                            .and_then(|v| v.to_str().ok())
                            .and_then(|s| s.parse::<u64>().ok());
                        asset_name = Some(name);
                        download_url = Some(url);
                        can_auto_update = true;
                        break;
                    }
                }
            }
        }
    }

    let status_message = if cfg!(target_os = "windows") {
        if update_available && can_auto_update {
            Some("New OpenVPN release available for in-app update.".to_string())
        } else if update_available {
            Some("Update available via winget upgrade OpenVPNTechnologies.OpenVPN.".to_string())
        } else {
            Some("OpenVPN is up to date.".to_string())
        }
    } else if update_available {
        Some("Update OpenVPN via your OS package manager (apt/dnf/brew).".to_string())
    } else {
        Some("OpenVPN is up to date.".to_string())
    };

    EngineUpdateInfo {
        engine: EngineKind::OpenVpn,
        installed_version: installed,
        latest_version: latest_ver,
        update_available,
        source,
        asset_name,
        download_url,
        download_size,
        can_auto_update,
        status_message,
    }
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub async fn update_engine(engine: EngineKind) -> Result<EngineUpdateInfo> {
    match engine {
        EngineKind::SingBox => install_singbox_update().await,
        EngineKind::OpenVpn => install_openvpn_update().await,
    }
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
async fn install_singbox_update() -> Result<EngineUpdateInfo> {
    let info = check_singbox_update().await;
    let url = info
        .download_url
        .clone()
        .ok_or_else(|| anyhow::anyhow!("No sing-box release archive available for this OS"))?;
    let asset = info
        .asset_name
        .clone()
        .unwrap_or_else(|| "sing-box-archive".to_string());

    let client = reqwest::Client::builder()
        .user_agent(concat!("Kestrel-VPN/", env!("CARGO_PKG_VERSION")))
        .timeout(Duration::from_secs(120))
        .build()?;
    let bytes = client.get(&url).send().await?.error_for_status()?.bytes().await?;

    let target_dir = managed_engine_dir(EngineKind::SingBox)
        .ok_or_else(|| anyhow::anyhow!("Cannot resolve managed engines directory"))?;
    let staging_dir = target_dir.join(".staging");
    let _ = tokio::fs::remove_dir_all(&staging_dir).await;
    tokio::fs::create_dir_all(&staging_dir).await?;

    let exe_name = if cfg!(target_os = "windows") {
        "sing-box.exe"
    } else {
        "sing-box"
    };
    let staged_exe = staging_dir.join(exe_name);

    extract_singbox_binary(&bytes, &asset, exe_name, &staged_exe)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&staged_exe, std::fs::Permissions::from_mode(0o755))?;
    }

    let ver_check = read_binary_version(&staged_exe.to_string_lossy(), "version")
        .ok_or_else(|| anyhow::anyhow!("Downloaded sing-box binary failed health check"))?;

    tokio::fs::create_dir_all(&target_dir).await?;
    let dest_exe = target_dir.join(exe_name);
    if dest_exe.exists() {
        let backup = target_dir.join(format!("{exe_name}.old"));
        let _ = tokio::fs::remove_file(&backup).await;
        if tokio::fs::rename(&dest_exe, &backup).await.is_err() {
            let _ = tokio::fs::remove_file(&dest_exe).await;
        }
    }
    tokio::fs::rename(&staged_exe, &dest_exe).await?;
    let _ = tokio::fs::remove_dir_all(&staging_dir).await;

    invalidate_binary_health_cache();
    let mut updated = check_singbox_update().await;
    updated.status_message = Some(format!("Updated sing-box cleanly ({ver_check})."));
    Ok(updated)
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
fn extract_singbox_binary(
    archive_bytes: &[u8],
    asset_name: &str,
    exe_name: &str,
    dest_path: &Path,
) -> Result<()> {
    if asset_name.ends_with(".zip") {
        let reader = std::io::Cursor::new(archive_bytes);
        let mut zip = zip::ZipArchive::new(reader)?;
        for idx in 0..zip.len() {
            let mut file = zip.by_index(idx)?;
            let name = file.name().to_string();
            if name.ends_with(&format!("/{exe_name}")) || name == exe_name {
                let mut out = std::fs::File::create(dest_path)?;
                std::io::copy(&mut file, &mut out)?;
                return Ok(());
            }
        }
        bail!("'{exe_name}' not found inside {asset_name}");
    }

    let gz = flate2::read::GzDecoder::new(std::io::Cursor::new(archive_bytes));
    let mut tar = tar::Archive::new(gz);
    for entry in tar.entries()? {
        let mut entry = entry?;
        let path = entry.path()?.to_path_buf();
        if path.file_name().and_then(|n| n.to_str()) == Some(exe_name) {
            let mut out = std::fs::File::create(dest_path)?;
            std::io::copy(&mut entry, &mut out)?;
            return Ok(());
        }
    }
    bail!("'{exe_name}' not found inside {asset_name}");
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
async fn install_openvpn_update() -> Result<EngineUpdateInfo> {
    #[cfg(not(target_os = "windows"))]
    {
        bail!("Automatic binary extraction for OpenVPN is supported on Windows; on Linux/macOS upgrade via apt, dnf, or Homebrew.");
    }

    #[cfg(target_os = "windows")]
    {
        let info = check_openvpn_update().await;
        let url = info
            .download_url
            .clone()
            .ok_or_else(|| anyhow::anyhow!("No official OpenVPN Windows MSI found for update"))?;

        let client = reqwest::Client::builder()
            .user_agent(concat!("Kestrel-VPN/", env!("CARGO_PKG_VERSION")))
            .timeout(Duration::from_secs(120))
            .build()?;
        let msi_bytes = client.get(&url).send().await?.error_for_status()?.bytes().await?;

        let target_dir = managed_engine_dir(EngineKind::OpenVpn)
            .ok_or_else(|| anyhow::anyhow!("Cannot resolve managed engines directory"))?;
        let staging_dir = target_dir.join(".staging");
        let _ = tokio::fs::remove_dir_all(&staging_dir).await;
        tokio::fs::create_dir_all(&staging_dir).await?;

        let msi_path = staging_dir.join("openvpn-update.msi");
        let extract_dir = staging_dir.join("extracted");
        tokio::fs::write(&msi_path, &msi_bytes).await?;

        let msi_arg = msi_path.to_string_lossy().to_string();
        let target_arg = format!("TARGETDIR={}", extract_dir.to_string_lossy());
        let status = tokio::task::spawn_blocking(move || {
            hidden_std_command("msiexec")
                .args(["/a", &msi_arg, "/qn", &target_arg])
                .status()
        })
        .await??;
        if !status.success() {
            bail!("msiexec administrative extraction failed with {status}");
        }

        let bin_dir = find_file_parent(&extract_dir, "openvpn.exe")
            .ok_or_else(|| anyhow::anyhow!("openvpn.exe not found inside extracted MSI"))?;

        tokio::fs::create_dir_all(&target_dir).await?;
        let mut dir_entries = tokio::fs::read_dir(&bin_dir).await?;
        while let Some(entry) = dir_entries.next_entry().await? {
            let p = entry.path();
            if p.is_file() {
                if let Some(name) = p.file_name().and_then(|n| n.to_str()) {
                    let lower = name.to_ascii_lowercase();
                    if lower == "openvpn.exe" || lower == "tapctl.exe" || lower.ends_with(".dll") {
                        let _ = tokio::fs::copy(&p, target_dir.join(name)).await;
                    }
                }
            }
        }
        if let Some(ovpn_root) = bin_dir.parent() {
            let legacy_src = ovpn_root.join("ssl").join("modules").join("legacy.dll");
            if legacy_src.is_file() {
                let legacy_dst_dir = target_dir.join("ssl").join("modules");
                let _ = tokio::fs::create_dir_all(&legacy_dst_dir).await;
                let _ = tokio::fs::copy(&legacy_src, legacy_dst_dir.join("legacy.dll")).await;
            }
        }

        let staged_ovpn = target_dir.join("openvpn.exe");
        let ver_check = read_binary_version(&staged_ovpn.to_string_lossy(), "--version")
            .ok_or_else(|| anyhow::anyhow!("Updated openvpn.exe failed version verification"))?;

        let _ = tokio::fs::remove_dir_all(&staging_dir).await;
        invalidate_binary_health_cache();
        let mut updated = check_openvpn_update().await;
        updated.status_message = Some(format!("Updated OpenVPN binaries cleanly ({ver_check})."));
        Ok(updated)
    }
}

#[cfg(all(target_os = "windows", not(any(target_os = "android", target_os = "ios"))))]
fn find_file_parent(root: &Path, target_name: &str) -> Option<PathBuf> {
    let entries = std::fs::read_dir(root).ok()?;
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_file() && p.file_name().and_then(|n| n.to_str()).map(|n| n.eq_ignore_ascii_case(target_name)) == Some(true) {
            return p.parent().map(Path::to_path_buf);
        }
        if p.is_dir() {
            if let Some(found) = find_file_parent(&p, target_name) {
                return Some(found);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_singbox_and_openvpn_versions() {
        assert_eq!(parse_semver_tuple("sing-box version 1.14.4"), Some((1, 14, 4)));
        assert_eq!(parse_semver_tuple("v1.14.9"), Some((1, 14, 9)));
        assert_eq!(
            parse_semver_tuple("OpenVPN 2.7.10 [git:v2.7.10/fa51f369] Windows"),
            Some((2, 7, 10))
        );
        assert!(is_newer_version(Some("1.14.4"), Some("1.14.9")));
        assert!(!is_newer_version(Some("2.7.10"), Some("2.7.10")));
    }

    #[test]
    fn maps_singbox_release_assets_across_platforms() {
        assert_eq!(
            singbox_target_asset_for("windows", "x86_64", "v1.14.9").as_deref(),
            Some("sing-box-1.14.9-windows-amd64.zip")
        );
        assert_eq!(
            singbox_target_asset_for("linux", "aarch64", "v1.14.9").as_deref(),
            Some("sing-box-1.14.9-linux-arm64.tar.gz")
        );
        assert_eq!(
            singbox_target_asset_for("macos", "aarch64", "v1.14.9").as_deref(),
            Some("sing-box-1.14.9-darwin-arm64.tar.gz")
        );
    }

    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    #[test]
    fn extracts_singbox_from_zip_and_tar_gz() {
        use std::io::Write;
        let tmp_dir = std::env::temp_dir().join(format!("kestrel-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&tmp_dir).unwrap();

        // Test .zip extraction
        let mut zip_buf = std::io::Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut zip_buf);
            zw.start_file(
                "sing-box-1.14.9-windows-amd64/sing-box.exe",
                zip::write::SimpleFileOptions::default(),
            )
            .unwrap();
            zw.write_all(b"dummy-exe").unwrap();
            zw.finish().unwrap();
        }
        let zip_out = tmp_dir.join("sing-box.exe");
        extract_singbox_binary(
            zip_buf.get_ref(),
            "sing-box-1.14.9-windows-amd64.zip",
            "sing-box.exe",
            &zip_out,
        )
        .unwrap();
        assert_eq!(std::fs::read(&zip_out).unwrap(), b"dummy-exe");

        // Test .tar.gz extraction
        let mut gz_buf = Vec::new();
        {
            let gz = flate2::write::GzEncoder::new(&mut gz_buf, flate2::Compression::fast());
            let mut tar = tar::Builder::new(gz);
            let data = b"dummy-elf";
            let mut header = tar::Header::new_gnu();
            header.set_size(data.len() as u64);
            header.set_mode(0o755);
            header.set_cksum();
            tar.append_data(&mut header, "sing-box-1.14.9-linux-amd64/sing-box", &data[..])
                .unwrap();
            tar.into_inner().unwrap().finish().unwrap();
        }
        let tar_out = tmp_dir.join("sing-box");
        extract_singbox_binary(
            &gz_buf,
            "sing-box-1.14.9-linux-amd64.tar.gz",
            "sing-box",
            &tar_out,
        )
        .unwrap();
        assert_eq!(std::fs::read(&tar_out).unwrap(), b"dummy-elf");

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    #[tokio::test]
    #[ignore = "Requires live internet access to GitHub Releases and swupdate.openvpn.org"]
    async fn live_check_engine_updates() {
        let updates = check_engine_updates().await;
        assert_eq!(updates.len(), 2);
        for u in &updates {
            assert!(
                u.latest_version.is_some(),
                "expected latest_version for {:?}, got status={:?}",
                u.engine,
                u.status_message
            );
            assert!(u.can_auto_update, "expected Windows auto-update for {:?}", u.engine);
        }
    }
}
