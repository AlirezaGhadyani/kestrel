use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::{OnceLock, RwLock};

use anyhow::Result;
use directories::ProjectDirs;
use kestrel_core::routing::TunnelRouteAssignment;
use kestrel_core::{BinaryHealth, DnsConfig, EngineKind, InstalledAppInfo};

#[cfg(target_os = "linux")]
pub mod linux;
#[cfg(target_os = "macos")]
pub mod macos;
#[cfg(any(target_os = "android", target_os = "ios"))]
pub mod mobile;
#[cfg(target_os = "windows")]
pub mod windows;

#[cfg(target_os = "windows")]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Create a `std::process::Command` that never flashes a console window on Windows.
pub fn hidden_std_command(program: &str) -> std::process::Command {
    #[allow(unused_mut)]
    let mut cmd = std::process::Command::new(program);
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd
}

/// Create a `tokio::process::Command` that never flashes a console window on Windows.
pub fn hidden_tokio_command(program: &str) -> tokio::process::Command {
    #[allow(unused_mut)]
    let mut cmd = tokio::process::Command::new(program);
    #[cfg(target_os = "windows")]
    {
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd
}

/// Temporary host bypass route added so a VPN client can reach its remote endpoint
/// over the physical gateway even when another tunnel owns the default route.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EndpointBypassRoute {
    pub destination_ip: String,
    pub gateway: String,
    pub interface_index: Option<u32>,
    pub interface_name: Option<String>,
}

/// Live byte counter snapshot for a network interface / VPN adapter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterfaceTrafficSample {
    pub name: String,
    pub description: String,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

/// Cross-platform OS network control abstraction for parallel routes and split DNS.
pub trait PlatformNetwork: Send + Sync {
    fn os_name(&self) -> &'static str;
    fn is_elevated(&self) -> bool;
    fn apply_tunnel_routes(&self, assignment: &TunnelRouteAssignment) -> Result<()>;
    fn remove_tunnel_routes(&self, assignment: &TunnelRouteAssignment) -> Result<()>;
    fn apply_split_dns(&self, interface_name: &str, dns: &DnsConfig) -> Result<()>;
    fn clear_split_dns(&self, interface_name: &str) -> Result<()>;
    fn discover_installed_apps(&self) -> Vec<InstalledAppInfo>;
    fn ensure_endpoint_bypass_routes(&self, _ips: &[Ipv4Addr]) -> Vec<EndpointBypassRoute> {
        Vec::new()
    }
    fn clear_endpoint_bypass_routes(&self, _routes: &[EndpointBypassRoute]) {}
    fn detect_blocking_external_vpn(&self) -> Option<String> {
        None
    }
    fn cleanup_stale_openvpn_routes(&self) {}
    fn sample_interface_traffic(&self) -> Vec<InterfaceTrafficSample> {
        Vec::new()
    }
}

pub fn current_platform() -> Box<dyn PlatformNetwork> {
    #[cfg(target_os = "linux")]
    {
        Box::new(linux::LinuxNetwork)
    }
    #[cfg(target_os = "macos")]
    {
        Box::new(macos::MacOsNetwork)
    }
    #[cfg(target_os = "windows")]
    {
        Box::new(windows::WindowsNetwork)
    }
    #[cfg(any(target_os = "android", target_os = "ios"))]
    {
        Box::new(mobile::MobileNetwork)
    }
}

#[derive(Clone)]
struct ProbeResult {
    found: bool,
    path: Option<String>,
    version: Option<String>,
    source: Option<String>,
}

fn health_cache() -> &'static RwLock<Option<(ProbeResult, ProbeResult)>> {
    static CACHE: OnceLock<RwLock<Option<(ProbeResult, ProbeResult)>>> = OnceLock::new();
    CACHE.get_or_init(|| RwLock::new(None))
}

pub fn invalidate_binary_health_cache() {
    if let Ok(mut guard) = health_cache().write() {
        *guard = None;
    }
}

pub fn managed_engines_root() -> Option<PathBuf> {
    ProjectDirs::from("io", "kestrel", "KestrelVPN")
        .map(|p| p.data_local_dir().join("engines"))
}

pub fn managed_engine_dir(engine: EngineKind) -> Option<PathBuf> {
    let sub = match engine {
        EngineKind::SingBox => "sing-box",
        EngineKind::OpenVpn => "openvpn",
    };
    managed_engines_root().map(|r| r.join(sub))
}

pub fn check_binary_health() -> BinaryHealth {
    let platform = current_platform();
    let cached = health_cache().read().ok().and_then(|g| g.clone());
    let (sb, ov) = if let Some(pair) = cached {
        pair
    } else {
        let pair = (
            probe_engine(EngineKind::SingBox, "sing-box", "version", singbox_fallbacks()),
            probe_engine(EngineKind::OpenVpn, "openvpn", "--version", openvpn_fallbacks()),
        );
        if let Ok(mut guard) = health_cache().write() {
            *guard = Some(pair.clone());
        }
        pair
    };

    BinaryHealth {
        sing_box_found: sb.found,
        sing_box_version: sb.version,
        sing_box_path: sb.path,
        sing_box_source: sb.source,
        openvpn_found: ov.found,
        openvpn_version: ov.version,
        openvpn_path: ov.path,
        openvpn_source: ov.source,
        platform: platform.os_name().to_string(),
        elevated_privileges: platform.is_elevated(),
        app_version: env!("CARGO_PKG_VERSION").to_string(),
    }
}

fn singbox_fallbacks() -> &'static [&'static str] {
    #[cfg(target_os = "windows")]
    {
        &[r"C:\Program Files\sing-box\sing-box.exe"]
    }
    #[cfg(target_os = "macos")]
    {
        &["/opt/homebrew/bin/sing-box", "/usr/local/bin/sing-box"]
    }
    #[cfg(target_os = "linux")]
    {
        &["/usr/bin/sing-box", "/usr/local/bin/sing-box"]
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
    {
        &[]
    }
}

fn openvpn_fallbacks() -> &'static [&'static str] {
    #[cfg(target_os = "windows")]
    {
        &[
            r"C:\Program Files\OpenVPN\bin\openvpn.exe",
            r"C:\Program Files (x86)\OpenVPN\bin\openvpn.exe",
            r"C:\Program Files\OpenVPN Connect\openvpn.exe",
        ]
    }
    #[cfg(target_os = "macos")]
    {
        &[
            "/opt/homebrew/sbin/openvpn",
            "/usr/local/sbin/openvpn",
            "/opt/homebrew/bin/openvpn",
        ]
    }
    #[cfg(target_os = "linux")]
    {
        &["/usr/sbin/openvpn", "/usr/bin/openvpn", "/sbin/openvpn"]
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
    {
        &[]
    }
}

fn engine_exe_name(name: &str) -> String {
    if cfg!(target_os = "windows") {
        format!("{name}.exe")
    } else {
        name.to_string()
    }
}

fn bundled_candidates(engine: EngineKind, exe_name: &str) -> Vec<PathBuf> {
    let sub = match engine {
        EngineKind::SingBox => "sing-box",
        EngineKind::OpenVpn => "openvpn",
    };
    let mut paths = Vec::new();
    if let Ok(cur) = std::env::current_exe() {
        if let Some(dir) = cur.parent() {
            // Sibling resources directory (Windows / Linux AppImage)
            paths.push(dir.join("resources").join("engines").join(sub).join(exe_name));
            paths.push(dir.join("resources").join(exe_name));
            paths.push(dir.join("engines").join(sub).join(exe_name));
            paths.push(dir.join(exe_name));
            // macOS .app/Contents/Resources
            paths.push(
                dir.join("..")
                    .join("Resources")
                    .join("engines")
                    .join(sub)
                    .join(exe_name),
            );
            paths.push(dir.join("..").join("Resources").join(exe_name));
        }
    }
    #[cfg(target_os = "linux")]
    {
        paths.push(PathBuf::from(format!("/usr/lib/kestrel/engines/{sub}/{exe_name}")));
        paths.push(PathBuf::from(format!("/usr/share/kestrel/engines/{sub}/{exe_name}")));
    }
    paths
}

fn probe_engine(
    engine: EngineKind,
    name: &str,
    version_arg: &str,
    fallbacks: &[&str],
) -> ProbeResult {
    let exe_name = engine_exe_name(name);

    // 1. Check user-managed updated engine directory first
    if let Some(dir) = managed_engine_dir(engine) {
        let candidate = dir.join(&exe_name);
        if candidate.is_file() {
            if let Some(ver) = read_binary_version(&candidate.to_string_lossy(), version_arg) {
                return ProbeResult {
                    found: true,
                    path: Some(candidate.to_string_lossy().to_string()),
                    version: Some(ver),
                    source: Some("managed".to_string()),
                };
            }
        }
    }

    // 2. Check bundled resources next to application executable
    for candidate in bundled_candidates(engine, &exe_name) {
        if candidate.is_file() {
            if let Some(ver) = read_binary_version(&candidate.to_string_lossy(), version_arg) {
                return ProbeResult {
                    found: true,
                    path: Some(candidate.to_string_lossy().to_string()),
                    version: Some(ver),
                    source: Some("bundled".to_string()),
                };
            }
        }
    }

    // 3. Fallback to system PATH & OS default install locations
    let path_finder = if cfg!(target_os = "windows") {
        "where"
    } else {
        "which"
    };

    let located = hidden_std_command(path_finder)
        .arg(name)
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| {
            String::from_utf8(o.stdout)
                .ok()
                .and_then(|s| s.lines().next().map(|l| l.trim().to_string()))
        })
        .or_else(|| {
            fallbacks
                .iter()
                .map(PathBuf::from)
                .find(|p| p.exists())
                .map(|p| p.to_string_lossy().to_string())
        });

    let Some(bin_path) = located else {
        return ProbeResult {
            found: false,
            path: None,
            version: None,
            source: None,
        };
    };

    let ver = read_binary_version(&bin_path, version_arg);
    ProbeResult {
        found: true,
        path: Some(bin_path),
        version: ver,
        source: Some("system".to_string()),
    }
}

pub fn read_binary_version(bin_path: &str, version_arg: &str) -> Option<String> {
    hidden_std_command(bin_path)
        .arg(version_arg)
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| {
            let text = String::from_utf8_lossy(&o.stdout);
            text.lines()
                .map(str::trim)
                .find(|l| !l.is_empty())
                .map(str::to_string)
        })
}
