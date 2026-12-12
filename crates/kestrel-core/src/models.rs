use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Supported VPN & proxy tunnel protocols.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ProtocolKind {
    WireGuard,
    OpenVpn,
    Vless,
    Vmess,
    Trojan,
    Shadowsocks,
    Hysteria2,
    Socks5,
    Custom,
}

impl ProtocolKind {
    pub fn uses_singbox(&self) -> bool {
        !matches!(self, ProtocolKind::OpenVpn | ProtocolKind::Custom)
    }

    pub fn display_name(&self) -> &'static str {
        match self {
            ProtocolKind::WireGuard => "WireGuard",
            ProtocolKind::OpenVpn => "OpenVPN",
            ProtocolKind::Vless => "VLESS",
            ProtocolKind::Vmess => "VMess",
            ProtocolKind::Trojan => "Trojan",
            ProtocolKind::Shadowsocks => "Shadowsocks",
            ProtocolKind::Hysteria2 => "Hysteria2",
            ProtocolKind::Socks5 => "SOCKS5",
            ProtocolKind::Custom => "Custom",
        }
    }
}

/// Protocol-specific configuration payload.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ProtocolConfig {
    WireGuard(WireGuardConfig),
    OpenVpn(OpenVpnConfig),
    V2Ray(V2RayConfig),
    Custom {
        command: String,
        args: Vec<String>,
        raw_config: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct WireGuardConfig {
    pub private_key: String,
    pub addresses: Vec<String>,
    pub dns: Vec<String>,
    pub mtu: Option<u16>,
    pub peer_public_key: String,
    pub preshared_key: Option<String>,
    pub endpoint: String,
    pub allowed_ips: Vec<String>,
    pub persistent_keepalive: Option<u16>,
    pub reserved: Option<[u8; 3]>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct OpenVpnConfig {
    pub remote_host: String,
    pub remote_port: u16,
    pub proto: String,
    pub dev: String,
    pub cipher: Option<String>,
    pub auth: Option<String>,
    #[serde(default)]
    pub requires_auth: bool,
    pub username: Option<String>,
    pub password: Option<String>,
    pub raw_ovpn: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct V2RayConfig {
    pub protocol: ProtocolKind,
    pub server: String,
    pub port: u16,
    pub uuid_or_password: String,
    pub security: Option<String>,
    pub flow: Option<String>,
    pub alter_id: Option<u16>,
    pub method: Option<String>,
    pub network: String,
    pub tls: bool,
    #[serde(default)]
    pub tls_insecure: bool,
    pub sni: Option<String>,
    pub alpn: Vec<String>,
    pub fingerprint: Option<String>,
    pub reality_public_key: Option<String>,
    pub reality_short_id: Option<String>,
    pub ws_path: Option<String>,
    pub ws_host: Option<String>,
    pub grpc_service_name: Option<String>,
    pub raw_outbound_json: Option<serde_json::Value>,
}

/// Determines how split tunneling rules apply to a profile.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum SplitTunnelMode {
    /// Tunnel all traffic except listed apps, CIDRs, and domains.
    #[default]
    Exclude,
    /// Only tunnel traffic matching listed apps, CIDRs, and domains (ideal for parallel VPNs).
    Include,
}

/// Application identifier for cross-platform per-app split tunneling.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AppRule {
    pub id: String,
    pub display_name: String,
    /// Process executable name (e.g., "firefox", "chrome.exe", "curl").
    pub process_name: String,
    /// Optional full executable path for strict matching.
    pub executable_path: Option<String>,
    /// macOS bundle identifier when applicable.
    pub bundle_id: Option<String>,
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SplitTunnelConfig {
    pub enabled: bool,
    pub mode: SplitTunnelMode,
    pub bypass_lan: bool,
    pub apps: Vec<AppRule>,
    pub cidrs: Vec<String>,
    pub domains: Vec<String>,
}

impl Default for SplitTunnelConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            mode: SplitTunnelMode::Exclude,
            bypass_lan: true,
            apps: Vec::new(),
            cidrs: Vec::new(),
            domains: Vec::new(),
        }
    }
}

/// Defines how a profile behaves when multiple VPN tunnels are active simultaneously.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum ParallelRole {
    /// Owns the default gateway (0.0.0.0/0 & ::/0) unless split-tunnel Exclude bypasses specific targets.
    #[default]
    PrimaryGateway,
    /// Never claims the default route; only carries traffic explicitly routed via split-tunnel rules or its advertised subnets (Ubuntu "Use only for resources on its network" style).
    ScopedOnly,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DnsConfig {
    pub servers: Vec<String>,
    /// Optional domains resolved exclusively through this tunnel's DNS (split DNS).
    pub search_domains: Vec<String>,
    pub block_quic: bool,
}

impl Default for DnsConfig {
    fn default() -> Self {
        Self {
            servers: vec!["1.1.1.1".into(), "8.8.8.8".into()],
            search_domains: Vec::new(),
            block_quic: false,
        }
    }
}

/// Complete user VPN/proxy profile.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Profile {
    pub id: Uuid,
    pub name: String,
    pub group: Option<String>,
    pub protocol: ProtocolKind,
    pub config: ProtocolConfig,
    pub split_tunnel: SplitTunnelConfig,
    pub parallel_role: ParallelRole,
    /// Lower number = higher priority when resolving overlapping parallel rules.
    pub priority: u16,
    pub dns: DnsConfig,
    pub auto_connect: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TunnelStatus {
    Disconnected,
    Connecting,
    Connected,
    Disconnecting,
    Error,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ActiveTunnelInfo {
    pub profile_id: Uuid,
    pub profile_name: String,
    pub protocol: ProtocolKind,
    pub status: TunnelStatus,
    pub interface_name: String,
    pub assigned_ipv4: String,
    pub parallel_role: ParallelRole,
    pub routing_table_id: u32,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_bps: u64,
    pub tx_bps: u64,
    pub connected_since: Option<DateTime<Utc>>,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum EngineKind {
    SingBox,
    OpenVpn,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct EngineUpdateInfo {
    pub engine: EngineKind,
    pub installed_version: Option<String>,
    pub latest_version: Option<String>,
    pub update_available: bool,
    pub source: String,
    pub asset_name: Option<String>,
    pub download_url: Option<String>,
    pub download_size: Option<u64>,
    pub can_auto_update: bool,
    pub status_message: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct BinaryHealth {
    pub sing_box_found: bool,
    pub sing_box_version: Option<String>,
    pub sing_box_path: Option<String>,
    #[serde(default)]
    pub sing_box_source: Option<String>,
    pub openvpn_found: bool,
    pub openvpn_version: Option<String>,
    pub openvpn_path: Option<String>,
    #[serde(default)]
    pub openvpn_source: Option<String>,
    pub platform: String,
    pub elevated_privileges: bool,
    #[serde(default)]
    pub app_version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct InstalledAppInfo {
    pub name: String,
    pub process_name: String,
    pub executable_path: Option<String>,
    pub bundle_id: Option<String>,
}
