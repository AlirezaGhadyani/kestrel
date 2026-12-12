use chrono::Utc;
use thiserror::Error;
use uuid::Uuid;

use crate::models::{DnsConfig, ParallelRole, Profile, ProtocolKind, SplitTunnelConfig};

pub mod openvpn;
pub mod v2ray;
pub mod wireguard;

#[derive(Debug, Error)]
pub enum ParseError {
    #[error("unrecognized configuration format")]
    UnrecognizedFormat,
    #[error("missing required field: {0}")]
    MissingField(&'static str),
    #[error("invalid configuration syntax: {0}")]
    InvalidSyntax(String),
}

/// Auto-detect and parse any supported VPN/proxy configuration string (.conf, .ovpn, URI, or JSON).
pub fn parse_profile(name_hint: Option<&str>, raw: &str) -> Result<Profile, ParseError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ParseError::UnrecognizedFormat);
    }

    if trimmed.starts_with("vless://")
        || trimmed.starts_with("vmess://")
        || trimmed.starts_with("trojan://")
        || trimmed.starts_with("ss://")
        || trimmed.starts_with("hy2://")
        || trimmed.starts_with("hysteria2://")
        || trimmed.starts_with('{')
    {
        return v2ray::parse_v2ray_input(name_hint, trimmed);
    }

    if trimmed.contains("[Interface]") && trimmed.contains("[Peer]") {
        return wireguard::parse_wireguard_conf(name_hint, trimmed);
    }

    if trimmed.lines().any(|l| {
        let l = l.trim();
        l.starts_with("remote ") || l == "client" || l.starts_with("<ca>") || l.starts_with("dev ")
    }) {
        return openvpn::parse_ovpn(name_hint, trimmed);
    }

    Err(ParseError::UnrecognizedFormat)
}

pub(crate) fn build_base_profile(
    name: String,
    protocol: ProtocolKind,
    config: crate::models::ProtocolConfig,
    dns_servers: Vec<String>,
) -> Profile {
    let now = Utc::now();
    Profile {
        id: Uuid::new_v4(),
        name,
        group: None,
        protocol,
        config,
        split_tunnel: SplitTunnelConfig::default(),
        parallel_role: ParallelRole::PrimaryGateway,
        priority: 100,
        dns: DnsConfig {
            servers: if dns_servers.is_empty() {
                vec!["1.1.1.1".into(), "8.8.8.8".into()]
            } else {
                dns_servers
            },
            search_domains: Vec::new(),
            block_quic: false,
        },
        auto_connect: false,
        created_at: now,
        updated_at: now,
    }
}
