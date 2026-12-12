use super::{build_base_profile, ParseError};
use crate::models::{Profile, ProtocolConfig, ProtocolKind, WireGuardConfig};

/// Parse a standard WireGuard `.conf` file.
pub fn parse_wireguard_conf(name_hint: Option<&str>, raw: &str) -> Result<Profile, ParseError> {
    #[derive(PartialEq)]
    enum Section {
        None,
        Interface,
        Peer,
    }

    let mut section = Section::None;
    let mut private_key = None;
    let mut addresses = Vec::new();
    let mut dns = Vec::new();
    let mut mtu = None;

    let mut peer_public_key = None;
    let mut preshared_key = None;
    let mut endpoint = None;
    let mut allowed_ips = Vec::new();
    let mut persistent_keepalive = None;

    for raw_line in raw.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.eq_ignore_ascii_case("[Interface]") {
            section = Section::Interface;
            continue;
        }
        if line.eq_ignore_ascii_case("[Peer]") {
            section = Section::Peer;
            continue;
        }

        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim();

        match section {
            Section::Interface => match key.as_str() {
                "privatekey" => private_key = Some(val.to_string()),
                "address" => {
                    addresses.extend(
                        val.split(',')
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty()),
                    );
                }
                "dns" => {
                    dns.extend(
                        val.split(',')
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty()),
                    );
                }
                "mtu" => {
                    mtu = val.parse::<u16>().ok();
                }
                _ => {}
            },
            Section::Peer => match key.as_str() {
                "publickey" => peer_public_key = Some(val.to_string()),
                "presharedkey" => preshared_key = Some(val.to_string()),
                "endpoint" => endpoint = Some(val.to_string()),
                "allowedips" => {
                    allowed_ips.extend(
                        val.split(',')
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty()),
                    );
                }
                "persistentkeepalive" => {
                    persistent_keepalive = val.parse::<u16>().ok();
                }
                _ => {}
            },
            Section::None => {}
        }
    }

    let private_key = private_key.ok_or(ParseError::MissingField("PrivateKey"))?;
    let peer_public_key = peer_public_key.ok_or(ParseError::MissingField("Peer.PublicKey"))?;
    let endpoint = endpoint.ok_or(ParseError::MissingField("Peer.Endpoint"))?;

    if addresses.is_empty() {
        return Err(ParseError::MissingField("Interface.Address"));
    }
    if allowed_ips.is_empty() {
        allowed_ips.push("0.0.0.0/0".to_string());
    }

    let profile_name = name_hint
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .unwrap_or_else(|| format!("WireGuard ({endpoint})"));

    let wg = WireGuardConfig {
        private_key,
        addresses,
        dns: dns.clone(),
        mtu,
        peer_public_key,
        preshared_key,
        endpoint,
        allowed_ips,
        persistent_keepalive,
        reserved: None,
    };

    Ok(build_base_profile(
        profile_name,
        ProtocolKind::WireGuard,
        ProtocolConfig::WireGuard(wg),
        dns,
    ))
}
