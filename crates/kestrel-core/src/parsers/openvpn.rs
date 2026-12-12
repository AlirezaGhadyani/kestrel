use super::{build_base_profile, ParseError};
use crate::models::{OpenVpnConfig, Profile, ProtocolConfig, ProtocolKind};

/// Parse an OpenVPN `.ovpn` configuration file.
pub fn parse_ovpn(name_hint: Option<&str>, raw: &str) -> Result<Profile, ParseError> {
    let mut remote_host = None;
    let mut remote_port: u16 = 1194;
    let mut proto = "udp".to_string();
    let mut dev = "tun".to_string();
    let mut cipher = None;
    let mut auth = None;
    let mut requires_auth = false;
    let mut inline_username: Option<String> = None;
    let mut inline_password: Option<String> = None;
    let mut dns = Vec::new();
    let mut in_block = false;
    let mut in_auth_block = false;
    let mut auth_lines: Vec<String> = Vec::new();

    for raw_line in raw.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.eq_ignore_ascii_case("<auth-user-pass>") {
            in_auth_block = true;
            requires_auth = true;
            continue;
        }
        if line.eq_ignore_ascii_case("</auth-user-pass>") {
            in_auth_block = false;
            if let Some(u) = auth_lines.first().cloned() {
                inline_username = Some(u);
            }
            if let Some(p) = auth_lines.get(1).cloned() {
                inline_password = Some(p);
            }
            continue;
        }
        if in_auth_block {
            auth_lines.push(line.to_string());
            continue;
        }
        if line.starts_with('<') && !line.starts_with("</") {
            in_block = true;
            continue;
        }
        if line.starts_with("</") {
            in_block = false;
            continue;
        }
        if in_block {
            continue;
        }

        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.is_empty() {
            continue;
        }
        match parts[0].to_ascii_lowercase().as_str() {
            "remote" if parts.len() >= 2 => {
                if remote_host.is_none() {
                    remote_host = Some(parts[1].to_string());
                    if parts.len() >= 3 {
                        if let Ok(port) = parts[2].parse::<u16>() {
                            remote_port = port;
                        }
                    }
                    if parts.len() >= 4 {
                        proto = parts[3].to_ascii_lowercase();
                    }
                }
            }
            "proto" if parts.len() >= 2 => {
                proto = parts[1].to_ascii_lowercase();
            }
            "port" if parts.len() >= 2 => {
                if let Ok(port) = parts[1].parse::<u16>() {
                    remote_port = port;
                }
            }
            "dev" if parts.len() >= 2 => {
                dev = parts[1].to_string();
            }
            "cipher" | "data-ciphers" if parts.len() >= 2 => {
                cipher = Some(parts[1].to_string());
            }
            "auth" if parts.len() >= 2 => {
                auth = Some(parts[1].to_string());
            }
            "auth-user-pass" => {
                requires_auth = true;
            }
            "dhcp-option" if parts.len() >= 3 && parts[1].eq_ignore_ascii_case("DNS") => {
                dns.push(parts[2].to_string());
            }
            _ => {}
        }
    }

    let remote_host = remote_host.ok_or(ParseError::MissingField("remote"))?;
    let profile_name = name_hint
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .unwrap_or_else(|| format!("OpenVPN ({remote_host}:{remote_port})"));

    let ovpn = OpenVpnConfig {
        remote_host,
        remote_port,
        proto,
        dev,
        cipher,
        auth,
        requires_auth,
        username: inline_username,
        password: inline_password,
        raw_ovpn: raw.to_string(),
    };

    Ok(build_base_profile(
        profile_name,
        ProtocolKind::OpenVpn,
        ProtocolConfig::OpenVpn(ovpn),
        dns,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_auth_user_pass_in_ovpn() {
        let raw = "client\ndev tun\nproto udp\nremote vpn.example.com 1194\nauth-user-pass\n";
        let prof = parse_ovpn(Some("Test OVPN"), raw).expect("parses");
        match prof.config {
            ProtocolConfig::OpenVpn(cfg) => assert!(cfg.requires_auth),
            _ => panic!("expected OpenVpn"),
        }
    }
}
