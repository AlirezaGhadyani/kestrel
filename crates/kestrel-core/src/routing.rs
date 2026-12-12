use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use uuid::Uuid;

use crate::models::{
    ParallelRole, Profile, ProtocolConfig, ProtocolKind, SplitTunnelMode, V2RayConfig,
};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ConflictSeverity {
    Info,
    Warning,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RoutingConflict {
    pub severity: ConflictSeverity,
    pub profile_id: Uuid,
    pub profile_name: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TunnelRouteAssignment {
    pub profile_id: Uuid,
    pub profile_name: String,
    pub protocol: ProtocolKind,
    pub interface_name: String,
    pub tun_cidr_v4: String,
    pub routing_table_id: u32,
    pub fwmark: u32,
    pub windows_metric: u32,
    pub effective_role: ParallelRole,
    pub priority: u16,
    pub split_summary: String,
    pub openvpn_route_nopull: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParallelRoutingPlan {
    pub assignments: Vec<TunnelRouteAssignment>,
    pub conflicts: Vec<RoutingConflict>,
    pub singbox_config: Option<Value>,
}

/// Compile a deterministic, conflict-aware parallel routing plan for all active profiles.
pub fn build_parallel_routing_plan(active_profiles: &[Profile]) -> ParallelRoutingPlan {
    let mut ordered: Vec<Profile> = active_profiles.to_vec();
    ordered.sort_by_key(|p| {
        (
            p.priority,
            matches!(p.config, ProtocolConfig::OpenVpn(_)),
            p.created_at,
        )
    });

    let mut assignments = Vec::with_capacity(ordered.len());
    let mut conflicts = Vec::new();
    let mut primary_owner: Option<String> = None;

    for (idx, prof) in ordered.iter().enumerate() {
        let iface = format!("tun-kestrel{idx}");
        let subnet_third = (idx * 4 + 1) as u8;
        let tun_cidr_v4 = format!("172.19.{}.{}/30", idx / 64, subnet_third % 252);
        let routing_table_id = 1001 + idx as u32;
        let fwmark = 0x1000 + idx as u32 + 1;
        let windows_metric = 15 + (idx as u32 * 10);

        let mut effective_role = prof.parallel_role;
        if prof.parallel_role == ParallelRole::PrimaryGateway {
            if let Some(ref owner) = primary_owner {
                effective_role = ParallelRole::ScopedOnly;
                conflicts.push(RoutingConflict {
                    severity: ConflictSeverity::Warning,
                    profile_id: prof.id,
                    profile_name: prof.name.clone(),
                    message: format!(
                        "Primary default gateway already claimed by '{owner}'. '{}' was automatically scoped so both tunnels can run in parallel.",
                        prof.name
                    ),
                });
            } else {
                primary_owner = Some(prof.name.clone());
            }
        }

        if effective_role == ParallelRole::ScopedOnly
            && !prof.split_tunnel.enabled
            && matches!(prof.config, ProtocolConfig::V2Ray(_))
        {
            conflicts.push(RoutingConflict {
                severity: ConflictSeverity::Info,
                profile_id: prof.id,
                profile_name: prof.name.clone(),
                message: format!(
                    "'{}' is ScopedOnly with no split-tunnel Include rules; add apps, CIDRs, or domains to route specific traffic through it.",
                    prof.name
                ),
            });
        }

        let split_summary = summarize_split_tunnel(prof, effective_role);
        let openvpn_route_nopull = matches!(prof.config, ProtocolConfig::OpenVpn(_))
            && (effective_role == ParallelRole::ScopedOnly
                || (prof.split_tunnel.enabled
                    && prof.split_tunnel.mode == SplitTunnelMode::Include));

        assignments.push(TunnelRouteAssignment {
            profile_id: prof.id,
            profile_name: prof.name.clone(),
            protocol: prof.protocol.clone(),
            interface_name: iface,
            tun_cidr_v4,
            routing_table_id,
            fwmark,
            windows_metric,
            effective_role,
            priority: prof.priority,
            split_summary,
            openvpn_route_nopull,
        });
    }

    let singbox_profiles: Vec<(&Profile, &TunnelRouteAssignment)> = ordered
        .iter()
        .zip(assignments.iter())
        .filter(|(p, _)| p.protocol.uses_singbox())
        .collect();

    let singbox_config = if singbox_profiles.is_empty() {
        None
    } else {
        let ovpn_bypass_cidrs = collect_openvpn_endpoint_cidrs(&ordered);
        Some(compile_singbox_config(&singbox_profiles, &ovpn_bypass_cidrs))
    };

    ParallelRoutingPlan {
        assignments,
        conflicts,
        singbox_config,
    }
}

fn summarize_split_tunnel(profile: &Profile, effective_role: ParallelRole) -> String {
    if !profile.split_tunnel.enabled {
        return match effective_role {
            ParallelRole::PrimaryGateway => "Full tunnel (0.0.0.0/0)".to_string(),
            ParallelRole::ScopedOnly => "Scoped subnets only".to_string(),
        };
    }

    let app_count = profile
        .split_tunnel
        .apps
        .iter()
        .filter(|a| a.enabled)
        .count();
    let cidr_count = profile.split_tunnel.cidrs.len();
    let domain_count = profile.split_tunnel.domains.len();
    let mode_label = match profile.split_tunnel.mode {
        SplitTunnelMode::Include => "Include only",
        SplitTunnelMode::Exclude => "Exclude",
    };

    format!("{mode_label}: {app_count} apps, {cidr_count} CIDRs, {domain_count} domains")
}

fn compile_singbox_config(
    items: &[(&Profile, &TunnelRouteAssignment)],
    openvpn_bypass_cidrs: &[String],
) -> Value {
    let mut endpoints: Vec<Value> = Vec::new();
    let mut outbounds: Vec<Value> = Vec::new();
    let mut route_rules: Vec<Value> = vec![
        json!({ "action": "sniff" }),
        json!({ "protocol": "dns", "action": "hijack-dns" }),
    ];
    let mut dns_rules: Vec<Value> = Vec::new();

    let bypass_lan = items
        .iter()
        .find(|(_, a)| a.effective_role == ParallelRole::PrimaryGateway)
        .map(|(p, _)| p.split_tunnel.bypass_lan)
        .unwrap_or(true);
    if bypass_lan {
        route_rules.push(json!({ "ip_is_private": true, "outbound": "direct" }));
    }

    let mut default_outbound = "direct".to_string();
    let mut remote_dns_detour: Option<String> = None;
    let mut remote_dns_ip = "1.1.1.1".to_string();
    let mut primary_include_only = false;

    for (prof, assignment) in items {
        let tag = format!("prof-{}", prof.id);
        match &prof.config {
            ProtocolConfig::WireGuard(wg) => {
                endpoints.push(wireguard_to_singbox_endpoint(wg, &tag));
            }
            _ => {
                outbounds.push(profile_to_singbox_outbound(prof, &tag));
            }
        }

        if assignment.effective_role == ParallelRole::PrimaryGateway {
            primary_include_only = prof.split_tunnel.enabled
                && prof.split_tunnel.mode == SplitTunnelMode::Include;
            default_outbound = if primary_include_only {
                "direct".to_string()
            } else {
                tag.clone()
            };
            remote_dns_detour = Some(tag.clone());
            if let Some(first_dns) = prof.dns.servers.first() {
                remote_dns_ip = first_dns.clone();
            }
        }

        if prof.split_tunnel.enabled {
            let apps: Vec<String> = prof
                .split_tunnel
                .apps
                .iter()
                .filter(|a| a.enabled)
                .map(|a| a.process_name.clone())
                .collect();

            let target_outbound = match prof.split_tunnel.mode {
                SplitTunnelMode::Include => tag.clone(),
                SplitTunnelMode::Exclude => "direct".to_string(),
            };

            if !apps.is_empty() {
                route_rules.push(json!({
                    "process_name": apps,
                    "outbound": target_outbound,
                }));
            }
            if !prof.split_tunnel.cidrs.is_empty() {
                route_rules.push(json!({
                    "ip_cidr": prof.split_tunnel.cidrs,
                    "outbound": target_outbound,
                }));
            }
            let (exact_domains, domain_suffixes) =
                expand_domain_patterns(&prof.split_tunnel.domains);
            if !exact_domains.is_empty() {
                route_rules.push(json!({
                    "domain": exact_domains,
                    "outbound": target_outbound,
                }));
            }
            if !domain_suffixes.is_empty() {
                route_rules.push(json!({
                    "domain_suffix": domain_suffixes,
                    "outbound": target_outbound,
                }));
            }

            let dns_server = match prof.split_tunnel.mode {
                SplitTunnelMode::Exclude => "dns-local",
                SplitTunnelMode::Include => "dns-remote",
            };
            if !exact_domains.is_empty() {
                dns_rules.push(json!({
                    "domain": exact_domains,
                    "server": dns_server,
                }));
            }
            if !domain_suffixes.is_empty() {
                dns_rules.push(json!({
                    "domain_suffix": domain_suffixes,
                    "server": dns_server,
                }));
            }
        }
    }

    outbounds.push(json!({ "type": "direct", "tag": "direct" }));

    let mut remote_dns = serde_json::Map::new();
    remote_dns.insert("type".into(), json!("udp"));
    remote_dns.insert("tag".into(), json!("dns-remote"));
    remote_dns.insert("server".into(), json!(remote_dns_ip));
    if let Some(detour) = remote_dns_detour {
        remote_dns.insert("detour".into(), json!(detour));
    }

    let dns_final = if primary_include_only {
        "dns-local"
    } else {
        "dns-remote"
    };

    let mut dns_obj = serde_json::Map::new();
    dns_obj.insert(
        "servers".into(),
        json!([
            Value::Object(remote_dns),
            { "type": "local", "tag": "dns-local" }
        ]),
    );
    if !dns_rules.is_empty() {
        dns_obj.insert("rules".into(), Value::Array(dns_rules));
    }
    dns_obj.insert("final".into(), json!(dns_final));

    let mut root = serde_json::Map::new();
    root.insert(
        "log".into(),
        json!({
            "level": "warn",
            "timestamp": true
        }),
    );
    root.insert(
        "experimental".into(),
        json!({
            "clash_api": {
                "external_controller": "127.0.0.1:19090"
            }
        }),
    );
    root.insert("dns".into(), Value::Object(dns_obj));
    if !endpoints.is_empty() {
        root.insert("endpoints".into(), Value::Array(endpoints));
    }
    let mut tun_inbound = serde_json::Map::new();
    tun_inbound.insert("type".into(), json!("tun"));
    tun_inbound.insert("tag".into(), json!("tun-in"));
    tun_inbound.insert("interface_name".into(), json!("tun-kestrel0"));
    tun_inbound.insert("address".into(), json!(["172.19.0.1/30"]));
    tun_inbound.insert("mtu".into(), json!(1400));
    tun_inbound.insert("auto_route".into(), json!(true));
    // Keep strict_route disabled so parallel OpenVPN adapters and NRPT split-DNS
    // are not blocked by Windows Filtering Platform rules.
    tun_inbound.insert("strict_route".into(), json!(false));
    tun_inbound.insert("stack".into(), json!("mixed"));
    if !openvpn_bypass_cidrs.is_empty() {
        tun_inbound.insert("route_exclude_address".into(), json!(openvpn_bypass_cidrs));
    }
    root.insert("inbounds".into(), json!([Value::Object(tun_inbound)]));
    root.insert("outbounds".into(), Value::Array(outbounds));
    root.insert(
        "route".into(),
        json!({
            "auto_detect_interface": true,
            "default_domain_resolver": "dns-local",
            "rules": route_rules,
            "final": default_outbound
        }),
    );

    Value::Object(root)
}

fn collect_openvpn_endpoint_cidrs(profiles: &[Profile]) -> Vec<String> {
    let mut cidrs = Vec::new();
    for prof in profiles {
        if let ProtocolConfig::OpenVpn(ovpn) = &prof.config {
            if let Ok(ip) = ovpn.remote_host.trim().parse::<std::net::Ipv4Addr>() {
                let cidr = format!("{ip}/32");
                if !cidrs.contains(&cidr) {
                    cidrs.push(cidr);
                }
            }
        }
    }
    cidrs
}

fn expand_domain_patterns(patterns: &[String]) -> (Vec<String>, Vec<String>) {
    let mut exact = Vec::new();
    let mut suffixes = Vec::new();

    for raw in patterns {
        let cleaned = raw
            .trim()
            .to_ascii_lowercase()
            .trim_start_matches("https://")
            .trim_start_matches("http://")
            .split('/')
            .next()
            .unwrap_or("")
            .split(':')
            .next()
            .unwrap_or("")
            .trim()
            .to_string();
        if cleaned.is_empty() {
            continue;
        }
        if let Some(rest) = cleaned.strip_prefix("*.") {
            let trimmed = rest.trim_start_matches('.');
            if trimmed.is_empty() {
                continue;
            }
            let suffix = format!(".{trimmed}");
            if !suffixes.contains(&suffix) {
                suffixes.push(suffix);
            }
            if trimmed.contains('.') && !exact.contains(&trimmed.to_string()) {
                exact.push(trimmed.to_string());
            }
        } else if let Some(rest) = cleaned.strip_prefix('.') {
            let trimmed = rest.trim_start_matches('.');
            if trimmed.is_empty() {
                continue;
            }
            let suffix = format!(".{trimmed}");
            if !suffixes.contains(&suffix) {
                suffixes.push(suffix);
            }
            if trimmed.contains('.') && !exact.contains(&trimmed.to_string()) {
                exact.push(trimmed.to_string());
            }
        } else {
            if !exact.contains(&cleaned) {
                exact.push(cleaned.clone());
            }
            let suffix = format!(".{cleaned}");
            if !suffixes.contains(&suffix) {
                suffixes.push(suffix);
            }
        }
    }

    (exact, suffixes)
}

fn wireguard_to_singbox_endpoint(wg: &crate::models::WireGuardConfig, tag: &str) -> Value {
    let (server, port) = split_host_port(&wg.endpoint, 51820);
    let mut peer = serde_json::Map::new();
    peer.insert("address".into(), json!(server));
    peer.insert("port".into(), json!(port));
    peer.insert("public_key".into(), json!(wg.peer_public_key));
    if let Some(psk) = &wg.preshared_key {
        if !psk.is_empty() {
            peer.insert("pre_shared_key".into(), json!(psk));
        }
    }
    peer.insert(
        "allowed_ips".into(),
        json!(if wg.allowed_ips.is_empty() {
            vec!["0.0.0.0/0".to_string(), "::/0".to_string()]
        } else {
            wg.allowed_ips.clone()
        }),
    );
    if let Some(ka) = wg.persistent_keepalive {
        if ka > 0 {
            peer.insert("persistent_keepalive_interval".into(), json!(ka));
        }
    }

    json!({
        "type": "wireguard",
        "tag": tag,
        "system": false,
        "mtu": wg.mtu.unwrap_or(1420),
        "address": wg.addresses,
        "private_key": wg.private_key,
        "peers": [Value::Object(peer)],
    })
}

fn profile_to_singbox_outbound(prof: &Profile, tag: &str) -> Value {
    match &prof.config {
        ProtocolConfig::V2Ray(v2) => v2ray_to_singbox_outbound(v2, tag),
        _ => json!({ "type": "direct", "tag": tag }),
    }
}

fn v2ray_to_singbox_outbound(v2: &V2RayConfig, tag: &str) -> Value {
    if let Some(raw) = &v2.raw_outbound_json {
        let mut cloned = raw.clone();
        if let Some(obj) = cloned.as_object_mut() {
            obj.insert("tag".into(), json!(tag));
        }
        return cloned;
    }

    let mut base = serde_json::Map::new();
    base.insert("tag".into(), json!(tag));
    base.insert("server".into(), json!(v2.server));
    base.insert("server_port".into(), json!(v2.port));

    match v2.protocol {
        ProtocolKind::Vless => {
            base.insert("type".into(), json!("vless"));
            base.insert("uuid".into(), json!(v2.uuid_or_password));
            if let Some(flow) = &v2.flow {
                base.insert("flow".into(), json!(flow));
            }
        }
        ProtocolKind::Vmess => {
            base.insert("type".into(), json!("vmess"));
            base.insert("uuid".into(), json!(v2.uuid_or_password));
            base.insert(
                "security".into(),
                json!(v2.security.clone().unwrap_or_else(|| "auto".into())),
            );
            base.insert("alter_id".into(), json!(v2.alter_id.unwrap_or(0)));
        }
        ProtocolKind::Trojan => {
            base.insert("type".into(), json!("trojan"));
            base.insert("password".into(), json!(v2.uuid_or_password));
        }
        ProtocolKind::Shadowsocks => {
            base.insert("type".into(), json!("shadowsocks"));
            base.insert(
                "method".into(),
                json!(v2.method.clone().unwrap_or_else(|| "aes-256-gcm".into())),
            );
            base.insert("password".into(), json!(v2.uuid_or_password));
        }
        ProtocolKind::Hysteria2 => {
            base.insert("type".into(), json!("hysteria2"));
            base.insert("password".into(), json!(v2.uuid_or_password));
        }
        _ => {
            base.insert("type".into(), json!("socks"));
        }
    }

    if v2.tls {
        let mut tls_obj = serde_json::Map::new();
        tls_obj.insert("enabled".into(), json!(true));
        if v2.tls_insecure {
            tls_obj.insert("insecure".into(), json!(true));
        }
        if let Some(sni) = &v2.sni {
            tls_obj.insert("server_name".into(), json!(sni));
        }
        if !v2.alpn.is_empty() {
            tls_obj.insert("alpn".into(), json!(v2.alpn));
        }
        if let Some(fp) = &v2.fingerprint {
            tls_obj.insert("utls".into(), json!({ "enabled": true, "fingerprint": fp }));
        }
        if let Some(pbk) = &v2.reality_public_key {
            tls_obj.insert(
                "reality".into(),
                json!({
                    "enabled": true,
                    "public_key": pbk,
                    "short_id": v2.reality_short_id.clone().unwrap_or_default()
                }),
            );
        }
        base.insert("tls".into(), Value::Object(tls_obj));
    }

    match v2.network.as_str() {
        "ws" => {
            let mut transport = serde_json::Map::new();
            transport.insert("type".into(), json!("ws"));
            if let Some(path) = &v2.ws_path {
                transport.insert("path".into(), json!(path));
            }
            if let Some(host) = &v2.ws_host {
                transport.insert("headers".into(), json!({ "Host": host }));
            }
            base.insert("transport".into(), Value::Object(transport));
        }
        "grpc" => {
            base.insert(
                "transport".into(),
                json!({
                    "type": "grpc",
                    "service_name": v2.grpc_service_name.clone().unwrap_or_default()
                }),
            );
        }
        "httpupgrade" => {
            let mut transport = serde_json::Map::new();
            transport.insert("type".into(), json!("httpupgrade"));
            if let Some(path) = &v2.ws_path {
                transport.insert("path".into(), json!(path));
            }
            if let Some(host) = &v2.ws_host {
                transport.insert("host".into(), json!(host));
            }
            base.insert("transport".into(), Value::Object(transport));
        }
        _ => {}
    }

    Value::Object(base)
}

fn split_host_port(endpoint: &str, default_port: u16) -> (String, u16) {
    if let Some((host, port_str)) = endpoint.rsplit_once(':') {
        if let Ok(port) = port_str.parse::<u16>() {
            return (host.trim_matches(['[', ']']).to_string(), port);
        }
    }
    (endpoint.to_string(), default_port)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::AppRule;
    use crate::parsers::parse_profile;

    #[test]
    fn parses_wireguard_and_vless_and_builds_parallel_plan() {
        let wg_conf = r#"
[Interface]
PrivateKey = abcdef123456
Address = 10.0.0.2/32
DNS = 1.1.1.1

[Peer]
PublicKey = peerpubkey123
Endpoint = 203.0.113.10:51820
AllowedIPs = 0.0.0.0/0
"#;
        let mut wg = parse_profile(Some("Office WG"), wg_conf).expect("wg parses");
        wg.priority = 10;

        let vless_uri = "vless://11111111-1111-1111-1111-111111111111@edge.example.com:443?security=tls&type=ws&path=%2Fws#Streaming%20VLESS";
        let mut vless = parse_profile(None, vless_uri).expect("vless parses");
        vless.parallel_role = ParallelRole::ScopedOnly;
        vless.priority = 20;
        vless.split_tunnel.enabled = true;
        vless.split_tunnel.mode = SplitTunnelMode::Include;
        vless.split_tunnel.apps.push(AppRule {
            id: "app-1".into(),
            display_name: "Firefox".into(),
            process_name: "firefox".into(),
            executable_path: None,
            bundle_id: None,
            enabled: true,
        });
        vless.split_tunnel.domains.push("example.org".into());

        let plan = build_parallel_routing_plan(&[wg, vless]);
        assert_eq!(plan.assignments.len(), 2);
        assert!(plan.conflicts.is_empty());
        assert_eq!(
            plan.assignments[0].effective_role,
            ParallelRole::PrimaryGateway
        );
        assert_eq!(plan.assignments[1].effective_role, ParallelRole::ScopedOnly);
        let cfg = plan.singbox_config.expect("singbox config compiled");
        let rules = cfg["route"]["rules"].as_array().expect("route rules");
        assert!(rules.iter().any(|r| r.get("process_name").is_some()));
        assert_eq!(cfg["dns"]["servers"][0]["type"], "udp");
        assert_eq!(cfg["dns"]["servers"][1]["type"], "local");
        assert_eq!(cfg["endpoints"][0]["type"], "wireguard");
        assert_eq!(cfg["route"]["default_domain_resolver"], "dns-local");
    }

    #[test]
    fn respects_bypass_lan_false_and_primary_include_only() {
        let vless_uri = "vless://11111111-1111-1111-1111-111111111111@edge.example.com:443?security=tls&allowInsecure=1#My%20Edge";
        let mut vless = parse_profile(None, vless_uri).expect("vless parses");
        assert_eq!(vless.name, "My Edge");
        vless.parallel_role = ParallelRole::PrimaryGateway;
        vless.split_tunnel.enabled = true;
        vless.split_tunnel.mode = SplitTunnelMode::Include;
        vless.split_tunnel.bypass_lan = false;
        vless.split_tunnel.domains.push("internal.example".into());

        let plan = build_parallel_routing_plan(&[vless]);
        let cfg = plan.singbox_config.expect("singbox config compiled");
        assert_eq!(cfg["route"]["final"], "direct");
        let rules = cfg["route"]["rules"].as_array().unwrap();
        assert!(!rules.iter().any(|r| r.get("ip_is_private").is_some()));
        assert_eq!(cfg["outbounds"][0]["tls"]["insecure"], true);
    }

    #[test]
    fn parses_xray_json_and_ipv6_shadowsocks() {
        let ss_uri = "ss://YWVzLTI1Ni1nY206c2VjcmV0@[2001:db8::1]:8388#IPv6%20SS";
        let ss = parse_profile(None, ss_uri).expect("ss parses");
        assert_eq!(ss.name, "IPv6 SS");
        if let ProtocolConfig::V2Ray(cfg) = ss.config {
            assert_eq!(cfg.server, "2001:db8::1");
            assert_eq!(cfg.port, 8388);
        } else {
            panic!("expected V2Ray");
        }

        let xray_json = r#"{
            "protocol": "vless",
            "settings": {
                "vnext": [{
                    "address": "xray.example.com",
                    "port": 443,
                    "users": [{ "id": "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa", "flow": "xtls-rprx-vision" }]
                }]
            },
            "streamSettings": {
                "network": "tcp",
                "security": "reality",
                "realitySettings": {
                    "serverName": "www.example.com",
                    "fingerprint": "chrome",
                    "publicKey": "pub123",
                    "shortId": "ab12"
                }
            }
        }"#;
        let prof = parse_profile(Some("Xray Node"), xray_json).expect("xray json parses");
        let plan = build_parallel_routing_plan(&[prof]);
        let cfg = plan.singbox_config.unwrap();
        assert_eq!(cfg["outbounds"][0]["type"], "vless");
        assert_eq!(cfg["outbounds"][0]["tls"]["reality"]["enabled"], true);
        assert!(cfg["outbounds"][0].get("protocol").is_none());
    }

    #[test]
    fn wireguard_keeps_primary_gateway_over_older_openvpn_on_equal_priority() {
        let mut ovpn = parse_profile(
            Some("Corp OVPN"),
            "client\nremote 77.238.121.75 11600 udp4\ndev tun\n",
        )
        .expect("ovpn parses");
        ovpn.priority = 100;

        let mut wg = parse_profile(
            Some("Global WG"),
            "[Interface]\nPrivateKey = abcdef123456\nAddress = 172.170.170.106/32\n[Peer]\nPublicKey = peerpub\nEndpoint = 203.0.113.10:51820\nAllowedIPs = 0.0.0.0/0\n",
        )
        .expect("wg parses");
        wg.priority = 100;
        wg.created_at = ovpn.created_at + chrono::Duration::minutes(10);

        let plan = build_parallel_routing_plan(&[ovpn, wg]);
        let wg_assign = plan
            .assignments
            .iter()
            .find(|a| a.profile_name == "Global WG")
            .unwrap();
        let ovpn_assign = plan
            .assignments
            .iter()
            .find(|a| a.profile_name == "Corp OVPN")
            .unwrap();
        assert_eq!(wg_assign.effective_role, ParallelRole::PrimaryGateway);
        assert_eq!(ovpn_assign.effective_role, ParallelRole::ScopedOnly);
        assert!(ovpn_assign.openvpn_route_nopull);
    }

    #[test]
    fn expands_wildcards_separates_split_rules_and_sets_dns_rules() {
        let wg_conf = "[Interface]\nPrivateKey = abcdef123456\nAddress = 172.170.170.106/32\n[Peer]\nPublicKey = peerpub\nEndpoint = 203.0.113.10:51820\nAllowedIPs = 0.0.0.0/0\n";
        let mut wg = parse_profile(Some("WG"), wg_conf).unwrap();
        wg.split_tunnel.enabled = true;
        wg.split_tunnel.mode = SplitTunnelMode::Exclude;
        wg.split_tunnel.domains = vec!["*.ir".into(), "*.digikala.com".into()];
        wg.split_tunnel.cidrs = vec!["185.166.104.0/24".into()];
        wg.split_tunnel.apps.push(AppRule {
            id: "a1".into(),
            display_name: "cURL".into(),
            process_name: "curl.exe".into(),
            executable_path: None,
            bundle_id: None,
            enabled: true,
        });

        let ovpn = parse_profile(
            Some("Corp"),
            "client\nremote 77.238.121.75 11600 udp4\ndev tun\n",
        )
        .unwrap();

        let plan = build_parallel_routing_plan(&[wg, ovpn]);
        let cfg = plan.singbox_config.unwrap();
        assert_eq!(cfg["inbounds"][0]["strict_route"], false);
        assert_eq!(
            cfg["inbounds"][0]["route_exclude_address"],
            json!(["77.238.121.75/32"])
        );

        let rules = cfg["route"]["rules"].as_array().unwrap();
        // Apps, CIDRs, exact domains, and domain suffixes must be separate rules (OR logic)
        assert!(rules.iter().any(|r| r.get("process_name").is_some() && r.get("domain_suffix").is_none()));
        assert!(rules.iter().any(|r| r.get("ip_cidr").is_some() && r.get("process_name").is_none()));
        let suffix_rule = rules.iter().find(|r| r.get("domain_suffix").is_some()).unwrap();
        assert_eq!(suffix_rule["domain_suffix"], json!([".ir", ".digikala.com"]));
        let domain_rule = rules.iter().find(|r| r.get("domain").is_some()).unwrap();
        assert_eq!(domain_rule["domain"], json!(["digikala.com"]));

        let dns_rules = cfg["dns"]["rules"].as_array().unwrap();
        assert!(dns_rules.iter().any(|r| r["server"] == "dns-local" && r["domain_suffix"] == json!([".ir", ".digikala.com"])));
    }
}
