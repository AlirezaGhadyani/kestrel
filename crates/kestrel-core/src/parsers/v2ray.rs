use std::collections::HashMap;

use base64::engine::general_purpose::{STANDARD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use url::Url;

use super::{build_base_profile, ParseError};
use crate::models::{Profile, ProtocolConfig, ProtocolKind, V2RayConfig};

/// Parse `vless://`, `vmess://`, `trojan://`, `ss://`, `hy2://`, or a JSON outbound object.
pub fn parse_v2ray_input(name_hint: Option<&str>, raw: &str) -> Result<Profile, ParseError> {
    let trimmed = raw.trim();
    if trimmed.starts_with('{') {
        return parse_v2ray_json(name_hint, trimmed);
    }
    if let Some(rest) = trimmed.strip_prefix("vmess://") {
        return parse_vmess_uri(name_hint, rest);
    }
    if trimmed.starts_with("vless://") {
        return parse_standard_uri(name_hint, trimmed, ProtocolKind::Vless);
    }
    if trimmed.starts_with("trojan://") {
        return parse_standard_uri(name_hint, trimmed, ProtocolKind::Trojan);
    }
    if trimmed.starts_with("hy2://") || trimmed.starts_with("hysteria2://") {
        return parse_standard_uri(name_hint, trimmed, ProtocolKind::Hysteria2);
    }
    if let Some(rest) = trimmed.strip_prefix("ss://") {
        return parse_shadowsocks_uri(name_hint, rest);
    }
    Err(ParseError::UnrecognizedFormat)
}

fn decode_b64_flexible(input: &str) -> Result<Vec<u8>, ParseError> {
    let clean = input.trim();
    STANDARD
        .decode(clean)
        .or_else(|_| URL_SAFE.decode(clean))
        .or_else(|_| URL_SAFE_NO_PAD.decode(clean))
        .map_err(|e| ParseError::InvalidSyntax(format!("invalid base64: {e}")))
}

fn decode_percent(input: &str) -> String {
    let mut bytes = Vec::with_capacity(input.len());
    let raw = input.as_bytes();
    let mut i = 0;
    while i < raw.len() {
        if raw[i] == b'%' && i + 2 < raw.len() {
            if let Ok(hex) = std::str::from_utf8(&raw[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex, 16) {
                    bytes.push(val);
                    i += 3;
                    continue;
                }
            }
        }
        bytes.push(raw[i]);
        i += 1;
    }
    String::from_utf8_lossy(&bytes).to_string()
}

fn parse_vmess_uri(name_hint: Option<&str>, b64_payload: &str) -> Result<Profile, ParseError> {
    let bytes = decode_b64_flexible(b64_payload)?;
    let json_str = String::from_utf8(bytes)
        .map_err(|e| ParseError::InvalidSyntax(format!("invalid utf8 in vmess: {e}")))?;
    let val: serde_json::Value = serde_json::from_str(&json_str)
        .map_err(|e| ParseError::InvalidSyntax(format!("invalid vmess json: {e}")))?;

    let server = val["add"]
        .as_str()
        .ok_or(ParseError::MissingField("add"))?
        .to_string();
    let port = val["port"]
        .as_u64()
        .or_else(|| val["port"].as_str().and_then(|s| s.parse().ok()))
        .ok_or(ParseError::MissingField("port"))? as u16;
    let uuid = val["id"]
        .as_str()
        .ok_or(ParseError::MissingField("id"))?
        .to_string();
    let alter_id = val["aid"]
        .as_u64()
        .or_else(|| val["aid"].as_str().and_then(|s| s.parse().ok()))
        .map(|v| v as u16);
    let network = val["net"].as_str().unwrap_or("tcp").to_string();
    let tls = val["tls"].as_str().unwrap_or("") == "tls";
    let sni = val["sni"]
        .as_str()
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    let ws_path = val["path"]
        .as_str()
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    let ws_host = val["host"]
        .as_str()
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    let ps = val["ps"].as_str().filter(|s| !s.is_empty());

    let name = name_hint
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or(ps)
        .map(ToString::to_string)
        .unwrap_or_else(|| format!("VMess ({server}:{port})"));

    let cfg = V2RayConfig {
        protocol: ProtocolKind::Vmess,
        server,
        port,
        uuid_or_password: uuid,
        security: val["scy"].as_str().map(ToString::to_string),
        flow: None,
        alter_id,
        method: None,
        network,
        tls,
        tls_insecure: false,
        sni,
        alpn: Vec::new(),
        fingerprint: val["fp"]
            .as_str()
            .filter(|s| !s.is_empty())
            .map(ToString::to_string),
        reality_public_key: None,
        reality_short_id: None,
        ws_path,
        ws_host,
        grpc_service_name: None,
        raw_outbound_json: None,
    };

    Ok(build_base_profile(
        name,
        ProtocolKind::Vmess,
        ProtocolConfig::V2Ray(cfg),
        Vec::new(),
    ))
}

fn parse_standard_uri(
    name_hint: Option<&str>,
    raw: &str,
    protocol: ProtocolKind,
) -> Result<Profile, ParseError> {
    let normalized = if raw.starts_with("hy2://") {
        raw.replacen("hy2://", "hysteria2://", 1)
    } else {
        raw.to_string()
    };
    let parsed = Url::parse(&normalized)
        .map_err(|e| ParseError::InvalidSyntax(format!("invalid URI: {e}")))?;

    let server = parsed
        .host_str()
        .ok_or(ParseError::MissingField("host"))?
        .trim_matches(['[', ']'])
        .to_string();
    let port = parsed.port().unwrap_or(443);
    let uuid_or_password = decode_percent(parsed.username());
    if uuid_or_password.is_empty() {
        return Err(ParseError::MissingField("userinfo"));
    }

    let params: HashMap<String, String> = parsed
        .query_pairs()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();

    let security = params.get("security").cloned();
    let tls = matches!(security.as_deref(), Some("tls") | Some("reality"))
        || ((protocol == ProtocolKind::Trojan || protocol == ProtocolKind::Hysteria2)
            && security.as_deref() != Some("none"));

    let tls_insecure = matches!(
        params
            .get("allowInsecure")
            .or_else(|| params.get("insecure"))
            .map(String::as_str),
        Some("1") | Some("true")
    );

    let fragment_name = parsed
        .fragment()
        .filter(|f| !f.is_empty())
        .map(decode_percent);

    let name = name_hint
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .or(fragment_name)
        .unwrap_or_else(|| format!("{} ({server}:{port})", protocol.display_name()));

    let alpn = params
        .get("alpn")
        .map(|v| {
            v.split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();

    let cfg = V2RayConfig {
        protocol: protocol.clone(),
        server,
        port,
        uuid_or_password,
        security,
        flow: params.get("flow").filter(|s| !s.is_empty()).cloned(),
        alter_id: None,
        method: None,
        network: params
            .get("type")
            .cloned()
            .unwrap_or_else(|| "tcp".to_string()),
        tls,
        tls_insecure,
        sni: params.get("sni").filter(|s| !s.is_empty()).cloned(),
        alpn,
        fingerprint: params.get("fp").filter(|s| !s.is_empty()).cloned(),
        reality_public_key: params.get("pbk").filter(|s| !s.is_empty()).cloned(),
        reality_short_id: params.get("sid").filter(|s| !s.is_empty()).cloned(),
        ws_path: params.get("path").filter(|s| !s.is_empty()).cloned(),
        ws_host: params.get("host").filter(|s| !s.is_empty()).cloned(),
        grpc_service_name: params.get("serviceName").filter(|s| !s.is_empty()).cloned(),
        raw_outbound_json: None,
    };

    Ok(build_base_profile(
        name,
        protocol,
        ProtocolConfig::V2Ray(cfg),
        Vec::new(),
    ))
}

fn parse_shadowsocks_uri(name_hint: Option<&str>, rest: &str) -> Result<Profile, ParseError> {
    let (main_part, fragment) = match rest.split_once('#') {
        Some((m, f)) => (m, Some(decode_percent(f))),
        None => (rest, None),
    };
    let main_part = main_part.split('?').next().unwrap_or(main_part);

    let (method, password, server, port) =
        if let Some((userinfo, hostport)) = main_part.split_once('@') {
            let decoded = if userinfo.contains(':') {
                decode_percent(userinfo)
            } else {
                String::from_utf8(decode_b64_flexible(userinfo)?)
                    .map_err(|e| ParseError::InvalidSyntax(e.to_string()))?
            };
            let (m, p) = decoded
                .split_once(':')
                .ok_or_else(|| ParseError::InvalidSyntax("missing method:password".into()))?;
            let (h, pt) = hostport
                .rsplit_once(':')
                .ok_or_else(|| ParseError::InvalidSyntax("missing host:port".into()))?;
            let port = pt
                .parse::<u16>()
                .map_err(|_| ParseError::InvalidSyntax("invalid port".into()))?;
            (
                m.to_string(),
                p.to_string(),
                h.trim_matches(['[', ']']).to_string(),
                port,
            )
        } else {
            let decoded = String::from_utf8(decode_b64_flexible(main_part)?)
                .map_err(|e| ParseError::InvalidSyntax(e.to_string()))?;
            let (userinfo, hostport) = decoded
                .rsplit_once('@')
                .ok_or_else(|| ParseError::InvalidSyntax("missing @ in ss://".into()))?;
            let (m, p) = userinfo
                .split_once(':')
                .ok_or_else(|| ParseError::InvalidSyntax("missing method:password".into()))?;
            let (h, pt) = hostport
                .rsplit_once(':')
                .ok_or_else(|| ParseError::InvalidSyntax("missing host:port".into()))?;
            let port = pt
                .parse::<u16>()
                .map_err(|_| ParseError::InvalidSyntax("invalid port".into()))?;
            (
                m.to_string(),
                p.to_string(),
                h.trim_matches(['[', ']']).to_string(),
                port,
            )
        };

    let name = name_hint
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .or_else(|| fragment.filter(|f| !f.is_empty()))
        .unwrap_or_else(|| format!("Shadowsocks ({server}:{port})"));

    let cfg = V2RayConfig {
        protocol: ProtocolKind::Shadowsocks,
        server,
        port,
        uuid_or_password: password,
        security: None,
        flow: None,
        alter_id: None,
        method: Some(method),
        network: "tcp".to_string(),
        tls: false,
        tls_insecure: false,
        sni: None,
        alpn: Vec::new(),
        fingerprint: None,
        reality_public_key: None,
        reality_short_id: None,
        ws_path: None,
        ws_host: None,
        grpc_service_name: None,
        raw_outbound_json: None,
    };

    Ok(build_base_profile(
        name,
        ProtocolKind::Shadowsocks,
        ProtocolConfig::V2Ray(cfg),
        Vec::new(),
    ))
}

fn parse_v2ray_json(name_hint: Option<&str>, raw: &str) -> Result<Profile, ParseError> {
    let val: serde_json::Value = serde_json::from_str(raw)
        .map_err(|e| ParseError::InvalidSyntax(format!("invalid JSON: {e}")))?;

    let outbound = if val.get("outbounds").is_some() {
        val["outbounds"]
            .as_array()
            .and_then(|arr| arr.first())
            .cloned()
            .ok_or(ParseError::MissingField("outbounds[0]"))?
    } else {
        val
    };

    let is_singbox_native = outbound.get("type").is_some() && outbound.get("protocol").is_none();

    let proto_str = outbound["type"]
        .as_str()
        .or_else(|| outbound["protocol"].as_str())
        .unwrap_or("vless");

    let protocol = match proto_str.to_ascii_lowercase().as_str() {
        "vless" => ProtocolKind::Vless,
        "vmess" => ProtocolKind::Vmess,
        "trojan" => ProtocolKind::Trojan,
        "shadowsocks" => ProtocolKind::Shadowsocks,
        "hysteria2" => ProtocolKind::Hysteria2,
        "socks" | "socks5" => ProtocolKind::Socks5,
        _ => ProtocolKind::Vless,
    };

    let server = outbound["server"]
        .as_str()
        .or_else(|| outbound["settings"]["vnext"][0]["address"].as_str())
        .or_else(|| outbound["settings"]["servers"][0]["address"].as_str())
        .ok_or(ParseError::MissingField("server"))?
        .to_string();

    let port = outbound["server_port"]
        .as_u64()
        .or_else(|| outbound["settings"]["vnext"][0]["port"].as_u64())
        .or_else(|| outbound["settings"]["servers"][0]["port"].as_u64())
        .unwrap_or(443) as u16;

    let name = name_hint
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .unwrap_or_else(|| format!("{} ({server}:{port})", protocol.display_name()));

    if is_singbox_native {
        let cfg = V2RayConfig {
            protocol: protocol.clone(),
            server,
            port,
            uuid_or_password: String::new(),
            security: None,
            flow: None,
            alter_id: None,
            method: None,
            network: "tcp".to_string(),
            tls: true,
            tls_insecure: false,
            sni: None,
            alpn: Vec::new(),
            fingerprint: None,
            reality_public_key: None,
            reality_short_id: None,
            ws_path: None,
            ws_host: None,
            grpc_service_name: None,
            raw_outbound_json: Some(outbound),
        };
        return Ok(build_base_profile(
            name,
            protocol,
            ProtocolConfig::V2Ray(cfg),
            Vec::new(),
        ));
    }

    // Translate Xray/V2Ray JSON outbound into normalized sing-box-compatible V2RayConfig
    let user = &outbound["settings"]["vnext"][0]["users"][0];
    let srv_entry = &outbound["settings"]["servers"][0];
    let uuid_or_password = user["id"]
        .as_str()
        .or_else(|| srv_entry["password"].as_str())
        .unwrap_or_default()
        .to_string();
    let stream = &outbound["streamSettings"];
    let network = stream["network"].as_str().unwrap_or("tcp").to_string();
    let sec = stream["security"].as_str();
    let tls = matches!(sec, Some("tls") | Some("reality"));

    let cfg = V2RayConfig {
        protocol: protocol.clone(),
        server,
        port,
        uuid_or_password,
        security: user["security"].as_str().map(ToString::to_string),
        flow: user["flow"].as_str().map(ToString::to_string),
        alter_id: user["alterId"].as_u64().map(|v| v as u16),
        method: srv_entry["method"].as_str().map(ToString::to_string),
        network,
        tls,
        tls_insecure: stream["tlsSettings"]["allowInsecure"]
            .as_bool()
            .unwrap_or(false),
        sni: stream["tlsSettings"]["serverName"]
            .as_str()
            .or_else(|| stream["realitySettings"]["serverName"].as_str())
            .map(ToString::to_string),
        alpn: stream["tlsSettings"]["alpn"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(ToString::to_string))
                    .collect()
            })
            .unwrap_or_default(),
        fingerprint: stream["tlsSettings"]["fingerprint"]
            .as_str()
            .or_else(|| stream["realitySettings"]["fingerprint"].as_str())
            .map(ToString::to_string),
        reality_public_key: stream["realitySettings"]["publicKey"]
            .as_str()
            .map(ToString::to_string),
        reality_short_id: stream["realitySettings"]["shortId"]
            .as_str()
            .map(ToString::to_string),
        ws_path: stream["wsSettings"]["path"].as_str().map(ToString::to_string),
        ws_host: stream["wsSettings"]["headers"]["Host"]
            .as_str()
            .map(ToString::to_string),
        grpc_service_name: stream["grpcSettings"]["serviceName"]
            .as_str()
            .map(ToString::to_string),
        raw_outbound_json: None,
    };

    Ok(build_base_profile(
        name,
        protocol,
        ProtocolConfig::V2Ray(cfg),
        Vec::new(),
    ))
}
