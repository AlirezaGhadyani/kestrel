use std::net::Ipv4Addr;

use anyhow::Result;
use kestrel_core::routing::TunnelRouteAssignment;
use kestrel_core::{DnsConfig, InstalledAppInfo};
use tracing::info;

use super::{EndpointBypassRoute, InterfaceTrafficSample, PlatformNetwork};

pub struct MacOsNetwork;

impl PlatformNetwork for MacOsNetwork {
    fn os_name(&self) -> &'static str {
        "macos"
    }

    fn is_elevated(&self) -> bool {
        std::process::Command::new("id")
            .arg("-u")
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim() == "0")
            .unwrap_or(false)
    }

    fn apply_tunnel_routes(&self, assignment: &TunnelRouteAssignment) -> Result<()> {
        info!(
            interface = %assignment.interface_name,
            role = ?assignment.effective_role,
            "macOS utun scoped route plan ready"
        );
        Ok(())
    }

    fn remove_tunnel_routes(&self, assignment: &TunnelRouteAssignment) -> Result<()> {
        if !self.is_elevated() {
            return Ok(());
        }
        let _ = std::process::Command::new("route")
            .args(["-n", "delete", "default", "-ifscope", &assignment.interface_name])
            .status();
        Ok(())
    }

    fn apply_split_dns(&self, interface_name: &str, dns: &DnsConfig) -> Result<()> {
        if !self.is_elevated() || dns.search_domains.is_empty() || dns.servers.is_empty() {
            return Ok(());
        }
        let resolver_dir = std::path::Path::new("/etc/resolver");
        let _ = std::fs::create_dir_all(resolver_dir);
        let marker = format!("# kestrel-managed:{interface_name}");
        for domain in &dns.search_domains {
            let clean = domain.trim().trim_start_matches(['.', '~']);
            if clean.is_empty() {
                continue;
            }
            let mut lines = vec![marker.clone()];
            for s in &dns.servers {
                lines.push(format!("nameserver {s}"));
            }
            let path = resolver_dir.join(clean);
            let _ = std::fs::write(path, format!("{}\n", lines.join("\n")));
        }
        Ok(())
    }

    fn clear_split_dns(&self, interface_name: &str) -> Result<()> {
        if !self.is_elevated() {
            return Ok(());
        }
        let marker = format!("# kestrel-managed:{interface_name}");
        if let Ok(entries) = std::fs::read_dir("/etc/resolver") {
            for entry in entries.flatten() {
                if let Ok(body) = std::fs::read_to_string(entry.path()) {
                    if body.lines().any(|l| l.trim() == marker) {
                        let _ = std::fs::remove_file(entry.path());
                    }
                }
            }
        }
        Ok(())
    }

    fn discover_installed_apps(&self) -> Vec<InstalledAppInfo> {
        let mut apps = Vec::new();
        let candidates = [
            ("Safari", "Safari", "/Applications/Safari.app", "com.apple.Safari"),
            ("Google Chrome", "Google Chrome", "/Applications/Google Chrome.app", "com.google.Chrome"),
            ("Firefox", "firefox", "/Applications/Firefox.app", "org.mozilla.firefox"),
            ("Arc", "Arc", "/Applications/Arc.app", "company.thebrowser.Browser"),
            ("Brave Browser", "Brave Browser", "/Applications/Brave Browser.app", "com.brave.Browser"),
            ("Slack", "Slack", "/Applications/Slack.app", "com.tinyspeck.slackmacgap"),
            ("Visual Studio Code", "Electron", "/Applications/Visual Studio Code.app", "com.microsoft.VSCode"),
            ("Telegram", "Telegram", "/Applications/Telegram.app", "ru.keepcoder.Telegram"),
            ("iTerm2", "iTerm2", "/Applications/iTerm.app", "com.googlecode.iterm2"),
            ("cURL", "curl", "/usr/bin/curl", "com.apple.curl"),
        ];
        for (name, proc_name, app_path, bundle) in candidates {
            if std::path::Path::new(app_path).exists() {
                apps.push(InstalledAppInfo {
                    name: name.into(),
                    process_name: proc_name.into(),
                    executable_path: Some(app_path.into()),
                    bundle_id: Some(bundle.into()),
                });
            }
        }
        apps
    }

    fn ensure_endpoint_bypass_routes(&self, ips: &[Ipv4Addr]) -> Vec<EndpointBypassRoute> {
        if !self.is_elevated() || ips.is_empty() {
            return Vec::new();
        }
        let Ok(out) = std::process::Command::new("route")
            .args(["-n", "get", "default"])
            .output()
        else {
            return Vec::new();
        };
        let text = String::from_utf8_lossy(&out.stdout);
        let mut gw = None;
        let mut iface = None;
        for line in text.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("gateway:") {
                gw = Some(rest.trim().to_string());
            } else if let Some(rest) = trimmed.strip_prefix("interface:") {
                iface = Some(rest.trim().to_string());
            }
        }
        let Some(gateway) = gw else {
            return Vec::new();
        };
        if iface
            .as_deref()
            .map(|i| i.starts_with("utun"))
            .unwrap_or(false)
        {
            return Vec::new();
        }
        let mut added = Vec::new();
        for ip in ips {
            let ip_str = ip.to_string();
            if std::process::Command::new("route")
                .args(["-n", "add", "-host", &ip_str, &gateway])
                .status()
                .map(|s| s.success())
                .unwrap_or(false)
            {
                added.push(EndpointBypassRoute {
                    destination_ip: ip_str,
                    gateway: gateway.clone(),
                    interface_index: None,
                    interface_name: iface.clone(),
                });
            }
        }
        added
    }

    fn clear_endpoint_bypass_routes(&self, routes: &[EndpointBypassRoute]) {
        if !self.is_elevated() {
            return;
        }
        for r in routes {
            let _ = std::process::Command::new("route")
                .args(["-n", "delete", "-host", &r.destination_ip, &r.gateway])
                .status();
        }
    }

    fn sample_interface_traffic(&self) -> Vec<InterfaceTrafficSample> {
        let Ok(out) = std::process::Command::new("netstat")
            .args(["-ibn"])
            .output()
        else {
            return Vec::new();
        };
        if !out.status.success() {
            return Vec::new();
        }
        let mut by_iface = std::collections::HashMap::<String, (u64, u64)>::new();
        for line in String::from_utf8_lossy(&out.stdout).lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() >= 10 && cols[2].starts_with("<Link#") {
                if let (Ok(rx), Ok(tx)) = (cols[6].parse::<u64>(), cols[9].parse::<u64>()) {
                    by_iface.entry(cols[0].to_string()).or_insert((rx, tx));
                }
            }
        }
        by_iface
            .into_iter()
            .map(|(name, (rx_bytes, tx_bytes))| InterfaceTrafficSample {
                name,
                description: String::new(),
                rx_bytes,
                tx_bytes,
            })
            .collect()
    }
}
