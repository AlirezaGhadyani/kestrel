use std::net::Ipv4Addr;

use anyhow::Result;
use kestrel_core::routing::TunnelRouteAssignment;
use kestrel_core::{DnsConfig, InstalledAppInfo, ParallelRole};
use tracing::info;

use super::{EndpointBypassRoute, InterfaceTrafficSample, PlatformNetwork};

pub struct LinuxNetwork;

impl PlatformNetwork for LinuxNetwork {
    fn os_name(&self) -> &'static str {
        "linux"
    }

    fn is_elevated(&self) -> bool {
        if std::env::var("EUID")
            .ok()
            .and_then(|v| v.parse::<u32>().ok())
            .is_some_and(|uid| uid == 0)
        {
            return true;
        }
        let Ok(status) = std::fs::read_to_string("/proc/self/status") else {
            return false;
        };
        let is_root = status
            .lines()
            .find(|l| l.starts_with("Uid:"))
            .and_then(|l| l.split_whitespace().nth(2))
            .and_then(|u| u.parse::<u32>().ok())
            .is_some_and(|uid| uid == 0);
        if is_root {
            return true;
        }
        // Support running via systemd with CAP_NET_ADMIN ambient capability
        status
            .lines()
            .find(|l| l.starts_with("CapEff:"))
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|hex| u64::from_str_radix(hex, 16).ok())
            .is_some_and(|caps| (caps & (1 << 12)) != 0)
    }

    fn apply_tunnel_routes(&self, assignment: &TunnelRouteAssignment) -> Result<()> {
        let table = assignment.routing_table_id.to_string();
        let fwmark = format!("0x{:x}", assignment.fwmark);
        info!(
            interface = %assignment.interface_name,
            table = %table,
            fwmark = %fwmark,
            role = ?assignment.effective_role,
            "Linux ip-rule/ip-route policy ready"
        );

        if !self.is_elevated() {
            return Ok(());
        }

        if assignment.effective_role == ParallelRole::PrimaryGateway {
            let _ = std::process::Command::new("ip")
                .args([
                    "route",
                    "replace",
                    "default",
                    "dev",
                    &assignment.interface_name,
                    "table",
                    &table,
                ])
                .status();
            let _ = std::process::Command::new("ip")
                .args([
                    "rule",
                    "add",
                    "fwmark",
                    &fwmark,
                    "lookup",
                    &table,
                    "priority",
                    &assignment.priority.to_string(),
                ])
                .status();
        }
        Ok(())
    }

    fn remove_tunnel_routes(&self, assignment: &TunnelRouteAssignment) -> Result<()> {
        if !self.is_elevated() {
            return Ok(());
        }
        let table = assignment.routing_table_id.to_string();
        let _ = std::process::Command::new("ip")
            .args(["route", "flush", "table", &table])
            .status();
        let _ = std::process::Command::new("ip")
            .args(["rule", "del", "lookup", &table])
            .status();
        Ok(())
    }

    fn apply_split_dns(&self, interface_name: &str, dns: &DnsConfig) -> Result<()> {
        if !self.is_elevated() || dns.servers.is_empty() {
            return Ok(());
        }
        let mut cmd = std::process::Command::new("resolvectl");
        cmd.arg("dns").arg(interface_name);
        for s in &dns.servers {
            cmd.arg(s);
        }
        let _ = cmd.status();

        if !dns.search_domains.is_empty() {
            let mut dom_cmd = std::process::Command::new("resolvectl");
            dom_cmd.arg("domain").arg(interface_name);
            for d in &dns.search_domains {
                let clean = d.trim().trim_start_matches(['.', '~']);
                if !clean.is_empty() {
                    dom_cmd.arg(format!("~{clean}"));
                }
            }
            let _ = dom_cmd.status();
        }
        Ok(())
    }

    fn clear_split_dns(&self, interface_name: &str) -> Result<()> {
        if !self.is_elevated() {
            return Ok(());
        }
        let _ = std::process::Command::new("resolvectl")
            .args(["revert", interface_name])
            .status();
        Ok(())
    }

    fn discover_installed_apps(&self) -> Vec<InstalledAppInfo> {
        let mut apps = Vec::new();
        let candidates = [
            ("Firefox", "firefox", "/usr/bin/firefox"),
            ("Google Chrome", "chrome", "/usr/bin/google-chrome"),
            ("Google Chrome", "chrome", "/usr/bin/google-chrome-stable"),
            ("Chromium", "chromium", "/usr/bin/chromium"),
            ("Chromium", "chromium", "/usr/bin/chromium-browser"),
            ("Brave", "brave", "/usr/bin/brave-browser"),
            ("Microsoft Edge", "msedge", "/usr/bin/microsoft-edge"),
            ("Telegram Desktop", "telegram-desktop", "/usr/bin/telegram-desktop"),
            ("Discord", "Discord", "/usr/bin/discord"),
            ("Visual Studio Code", "code", "/usr/bin/code"),
            ("Docker", "dockerd", "/usr/bin/dockerd"),
            ("cURL", "curl", "/usr/bin/curl"),
        ];
        let mut seen = std::collections::HashSet::new();
        for (name, proc_name, path) in candidates {
            if std::path::Path::new(path).exists() && seen.insert(proc_name) {
                apps.push(InstalledAppInfo {
                    name: name.into(),
                    process_name: proc_name.into(),
                    executable_path: Some(path.into()),
                    bundle_id: None,
                });
            }
        }
        apps
    }

    fn ensure_endpoint_bypass_routes(&self, ips: &[Ipv4Addr]) -> Vec<EndpointBypassRoute> {
        if !self.is_elevated() || ips.is_empty() {
            return Vec::new();
        }
        let Ok(out) = std::process::Command::new("ip")
            .args(["-4", "route", "show", "default"])
            .output()
        else {
            return Vec::new();
        };
        let stdout = String::from_utf8_lossy(&out.stdout);
        let mut best: Option<(String, String)> = None;
        for line in stdout.lines() {
            let tokens: Vec<&str> = line.split_whitespace().collect();
            let via = tokens.windows(2).find(|w| w[0] == "via").map(|w| w[1]);
            let dev = tokens.windows(2).find(|w| w[0] == "dev").map(|w| w[1]);
            if let (Some(gw), Some(iface)) = (via, dev) {
                let lower = iface.to_ascii_lowercase();
                if lower.starts_with("tun")
                    || lower.starts_with("tap")
                    || lower.starts_with("wg")
                    || lower.starts_with("kestrel")
                    || lower.starts_with("tailscale")
                {
                    continue;
                }
                best = Some((gw.to_string(), iface.to_string()));
                break;
            }
        }
        let Some((gw, iface)) = best else {
            return Vec::new();
        };
        let mut added = Vec::new();
        for ip in ips {
            let prefix = format!("{ip}/32");
            let exists = std::process::Command::new("ip")
                .args(["-4", "route", "show", &prefix])
                .output()
                .map(|o| !String::from_utf8_lossy(&o.stdout).trim().is_empty())
                .unwrap_or(false);
            if exists {
                continue;
            }
            if std::process::Command::new("ip")
                .args(["-4", "route", "add", &prefix, "via", &gw, "dev", &iface, "metric", "5"])
                .status()
                .map(|s| s.success())
                .unwrap_or(false)
            {
                added.push(EndpointBypassRoute {
                    destination_ip: ip.to_string(),
                    gateway: gw.clone(),
                    interface_index: None,
                    interface_name: Some(iface.clone()),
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
            let prefix = format!("{}/32", r.destination_ip);
            let mut args = vec!["-4", "route", "del", &prefix, "via", &r.gateway];
            if let Some(ref iface) = r.interface_name {
                args.push("dev");
                args.push(iface);
            }
            let _ = std::process::Command::new("ip").args(args).status();
        }
    }

    fn sample_interface_traffic(&self) -> Vec<InterfaceTrafficSample> {
        let Ok(raw) = std::fs::read_to_string("/proc/net/dev") else {
            return Vec::new();
        };
        raw.lines()
            .skip(2)
            .filter_map(|line| {
                let (iface, rest) = line.split_once(':')?;
                let cols: Vec<&str> = rest.split_whitespace().collect();
                if cols.len() < 9 {
                    return None;
                }
                let rx_bytes = cols[0].parse::<u64>().ok()?;
                let tx_bytes = cols[8].parse::<u64>().ok()?;
                Some(InterfaceTrafficSample {
                    name: iface.trim().to_string(),
                    description: String::new(),
                    rx_bytes,
                    tx_bytes,
                })
            })
            .collect()
    }
}
