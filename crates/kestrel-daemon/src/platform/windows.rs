use std::net::Ipv4Addr;
use std::sync::OnceLock;

use anyhow::Result;
use kestrel_core::routing::TunnelRouteAssignment;
use kestrel_core::{DnsConfig, InstalledAppInfo};
use tracing::{info, warn};

use super::{hidden_std_command, EndpointBypassRoute, InterfaceTrafficSample, PlatformNetwork};

pub struct WindowsNetwork;

impl PlatformNetwork for WindowsNetwork {
    fn os_name(&self) -> &'static str {
        "windows"
    }

    fn is_elevated(&self) -> bool {
        static ELEVATED: OnceLock<bool> = OnceLock::new();
        *ELEVATED.get_or_init(|| {
            hidden_std_command("net")
                .arg("session")
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false)
        })
    }

    fn apply_tunnel_routes(&self, assignment: &TunnelRouteAssignment) -> Result<()> {
        info!(
            interface = %assignment.interface_name,
            metric = assignment.windows_metric,
            role = ?assignment.effective_role,
            "Windows Wintun metric policy ready"
        );
        if !self.is_elevated() {
            return Ok(());
        }
        let metric = assignment.windows_metric.to_string();
        let _ = hidden_std_command("netsh")
            .args([
                "interface",
                "ipv4",
                "set",
                "interface",
                &assignment.interface_name,
                &format!("metric={metric}"),
            ])
            .status();
        Ok(())
    }

    fn remove_tunnel_routes(&self, _assignment: &TunnelRouteAssignment) -> Result<()> {
        Ok(())
    }

    fn apply_split_dns(&self, interface_name: &str, dns: &DnsConfig) -> Result<()> {
        if !self.is_elevated() || dns.search_domains.is_empty() || dns.servers.is_empty() {
            return Ok(());
        }
        let ns_list = dns
            .servers
            .iter()
            .map(|s| format!("'{s}'"))
            .collect::<Vec<_>>()
            .join(",");
        for domain in &dns.search_domains {
            let clean_domain = domain.trim().trim_start_matches(['.', '~']);
            if clean_domain.is_empty() {
                continue;
            }
            let ps_cmd = format!(
                "Add-DnsClientNrptRule -Namespace '.{clean_domain}' -NameServers @({ns_list}) -Comment 'kestrel-{interface_name}'"
            );
            let _ = hidden_std_command("powershell")
                .args(["-NoProfile", "-Command", &ps_cmd])
                .status();
        }
        Ok(())
    }

    fn clear_split_dns(&self, interface_name: &str) -> Result<()> {
        if !self.is_elevated() {
            return Ok(());
        }
        let ps_cmd = format!(
            "Get-DnsClientNrptRule | Where-Object {{ $_.Comment -eq 'kestrel-{interface_name}' }} | Remove-DnsClientNrptRule -Force"
        );
        let _ = hidden_std_command("powershell")
            .args(["-NoProfile", "-Command", &ps_cmd])
            .status();
        Ok(())
    }

    fn discover_installed_apps(&self) -> Vec<InstalledAppInfo> {
        let mut apps = Vec::new();
        let local_app = std::env::var("LOCALAPPDATA").unwrap_or_default();
        let candidates = [
            (
                "Google Chrome".to_string(),
                "chrome.exe".to_string(),
                r"C:\Program Files\Google\Chrome\Application\chrome.exe".to_string(),
            ),
            (
                "Google Chrome".to_string(),
                "chrome.exe".to_string(),
                format!(r"{local_app}\Google\Chrome\Application\chrome.exe"),
            ),
            (
                "Microsoft Edge".to_string(),
                "msedge.exe".to_string(),
                r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe".to_string(),
            ),
            (
                "Mozilla Firefox".to_string(),
                "firefox.exe".to_string(),
                r"C:\Program Files\Mozilla Firefox\firefox.exe".to_string(),
            ),
            (
                "Brave Browser".to_string(),
                "brave.exe".to_string(),
                r"C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe".to_string(),
            ),
            (
                "Visual Studio Code".to_string(),
                "Code.exe".to_string(),
                r"C:\Program Files\Microsoft VS Code\Code.exe".to_string(),
            ),
            (
                "Visual Studio Code".to_string(),
                "Code.exe".to_string(),
                format!(r"{local_app}\Programs\Microsoft VS Code\Code.exe"),
            ),
            (
                "Telegram Desktop".to_string(),
                "Telegram.exe".to_string(),
                format!(r"{local_app}\Telegram Desktop\Telegram.exe"),
            ),
            (
                "Discord".to_string(),
                "Discord.exe".to_string(),
                format!(r"{local_app}\Discord\Update.exe"),
            ),
            (
                "Windows Terminal".to_string(),
                "WindowsTerminal.exe".to_string(),
                r"C:\Windows\System32\cmd.exe".to_string(),
            ),
            (
                "cURL".to_string(),
                "curl.exe".to_string(),
                r"C:\Windows\System32\curl.exe".to_string(),
            ),
        ];
        let mut seen = std::collections::HashSet::new();
        for (name, proc_name, path) in candidates {
            if !path.is_empty() && std::path::Path::new(&path).exists() && seen.insert(proc_name.clone()) {
                apps.push(InstalledAppInfo {
                    name,
                    process_name: proc_name,
                    executable_path: Some(path),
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
        let ip_array = ips
            .iter()
            .map(|ip| format!("'{ip}'"))
            .collect::<Vec<_>>()
            .join(",");
        let ps_cmd = format!(
            "$ErrorActionPreference = 'Stop'; \
             $tunnelPattern = 'WireGuard|Wintun|TAP-Windows|OpenVPN|WireSock|sing-box|kestrel|HotspotShield|VPN|Tunnel'; \
             $adapters = Get-NetAdapter | Where-Object {{ $_.Status -eq 'Up' }}; \
             $routes = Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -PolicyStore ActiveStore -ErrorAction SilentlyContinue | Where-Object {{ $_.NextHop -and $_.NextHop -ne '0.0.0.0' }}; \
             $candidates = @(); \
             foreach ($r in $routes) {{ \
               $a = $adapters | Where-Object {{ $_.ifIndex -eq $r.InterfaceIndex }} | Select-Object -First 1; \
               if (-not $a) {{ continue }}; \
               $isPhysical = ($a.HardwareInterface -eq $true -and $a.Virtual -eq $false); \
               $isNonTunnel = ($a.InterfaceDescription -notmatch $tunnelPattern -and $a.Name -notmatch $tunnelPattern); \
               if (-not $isPhysical -and -not $isNonTunnel) {{ continue }}; \
               $ipIf = Get-NetIPInterface -AddressFamily IPv4 -InterfaceIndex $a.ifIndex -ErrorAction SilentlyContinue | Select-Object -First 1; \
               $ifMetric = if ($ipIf -and $null -ne $ipIf.InterfaceMetric) {{ [int]$ipIf.InterfaceMetric }} else {{ 0 }}; \
               $score = [int]$r.RouteMetric + $ifMetric; \
               $rank = if ($isPhysical) {{ 0 }} else {{ 1 }}; \
               $candidates += [PSCustomObject]@{{ Rank = $rank; Score = $score; ifIndex = [int]$a.ifIndex; NextHop = $r.NextHop }}; \
             }}; \
             $best = $candidates | Sort-Object Rank, Score | Select-Object -First 1; \
             if (-not $best) {{ exit 0 }}; \
             foreach ($ip in @({ip_array})) {{ \
               $existing = Get-NetRoute -AddressFamily IPv4 -DestinationPrefix \"$ip/32\" -PolicyStore ActiveStore -ErrorAction SilentlyContinue; \
               if ($existing) {{ continue }}; \
               New-NetRoute -AddressFamily IPv4 -DestinationPrefix \"$ip/32\" -InterfaceIndex $best.ifIndex -NextHop $best.NextHop -RouteMetric 1 -PolicyStore ActiveStore -ErrorAction Stop | Out-Null; \
               Write-Output \"$ip|$($best.NextHop)|$($best.ifIndex)\"; \
             }}"
        );
        match hidden_std_command("powershell")
            .args(["-NoProfile", "-Command", &ps_cmd])
            .output()
        {
            Ok(out) if out.status.success() => {
                let stdout = String::from_utf8_lossy(&out.stdout);
                let mut added = Vec::new();
                for line in stdout.lines().map(str::trim).filter(|l| !l.is_empty()) {
                    let parts: Vec<&str> = line.split('|').collect();
                    if parts.len() == 3 {
                        let if_idx = parts[2].parse::<u32>().ok();
                        info!(
                            destination_ip = parts[0],
                            gateway = parts[1],
                            interface_index = ?if_idx,
                            "Added physical-gateway endpoint bypass route"
                        );
                        added.push(EndpointBypassRoute {
                            destination_ip: parts[0].to_string(),
                            gateway: parts[1].to_string(),
                            interface_index: if_idx,
                            interface_name: None,
                        });
                    }
                }
                added
            }
            Ok(out) => {
                let err = String::from_utf8_lossy(&out.stderr);
                warn!("Failed to configure endpoint bypass route: {}", err.trim());
                Vec::new()
            }
            Err(e) => {
                warn!("Failed to execute endpoint bypass route script: {e}");
                Vec::new()
            }
        }
    }

    fn clear_endpoint_bypass_routes(&self, routes: &[EndpointBypassRoute]) {
        if !self.is_elevated() || routes.is_empty() {
            return;
        }
        let mut stmts = Vec::new();
        for route in routes {
            let mut cmd = format!(
                "Remove-NetRoute -AddressFamily IPv4 -DestinationPrefix '{}/32' -NextHop '{}' ",
                route.destination_ip, route.gateway
            );
            if let Some(if_idx) = route.interface_index {
                cmd.push_str(&format!("-InterfaceIndex {if_idx} "));
            }
            cmd.push_str("-PolicyStore ActiveStore -Confirm:$false -ErrorAction SilentlyContinue");
            stmts.push(cmd);
        }
        let ps_cmd = stmts.join("; ");
        let _ = hidden_std_command("powershell")
            .args(["-NoProfile", "-Command", &ps_cmd])
            .status();
    }

    fn detect_blocking_external_vpn(&self) -> Option<String> {
        let out = hidden_std_command("powershell")
            .args([
                "-NoProfile",
                "-Command",
                "Get-Service | Where-Object { $_.Name -like 'WireGuardTunnel$*' -and $_.Status -eq 'Running' } | Select-Object -First 1 -ExpandProperty Name",
            ])
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let svc = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if svc.is_empty() {
            None
        } else {
            let tunnel = svc.strip_prefix("WireGuardTunnel$").unwrap_or(&svc);
            Some(format!(
                "External WireGuard Desktop tunnel '{tunnel}' is running and its Windows WFP kill-switch blocks physical-gateway connections. Disconnect it in the WireGuard app and connect your WireGuard profile inside Kestrel so both VPNs run in parallel."
            ))
        }
    }

    fn cleanup_stale_openvpn_routes(&self) {
        if !self.is_elevated() {
            return;
        }
        let ps_cmd = "$adapters = Get-NetAdapter | Where-Object { $_.Status -eq 'Disconnected' -and $_.InterfaceDescription -match 'TAP-Windows|OpenVPN Data Channel Offload' }; \
                      foreach ($a in $adapters) { \
                        Get-NetRoute -AddressFamily IPv4 -InterfaceIndex $a.ifIndex -PolicyStore ActiveStore -ErrorAction SilentlyContinue | \
                          Where-Object { $_.NextHop -and $_.NextHop -ne '0.0.0.0' } | \
                          Remove-NetRoute -Confirm:$false -ErrorAction SilentlyContinue; \
                      }";
        let _ = hidden_std_command("powershell")
            .args(["-NoProfile", "-Command", ps_cmd])
            .status();
    }

    fn sample_interface_traffic(&self) -> Vec<InterfaceTrafficSample> {
        let ps_cmd = "Get-NetAdapter | Where-Object { $_.Status -eq 'Up' } | ForEach-Object { \
                      $s = Get-NetAdapterStatistics -Name $_.Name -ErrorAction SilentlyContinue; \
                      if ($s) { \"$($_.Name)|$($_.InterfaceDescription)|$($s.ReceivedBytes)|$($s.SentBytes)\" } \
                      }";
        let Ok(out) = hidden_std_command("powershell")
            .args(["-NoProfile", "-Command", ps_cmd])
            .output()
        else {
            return Vec::new();
        };
        if !out.status.success() {
            return Vec::new();
        }
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter_map(|line| {
                let parts: Vec<&str> = line.trim().split('|').collect();
                if parts.len() != 4 {
                    return None;
                }
                let rx_bytes = parts[2].trim().parse::<u64>().ok()?;
                let tx_bytes = parts[3].trim().parse::<u64>().ok()?;
                Some(InterfaceTrafficSample {
                    name: parts[0].trim().to_string(),
                    description: parts[1].trim().to_string(),
                    rx_bytes,
                    tx_bytes,
                })
            })
            .collect()
    }
}
