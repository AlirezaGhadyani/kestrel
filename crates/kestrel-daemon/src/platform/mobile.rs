use anyhow::Result;
use kestrel_core::routing::TunnelRouteAssignment;
use kestrel_core::{DnsConfig, InstalledAppInfo};

use super::PlatformNetwork;

pub struct MobileNetwork;

impl PlatformNetwork for MobileNetwork {
    fn os_name(&self) -> &'static str {
        if cfg!(target_os = "android") {
            "android"
        } else {
            "ios"
        }
    }

    fn is_elevated(&self) -> bool {
        // Mobile VPN permissions are granted per-session by VpnService / NEPacketTunnelProvider.
        true
    }

    fn apply_tunnel_routes(&self, _assignment: &TunnelRouteAssignment) -> Result<()> {
        Ok(())
    }

    fn remove_tunnel_routes(&self, _assignment: &TunnelRouteAssignment) -> Result<()> {
        Ok(())
    }

    fn apply_split_dns(&self, _interface_name: &str, _dns: &DnsConfig) -> Result<()> {
        Ok(())
    }

    fn clear_split_dns(&self, _interface_name: &str) -> Result<()> {
        Ok(())
    }

    fn discover_installed_apps(&self) -> Vec<InstalledAppInfo> {
        Vec::new()
    }
}
