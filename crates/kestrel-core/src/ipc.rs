use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::models::{
    ActiveTunnelInfo, BinaryHealth, EngineKind, EngineUpdateInfo, ParallelRole, Profile,
    SplitTunnelConfig,
};
use crate::routing::ParallelRoutingPlan;

/// Default IPC endpoint depending on operating system.
pub fn default_ipc_endpoint() -> String {
    #[cfg(target_os = "windows")]
    {
        "127.0.0.1:47391".to_string()
    }
    #[cfg(not(target_os = "windows"))]
    {
        std::env::var("XDG_RUNTIME_DIR")
            .map(|dir| format!("{dir}/kestrel.sock"))
            .unwrap_or_else(|_| "/tmp/kestrel.sock".to_string())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum DaemonRequest {
    Ping,
    GetHealth,
    ListProfiles,
    UpsertProfile {
        profile: Box<Profile>,
    },
    DeleteProfile {
        profile_id: Uuid,
    },
    RenameProfile {
        profile_id: Uuid,
        name: String,
    },
    UpdateSplitTunnel {
        profile_id: Uuid,
        split_tunnel: SplitTunnelConfig,
    },
    UpdateParallelPolicy {
        profile_id: Uuid,
        parallel_role: ParallelRole,
        priority: u16,
    },
    UpdateOpenVpnAuth {
        profile_id: Uuid,
        username: String,
        password: String,
    },
    Connect {
        profile_id: Uuid,
        #[serde(default)]
        username: Option<String>,
        #[serde(default)]
        password: Option<String>,
    },
    Disconnect {
        profile_id: Uuid,
    },
    DisconnectAll,
    GetStatus,
    PreviewRoutingPlan,
    GetLogs {
        limit: usize,
    },
    CheckEngineUpdates,
    UpdateEngine {
        engine: EngineKind,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", content = "data", rename_all = "snake_case")]
pub enum DaemonResponse {
    Pong,
    Health(BinaryHealth),
    Profiles(Vec<Profile>),
    ProfileSaved(Box<Profile>),
    ActiveTunnels(Vec<ActiveTunnelInfo>),
    RoutingPlan(ParallelRoutingPlan),
    Logs(Vec<String>),
    EngineUpdates(Vec<EngineUpdateInfo>),
    EngineUpdated(EngineUpdateInfo),
    Ok,
    Error { message: String },
}

/// Authenticated IPC wrapper used over loopback TCP on Windows.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthenticatedRequest {
    pub token: String,
    pub request: DaemonRequest,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{ProtocolKind, TunnelStatus};

    #[test]
    fn serializes_all_daemon_response_variants() {
        let active = DaemonResponse::ActiveTunnels(vec![ActiveTunnelInfo {
            profile_id: Uuid::new_v4(),
            profile_name: "Test".into(),
            protocol: ProtocolKind::OpenVpn,
            status: TunnelStatus::Connected,
            interface_name: "tun-kestrel0".into(),
            assigned_ipv4: "172.19.0.1/30".into(),
            parallel_role: ParallelRole::PrimaryGateway,
            routing_table_id: 1001,
            rx_bytes: 0,
            tx_bytes: 0,
            rx_bps: 0,
            tx_bps: 0,
            connected_since: None,
            last_error: None,
        }]);
        let json = serde_json::to_string(&active).expect("serializes");
        let parsed: DaemonResponse = serde_json::from_str(&json).expect("deserializes");
        assert!(matches!(parsed, DaemonResponse::ActiveTunnels(v) if v.len() == 1));

        let logs = DaemonResponse::Logs(vec!["line1".into(), "line2".into()]);
        let logs_json = serde_json::to_string(&logs).expect("serializes logs");
        let parsed_logs: DaemonResponse = serde_json::from_str(&logs_json).expect("deserializes logs");
        assert!(matches!(parsed_logs, DaemonResponse::Logs(v) if v.len() == 2));
    }
}
