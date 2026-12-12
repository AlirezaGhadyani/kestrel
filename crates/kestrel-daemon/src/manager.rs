use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use directories::ProjectDirs;
use kestrel_core::ipc::{DaemonRequest, DaemonResponse};
use kestrel_core::routing::{build_parallel_routing_plan, ParallelRoutingPlan};
use kestrel_core::{
    ActiveTunnelInfo, BinaryHealth, InstalledAppInfo, ParallelRole, Profile, ProtocolConfig,
    ProtocolKind, SplitTunnelConfig, TunnelStatus,
};
use tokio::sync::RwLock;
use uuid::Uuid;

use crate::engine::{EngineSupervisor, SingboxTrafficSnapshot};
use crate::platform::{check_binary_health, current_platform, PlatformNetwork};
use crate::storage::ProfileStore;

const MAX_LOG_LINES: usize = 500;

struct TrafficRateSnapshot {
    sampled_at: DateTime<Utc>,
    rx_bytes: u64,
    tx_bytes: u64,
}

#[derive(Default)]
struct SingboxTrafficTracker {
    last_total_rx: u64,
    last_total_tx: u64,
    conn_seen: HashMap<String, (Uuid, u64, u64)>,
    profile_totals: HashMap<Uuid, (u64, u64)>,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct MobileTunnelPayload {
    pub config_json: String,
    pub split_mode: String,
    pub split_apps: Vec<String>,
    pub dns_servers: Vec<String>,
}

pub struct TunnelManager {
    store: ProfileStore,
    platform: Box<dyn PlatformNetwork>,
    supervisor: RwLock<EngineSupervisor>,
    active_ids: RwLock<Vec<Uuid>>,
    ephemeral_creds: RwLock<HashMap<Uuid, (String, String)>>,
    tunnel_states: RwLock<HashMap<Uuid, ActiveTunnelInfo>>,
    mobile_payload: RwLock<Option<MobileTunnelPayload>>,
    singbox_traffic: RwLock<SingboxTrafficTracker>,
    traffic_prev: RwLock<HashMap<Uuid, TrafficRateSnapshot>>,
    logs: Arc<RwLock<VecDeque<String>>>,
}

impl TunnelManager {
    pub fn with_default_paths() -> anyhow::Result<Arc<Self>> {
        let proj = ProjectDirs::from("io", "kestrel", "KestrelVPN")
            .ok_or_else(|| anyhow::anyhow!("failed to determine project directory"))?;
        let runtime_dir = proj.data_local_dir().join("runtime");
        let store = ProfileStore::default_location()?;
        Ok(Arc::new(Self::new(store, runtime_dir)))
    }

    pub fn new(store: ProfileStore, runtime_dir: PathBuf) -> Self {
        Self {
            store,
            platform: current_platform(),
            supervisor: RwLock::new(EngineSupervisor::new(runtime_dir)),
            active_ids: RwLock::new(Vec::new()),
            ephemeral_creds: RwLock::new(HashMap::new()),
            tunnel_states: RwLock::new(HashMap::new()),
            mobile_payload: RwLock::new(None),
            singbox_traffic: RwLock::new(SingboxTrafficTracker::default()),
            traffic_prev: RwLock::new(HashMap::new()),
            logs: Arc::new(RwLock::new(VecDeque::with_capacity(MAX_LOG_LINES))),
        }
    }

    async fn push_log(&self, line: impl Into<String>) {
        let timestamp = Utc::now().format("%H:%M:%S");
        let formatted = format!("[{timestamp}] {}", line.into());
        let mut logs = self.logs.write().await;
        if logs.len() >= MAX_LOG_LINES {
            logs.pop_front();
        }
        logs.push_back(formatted);
    }

    pub async fn handle_request(&self, req: DaemonRequest) -> DaemonResponse {
        match req {
            DaemonRequest::Ping => DaemonResponse::Pong,
            DaemonRequest::GetHealth => DaemonResponse::Health(self.health()),
            DaemonRequest::ListProfiles => match self.store.load_all().await {
                Ok(list) => DaemonResponse::Profiles(list),
                Err(e) => DaemonResponse::Error {
                    message: e.to_string(),
                },
            },
            DaemonRequest::UpsertProfile { mut profile } => {
                profile.updated_at = Utc::now();
                match self.store.upsert(*profile).await {
                    Ok(saved) => {
                        self.push_log(format!("Saved profile '{}'", saved.name))
                            .await;
                        DaemonResponse::ProfileSaved(Box::new(saved))
                    }
                    Err(e) => DaemonResponse::Error {
                        message: e.to_string(),
                    },
                }
            }
            DaemonRequest::DeleteProfile { profile_id } => {
                let _ = self.disconnect(profile_id).await;
                match self.store.delete(profile_id).await {
                    Ok(()) => {
                        self.push_log(format!("Deleted profile {profile_id}")).await;
                        DaemonResponse::Ok
                    }
                    Err(e) => DaemonResponse::Error {
                        message: e.to_string(),
                    },
                }
            }
            DaemonRequest::RenameProfile { profile_id, name } => {
                match self.rename_profile(profile_id, name).await {
                    Ok(saved) => DaemonResponse::ProfileSaved(Box::new(saved)),
                    Err(e) => DaemonResponse::Error {
                        message: e.to_string(),
                    },
                }
            }
            DaemonRequest::UpdateSplitTunnel {
                profile_id,
                split_tunnel,
            } => match self.update_split_tunnel(profile_id, split_tunnel).await {
                Ok(saved) => DaemonResponse::ProfileSaved(Box::new(saved)),
                Err(e) => DaemonResponse::Error {
                    message: e.to_string(),
                },
            },
            DaemonRequest::UpdateParallelPolicy {
                profile_id,
                parallel_role,
                priority,
            } => {
                match self
                    .update_parallel_policy(profile_id, parallel_role, priority)
                    .await
                {
                    Ok(saved) => DaemonResponse::ProfileSaved(Box::new(saved)),
                    Err(e) => DaemonResponse::Error {
                        message: e.to_string(),
                    },
                }
            }
            DaemonRequest::UpdateOpenVpnAuth {
                profile_id,
                username,
                password,
            } => {
                match self
                    .update_openvpn_auth(profile_id, username, password)
                    .await
                {
                    Ok(saved) => DaemonResponse::ProfileSaved(Box::new(saved)),
                    Err(e) => DaemonResponse::Error {
                        message: e.to_string(),
                    },
                }
            }
            DaemonRequest::Connect {
                profile_id,
                username,
                password,
            } => {
                match self
                    .connect_with_auth(profile_id, username, password)
                    .await
                {
                    Ok(active) => DaemonResponse::ActiveTunnels(active),
                    Err(e) => DaemonResponse::Error {
                        message: e.to_string(),
                    },
                }
            }
            DaemonRequest::Disconnect { profile_id } => match self.disconnect(profile_id).await {
                Ok(active) => DaemonResponse::ActiveTunnels(active),
                Err(e) => DaemonResponse::Error {
                    message: e.to_string(),
                },
            },
            DaemonRequest::DisconnectAll => match self.disconnect_all().await {
                Ok(()) => DaemonResponse::ActiveTunnels(Vec::new()),
                Err(e) => DaemonResponse::Error {
                    message: e.to_string(),
                },
            },
            DaemonRequest::GetStatus => {
                DaemonResponse::ActiveTunnels(self.active_tunnels().await)
            }
            DaemonRequest::PreviewRoutingPlan => match self.preview_routing_plan().await {
                Ok(plan) => DaemonResponse::RoutingPlan(plan),
                Err(e) => DaemonResponse::Error {
                    message: e.to_string(),
                },
            },
            DaemonRequest::GetLogs { limit } => {
                let logs = self.logs.read().await;
                let items: Vec<String> = logs.iter().rev().take(limit).cloned().collect();
                DaemonResponse::Logs(items.into_iter().rev().collect())
            }
            DaemonRequest::CheckEngineUpdates => {
                let items = crate::updater::check_engine_updates().await;
                DaemonResponse::EngineUpdates(items)
            }
            DaemonRequest::UpdateEngine { engine } => {
                match crate::updater::update_engine(engine).await {
                    Ok(info) => {
                        self.push_log(
                            info.status_message
                                .clone()
                                .unwrap_or_else(|| format!("Updated {:?}", engine)),
                        )
                        .await;
                        DaemonResponse::EngineUpdated(info)
                    }
                    Err(e) => {
                        self.push_log(format!("Engine update failed: {e}")).await;
                        DaemonResponse::Error {
                            message: e.to_string(),
                        }
                    }
                }
            }
        }
    }

    pub fn health(&self) -> BinaryHealth {
        check_binary_health()
    }

    pub fn discover_apps(&self) -> Vec<InstalledAppInfo> {
        self.platform.discover_installed_apps()
    }

    pub async fn active_tunnels(&self) -> Vec<ActiveTunnelInfo> {
        let (sb_err, ovpn_errs) = {
            let mut sup = self.supervisor.write().await;
            sup.collect_exited().await
        };

        if sb_err.is_some() || !ovpn_errs.is_empty() {
            let mut states = self.tunnel_states.write().await;
            let mut active = self.active_ids.write().await;

            if let Some(ref msg) = sb_err {
                for state in states.values_mut() {
                    if state.protocol.uses_singbox() && state.status == TunnelStatus::Connected {
                        state.status = TunnelStatus::Error;
                        state.last_error = Some(msg.clone());
                        active.retain(|id| *id != state.profile_id);
                    }
                }
            }

            for (id, msg) in &ovpn_errs {
                active.retain(|a| a != id);
                if let Some(state) = states.get_mut(id) {
                    state.status = TunnelStatus::Error;
                    state.last_error = Some(msg.clone());
                }
            }
        }

        let has_connected = self
            .tunnel_states
            .read()
            .await
            .values()
            .any(|s| s.status == TunnelStatus::Connected);
        if has_connected {
            let (ovpn_traffic, sb_snapshot) = {
                let sup = self.supervisor.read().await;
                let ovpn = sup.sample_openvpn_traffic().await;
                let sb = sup.sample_singbox_traffic().await;
                (ovpn, sb)
            };
            let now = Utc::now();
            let mut states = self.tunnel_states.write().await;
            let mut sb_tracker = self.singbox_traffic.write().await;
            let mut prev_samples = self.traffic_prev.write().await;

            if let Some(ref sb) = sb_snapshot {
                let sb_profiles: Vec<(Uuid, ParallelRole)> = states
                    .values()
                    .filter(|s| s.status == TunnelStatus::Connected && s.protocol.uses_singbox())
                    .map(|s| (s.profile_id, s.parallel_role))
                    .collect();
                update_singbox_tracker(&mut sb_tracker, sb, &sb_profiles);
            }

            for state in states.values_mut() {
                if state.status != TunnelStatus::Connected {
                    continue;
                }
                let measured = if state.protocol == ProtocolKind::OpenVpn {
                    ovpn_traffic.get(&state.profile_id).copied()
                } else if state.protocol.uses_singbox() {
                    sb_tracker.profile_totals.get(&state.profile_id).copied()
                } else {
                    None
                };
                if let Some((session_rx, session_tx)) = measured {
                    let (rx_bps, tx_bps) =
                        if let Some(prev) = prev_samples.get(&state.profile_id) {
                            let dt_ms = (now - prev.sampled_at).num_milliseconds();
                            if dt_ms > 200 {
                                let dt_s = dt_ms as f64 / 1000.0;
                                (
                                    (session_rx.saturating_sub(prev.rx_bytes) as f64 / dt_s) as u64,
                                    (session_tx.saturating_sub(prev.tx_bytes) as f64 / dt_s) as u64,
                                )
                            } else {
                                (state.rx_bps, state.tx_bps)
                            }
                        } else {
                            (0, 0)
                        };
                    prev_samples.insert(
                        state.profile_id,
                        TrafficRateSnapshot {
                            sampled_at: now,
                            rx_bytes: session_rx,
                            tx_bytes: session_tx,
                        },
                    );
                    state.rx_bytes = session_rx;
                    state.tx_bytes = session_tx;
                    state.rx_bps = rx_bps;
                    state.tx_bps = tx_bps;
                }
            }
        }

        let states = self.tunnel_states.read().await;
        states.values().cloned().collect()
    }

    pub async fn rename_profile(&self, profile_id: Uuid, name: String) -> anyhow::Result<Profile> {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            anyhow::bail!("profile name cannot be empty");
        }
        let mut profiles = self.store.load_all().await?;
        let prof = profiles
            .iter_mut()
            .find(|p| p.id == profile_id)
            .ok_or_else(|| anyhow::anyhow!("profile not found"))?;
        let old_name = prof.name.clone();
        prof.name = trimmed.to_string();
        prof.updated_at = Utc::now();
        let saved = prof.clone();
        self.store.save_all(&profiles).await?;

        if let Some(state) = self.tunnel_states.write().await.get_mut(&profile_id) {
            state.profile_name = saved.name.clone();
        }
        self.push_log(format!("Renamed profile '{}' to '{}'", old_name, saved.name))
            .await;
        Ok(saved)
    }

    pub async fn update_split_tunnel(
        &self,
        profile_id: Uuid,
        split_tunnel: SplitTunnelConfig,
    ) -> anyhow::Result<Profile> {
        let mut profiles = self.store.load_all().await?;
        let prof = profiles
            .iter_mut()
            .find(|p| p.id == profile_id)
            .ok_or_else(|| anyhow::anyhow!("profile not found"))?;
        prof.split_tunnel = split_tunnel;
        prof.updated_at = Utc::now();
        let saved = prof.clone();
        self.store.save_all(&profiles).await?;
        self.push_log(format!("Updated split-tunnel rules for '{}'", saved.name))
            .await;

        if self.active_ids.read().await.contains(&profile_id) {
            self.reconcile_active_tunnels().await?;
        }
        Ok(saved)
    }

    pub async fn update_parallel_policy(
        &self,
        profile_id: Uuid,
        parallel_role: ParallelRole,
        priority: u16,
    ) -> anyhow::Result<Profile> {
        let mut profiles = self.store.load_all().await?;
        let prof = profiles
            .iter_mut()
            .find(|p| p.id == profile_id)
            .ok_or_else(|| anyhow::anyhow!("profile not found"))?;
        prof.parallel_role = parallel_role;
        prof.priority = priority;
        prof.updated_at = Utc::now();
        let saved = prof.clone();
        self.store.save_all(&profiles).await?;
        self.push_log(format!(
            "Updated parallel policy for '{}' ({:?}, priority {})",
            saved.name, parallel_role, priority
        ))
        .await;

        if self.active_ids.read().await.contains(&profile_id) {
            self.reconcile_active_tunnels().await?;
        }
        Ok(saved)
    }

    pub async fn update_openvpn_auth(
        &self,
        profile_id: Uuid,
        username: String,
        password: String,
    ) -> anyhow::Result<Profile> {
        let mut profiles = self.store.load_all().await?;
        let prof = profiles
            .iter_mut()
            .find(|p| p.id == profile_id)
            .ok_or_else(|| anyhow::anyhow!("profile not found"))?;
        match &mut prof.config {
            ProtocolConfig::OpenVpn(ovpn) => {
                ovpn.username = Some(username.clone());
                ovpn.password = if password.is_empty() {
                    None
                } else {
                    Some(password.clone())
                };
            }
            _ => anyhow::bail!("profile is not an OpenVPN profile"),
        }
        if !password.is_empty() {
            self.ephemeral_creds
                .write()
                .await
                .insert(profile_id, (username, password));
        }
        prof.updated_at = Utc::now();
        let saved = prof.clone();
        self.store.save_all(&profiles).await?;
        self.push_log(format!("Updated OpenVPN credentials for '{}'", saved.name))
            .await;
        Ok(saved)
    }

    pub async fn connect(&self, profile_id: Uuid) -> anyhow::Result<Vec<ActiveTunnelInfo>> {
        self.connect_with_auth(profile_id, None, None).await
    }

    pub async fn connect_with_auth(
        &self,
        profile_id: Uuid,
        username: Option<String>,
        password: Option<String>,
    ) -> anyhow::Result<Vec<ActiveTunnelInfo>> {
        if let Some(u) = username.filter(|s| !s.trim().is_empty()) {
            let pass_val = password.unwrap_or_default();
            let _ = self
                .update_openvpn_auth(profile_id, u.trim().to_string(), pass_val)
                .await?;
        }

        let already_active = self.active_ids.read().await.contains(&profile_id);
        {
            let mut active = self.active_ids.write().await;
            if !already_active {
                active.push(profile_id);
            }
        }
        if let Err(err) = self.reconcile_active_tunnels().await {
            if !already_active {
                self.active_ids.write().await.retain(|id| *id != profile_id);
            }
            self.ephemeral_creds.write().await.remove(&profile_id);
            self.push_log(format!("Connection failed: {err}")).await;
            return Err(err);
        }
        Ok(self.active_tunnels().await)
    }

    pub async fn disconnect(&self, profile_id: Uuid) -> anyhow::Result<Vec<ActiveTunnelInfo>> {
        {
            let mut active = self.active_ids.write().await;
            active.retain(|id| *id != profile_id);
        }
        self.ephemeral_creds.write().await.remove(&profile_id);
        self.tunnel_states.write().await.remove(&profile_id);
        self.singbox_traffic
            .write()
            .await
            .profile_totals
            .remove(&profile_id);
        self.traffic_prev.write().await.remove(&profile_id);
        self.reconcile_active_tunnels().await?;
        Ok(self.active_tunnels().await)
    }

    pub async fn disconnect_all(&self) -> anyhow::Result<()> {
        self.active_ids.write().await.clear();
        self.ephemeral_creds.write().await.clear();
        self.supervisor.write().await.stop_all().await;
        *self.mobile_payload.write().await = None;
        self.tunnel_states.write().await.clear();
        *self.singbox_traffic.write().await = SingboxTrafficTracker::default();
        self.traffic_prev.write().await.clear();
        self.push_log("Disconnected all parallel tunnels").await;
        Ok(())
    }

    pub async fn current_mobile_payload(&self) -> Option<MobileTunnelPayload> {
        self.mobile_payload.read().await.clone()
    }

    pub async fn preview_routing_plan(&self) -> anyhow::Result<ParallelRoutingPlan> {
        let active_profiles = self.load_active_profiles().await?;
        Ok(build_parallel_routing_plan(&active_profiles))
    }

    async fn load_active_profiles(&self) -> anyhow::Result<Vec<Profile>> {
        let all = self.store.load_all().await?;
        let active_ids = self.active_ids.read().await;
        Ok(all
            .into_iter()
            .filter(|p| active_ids.contains(&p.id))
            .collect())
    }

    async fn reconcile_active_tunnels(&self) -> anyhow::Result<()> {
        let active_profiles = self.load_active_profiles().await?;
        let plan = build_parallel_routing_plan(&active_profiles);
        let health = check_binary_health();

        if !active_profiles.is_empty() && !health.elevated_privileges {
            anyhow::bail!(
                "ELEVATION_REQUIRED: Administrator privileges are required to create VPN adapters and system routes. Click 'Enable Admin Daemon' in the top banner."
            );
        }

        for conflict in &plan.conflicts {
            self.push_log(format!("[Routing] {}", conflict.message))
                .await;
        }

        #[cfg(any(target_os = "android", target_os = "ios"))]
        {
            if let Some(ovpn_prof) = active_profiles
                .iter()
                .find(|p| p.protocol == ProtocolKind::OpenVpn)
            {
                anyhow::bail!(
                    "Profile '{}' uses OpenVPN which is not yet supported via mobile PacketTunnel/VpnService; use WireGuard/VLESS/VMess/Trojan/Shadowsocks on mobile.",
                    ovpn_prof.name
                );
            }
            if active_profiles.is_empty() {
                *self.mobile_payload.write().await = None;
            } else if let Some(ref sb_cfg) = plan.singbox_config {
                let config_json = serde_json::to_string_pretty(sb_cfg)?;
                let primary = active_profiles
                    .iter()
                    .find(|p| p.parallel_role == ParallelRole::PrimaryGateway)
                    .or_else(|| active_profiles.first());
                let (split_mode, split_apps, dns_servers) = match primary {
                    Some(p) => (
                        match p.split_tunnel.mode {
                            kestrel_core::SplitTunnelMode::Include => "include".to_string(),
                            kestrel_core::SplitTunnelMode::Exclude => "exclude".to_string(),
                        },
                        p.split_tunnel
                            .apps
                            .iter()
                            .filter(|a| a.enabled)
                            .map(|a| {
                                a.bundle_id
                                    .clone()
                                    .unwrap_or_else(|| a.process_name.clone())
                            })
                            .collect(),
                        p.dns.servers.clone(),
                    ),
                    None => ("exclude".to_string(), Vec::new(), Vec::new()),
                };
                *self.mobile_payload.write().await = Some(MobileTunnelPayload {
                    config_json,
                    split_mode,
                    split_apps,
                    dns_servers,
                });
                self.push_log("Prepared mobile sing-box configuration for native VPN service")
                    .await;
            }
        }

        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        {
            let creds = self.ephemeral_creds.read().await.clone();
            let events = {
                let mut sup = self.supervisor.write().await;
                sup.apply_plan(
                    &plan,
                    &active_profiles,
                    health.sing_box_path.as_deref(),
                    health.openvpn_path.as_deref(),
                    &creds,
                    Arc::clone(&self.logs),
                )
                .await?
            };

            for ev in events {
                self.push_log(ev).await;
            }
        }

        let mut next_states = HashMap::new();
        for assignment in &plan.assignments {
            if let Some(prof) = active_profiles
                .iter()
                .find(|p| p.id == assignment.profile_id)
            {
                let mut effective_iface = assignment.interface_name.clone();
                if prof.protocol == ProtocolKind::OpenVpn {
                    if let Some(ovpn_iface) = self.supervisor.read().await.openvpn_adapter_name(prof.id) {
                        effective_iface = ovpn_iface;
                    }
                } else if prof.protocol.uses_singbox() {
                    effective_iface = "tun-kestrel0".to_string();
                }

                let _ = self.platform.apply_tunnel_routes(assignment);
                let _ = self
                    .platform
                    .apply_split_dns(&assignment.interface_name, &prof.dns);

                let previous = self.tunnel_states.read().await.get(&prof.id).cloned();
                let info = ActiveTunnelInfo {
                    profile_id: prof.id,
                    profile_name: prof.name.clone(),
                    protocol: prof.protocol.clone(),
                    status: TunnelStatus::Connected,
                    interface_name: effective_iface,
                    assigned_ipv4: assignment.tun_cidr_v4.clone(),
                    parallel_role: assignment.effective_role,
                    routing_table_id: assignment.routing_table_id,
                    rx_bytes: previous.as_ref().map(|p| p.rx_bytes).unwrap_or(0),
                    tx_bytes: previous.as_ref().map(|p| p.tx_bytes).unwrap_or(0),
                    rx_bps: 0,
                    tx_bps: 0,
                    connected_since: previous
                        .as_ref()
                        .and_then(|p| p.connected_since)
                        .or_else(|| Some(Utc::now())),
                    last_error: None,
                };
                next_states.insert(prof.id, info);
            }
        }

        *self.tunnel_states.write().await = next_states;
        Ok(())
    }
}

fn update_singbox_tracker(
    tracker: &mut SingboxTrafficTracker,
    sb: &SingboxTrafficSnapshot,
    sb_profiles: &[(Uuid, ParallelRole)],
) {
    if sb_profiles.is_empty() {
        return;
    }

    if sb.download_total < tracker.last_total_rx || sb.upload_total < tracker.last_total_tx {
        tracker.last_total_rx = 0;
        tracker.last_total_tx = 0;
        tracker.conn_seen.clear();
    }

    let delta_total_rx = sb.download_total.saturating_sub(tracker.last_total_rx);
    let delta_total_tx = sb.upload_total.saturating_sub(tracker.last_total_tx);
    tracker.last_total_rx = sb.download_total;
    tracker.last_total_tx = sb.upload_total;

    if sb_profiles.len() == 1 {
        let only_id = sb_profiles[0].0;
        let entry = tracker.profile_totals.entry(only_id).or_insert((0, 0));
        entry.0 = entry.0.saturating_add(delta_total_rx);
        entry.1 = entry.1.saturating_add(delta_total_tx);
        return;
    }

    let valid_ids: std::collections::HashSet<Uuid> = sb_profiles.iter().map(|(id, _)| *id).collect();
    let mut next_seen = HashMap::with_capacity(sb.connections.len());
    let mut attributed_rx = 0u64;
    let mut attributed_tx = 0u64;

    for conn in &sb.connections {
        let matched = conn.chains.iter().find_map(|tag| {
            tag.strip_prefix("prof-")
                .and_then(|raw| Uuid::parse_str(raw).ok())
                .filter(|id| valid_ids.contains(id))
        });
        let Some(prof_id) = matched else {
            continue;
        };
        let (prev_rx, prev_tx) = tracker
            .conn_seen
            .get(&conn.id)
            .filter(|(id, _, _)| *id == prof_id)
            .map(|(_, rx, tx)| (*rx, *tx))
            .unwrap_or((0, 0));
        let d_rx = conn.download.saturating_sub(prev_rx);
        let d_tx = conn.upload.saturating_sub(prev_tx);
        let entry = tracker.profile_totals.entry(prof_id).or_insert((0, 0));
        entry.0 = entry.0.saturating_add(d_rx);
        entry.1 = entry.1.saturating_add(d_tx);
        attributed_rx = attributed_rx.saturating_add(d_rx);
        attributed_tx = attributed_tx.saturating_add(d_tx);
        next_seen.insert(conn.id.clone(), (prof_id, conn.download, conn.upload));
    }
    tracker.conn_seen = next_seen;

    let rem_rx = delta_total_rx.saturating_sub(attributed_rx);
    let rem_tx = delta_total_tx.saturating_sub(attributed_tx);
    if rem_rx > 0 || rem_tx > 0 {
        let fallback_id = sb_profiles
            .iter()
            .find(|(_, role)| *role == ParallelRole::PrimaryGateway)
            .unwrap_or(&sb_profiles[0])
            .0;
        let entry = tracker.profile_totals.entry(fallback_id).or_insert((0, 0));
        entry.0 = entry.0.saturating_add(rem_rx);
        entry.1 = entry.1.saturating_add(rem_tx);
    }
}
