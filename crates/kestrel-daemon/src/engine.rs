use std::collections::{HashMap, HashSet, VecDeque};
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Result};
use kestrel_core::routing::{ParallelRoutingPlan, TunnelRouteAssignment};
use kestrel_core::{DnsConfig, OpenVpnConfig, Profile, ProtocolConfig, SplitTunnelMode};
use serde::Deserialize;
use tokio::fs;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::process::Child;
use tokio::sync::RwLock;
use tracing::info;
use uuid::Uuid;

#[cfg(target_os = "windows")]
use crate::platform::hidden_std_command;
use crate::platform::{current_platform, hidden_tokio_command, EndpointBypassRoute, PlatformNetwork};

struct ManagedProcess {
    child: Child,
    recent_lines: Arc<RwLock<VecDeque<String>>>,
    auth_file: Option<PathBuf>,
    status_file: Option<PathBuf>,
    bypass_routes: Vec<EndpointBypassRoute>,
    split_dns_tag: Option<String>,
    adapter_name: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct SingboxTrafficSnapshot {
    pub download_total: u64,
    pub upload_total: u64,
    pub connections: Vec<SingboxConnectionStat>,
}

#[derive(Debug, Clone)]
pub struct SingboxConnectionStat {
    pub id: String,
    pub chains: Vec<String>,
    pub download: u64,
    pub upload: u64,
}

/// Manages child tunnel engine processes (`sing-box` and `openvpn`).
pub struct EngineSupervisor {
    runtime_dir: PathBuf,
    platform: Arc<dyn PlatformNetwork>,
    singbox: Option<ManagedProcess>,
    openvpn_children: HashMap<Uuid, ManagedProcess>,
}

impl EngineSupervisor {
    pub fn new(runtime_dir: PathBuf) -> Self {
        Self {
            runtime_dir,
            platform: Arc::from(current_platform()),
            singbox: None,
            openvpn_children: HashMap::new(),
        }
    }

    pub async fn apply_plan(
        &mut self,
        plan: &ParallelRoutingPlan,
        active_profiles: &[Profile],
        singbox_bin: Option<&str>,
        openvpn_bin: Option<&str>,
        ephemeral_creds: &HashMap<Uuid, (String, String)>,
        log_sink: Arc<RwLock<VecDeque<String>>>,
    ) -> Result<Vec<String>> {
        fs::create_dir_all(&self.runtime_dir).await?;
        let mut events = Vec::new();

        // 1. Reconcile sing-box (handles WireGuard, VLESS, VMess, Trojan, Shadowsocks, Hysteria2 in parallel)
        self.stop_singbox().await;
        if let Some(sb_cfg) = &plan.singbox_config {
            let Some(bin) = singbox_bin else {
                bail!("sing-box binary not found on PATH. Install sing-box to connect WireGuard or V2Ray/Xray profiles.");
            };

            let cfg_path = self.runtime_dir.join("singbox-active.json");
            let json_text = serde_json::to_string_pretty(sb_cfg)?;
            fs::write(&cfg_path, json_text).await?;

            let mut child = hidden_tokio_command(bin)
                .arg("run")
                .arg("-c")
                .arg(&cfg_path)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .kill_on_drop(true)
                .spawn()?;

            let recent = spawn_log_capture(&mut child, "sing-box", Arc::clone(&log_sink));
            let mut proc = ManagedProcess {
                child,
                recent_lines: recent,
                auth_file: None,
                status_file: None,
                bypass_routes: Vec::new(),
                split_dns_tag: None,
                adapter_name: None,
            };

            if let Err(err) = verify_singbox_startup(&mut proc).await {
                let _ = proc.child.kill().await;
                return Err(err);
            }
            self.singbox = Some(proc);
            events.push(format!(
                "Started sing-box orchestrator using {}",
                cfg_path.display()
            ));
        }

        // 2. Reconcile OpenVPN sidecars (each .ovpn runs in its own parallel process)
        let desired_ovpn_ids: Vec<Uuid> = active_profiles
            .iter()
            .filter(|p| matches!(p.config, ProtocolConfig::OpenVpn(_)))
            .map(|p| p.id)
            .collect();

        let existing_ids: Vec<Uuid> = self.openvpn_children.keys().copied().collect();
        for id in existing_ids {
            if !desired_ovpn_ids.contains(&id) {
                if let Some(proc) = self.openvpn_children.remove(&id) {
                    cleanup_managed_process(self.platform.as_ref(), proc).await;
                    events.push(format!("Stopped OpenVPN tunnel {id}"));
                }
            }
        }

        for prof in active_profiles {
            if let ProtocolConfig::OpenVpn(ovpn) = &prof.config {
                if self.openvpn_children.contains_key(&prof.id) {
                    continue;
                }
                let assignment = plan
                    .assignments
                    .iter()
                    .find(|a| a.profile_id == prof.id);
                let msg = self
                    .start_openvpn_profile(
                        prof,
                        ovpn,
                        assignment,
                        openvpn_bin,
                        ephemeral_creds.get(&prof.id),
                        Arc::clone(&log_sink),
                    )
                    .await?;
                events.push(msg);
            }
        }

        Ok(events)
    }

    async fn start_openvpn_profile(
        &mut self,
        prof: &Profile,
        ovpn: &OpenVpnConfig,
        assignment: Option<&TunnelRouteAssignment>,
        openvpn_bin: Option<&str>,
        ephemeral_cred: Option<&(String, String)>,
        log_sink: Arc<RwLock<VecDeque<String>>>,
    ) -> Result<String> {
        let Some(bin) = openvpn_bin else {
            bail!(
                "OpenVPN CLI (openvpn.exe) was not found. Note: 'OpenVPN Connect' does not include the CLI binary — install OpenVPN Community Edition (winget install OpenVPNTechnologies.OpenVPN) to connect .ovpn profiles."
            );
        };

        let needs_creds = ovpn.requires_auth || raw_ovpn_has_auth_user_pass(&ovpn.raw_ovpn);
        let auth_file = if needs_creds {
            let user = ephemeral_cred
                .map(|(u, _)| u.as_str())
                .or(ovpn.username.as_deref())
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let pass_owned = ephemeral_cred
                .map(|(_, p)| p.clone())
                .or_else(|| ovpn.password.clone())
                .filter(|s| !s.is_empty());
            match (user, pass_owned) {
                (Some(u), Some(p)) => {
                    let auth_path = self.runtime_dir.join(format!("ovpn-{}.auth", prof.id));
                    fs::write(&auth_path, format!("{u}\n{p}\n")).await?;
                    Some(auth_path)
                }
                _ => {
                    bail!(
                        "AUTH_REQUIRED: OpenVPN profile '{}' requires a username and password.",
                        prof.name
                    );
                }
            }
        } else {
            None
        };

        let ovpn_path = self.runtime_dir.join(format!("ovpn-{}.ovpn", prof.id));
        let mut content = sanitize_ovpn_auth(&ovpn.raw_ovpn);

        if let Some(ref auth_path) = auth_file {
            let normalized = auth_path.to_string_lossy().replace('\\', "/");
            content.push_str(&format!("\nauth-user-pass \"{normalized}\"\nauth-nocache\n"));
        }

        if let Some(assign) = assignment {
            if assign.openvpn_route_nopull {
                content.push_str(
                    "\n# Kestrel parallel coexistence: protect primary default gateway without dropping pushed IP/DNS\n\
                     pull-filter ignore \"redirect-gateway\"\n\
                     pull-filter ignore \"route 0.0.0.0\"\n\
                     pull-filter ignore \"route-ipv6\"\n",
                );
                if prof.split_tunnel.enabled && prof.split_tunnel.mode == SplitTunnelMode::Include {
                    content.push_str("pull-filter ignore \"route \"\n");
                    for cidr in &prof.split_tunnel.cidrs {
                        if let Some((net, mask)) = cidr_to_net_mask(cidr) {
                            content.push_str(&format!("route {net} {mask}\n"));
                        }
                    }
                }
            }
            #[cfg(not(target_os = "windows"))]
            content.push_str(&format!("\ndev {}\n", assign.interface_name));
        }
        if !raw_ovpn_has_verb(&content) {
            content.push_str("\nverb 3\n");
        }

        let status_file = self.runtime_dir.join(format!("ovpn-{}.status", prof.id));
        let _ = fs::remove_file(&status_file).await;
        let normalized_status = status_file.to_string_lossy().replace('\\', "/");
        content.push_str(&format!("\nstatus \"{normalized_status}\" 2\nstatus-version 1\n"));

        #[cfg(target_os = "windows")]
        let selected_tap = {
            let mut in_use: HashSet<String> = self
                .openvpn_children
                .values()
                .filter_map(|p| p.adapter_name.as_ref().map(|n| n.to_ascii_lowercase()))
                .collect();
            for s in self.platform.sample_interface_traffic() {
                in_use.insert(s.name.to_ascii_lowercase());
            }
            if !self.openvpn_children.is_empty() || !in_use.is_empty() {
                match ensure_free_windows_tap_adapter(bin, &in_use) {
                    Ok(Some((tap_name, created))) => {
                        if created {
                            push_daemon_log(
                                &log_sink,
                                format!("[kestrel] Created parallel TAP-Windows adapter '{tap_name}'"),
                            )
                            .await;
                        }
                        if !raw_ovpn_has_directive(&content, "dev-node") {
                            content.push_str(&format!("\ndev-node \"{tap_name}\"\n"));
                        }
                        if !raw_ovpn_has_directive(&content, "disable-dco") {
                            content.push_str("disable-dco\n");
                        }
                        Some(tap_name)
                    }
                    Ok(None) => None,
                    Err(e) => {
                        push_daemon_log(
                            &log_sink,
                            format!("[kestrel] Parallel TAP adapter check notice: {e}"),
                        )
                        .await;
                        None
                    }
                }
            } else {
                None
            }
        };
        #[cfg(not(target_os = "windows"))]
        let selected_tap: Option<String> = None;

        fs::write(&ovpn_path, content).await?;

        // Ensure OpenVPN control/data packets to its remote server bypass any active default-route
        // VPN (external WireGuard or Kestrel's own primary gateway) via the physical LAN gateway.
        self.platform.cleanup_stale_openvpn_routes();
        let remote_ips = resolve_openvpn_remote_ips(ovpn).await;
        let bypass_routes = self.platform.ensure_endpoint_bypass_routes(&remote_ips);
        for route in &bypass_routes {
            push_daemon_log(
                &log_sink,
                format!(
                    "[kestrel] Added endpoint bypass {}/32 via {}",
                    route.destination_ip, route.gateway
                ),
            )
            .await;
        }

        let mut child = match hidden_tokio_command(bin)
            .arg("--config")
            .arg(&ovpn_path)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
        {
            Ok(c) => c,
            Err(err) => {
                cleanup_auth_file(&auth_file).await;
                cleanup_auth_file(&Some(status_file)).await;
                self.platform.clear_endpoint_bypass_routes(&bypass_routes);
                return Err(err.into());
            }
        };

        let recent = spawn_log_capture(
            &mut child,
            &format!("openvpn:{}", prof.name),
            Arc::clone(&log_sink),
        );
        let mut proc = ManagedProcess {
            child,
            recent_lines: recent,
            auth_file,
            status_file: Some(status_file),
            bypass_routes,
            split_dns_tag: None,
            adapter_name: None,
        };

        if let Err(err) = verify_openvpn_startup(&mut proc, &prof.name).await {
            let all_lines = read_all_recent(&proc.recent_lines).await;
            cleanup_managed_process(self.platform.as_ref(), proc).await;
            if !all_lines
                .to_ascii_lowercase()
                .contains("peer connection initiated")
            {
                if let Some(blocker) = self.platform.detect_blocking_external_vpn() {
                    bail!("{blocker} ({err})");
                }
            }
            return Err(err);
        }

        let all_lines = read_all_recent(&proc.recent_lines).await;
        proc.adapter_name = extract_openvpn_adapter_name(&all_lines).or(selected_tap);
        if let Some(pushed_dns) = parse_openvpn_pushed_split_dns(&all_lines) {
            let tag = format!("ovpn-{}", prof.id);
            let _ = self.platform.apply_split_dns(&tag, &pushed_dns);
            push_daemon_log(
                &log_sink,
                format!(
                    "[kestrel] Applied NRPT split-DNS for [{}] -> [{}]",
                    pushed_dns.search_domains.join(", "),
                    pushed_dns.servers.join(", ")
                ),
            )
            .await;
            proc.split_dns_tag = Some(tag);
        }

        self.openvpn_children.insert(prof.id, proc);
        info!(profile = %prof.name, "Started OpenVPN sidecar");
        Ok(format!("Started OpenVPN tunnel '{}'", prof.name))
    }

    pub fn openvpn_adapter_name(&self, profile_id: Uuid) -> Option<String> {
        self.openvpn_children
            .get(&profile_id)
            .and_then(|p| p.adapter_name.clone())
    }

    pub async fn sample_openvpn_traffic(&self) -> HashMap<Uuid, (u64, u64)> {
        let mut out = HashMap::new();
        for (id, proc) in &self.openvpn_children {
            if let Some(ref path) = proc.status_file {
                if let Ok(raw) = fs::read_to_string(path).await {
                    if let Some((rx, tx)) = parse_openvpn_status_counters(&raw) {
                        out.insert(*id, (rx, tx));
                    }
                }
            }
        }
        out
    }

    pub async fn sample_singbox_traffic(&self) -> Option<SingboxTrafficSnapshot> {
        self.singbox.as_ref()?;
        fetch_singbox_clash_connections().await
    }

    /// Poll running processes to detect asynchronous crashes, route failures, or auth failures.
    pub async fn collect_exited(&mut self) -> (Option<String>, HashMap<Uuid, String>) {
        let mut sb_err = None;
        if let Some(ref mut proc) = self.singbox {
            if let Ok(Some(status)) = proc.child.try_wait() {
                let tail = read_recent_summary(&proc.recent_lines).await;
                sb_err = Some(classify_singbox_failure(&tail, &status.to_string()));
            }
        }
        if sb_err.is_some() {
            self.singbox = None;
        }

        let mut ovpn_errors = HashMap::new();
        let ids: Vec<Uuid> = self.openvpn_children.keys().copied().collect();
        for id in ids {
            let mut exited_msg = None;
            if let Some(proc) = self.openvpn_children.get_mut(&id) {
                if let Ok(Some(status)) = proc.child.try_wait() {
                    let tail = read_recent_summary(&proc.recent_lines).await;
                    exited_msg = Some(classify_openvpn_failure(&tail, &status.to_string()));
                } else {
                    let tail = read_recent_summary(&proc.recent_lines).await;
                    if let Some(err) = detect_openvpn_runtime_error(&tail) {
                        let _ = proc.child.kill().await;
                        exited_msg = Some(err);
                    }
                }
            }
            if let Some(msg) = exited_msg {
                if let Some(proc) = self.openvpn_children.remove(&id) {
                    cleanup_managed_process(self.platform.as_ref(), proc).await;
                }
                ovpn_errors.insert(id, msg);
            }
        }

        (sb_err, ovpn_errors)
    }

    async fn stop_singbox(&mut self) {
        if let Some(mut proc) = self.singbox.take() {
            let _ = proc.child.kill().await;
            let _ = tokio::time::timeout(Duration::from_millis(500), proc.child.wait()).await;
        }
    }

    pub async fn stop_all(&mut self) {
        self.stop_singbox().await;
        for (_, proc) in self.openvpn_children.drain() {
            cleanup_managed_process(self.platform.as_ref(), proc).await;
        }
    }
}

fn spawn_log_capture(
    child: &mut Child,
    label: &str,
    global_sink: Arc<RwLock<VecDeque<String>>>,
) -> Arc<RwLock<VecDeque<String>>> {
    let recent = Arc::new(RwLock::new(VecDeque::with_capacity(200)));
    if let Some(stdout) = child.stdout.take() {
        spawn_stream_reader(stdout, label.to_string(), Arc::clone(&recent), Arc::clone(&global_sink));
    }
    if let Some(stderr) = child.stderr.take() {
        spawn_stream_reader(stderr, label.to_string(), Arc::clone(&recent), global_sink);
    }
    recent
}

fn spawn_stream_reader<R: tokio::io::AsyncRead + Unpin + Send + 'static>(
    reader: R,
    label: String,
    recent: Arc<RwLock<VecDeque<String>>>,
    global_sink: Arc<RwLock<VecDeque<String>>>,
) {
    tokio::spawn(async move {
        let mut lines = BufReader::new(reader).lines();
        while let Ok(Some(line)) = lines.next_line().await {
            let trimmed = strip_ansi(line.trim());
            if trimmed.is_empty() {
                continue;
            }
            {
                let mut r = recent.write().await;
                if r.len() >= 200 {
                    r.pop_front();
                }
                r.push_back(trimmed.clone());
            }
            {
                let mut g = global_sink.write().await;
                if g.len() >= 1500 {
                    g.pop_front();
                }
                g.push_back(format!("[{label}] {trimmed}"));
            }
        }
    });
}

async fn verify_singbox_startup(proc: &mut ManagedProcess) -> Result<()> {
    for _ in 0..50 {
        tokio::time::sleep(Duration::from_millis(40)).await;
        if let Some(status) = proc.child.try_wait()? {
            let tail = read_recent_summary(&proc.recent_lines).await;
            bail!("{}", classify_singbox_failure(&tail, &status.to_string()));
        }
        let tail = read_recent_summary(&proc.recent_lines).await;
        let lower = tail.to_ascii_lowercase();
        if lower.contains("fatal")
            || lower.contains("access is denied")
            || lower.contains("elevation")
            || lower.contains("administrator")
        {
            bail!("{}", classify_singbox_failure(&tail, "startup error"));
        }
        if lower.contains("sing-box started")
            || tokio::time::timeout(
                Duration::from_millis(30),
                TcpStream::connect("127.0.0.1:19090"),
            )
            .await
            .is_ok_and(|res| res.is_ok())
        {
            return Ok(());
        }
    }
    Ok(())
}

async fn verify_openvpn_startup(proc: &mut ManagedProcess, profile_name: &str) -> Result<()> {
    for _ in 0..200 {
        tokio::time::sleep(Duration::from_millis(150)).await;
        let all_lines = read_all_recent(&proc.recent_lines).await;
        if let Some(status) = proc.child.try_wait()? {
            bail!("{}", classify_openvpn_failure(&all_lines, &status.to_string()));
        }
        if let Some(err) = detect_openvpn_runtime_error(&all_lines) {
            bail!("{err}");
        }
        let lower = all_lines.to_ascii_lowercase();
        if lower.contains("initialization sequence completed") {
            return Ok(());
        }
    }
    let tail = read_recent_summary(&proc.recent_lines).await;
    bail!(
        "OpenVPN '{}' did not complete connection within 30s ({})",
        profile_name,
        if tail.is_empty() {
            "check server address, port, and Diagnostics logs".to_string()
        } else {
            tail
        }
    );
}

async fn read_all_recent(recent: &Arc<RwLock<VecDeque<String>>>) -> String {
    let guard = recent.read().await;
    guard.iter().cloned().collect::<Vec<_>>().join(" | ")
}

async fn read_recent_summary(recent: &Arc<RwLock<VecDeque<String>>>) -> String {
    let guard = recent.read().await;
    guard
        .iter()
        .rev()
        .take(5)
        .cloned()
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect::<Vec<_>>()
        .join(" | ")
}

fn classify_singbox_failure(tail: &str, exit_status: &str) -> String {
    let lower = tail.to_ascii_lowercase();
    if lower.contains("access is denied")
        || lower.contains("permission denied")
        || lower.contains("operation not permitted")
        || lower.contains("elevation")
        || lower.contains("administrator")
    {
        return format!(
            "sing-box requires Administrator privileges to create the TUN adapter. Click 'Enable Admin Daemon' in the banner above. ({tail})"
        );
    }
    if tail.is_empty() {
        format!("sing-box exited ({exit_status})")
    } else {
        format!("sing-box failed ({exit_status}): {tail}")
    }
}

fn detect_openvpn_runtime_error(logs: &str) -> Option<String> {
    let lower = logs.to_ascii_lowercase();
    if lower.contains("auth_failed") {
        return Some(
            "OpenVPN authentication failed (AUTH_FAILED): check your username and password."
                .to_string(),
        );
    }
    if lower.contains("access is denied")
        || lower.contains("permission denied")
        || lower.contains("operation not permitted")
    {
        return Some(
            "OpenVPN connected to server, but failed to configure system routes (Access denied). Click 'Enable Admin Daemon' in the top banner to run with Administrator privileges."
                .to_string(),
        );
    }
    for segment in logs.split(['\n', '|']) {
        let seg_lower = segment.to_ascii_lowercase();
        if (seg_lower.contains("route addition failed")
            || seg_lower.contains("windows route add command failed"))
            && !seg_lower.contains("succeeded")
            && !seg_lower.contains("the object already exists")
            && !seg_lower.contains("status=5010")
            && !seg_lower.contains("file exists")
        {
            return Some(format!("OpenVPN route setup failed: {}", segment.trim()));
        }
    }
    if lower.contains("all tap-windows adapters on this system are currently in use")
        || lower.contains("there are no tap-windows adapters")
        || lower.contains("cannot open tun/tap")
    {
        return Some(
            "OpenVPN could not open a TAP/TUN adapter (another OpenVPN instance may be using it, or privileges are missing)."
                .to_string(),
        );
    }
    if lower.contains("exiting due to fatal error") {
        return Some(format!("OpenVPN fatal error: {logs}"));
    }
    None
}

fn classify_openvpn_failure(tail: &str, exit_status: &str) -> String {
    if let Some(err) = detect_openvpn_runtime_error(tail) {
        return err;
    }
    let lower = tail.to_ascii_lowercase();
    if lower.contains("options error:") {
        return format!("OpenVPN configuration error: {tail}");
    }
    if lower.contains("tap-windows")
        || lower.contains("wintun")
        || lower.contains("permission")
        || lower.contains("privilege")
    {
        return format!("OpenVPN requires Administrator privileges or a TAP/Wintun driver: {tail}");
    }
    if tail.is_empty() {
        format!("OpenVPN exited immediately ({exit_status}). Check Diagnostics logs.")
    } else {
        format!("OpenVPN failed ({exit_status}): {tail}")
    }
}

fn raw_ovpn_has_auth_user_pass(raw: &str) -> bool {
    raw.lines().any(|l| {
        let t = l.trim();
        t.eq_ignore_ascii_case("auth-user-pass")
            || t.to_ascii_lowercase().starts_with("auth-user-pass ")
            || t.eq_ignore_ascii_case("<auth-user-pass>")
    })
}

fn sanitize_ovpn_auth(raw: &str) -> String {
    let mut out = Vec::new();
    let mut skip_block = false;
    for line in raw.lines() {
        let t = line.trim();
        if t.eq_ignore_ascii_case("<auth-user-pass>") {
            skip_block = true;
            continue;
        }
        if t.eq_ignore_ascii_case("</auth-user-pass>") {
            skip_block = false;
            continue;
        }
        if skip_block {
            continue;
        }
        if t.eq_ignore_ascii_case("auth-user-pass")
            || t.to_ascii_lowercase().starts_with("auth-user-pass ")
            || t.eq_ignore_ascii_case("auth-nocache")
        {
            continue;
        }
        out.push(line);
    }
    out.join("\n")
}

async fn push_daemon_log(global_sink: &Arc<RwLock<VecDeque<String>>>, line: String) {
    let mut sink = global_sink.write().await;
    if sink.len() >= 1500 {
        sink.pop_front();
    }
    sink.push_back(line);
}

async fn cleanup_managed_process(platform: &dyn PlatformNetwork, mut proc: ManagedProcess) {
    let is_openvpn = proc.auth_file.is_some() || !proc.bypass_routes.is_empty();
    let _ = proc.child.kill().await;
    cleanup_auth_file(&proc.auth_file).await;
    cleanup_auth_file(&proc.status_file).await;
    if let Some(ref tag) = proc.split_dns_tag {
        let _ = platform.clear_split_dns(tag);
    }
    platform.clear_endpoint_bypass_routes(&proc.bypass_routes);
    if is_openvpn {
        platform.cleanup_stale_openvpn_routes();
    }
}

#[derive(Deserialize)]
struct ClashConnectionsApi {
    #[serde(rename = "downloadTotal", default)]
    download_total: u64,
    #[serde(rename = "uploadTotal", default)]
    upload_total: u64,
    #[serde(default)]
    connections: Vec<ClashConnectionEntry>,
}

#[derive(Deserialize)]
struct ClashConnectionEntry {
    id: String,
    #[serde(default)]
    chains: Vec<String>,
    #[serde(default)]
    download: u64,
    #[serde(default)]
    upload: u64,
}

async fn fetch_singbox_clash_connections() -> Option<SingboxTrafficSnapshot> {
    let mut stream = tokio::time::timeout(
        Duration::from_millis(400),
        TcpStream::connect("127.0.0.1:19090"),
    )
    .await
    .ok()?
    .ok()?;
    let req = b"GET /connections HTTP/1.1\r\nHost: 127.0.0.1:19090\r\nConnection: close\r\n\r\n";
    tokio::time::timeout(Duration::from_millis(400), stream.write_all(req))
        .await
        .ok()?
        .ok()?;
    let mut raw = Vec::new();
    tokio::time::timeout(Duration::from_millis(600), stream.read_to_end(&mut raw))
        .await
        .ok()?
        .ok()?;
    let body = decode_http_response_body(&raw)?;
    let parsed: ClashConnectionsApi = serde_json::from_slice(&body).ok()?;
    Some(SingboxTrafficSnapshot {
        download_total: parsed.download_total,
        upload_total: parsed.upload_total,
        connections: parsed
            .connections
            .into_iter()
            .map(|c| SingboxConnectionStat {
                id: c.id,
                chains: c.chains,
                download: c.download,
                upload: c.upload,
            })
            .collect(),
    })
}

fn decode_http_response_body(raw: &[u8]) -> Option<Vec<u8>> {
    let raw_str = std::str::from_utf8(raw).ok()?;
    let (headers, rest) = raw_str.split_once("\r\n\r\n")?;
    let is_chunked = headers
        .lines()
        .any(|l| l.to_ascii_lowercase().contains("transfer-encoding: chunked"));
    if !is_chunked {
        return Some(rest.as_bytes().to_vec());
    }
    let mut out = Vec::new();
    let mut cursor = rest;
    loop {
        let (size_line, after_size) = cursor.split_once("\r\n")?;
        let hex = size_line.split(';').next()?.trim();
        let len = usize::from_str_radix(hex, 16).ok()?;
        if len == 0 {
            break;
        }
        if after_size.len() < len {
            return None;
        }
        out.extend_from_slice(&after_size.as_bytes()[..len]);
        cursor = after_size[len..].strip_prefix("\r\n").unwrap_or(&after_size[len..]);
    }
    Some(out)
}

fn parse_openvpn_status_counters(raw: &str) -> Option<(u64, u64)> {
    let mut tcp_rx = None;
    let mut tcp_tx = None;
    let mut tun_rx = None;
    let mut tun_tx = None;
    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some((key, val)) = trimmed.split_once(',') {
            let Ok(num) = val.trim().parse::<u64>() else {
                continue;
            };
            match key.trim() {
                "TCP/UDP read bytes" => tcp_rx = Some(num),
                "TCP/UDP write bytes" => tcp_tx = Some(num),
                // OpenVPN writes decrypted packets to TUN/TAP (received from server)
                // and reads outbound packets from TUN/TAP (sent to server).
                "TUN/TAP write bytes" => tun_rx = Some(num),
                "TUN/TAP read bytes" => tun_tx = Some(num),
                _ => {}
            }
        }
    }
    match (tcp_rx.or(tun_rx), tcp_tx.or(tun_tx)) {
        (Some(rx), Some(tx)) => Some((rx, tx)),
        _ => None,
    }
}

fn extract_openvpn_adapter_name(logs: &str) -> Option<String> {
    for segment in logs.split(['\n', '|']) {
        let lower = segment.to_ascii_lowercase();
        if (lower.contains("tap-windows") || lower.contains("dco") || lower.contains("tun/tap") || lower.contains("wintun"))
            && lower.contains("device [")
            && lower.contains("opened")
        {
            if let Some(start) = segment.find('[') {
                if let Some(rel_end) = segment[start + 1..].find(']') {
                    let name = segment[start + 1..start + 1 + rel_end].trim();
                    if !name.is_empty() {
                        return Some(name.to_string());
                    }
                }
            }
        }
    }
    None
}

fn raw_ovpn_has_verb(raw: &str) -> bool {
    raw_ovpn_has_directive(raw, "verb")
}

fn raw_ovpn_has_directive(raw: &str, directive: &str) -> bool {
    raw.lines().any(|line| {
        let trimmed = line.trim();
        !trimmed.starts_with('#')
            && !trimmed.starts_with(';')
            && trimmed
                .split_whitespace()
                .next()
                .map(|k| k.eq_ignore_ascii_case(directive))
                == Some(true)
    })
}

#[cfg(any(target_os = "windows", test))]
fn parse_openvpn_show_adapters(output: &str) -> Vec<(String, String)> {
    let mut adapters = Vec::new();
    for line in output.lines() {
        let trimmed = line.trim();
        let Some(rest) = trimmed.strip_prefix('\'') else {
            continue;
        };
        let Some(end_quote) = rest.find('\'') else {
            continue;
        };
        let name = rest[..end_quote].trim().to_string();
        let driver = rest[end_quote + 1..]
            .split_whitespace()
            .last()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if !name.is_empty() && !driver.is_empty() {
            adapters.push((name, driver));
        }
    }
    adapters
}

#[cfg(target_os = "windows")]
fn ensure_free_windows_tap_adapter(
    openvpn_bin: &str,
    in_use_lower: &HashSet<String>,
) -> Result<Option<(String, bool)>> {
    let out = hidden_std_command(openvpn_bin).arg("--show-adapters").output()?;
    if !out.status.success() {
        return Ok(None);
    }
    let adapters = parse_openvpn_show_adapters(&String::from_utf8_lossy(&out.stdout));
    if let Some((free_name, _)) = adapters
        .iter()
        .find(|(name, driver)| driver == "tap-windows6" && !in_use_lower.contains(&name.to_ascii_lowercase()))
    {
        return Ok(Some((free_name.clone(), false)));
    }

    let tapctl = std::path::Path::new(openvpn_bin)
        .parent()
        .map(|d| d.join("tapctl.exe"))
        .filter(|p| p.exists())
        .ok_or_else(|| anyhow::anyhow!("tapctl.exe not found next to openvpn.exe"))?;

    let existing_names: HashSet<String> = adapters
        .iter()
        .map(|(n, _)| n.to_ascii_lowercase())
        .collect();
    let mut idx = 2usize;
    let new_name = loop {
        let candidate = format!("Kestrel-TAP-{idx}");
        if !existing_names.contains(&candidate.to_ascii_lowercase()) {
            break candidate;
        }
        idx += 1;
    };

    let create_out = hidden_std_command(&tapctl.to_string_lossy())
        .args(["create", "--hwid", r"root\tap0901", "--name", &new_name])
        .output()?;
    if !create_out.status.success() {
        let err = String::from_utf8_lossy(&create_out.stderr);
        let stdout = String::from_utf8_lossy(&create_out.stdout);
        bail!("tapctl create failed: {} {}", err.trim(), stdout.trim());
    }
    Ok(Some((new_name, true)))
}

fn parse_openvpn_pushed_split_dns(logs: &str) -> Option<DnsConfig> {
    let mut servers = Vec::new();
    let mut search_domains = Vec::new();
    for line in logs.split(['\n', '|']) {
        let Some(idx) = line.find("PUSH_REPLY") else {
            continue;
        };
        let payload = line[idx..].trim_end_matches(['\'', '"', ' ']);
        for token in payload.split(',') {
            let trimmed = token.trim().trim_matches(['\'', '"']);
            let parts: Vec<&str> = trimmed.split_whitespace().collect();
            if parts.len() >= 3 && parts[0].eq_ignore_ascii_case("dhcp-option") {
                if parts[1].eq_ignore_ascii_case("DNS") {
                    let ip = parts[2].trim().to_string();
                    if !servers.contains(&ip) {
                        servers.push(ip);
                    }
                } else if parts[1].eq_ignore_ascii_case("DOMAIN-ROUTE")
                    || parts[1].eq_ignore_ascii_case("DOMAIN")
                {
                    let domain = parts[2].trim().trim_start_matches(['.', '~']).to_string();
                    if !domain.is_empty()
                        && domain.parse::<std::net::IpAddr>().is_err()
                        && !search_domains.contains(&domain)
                    {
                        search_domains.push(domain);
                    }
                }
            }
        }
    }
    if servers.is_empty() || search_domains.is_empty() {
        None
    } else {
        // Drop public resolvers (e.g. 8.8.8.8) when private/internal OpenVPN DNS servers
        // are present so scoped corporate domains never fall back to public DNS.
        let private_servers: Vec<String> = servers
            .iter()
            .filter(|s| {
                !matches!(
                    s.as_str(),
                    "8.8.8.8" | "8.8.4.4" | "1.1.1.1" | "1.0.0.1" | "9.9.9.9"
                )
            })
            .cloned()
            .collect();
        let effective_servers = if private_servers.is_empty() {
            servers
        } else {
            private_servers
        };
        Some(DnsConfig {
            servers: effective_servers,
            search_domains,
            block_quic: false,
        })
    }
}

fn extract_openvpn_remote_hosts(ovpn: &OpenVpnConfig) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut hosts = Vec::new();
    let primary = ovpn.remote_host.trim();
    if !primary.is_empty() && seen.insert(primary.to_ascii_lowercase()) {
        hosts.push(primary.to_string());
    }

    let mut in_inline_block = false;
    for raw_line in ovpn.raw_ovpn.lines() {
        let trimmed = raw_line.trim();
        if trimmed.starts_with('<') && trimmed.ends_with('>') {
            in_inline_block = !trimmed.starts_with("</");
            continue;
        }
        if in_inline_block || trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        if parts.next().map(|k| k.eq_ignore_ascii_case("remote")) == Some(true) {
            if let Some(host) = parts.next() {
                let host_clean = host.trim_matches('"').trim();
                if !host_clean.is_empty() && seen.insert(host_clean.to_ascii_lowercase()) {
                    hosts.push(host_clean.to_string());
                }
            }
        }
    }
    hosts
}

async fn resolve_openvpn_remote_ips(ovpn: &OpenVpnConfig) -> Vec<Ipv4Addr> {
    let mut seen = HashSet::new();
    let mut ips = Vec::new();
    for host in extract_openvpn_remote_hosts(ovpn) {
        if let Ok(ip) = host.parse::<Ipv4Addr>() {
            if is_routable_bypass_ipv4(ip) && seen.insert(ip) {
                ips.push(ip);
            }
            continue;
        }
        if let Ok(Ok(addrs)) =
            tokio::time::timeout(Duration::from_secs(2), tokio::net::lookup_host((host.as_str(), 0))).await
        {
            for addr in addrs {
                if let std::net::SocketAddr::V4(v4) = addr {
                    let ip = *v4.ip();
                    if is_routable_bypass_ipv4(ip) && seen.insert(ip) {
                        ips.push(ip);
                    }
                }
            }
        }
    }
    ips
}

fn is_routable_bypass_ipv4(ip: Ipv4Addr) -> bool {
    !ip.is_unspecified() && !ip.is_loopback() && !ip.is_multicast() && !ip.is_link_local()
}

async fn cleanup_auth_file(path: &Option<PathBuf>) {
    if let Some(p) = path {
        let _ = fs::remove_file(p).await;
    }
}

fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' && chars.peek() == Some(&'[') {
            chars.next();
            for next in chars.by_ref() {
                if next.is_ascii_alphabetic() {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn cidr_to_net_mask(cidr: &str) -> Option<(String, String)> {
    let (ip, prefix) = cidr.split_once('/')?;
    let bits: u32 = prefix.parse().ok()?;
    if bits > 32 {
        return None;
    }
    let mask_u32 = if bits == 0 { 0 } else { !0u32 << (32 - bits) };
    let octets = mask_u32.to_be_bytes();
    Some((
        ip.to_string(),
        format!("{}.{}.{}.{}", octets[0], octets[1], octets[2], octets[3]),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ignores_non_fatal_pushed_dhcp_option_error_while_running() {
        let log = "Peer Connection Initiated | Options error: --dhcp-option: unknown option type 'DOMAIN-ROUTE' | open_tun | tap-windows6 device [Local Area Connection 3] opened";
        assert!(detect_openvpn_runtime_error(log).is_none());
    }

    #[test]
    fn catches_route_access_denied_and_auth_failed() {
        assert!(detect_openvpn_runtime_error("ROUTE: route addition failed using CreateIpForwardEntry: Access is denied").is_some());
        assert!(detect_openvpn_runtime_error("AUTH: Received control message: AUTH_FAILED").is_some());
        assert!(detect_openvpn_runtime_error("ROUTE: route addition failed using CreateIpForwardEntry: The object already exists. [status=5010 if_index=23] | Initialization Sequence Completed With Errors").is_none());
        assert!(detect_openvpn_runtime_error("ROUTE: CreateIpForwardEntry succeeded with dwForwardMetric1=25 and dwForwardType=4 | Initialization Sequence Completed").is_none());
    }

    #[test]
    fn extracts_openvpn_remote_hosts_outside_inline_blocks() {
        let cfg = OpenVpnConfig {
            remote_host: "77.238.121.75".into(),
            remote_port: 11600,
            proto: "udp4".into(),
            dev: "tun".into(),
            cipher: None,
            auth: None,
            requires_auth: true,
            username: None,
            password: None,
            raw_ovpn: "# remote 1.2.3.4 1194\nremote 77.238.121.75 11600 udp4\nremote backup.example.com 443 tcp\n<ca>\nremote 9.9.9.9\n</ca>\n".into(),
        };
        assert_eq!(
            extract_openvpn_remote_hosts(&cfg),
            vec!["77.238.121.75".to_string(), "backup.example.com".to_string()]
        );
    }

    #[test]
    fn parses_pushed_domain_route_split_dns() {
        let log = "PUSH: Received control message: 'PUSH_REPLY,route 172.30.47.0 255.255.255.0,dhcp-option DOMAIN simra.cloud,dhcp-option DOMAIN-ROUTE ~simra.cloud,dhcp-option DNS 172.30.47.205,dhcp-option DNS 172.30.7.1' | Initialization Sequence Completed";
        let dns = parse_openvpn_pushed_split_dns(log).expect("expected split DNS");
        assert_eq!(dns.search_domains, vec!["simra.cloud".to_string()]);
        assert_eq!(
            dns.servers,
            vec!["172.30.47.205".to_string(), "172.30.7.1".to_string()]
        );
    }

    #[test]
    fn extracts_openvpn_adapter_name_from_logs() {
        let log = "open_tun | tap-windows6 device [Local Area Connection 3] opened | Initialization Sequence Completed";
        assert_eq!(
            extract_openvpn_adapter_name(log).as_deref(),
            Some("Local Area Connection 3")
        );
    }

    #[test]
    fn parses_openvpn_status_file_asymmetric_counters() {
        let status = "OpenVPN STATISTICS\nUpdated,2026-12-11 20:55:00\nTUN/TAP read bytes,12000\nTUN/TAP write bytes,950000\nTCP/UDP read bytes,1024000\nTCP/UDP write bytes,18500\nEND\n";
        assert_eq!(parse_openvpn_status_counters(status), Some((1_024_000, 18_500)));
    }

    #[test]
    fn decodes_chunked_clash_api_response() {
        let payload = "{\"downloadTotal\":76006295,\"uploadTotal\":3796030,\"connections\":[]}";
        let raw = format!(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{}\r\n0\r\n\r\n",
            payload.len(),
            payload
        );
        let decoded = decode_http_response_body(raw.as_bytes()).expect("chunked body");
        assert_eq!(String::from_utf8(decoded).unwrap(), payload);
    }

    #[test]
    fn parses_openvpn_show_adapters_and_skips_ip_domains() {
        let out = "Available adapters [name, GUID, driver]:\n'Local Area Connection 3' {62739B14-7DF8-4061-86F1-D3D7F925DF0F} tap-windows6\n'OpenVPN Data Channel Offload' {6894B5D3-E405-4014-8866-A2B9F652FA78} ovpn-dco\n";
        assert_eq!(
            parse_openvpn_show_adapters(out),
            vec![
                ("Local Area Connection 3".to_string(), "tap-windows6".to_string()),
                ("OpenVPN Data Channel Offload".to_string(), "ovpn-dco".to_string()),
            ]
        );
        let log = "PUSH: Received control message: 'PUSH_REPLY,dhcp-option DOMAIN 8.8.8.8,dhcp-option DNS 8.8.8.8'";
        assert!(parse_openvpn_pushed_split_dns(log).is_none());
    }
}
