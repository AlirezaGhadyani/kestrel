import { invoke } from "@tauri-apps/api/core";
import type {
  ActiveTunnelInfo,
  BinaryHealth,
  EngineKind,
  EngineUpdateInfo,
  InstalledAppInfo,
  ParallelRole,
  ParallelRoutingPlan,
  Profile,
  SplitTunnelConfig,
} from "../types/kestrel";

const isTauri = () =>
  typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;

// Browser-only demo state so `npm run dev` can preview the full UX outside Tauri.
const demoProfiles: Profile[] = [
  {
    id: "11111111-1111-4111-8111-111111111111",
    name: "Frankfurt Core (WireGuard)",
    group: "Primary",
    protocol: "wire_guard",
    config: { type: "wire_guard", endpoint: "185.199.108.10:51820" },
    split_tunnel: {
      enabled: true,
      mode: "exclude",
      bypass_lan: true,
      apps: [],
      cidrs: ["192.168.0.0/16"],
      domains: ["local"],
    },
    parallel_role: "primary_gateway",
    priority: 10,
    dns: { servers: ["1.1.1.1"], search_domains: [], block_quic: false },
    auto_connect: false,
    created_at: new Date().toISOString(),
    updated_at: new Date().toISOString(),
  },
  {
    id: "22222222-2222-4222-8222-222222222222",
    name: "Edge Reality (VLESS)",
    group: "Streaming",
    protocol: "vless",
    config: { type: "v2_ray", server: "edge.kestrel.example", port: 443 },
    split_tunnel: {
      enabled: true,
      mode: "include",
      bypass_lan: true,
      apps: [
        {
          id: "app-ff",
          display_name: "Firefox",
          process_name: "firefox",
          executable_path: null,
          bundle_id: null,
          enabled: true,
        },
      ],
      cidrs: [],
      domains: ["ifconfig.me", "example.org"],
    },
    parallel_role: "scoped_only",
    priority: 20,
    dns: { servers: ["9.9.9.9"], search_domains: ["example.org"], block_quic: false },
    auto_connect: false,
    created_at: new Date().toISOString(),
    updated_at: new Date().toISOString(),
  },
  {
    id: "33333333-3333-4333-8333-333333333333",
    name: "Corp VPC (OpenVPN)",
    group: "Work",
    protocol: "open_vpn",
    config: { type: "open_vpn", remote_host: "vpn.corp.internal", remote_port: 1194 },
    split_tunnel: {
      enabled: true,
      mode: "include",
      bypass_lan: true,
      apps: [],
      cidrs: ["10.42.0.0/16"],
      domains: ["corp.internal"],
    },
    parallel_role: "scoped_only",
    priority: 30,
    dns: { servers: ["10.42.0.2"], search_domains: ["corp.internal"], block_quic: false },
    auto_connect: false,
    created_at: new Date().toISOString(),
    updated_at: new Date().toISOString(),
  },
];

let demoActiveIds = new Set<string>([
  "11111111-1111-4111-8111-111111111111",
  "22222222-2222-4222-8222-222222222222",
]);
let demoLogs = [
  "[02:00:01] Kestrel browser preview initialized",
  "[02:00:02] Parallel tunnel plan active: tun-kestrel0 (Primary) + tun-kestrel1 (Scoped)",
];

function buildDemoActive(): ActiveTunnelInfo[] {
  return demoProfiles
    .filter((p) => demoActiveIds.has(p.id))
    .sort((a, b) => a.priority - b.priority)
    .map((p, idx) => ({
      profile_id: p.id,
      profile_name: p.name,
      protocol: p.protocol,
      status: "connected",
      interface_name: `tun-kestrel${idx}`,
      assigned_ipv4: `172.19.0.${idx * 4 + 1}/30`,
      parallel_role: idx === 0 ? p.parallel_role : "scoped_only",
      routing_table_id: 1001 + idx,
      rx_bytes: 12_400_000 + idx * 3_200_000,
      tx_bytes: 2_100_000 + idx * 800_000,
      rx_bps: 420_000,
      tx_bps: 95_000,
      connected_since: new Date().toISOString(),
      last_error: null,
    }));
}

export const kestrelApi = {
  async getHealth(): Promise<BinaryHealth> {
    if (isTauri()) return invoke("get_health");
    return {
      sing_box_found: false,
      sing_box_version: null,
      sing_box_path: null,
      openvpn_found: false,
      openvpn_version: null,
      openvpn_path: null,
      platform: "browser-preview",
      elevated_privileges: false,
    };
  },

  async listProfiles(): Promise<Profile[]> {
    if (isTauri()) return invoke("list_profiles");
    return [...demoProfiles];
  },

  async importProfileRaw(
    name: string | null,
    raw: string,
    username?: string | null,
    password?: string | null
  ): Promise<Profile> {
    if (isTauri())
      return invoke("import_profile_raw", {
        name,
        raw,
        username: username ?? null,
        password: password ?? null,
      });
    const protocol = raw.includes("[Interface]")
      ? "wire_guard"
      : raw.startsWith("vless://")
        ? "vless"
        : raw.startsWith("vmess://")
          ? "vmess"
          : raw.startsWith("trojan://")
            ? "trojan"
            : raw.startsWith("ss://")
              ? "shadowsocks"
              : "open_vpn";
    const created: Profile = {
      id: crypto.randomUUID(),
      name: name?.trim() || `Imported ${protocol.toUpperCase()}`,
      group: null,
      protocol,
      config: { type: protocol, raw },
      split_tunnel: {
        enabled: false,
        mode: "exclude",
        bypass_lan: true,
        apps: [],
        cidrs: [],
        domains: [],
      },
      parallel_role: "primary_gateway",
      priority: 100,
      dns: { servers: ["1.1.1.1"], search_domains: [], block_quic: false },
      auto_connect: false,
      created_at: new Date().toISOString(),
      updated_at: new Date().toISOString(),
    };
    demoProfiles.push(created);
    demoLogs.push(`[preview] Imported profile '${created.name}'`);
    return created;
  },

  async updateOpenVpnAuth(
    profileId: string,
    username: string,
    password: string
  ): Promise<Profile> {
    if (isTauri())
      return invoke("update_openvpn_auth", {
        profileId,
        username,
        password,
      });
    const found = demoProfiles.find((p) => p.id === profileId);
    if (!found) throw new Error("Profile not found");
    found.config = {
      ...found.config,
      username,
      password,
    };
    return { ...found };
  },

  async renameProfile(profileId: string, name: string): Promise<Profile> {
    if (isTauri()) return invoke("rename_profile", { profileId, name });
    const found = demoProfiles.find((p) => p.id === profileId);
    if (!found) throw new Error("Profile not found");
    found.name = name.trim();
    found.updated_at = new Date().toISOString();
    demoLogs.push(`[preview] Renamed profile to '${found.name}'`);
    return { ...found };
  },

  async deleteProfile(profileId: string): Promise<void> {
    if (isTauri()) return invoke("delete_profile", { profileId });
    const idx = demoProfiles.findIndex((p) => p.id === profileId);
    if (idx >= 0) demoProfiles.splice(idx, 1);
    demoActiveIds.delete(profileId);
  },

  async connectProfile(
    profileId: string,
    username?: string | null,
    password?: string | null
  ): Promise<ActiveTunnelInfo[]> {
    if (isTauri())
      return invoke("connect_profile", {
        profileId,
        username: username ?? null,
        password: password ?? null,
      });
    demoActiveIds.add(profileId);
    demoLogs.push(`[preview] Connected profile ${profileId}`);
    return buildDemoActive();
  },

  async disconnectProfile(profileId: string): Promise<ActiveTunnelInfo[]> {
    if (isTauri()) return invoke("disconnect_profile", { profileId });
    demoActiveIds.delete(profileId);
    demoLogs.push(`[preview] Disconnected profile ${profileId}`);
    return buildDemoActive();
  },

  async disconnectAll(): Promise<void> {
    if (isTauri()) return invoke("disconnect_all");
    demoActiveIds.clear();
    demoLogs.push("[preview] Disconnected all tunnels");
  },

  async getActiveTunnels(): Promise<ActiveTunnelInfo[]> {
    if (isTauri()) return invoke("get_active_tunnels");
    return buildDemoActive();
  },

  async updateSplitTunnel(
    profileId: string,
    splitTunnel: SplitTunnelConfig
  ): Promise<Profile> {
    if (isTauri())
      return invoke("update_split_tunnel", { profileId, splitTunnel });
    const found = demoProfiles.find((p) => p.id === profileId);
    if (!found) throw new Error("Profile not found");
    found.split_tunnel = splitTunnel;
    return { ...found };
  },

  async updateParallelPolicy(
    profileId: string,
    parallelRole: ParallelRole,
    priority: number
  ): Promise<Profile> {
    if (isTauri())
      return invoke("update_parallel_policy", {
        profileId,
        parallelRole,
        priority,
      });
    const found = demoProfiles.find((p) => p.id === profileId);
    if (!found) throw new Error("Profile not found");
    found.parallel_role = parallelRole;
    found.priority = priority;
    return { ...found };
  },

  async previewRoutingPlan(): Promise<ParallelRoutingPlan> {
    if (isTauri()) return invoke("preview_routing_plan");
    const active = demoProfiles
      .filter((p) => demoActiveIds.has(p.id))
      .sort((a, b) => a.priority - b.priority);
    let primarySeen = false;
    const conflicts: ParallelRoutingPlan["conflicts"] = [];
    const assignments = active.map((p, idx) => {
      let role = p.parallel_role;
      if (role === "primary_gateway") {
        if (primarySeen) {
          role = "scoped_only";
          conflicts.push({
            severity: "warning",
            profile_id: p.id,
            profile_name: p.name,
            message: `'${p.name}' automatically scoped so parallel primary gateway isn't overwritten.`,
          });
        } else {
          primarySeen = true;
        }
      }
      return {
        profile_id: p.id,
        profile_name: p.name,
        protocol: p.protocol,
        interface_name: `tun-kestrel${idx}`,
        tun_cidr_v4: `172.19.0.${idx * 4 + 1}/30`,
        routing_table_id: 1001 + idx,
        fwmark: 0x1001 + idx,
        windows_metric: 15 + idx * 10,
        effective_role: role,
        priority: p.priority,
        split_summary: p.split_tunnel.enabled
          ? `${p.split_tunnel.mode}: ${p.split_tunnel.apps.length} apps, ${p.split_tunnel.cidrs.length} CIDRs, ${p.split_tunnel.domains.length} domains`
          : "Full tunnel",
        openvpn_route_nopull:
          p.protocol === "open_vpn" && role === "scoped_only",
      };
    });
    return {
      assignments,
      conflicts,
      singbox_config: {
        note: "Compiled sing-box config available in native Rust runtime",
        active_outbounds: assignments.map((a) => a.profile_name),
      },
    };
  },

  async getLogs(limit = 150): Promise<string[]> {
    if (isTauri()) return invoke("get_logs", { limit });
    return [...demoLogs].slice(-limit);
  },

  async listInstalledApps(): Promise<InstalledAppInfo[]> {
    if (isTauri()) return invoke("list_installed_apps");
    return [
      { name: "Firefox", process_name: "firefox", executable_path: null, bundle_id: null },
      { name: "Google Chrome", process_name: "chrome", executable_path: null, bundle_id: null },
      { name: "Visual Studio Code", process_name: "code", executable_path: null, bundle_id: null },
      { name: "cURL", process_name: "curl", executable_path: null, bundle_id: null },
    ];
  },

  async startElevatedDaemon(): Promise<BinaryHealth> {
    if (isTauri()) return invoke("start_elevated_daemon");
    return this.getHealth();
  },

  async checkEngineUpdates(): Promise<EngineUpdateInfo[]> {
    if (isTauri()) return invoke("check_engine_updates");
    return [
      {
        engine: "sing_box",
        installed_version: "1.14.4",
        latest_version: "1.14.9",
        update_available: true,
        source: "bundled",
        asset_name: "sing-box-1.14.9-preview.zip",
        download_url: null,
        download_size: null,
        can_auto_update: false,
        status_message: "Browser preview",
      },
    ];
  },

  async updateEngine(engine: EngineKind): Promise<EngineUpdateInfo> {
    if (isTauri()) return invoke("update_engine", { engine });
    throw new Error("Engine updates require desktop runtime.");
  },
};
