export type ProtocolKind =
  | "wire_guard"
  | "open_vpn"
  | "vless"
  | "vmess"
  | "trojan"
  | "shadowsocks"
  | "hysteria2"
  | "socks5"
  | "custom";

export type SplitTunnelMode = "exclude" | "include";
export type ParallelRole = "primary_gateway" | "scoped_only";
export type TunnelStatus =
  | "disconnected"
  | "connecting"
  | "connected"
  | "disconnecting"
  | "error";

export interface AppRule {
  id: string;
  display_name: string;
  process_name: string;
  executable_path: string | null;
  bundle_id: string | null;
  enabled: boolean;
}

export interface SplitTunnelConfig {
  enabled: boolean;
  mode: SplitTunnelMode;
  bypass_lan: boolean;
  apps: AppRule[];
  cidrs: string[];
  domains: string[];
}

export interface DnsConfig {
  servers: string[];
  search_domains: string[];
  block_quic: boolean;
}

export interface Profile {
  id: string;
  name: string;
  group: string | null;
  protocol: ProtocolKind;
  config: Record<string, unknown>;
  split_tunnel: SplitTunnelConfig;
  parallel_role: ParallelRole;
  priority: number;
  dns: DnsConfig;
  auto_connect: boolean;
  created_at: string;
  updated_at: string;
}

export interface ActiveTunnelInfo {
  profile_id: string;
  profile_name: string;
  protocol: ProtocolKind;
  status: TunnelStatus;
  interface_name: string;
  assigned_ipv4: string;
  parallel_role: ParallelRole;
  routing_table_id: number;
  rx_bytes: number;
  tx_bytes: number;
  rx_bps: number;
  tx_bps: number;
  connected_since: string | null;
  last_error: string | null;
}

export type EngineKind = "sing_box" | "open_vpn";

export interface EngineUpdateInfo {
  engine: EngineKind;
  installed_version: string | null;
  latest_version: string | null;
  update_available: boolean;
  source: string;
  asset_name: string | null;
  download_url: string | null;
  download_size: number | null;
  can_auto_update: boolean;
  status_message: string | null;
}

export interface BinaryHealth {
  sing_box_found: boolean;
  sing_box_version: string | null;
  sing_box_path: string | null;
  sing_box_source?: string | null;
  openvpn_found: boolean;
  openvpn_version: string | null;
  openvpn_path: string | null;
  openvpn_source?: string | null;
  platform: string;
  elevated_privileges: boolean;
  app_version?: string;
}

export interface InstalledAppInfo {
  name: string;
  process_name: string;
  executable_path: string | null;
  bundle_id: string | null;
}

export interface TunnelRouteAssignment {
  profile_id: string;
  profile_name: string;
  protocol: ProtocolKind;
  interface_name: string;
  tun_cidr_v4: string;
  routing_table_id: number;
  fwmark: number;
  windows_metric: number;
  effective_role: ParallelRole;
  priority: number;
  split_summary: string;
  openvpn_route_nopull: boolean;
}

export interface RoutingConflict {
  severity: "info" | "warning";
  profile_id: string;
  profile_name: string;
  message: string;
}

export interface ParallelRoutingPlan {
  assignments: TunnelRouteAssignment[];
  conflicts: RoutingConflict[];
  singbox_config: Record<string, unknown> | null;
}

export const PROTOCOL_LABELS: Record<ProtocolKind, string> = {
  wire_guard: "WireGuard",
  open_vpn: "OpenVPN",
  vless: "VLESS",
  vmess: "VMess",
  trojan: "Trojan",
  shadowsocks: "Shadowsocks",
  hysteria2: "Hysteria2",
  socks5: "SOCKS5",
  custom: "Custom",
};
