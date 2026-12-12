import { useState } from "react";
import {
  Plus,
  Search,
  SlidersHorizontal,
  Trash2,
  ShieldCheck,
  GitFork,
  KeyRound,
  AlertCircle,
  Loader2,
  ArrowDown,
  ArrowUp,
  Pencil,
  Check,
  X,
} from "lucide-react";
import {
  PROTOCOL_LABELS,
  type ActiveTunnelInfo,
  type Profile,
} from "../types/kestrel";

function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return "0 B";
  const units = ["B", "KB", "MB", "GB", "TB"];
  let idx = 0;
  let value = bytes;
  while (value >= 1024 && idx < units.length - 1) {
    value /= 1024;
    idx += 1;
  }
  return `${value >= 10 || idx === 0 ? value.toFixed(0) : value.toFixed(1)} ${units[idx]}`;
}

function formatRate(bps: number): string {
  return `${formatBytes(bps)}/s`;
}

interface TunnelsViewProps {
  profiles: Profile[];
  activeTunnels: ActiveTunnelInfo[];
  pendingActions: Record<string, "connecting" | "disconnecting">;
  onToggleConnect: (profileId: string, currentlyActive: boolean) => Promise<void>;
  onOpenImport: () => void;
  onEditSplitTunnel: (profileId: string) => void;
  onEditCredentials: (profile: Profile) => void;
  onRenameProfile: (profileId: string, name: string) => Promise<void>;
  onDeleteProfile: (profileId: string) => Promise<void>;
}

export function TunnelsView({
  profiles,
  activeTunnels,
  pendingActions,
  onToggleConnect,
  onOpenImport,
  onEditSplitTunnel,
  onEditCredentials,
  onRenameProfile,
  onDeleteProfile,
}: TunnelsViewProps) {
  const [query, setQuery] = useState("");
  const [editingId, setEditingId] = useState<string | null>(null);
  const [editingName, setEditingName] = useState("");
  const [savingRename, setSavingRename] = useState(false);

  const activeMap = new Map(activeTunnels.map((t) => [t.profile_id, t]));

  const filtered = profiles.filter(
    (p) =>
      p.name.toLowerCase().includes(query.toLowerCase()) ||
      PROTOCOL_LABELS[p.protocol].toLowerCase().includes(query.toLowerCase())
  );

  const handleToggle = async (id: string, isActive: boolean) => {
    await onToggleConnect(id, isActive);
  };

  const startRename = (prof: Profile) => {
    setEditingId(prof.id);
    setEditingName(prof.name);
  };

  const cancelRename = () => {
    setEditingId(null);
    setEditingName("");
  };

  const commitRename = async (profileId: string) => {
    const trimmed = editingName.trim();
    if (!trimmed) {
      cancelRename();
      return;
    }
    setSavingRename(true);
    try {
      await onRenameProfile(profileId, trimmed);
      setEditingId(null);
      setEditingName("");
    } finally {
      setSavingRename(false);
    }
  };

  return (
    <div className="flex h-full flex-col">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-zinc-800/80 px-6 py-4">
        <div>
          <h1 className="text-base font-semibold text-zinc-100">Tunnels</h1>
          <p className="text-xs text-zinc-400">
            Toggle multiple profiles simultaneously — Kestrel isolates interfaces and routes automatically.
          </p>
        </div>

        <div className="flex items-center gap-2.5">
          <div className="relative">
            <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-zinc-500" />
            <input
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Filter profiles..."
              className="w-52 rounded-lg border border-zinc-800 bg-zinc-900/90 py-1.5 pl-8 pr-3 text-xs text-zinc-200 placeholder:text-zinc-500 focus:border-emerald-500/60 focus:outline-none"
            />
          </div>
          <button
            onClick={onOpenImport}
            className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-500 px-3 py-1.5 text-xs font-semibold text-zinc-950 transition hover:bg-emerald-400"
          >
            <Plus className="h-3.5 w-3.5" />
            Add Tunnel
          </button>
        </div>
      </div>

      <div className="flex-1 overflow-y-auto p-6">
        {filtered.length === 0 ? (
          <div className="flex h-64 flex-col items-center justify-center rounded-xl border border-dashed border-zinc-800 bg-zinc-900/30 text-center">
            <ShieldCheck className="mb-2 h-8 w-8 text-zinc-600" />
            <p className="text-sm font-medium text-zinc-300">
              No matching profiles
            </p>
            <p className="mt-1 text-xs text-zinc-500">
              Import a WireGuard .conf, OpenVPN .ovpn, or VLESS/VMess/Trojan/SS URI.
            </p>
          </div>
        ) : (
          <div className="grid gap-3">
            {filtered.map((prof) => {
              const active = activeMap.get(prof.id);
              const pendingAction = pendingActions[prof.id];
              const isPending = Boolean(pendingAction);
              const isConnected = active?.status === "connected";
              const isError = active?.status === "error" && !isPending;
              const isOpenVpn = prof.protocol === "open_vpn";
              const isEditing = editingId === prof.id;
              const hasSavedAuth = Boolean(
                prof.config.username && prof.config.password
              );
              const endpoint =
                (prof.config.endpoint as string | undefined) ||
                (prof.config.server
                  ? `${prof.config.server}:${prof.config.port}`
                  : undefined) ||
                (prof.config.remote_host
                  ? `${prof.config.remote_host}:${prof.config.remote_port}`
                  : "Custom Endpoint");

              return (
                <div
                  key={prof.id}
                  className={`group flex items-center justify-between rounded-xl border px-4 py-3.5 transition ${
                    isPending
                      ? "border-amber-500/40 bg-amber-500/[0.04]"
                      : isError
                        ? "border-red-500/40 bg-red-500/[0.04]"
                        : isConnected
                          ? "border-emerald-500/40 bg-emerald-500/[0.04]"
                          : "border-zinc-800/80 bg-zinc-900/45 hover:border-zinc-700"
                  }`}
                >
                  <div className="min-w-0 flex-1 space-y-1.5">
                    <div className="flex flex-wrap items-center gap-2">
                      {isPending ? (
                        <Loader2 className="h-3 w-3 shrink-0 animate-spin text-amber-400" />
                      ) : (
                        <span
                          className={`h-2 w-2 shrink-0 rounded-full ${
                            isError
                              ? "bg-red-400"
                              : isConnected
                                ? "bg-emerald-400 shadow-[0_0_8px_#10b981]"
                                : "bg-zinc-600"
                          }`}
                        />
                      )}

                      {isEditing ? (
                        <div className="flex items-center gap-1.5">
                          <input
                            type="text"
                            autoFocus
                            value={editingName}
                            disabled={savingRename}
                            onChange={(e) => setEditingName(e.target.value)}
                            onKeyDown={(e) => {
                              if (e.key === "Enter") {
                                e.preventDefault();
                                void commitRename(prof.id);
                              } else if (e.key === "Escape") {
                                cancelRename();
                              }
                            }}
                            className="w-48 rounded-md border border-emerald-500/60 bg-zinc-950 px-2 py-0.5 text-xs font-medium text-zinc-100 focus:outline-none"
                          />
                          <button
                            type="button"
                            disabled={savingRename}
                            onClick={() => void commitRename(prof.id)}
                            title="Save name"
                            className="rounded p-1 text-emerald-400 hover:bg-emerald-500/15"
                          >
                            <Check className="h-3.5 w-3.5" />
                          </button>
                          <button
                            type="button"
                            disabled={savingRename}
                            onClick={cancelRename}
                            title="Cancel rename"
                            className="rounded p-1 text-zinc-400 hover:bg-zinc-800 hover:text-zinc-200"
                          >
                            <X className="h-3.5 w-3.5" />
                          </button>
                        </div>
                      ) : (
                        <div className="flex items-center gap-1.5 min-w-0">
                          <span
                            onDoubleClick={() => startRename(prof)}
                            title="Double-click to rename"
                            className="truncate text-sm font-medium text-zinc-100"
                          >
                            {prof.name}
                          </span>
                          <button
                            type="button"
                            onClick={() => startRename(prof)}
                            title="Rename VPN profile"
                            className="rounded p-1 text-zinc-500 opacity-0 transition hover:bg-zinc-800 hover:text-zinc-200 group-hover:opacity-100 focus:opacity-100"
                          >
                            <Pencil className="h-3 w-3" />
                          </button>
                        </div>
                      )}

                      <span className="rounded-md border border-zinc-700/80 bg-zinc-800/80 px-1.5 py-0.5 text-[10px] font-medium uppercase tracking-wide text-zinc-300">
                        {PROTOCOL_LABELS[prof.protocol]}
                      </span>
                      <span
                        className={`rounded-md px-1.5 py-0.5 text-[10px] font-medium ${
                          prof.parallel_role === "primary_gateway"
                            ? "bg-sky-500/10 text-sky-300 border border-sky-500/20"
                            : "bg-amber-500/10 text-amber-300 border border-amber-500/20"
                        }`}
                      >
                        {prof.parallel_role === "primary_gateway"
                          ? "Primary Gateway"
                          : "Scoped Parallel"}
                      </span>
                      {isPending && (
                        <span className="inline-flex items-center gap-1 rounded-md border border-amber-500/30 bg-amber-500/15 px-1.5 py-0.5 text-[10px] font-medium text-amber-200">
                          {pendingAction === "disconnecting"
                            ? "Disconnecting..."
                            : "Connecting..."}
                        </span>
                      )}
                    </div>

                    <div className="flex flex-wrap items-center gap-3 pl-4.5 text-xs text-zinc-400">
                      <span className="font-mono text-[11px] text-zinc-400">
                        {endpoint}
                      </span>
                      {prof.split_tunnel.enabled && (
                        <span className="inline-flex items-center gap-1 text-[11px] text-zinc-400">
                          <GitFork className="h-3 w-3 text-emerald-400" />
                          Split ({prof.split_tunnel.mode}):{" "}
                          {prof.split_tunnel.apps.length} apps,{" "}
                          {prof.split_tunnel.cidrs.length} CIDRs,{" "}
                          {prof.split_tunnel.domains.length} domains
                        </span>
                      )}
                      {isConnected && active && (
                        <>
                          <span className="font-mono text-[11px] text-emerald-400">
                            {active.interface_name} · {active.assigned_ipv4} · table{" "}
                            {active.routing_table_id}
                          </span>
                          <span className="inline-flex items-center gap-2.5 rounded-md border border-zinc-800 bg-zinc-950/70 px-2 py-0.5 font-mono text-[11px] tabular-nums">
                            <span
                              className="inline-flex items-center gap-1 text-emerald-300"
                              title="Total received / download speed"
                            >
                              <ArrowDown className="h-3 w-3" />
                              {formatBytes(active.rx_bytes)}
                              <span className="text-zinc-500">
                                ({formatRate(active.rx_bps)})
                              </span>
                            </span>
                            <span className="text-zinc-700">|</span>
                            <span
                              className="inline-flex items-center gap-1 text-sky-300"
                              title="Total sent / upload speed"
                            >
                              <ArrowUp className="h-3 w-3" />
                              {formatBytes(active.tx_bytes)}
                              <span className="text-zinc-500">
                                ({formatRate(active.tx_bps)})
                              </span>
                            </span>
                          </span>
                        </>
                      )}
                      {isError && active?.last_error && (
                        <span className="inline-flex items-center gap-1 text-[11px] text-red-300">
                          <AlertCircle className="h-3 w-3 shrink-0" />
                          {active.last_error}
                        </span>
                      )}
                    </div>
                  </div>

                  <div className="flex items-center gap-2 pl-4">
                    {isOpenVpn && (
                      <button
                        onClick={() => onEditCredentials(prof)}
                        title="Edit saved OpenVPN username & password"
                        className="inline-flex items-center gap-1 rounded-lg border border-zinc-800 bg-zinc-900 px-2.5 py-1.5 text-xs text-zinc-300 transition hover:border-zinc-700 hover:text-zinc-100"
                      >
                        <KeyRound className="h-3.5 w-3.5" />
                        <span className="hidden sm:inline">
                          {hasSavedAuth ? "Auth" : "Credentials"}
                        </span>
                      </button>
                    )}

                    <button
                      onClick={() => onEditSplitTunnel(prof.id)}
                      title="Configure split tunneling"
                      className="inline-flex items-center gap-1 rounded-lg border border-zinc-800 bg-zinc-900 px-2.5 py-1.5 text-xs text-zinc-300 transition hover:border-zinc-700 hover:text-zinc-100"
                    >
                      <SlidersHorizontal className="h-3.5 w-3.5" />
                      <span className="hidden sm:inline">Split Rules</span>
                    </button>

                    <button
                      onClick={() => void onDeleteProfile(prof.id)}
                      title="Delete profile"
                      className="rounded-lg p-1.5 text-zinc-500 transition hover:bg-red-500/10 hover:text-red-400"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>

                    <button
                      type="button"
                      disabled={isPending}
                      onClick={() => void handleToggle(prof.id, isConnected)}
                      aria-label={isConnected ? "Disconnect" : "Connect"}
                      className={`relative ml-1 inline-flex h-6 w-11 shrink-0 cursor-pointer items-center rounded-full border transition ${
                        isPending
                          ? "border-amber-400/50 bg-amber-500/70"
                          : isConnected
                            ? "border-emerald-400/50 bg-emerald-500"
                            : "border-zinc-700 bg-zinc-800"
                      } ${isPending ? "cursor-wait opacity-70" : ""}`}
                    >
                      <span
                        className={`inline-block h-4 w-4 transform rounded-full bg-white shadow-sm transition ${
                          isConnected ? "translate-x-6" : "translate-x-1"
                        }`}
                      />
                    </button>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
}
