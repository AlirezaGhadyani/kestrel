import { useState } from "react";
import {
  RefreshCw,
  CheckCircle2,
  AlertCircle,
  Terminal,
  Copy,
  Check,
  Download,
  Loader2,
} from "lucide-react";
import { kestrelApi } from "../api/kestrel";
import type { BinaryHealth, EngineKind, EngineUpdateInfo } from "../types/kestrel";

interface DiagnosticsViewProps {
  health: BinaryHealth | null;
  logs: string[];
  onRefresh: () => Promise<void>;
  onElevate?: () => Promise<void>;
  elevating?: boolean;
}

export function DiagnosticsView({
  health,
  logs,
  onRefresh,
  onElevate,
  elevating,
}: DiagnosticsViewProps) {
  const [copied, setCopied] = useState(false);
  const [updates, setUpdates] = useState<EngineUpdateInfo[]>([]);
  const [checkingUpdates, setCheckingUpdates] = useState(false);
  const [updatingEngine, setUpdatingEngine] = useState<EngineKind | null>(null);
  const [updateError, setUpdateError] = useState<string | null>(null);
  const [updateNotice, setUpdateNotice] = useState<string | null>(null);

  const handleCopy = async () => {
    if (logs.length === 0) return;
    await navigator.clipboard.writeText(logs.join("\n"));
    setCopied(true);
    window.setTimeout(() => setCopied(false), 1500);
  };

  const handleCheckUpdates = async () => {
    setCheckingUpdates(true);
    setUpdateError(null);
    setUpdateNotice(null);
    try {
      const list = await kestrelApi.checkEngineUpdates();
      setUpdates(list);
    } catch (err) {
      setUpdateError(err instanceof Error ? err.message : String(err));
    } finally {
      setCheckingUpdates(false);
    }
  };

  const handleUpdateEngine = async (engine: EngineKind) => {
    setUpdatingEngine(engine);
    setUpdateError(null);
    setUpdateNotice(null);
    try {
      const updated = await kestrelApi.updateEngine(engine);
      setUpdates((prev) => prev.map((u) => (u.engine === engine ? updated : u)));
      setUpdateNotice(updated.status_message ?? "Engine updated.");
      await onRefresh();
    } catch (err) {
      setUpdateError(err instanceof Error ? err.message : String(err));
    } finally {
      setUpdatingEngine(null);
    }
  };

  const singboxUpdate = updates.find((u) => u.engine === "sing_box");
  const openvpnUpdate = updates.find((u) => u.engine === "open_vpn");

  return (
    <div className="flex h-full flex-col">
      <div className="flex items-center justify-between border-b border-zinc-800/80 px-6 py-4">
        <div>
          <div className="flex items-center gap-2">
            <h1 className="text-base font-semibold text-zinc-100">
              Diagnostics & Engines
            </h1>
            {health?.app_version && (
              <span className="rounded border border-zinc-800 bg-zinc-900 px-1.5 py-0.5 font-mono text-[10px] text-zinc-400">
                v{health.app_version}
              </span>
            )}
          </div>
          <p className="text-xs text-zinc-400">
            Verify OS tunnel privileges, bundled/managed tunnel engines, updates, and daemon logs.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            disabled={checkingUpdates || Boolean(updatingEngine)}
            onClick={() => void handleCheckUpdates()}
            className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-3 py-1.5 text-xs font-medium text-emerald-300 transition hover:bg-emerald-500/20 disabled:opacity-50"
          >
            {checkingUpdates ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin" />
            ) : (
              <Download className="h-3.5 w-3.5" />
            )}
            {checkingUpdates ? "Checking..." : "Check Engine Updates"}
          </button>
          <button
            onClick={() => void onRefresh()}
            className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-800 bg-zinc-900 px-3 py-1.5 text-xs text-zinc-200 hover:border-zinc-700"
          >
            <RefreshCw className="h-3.5 w-3.5" />
            Refresh
          </button>
        </div>
      </div>

      <div className="flex-1 space-y-5 overflow-y-auto p-6">
        {updateError && (
          <div className="rounded-lg border border-red-500/30 bg-red-500/10 px-3 py-2 text-xs text-red-300">
            {updateError}
          </div>
        )}
        {updateNotice && (
          <div className="rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-3 py-2 text-xs text-emerald-300">
            {updateNotice}
          </div>
        )}

        <div className="grid gap-3 sm:grid-cols-3">
          <StatusCard
            title="sing-box Engine"
            badge={health?.sing_box_source ?? undefined}
            ok={Boolean(health?.sing_box_found)}
            subtitle={
              health?.sing_box_found
                ? health.sing_box_version || health.sing_box_path || "Ready"
                : "Not found"
            }
            detail={health?.sing_box_path ?? undefined}
            action={
              singboxUpdate ? (
                <EngineUpdateFooter
                  info={singboxUpdate}
                  updating={updatingEngine === "sing_box"}
                  onUpdate={() => void handleUpdateEngine("sing_box")}
                />
              ) : undefined
            }
          />
          <StatusCard
            title="OpenVPN Sidecar"
            badge={health?.openvpn_source ?? undefined}
            ok={Boolean(health?.openvpn_found)}
            subtitle={
              health?.openvpn_found
                ? health.openvpn_version || health.openvpn_path || "Ready"
                : "Not found"
            }
            detail={health?.openvpn_path ?? undefined}
            action={
              openvpnUpdate ? (
                <EngineUpdateFooter
                  info={openvpnUpdate}
                  updating={updatingEngine === "open_vpn"}
                  onUpdate={() => void handleUpdateEngine("open_vpn")}
                />
              ) : undefined
            }
          />
          <StatusCard
            title={`OS Privileges (${health?.platform ?? "unknown"})`}
            ok={Boolean(health?.elevated_privileges)}
            subtitle={
              health?.elevated_privileges
                ? "Elevated / Admin daemon active for TUN & routes"
                : "Unprivileged — elevate daemon for live TUN & routes"
            }
            action={
              !health?.elevated_privileges && onElevate ? (
                <button
                  disabled={elevating}
                  onClick={() => void onElevate()}
                  className="mt-2 rounded-md border border-amber-500/40 bg-amber-500/15 px-2.5 py-1 text-[11px] font-medium text-amber-200 hover:bg-amber-500/25 disabled:opacity-50"
                >
                  {elevating ? "Elevating..." : "Enable Admin Daemon"}
                </button>
              ) : undefined
            }
          />
        </div>

        <div className="space-y-2">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-1.5 text-[11px] font-medium uppercase tracking-wider text-zinc-500">
              <Terminal className="h-3.5 w-3.5" />
              Daemon Event Stream
            </div>
            {logs.length > 0 && (
              <button
                onClick={() => void handleCopy()}
                className="inline-flex items-center gap-1 rounded-md border border-zinc-800 bg-zinc-900 px-2 py-1 text-[11px] text-zinc-300 hover:border-zinc-700"
              >
                {copied ? (
                  <Check className="h-3 w-3 text-emerald-400" />
                ) : (
                  <Copy className="h-3 w-3" />
                )}
                {copied ? "Copied" : "Copy Logs"}
              </button>
            )}
          </div>
          <div className="h-80 overflow-y-auto rounded-xl border border-zinc-800 bg-zinc-950 p-4 font-mono text-xs text-zinc-300">
            {logs.length === 0 ? (
              <span className="text-zinc-600">No daemon events recorded yet.</span>
            ) : (
              logs.map((line, idx) => (
                <div key={idx} className="leading-relaxed">
                  {line}
                </div>
              ))
            )}
          </div>
        </div>
      </div>
    </div>
  );
}

function EngineUpdateFooter({
  info,
  updating,
  onUpdate,
}: {
  info: EngineUpdateInfo;
  updating: boolean;
  onUpdate: () => void;
}) {
  return (
    <div className="mt-2 flex items-center justify-between gap-2 border-t border-zinc-800/80 pt-2 text-[11px]">
      <span className="text-zinc-400">
        {info.latest_version
          ? info.update_available
            ? `Update available: v${info.latest_version}`
            : `Up to date (v${info.latest_version})`
          : info.status_message ?? "Checked"}
      </span>
      {info.update_available && info.can_auto_update && (
        <button
          disabled={updating}
          onClick={onUpdate}
          className="inline-flex items-center gap-1 rounded-md bg-emerald-500 px-2 py-1 text-[10px] font-semibold text-zinc-950 transition hover:bg-emerald-400 disabled:opacity-50"
        >
          {updating ? (
            <Loader2 className="h-3 w-3 animate-spin" />
          ) : (
            <Download className="h-3 w-3" />
          )}
          {updating ? "Updating..." : "Update"}
        </button>
      )}
    </div>
  );
}

function StatusCard({
  title,
  badge,
  ok,
  subtitle,
  detail,
  action,
}: {
  title: string;
  badge?: string;
  ok: boolean;
  subtitle: string;
  detail?: string;
  action?: React.ReactNode;
}) {
  return (
    <div className="rounded-xl border border-zinc-800/80 bg-zinc-900/45 p-4">
      <div className="flex items-center justify-between gap-2">
        <div className="flex items-center gap-1.5">
          <span className="text-xs font-medium text-zinc-200">{title}</span>
          {badge && (
            <span className="rounded bg-zinc-800 px-1.5 py-0.5 text-[9px] uppercase tracking-wide text-zinc-400">
              {badge}
            </span>
          )}
        </div>
        {ok ? (
          <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-400" />
        ) : (
          <AlertCircle className="h-4 w-4 shrink-0 text-amber-400" />
        )}
      </div>
      <p className="mt-1.5 truncate text-[11px] text-zinc-400" title={subtitle}>
        {subtitle}
      </p>
      {detail && (
        <p className="mt-1 truncate font-mono text-[10px] text-zinc-500" title={detail}>
          {detail}
        </p>
      )}
      {action}
    </div>
  );
}
