import { useState } from "react";
import { Plus, X, AppWindow, Globe, Network, Check } from "lucide-react";
import type {
  InstalledAppInfo,
  Profile,
  SplitTunnelConfig,
  SplitTunnelMode,
} from "../types/kestrel";

interface SplitTunnelViewProps {
  profiles: Profile[];
  selectedProfileId: string | null;
  installedApps: InstalledAppInfo[];
  onSelectProfile: (id: string) => void;
  onSaveSplitTunnel: (
    profileId: string,
    config: SplitTunnelConfig
  ) => Promise<void>;
}

const IPV4_RE =
  /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;

function normalizeCidr(raw: string): string | null {
  const s = raw.trim();
  if (!s) return null;
  if (s.includes("/")) {
    const [ip, prefixStr] = s.split("/");
    const prefix = Number(prefixStr);
    if (!Number.isInteger(prefix)) return null;
    if (IPV4_RE.test(ip) && prefix >= 0 && prefix <= 32) return `${ip}/${prefix}`;
    if (ip.includes(":") && prefix >= 0 && prefix <= 128) return `${ip}/${prefix}`;
    return null;
  }
  if (IPV4_RE.test(s)) return `${s}/32`;
  if (s.includes(":")) return `${s}/128`;
  return null;
}

function normalizeDomain(raw: string): string | null {
  const cleaned = raw
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, "")
    .replace(/\/.*$/, "")
    .replace(/:\d+$/, "");
  if (!cleaned || /\s/.test(cleaned) || cleaned === "*" || cleaned === "*.") {
    return null;
  }
  return cleaned;
}

export function SplitTunnelView({
  profiles,
  selectedProfileId,
  installedApps,
  onSelectProfile,
  onSaveSplitTunnel,
}: SplitTunnelViewProps) {
  const profile =
    profiles.find((p) => p.id === selectedProfileId) ?? profiles[0] ?? null;

  const [tab, setTab] = useState<"apps" | "cidrs" | "domains">("apps");
  const [newProcess, setNewProcess] = useState("");
  const [newCidr, setNewCidr] = useState("");
  const [newDomain, setNewDomain] = useState("");
  const [inputError, setInputError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);

  if (!profile) {
    return (
      <div className="flex h-full items-center justify-center text-xs text-zinc-500">
        Add a tunnel profile first to configure per-profile split tunneling.
      </div>
    );
  }

  const st = profile.split_tunnel;

  const commit = async (next: SplitTunnelConfig) => {
    setSaving(true);
    setInputError(null);
    try {
      await onSaveSplitTunnel(profile.id, next);
    } finally {
      setSaving(false);
    }
  };

  const addApp = (name: string, processName: string, execPath: string | null) => {
    const clean = processName.trim();
    if (!clean || st.apps.some((a) => a.process_name === clean)) return;
    void commit({
      ...st,
      enabled: true,
      apps: [
        ...st.apps,
        {
          id: crypto.randomUUID(),
          display_name: name || clean,
          process_name: clean,
          executable_path: execPath,
          bundle_id: null,
          enabled: true,
        },
      ],
    });
    setNewProcess("");
  };

  const addCidr = () => {
    const normalized = normalizeCidr(newCidr);
    if (!normalized) {
      setInputError("Enter a valid IP or CIDR (e.g. 10.42.0.0/16 or 1.1.1.1).");
      return;
    }
    if (st.cidrs.includes(normalized)) {
      setNewCidr("");
      return;
    }
    void commit({ ...st, enabled: true, cidrs: [...st.cidrs, normalized] });
    setNewCidr("");
  };

  const addDomain = () => {
    const parts = newDomain
      .split(",")
      .map(normalizeDomain)
      .filter((d): d is string => Boolean(d));
    if (parts.length === 0) {
      setInputError("Enter a valid domain or wildcard (e.g. *.ir, *.digikala.com, github.com).");
      return;
    }
    const nextDomains = [...st.domains];
    for (const d of parts) {
      if (!nextDomains.includes(d)) nextDomains.push(d);
    }
    void commit({ ...st, enabled: true, domains: nextDomains });
    setNewDomain("");
  };

  return (
    <div className="flex h-full flex-col">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-zinc-800/80 px-6 py-4">
        <div>
          <h1 className="text-base font-semibold text-zinc-100">
            Per-Profile Split Tunneling
          </h1>
          <p className="text-xs text-zinc-400">
            Route specific apps, subnets, or domains through or around each VPN tunnel.
          </p>
        </div>

        <select
          value={profile.id}
          onChange={(e) => onSelectProfile(e.target.value)}
          className="rounded-lg border border-zinc-800 bg-zinc-900 px-3 py-1.5 text-xs text-zinc-100 focus:border-emerald-500 focus:outline-none"
        >
          {profiles.map((p) => (
            <option key={p.id} value={p.id}>
              {p.name}
            </option>
          ))}
        </select>
      </div>

      <div className="flex-1 space-y-5 overflow-y-auto p-6">
        <div className="grid gap-3 rounded-xl border border-zinc-800/80 bg-zinc-900/40 p-4 sm:grid-cols-3">
          <div className="flex items-center justify-between sm:col-span-1">
            <div>
              <div className="text-xs font-medium text-zinc-200">
                Split Tunneling
              </div>
              <div className="text-[11px] text-zinc-500">
                {saving ? "Applying rules..." : "Active per-profile rules"}
              </div>
            </div>
            <button
              onClick={() => void commit({ ...st, enabled: !st.enabled })}
              className={`relative inline-flex h-6 w-11 items-center rounded-full border transition ${
                st.enabled
                  ? "border-emerald-400/50 bg-emerald-500"
                  : "border-zinc-700 bg-zinc-800"
              }`}
            >
              <span
                className={`inline-block h-4 w-4 transform rounded-full bg-white transition ${
                  st.enabled ? "translate-x-6" : "translate-x-1"
                }`}
              />
            </button>
          </div>

          <div className="flex items-center gap-2 sm:col-span-1">
            {(["exclude", "include"] as SplitTunnelMode[]).map((mode) => (
              <button
                key={mode}
                onClick={() => void commit({ ...st, mode })}
                className={`flex-1 rounded-lg border px-2.5 py-2 text-left text-xs transition ${
                  st.mode === mode
                    ? "border-emerald-500/50 bg-emerald-500/10 text-emerald-200"
                    : "border-zinc-800 bg-zinc-950/50 text-zinc-400 hover:text-zinc-200"
                }`}
              >
                <div className="font-medium capitalize">{mode}</div>
                <div className="text-[10px] text-zinc-500">
                  {mode === "exclude"
                    ? "Bypass listed items"
                    : "Only tunnel listed"}
                </div>
              </button>
            ))}
          </div>

          <div className="flex items-center justify-between sm:col-span-1">
            <div>
              <div className="text-xs font-medium text-zinc-200">Bypass LAN</div>
              <div className="text-[11px] text-zinc-500">
                Keep 10.0.0.0/8, 192.168.0.0/16 direct
              </div>
            </div>
            <button
              onClick={() => void commit({ ...st, bypass_lan: !st.bypass_lan })}
              className={`rounded-md border px-2.5 py-1 text-xs font-medium ${
                st.bypass_lan
                  ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-300"
                  : "border-zinc-800 bg-zinc-950 text-zinc-400"
              }`}
            >
              {st.bypass_lan ? "On" : "Off"}
            </button>
          </div>
        </div>

        <div className="flex gap-1.5 border-b border-zinc-800/80 pb-2">
          <button
            onClick={() => {
              setTab("apps");
              setInputError(null);
            }}
            className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium transition ${
              tab === "apps"
                ? "bg-zinc-800 text-zinc-100"
                : "text-zinc-400 hover:text-zinc-200"
            }`}
          >
            <AppWindow className="h-3.5 w-3.5" />
            Applications ({st.apps.length})
          </button>
          <button
            onClick={() => {
              setTab("cidrs");
              setInputError(null);
            }}
            className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium transition ${
              tab === "cidrs"
                ? "bg-zinc-800 text-zinc-100"
                : "text-zinc-400 hover:text-zinc-200"
            }`}
          >
            <Network className="h-3.5 w-3.5" />
            IPs & CIDRs ({st.cidrs.length})
          </button>
          <button
            onClick={() => {
              setTab("domains");
              setInputError(null);
            }}
            className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium transition ${
              tab === "domains"
                ? "bg-zinc-800 text-zinc-100"
                : "text-zinc-400 hover:text-zinc-200"
            }`}
          >
            <Globe className="h-3.5 w-3.5" />
            Domains ({st.domains.length})
          </button>
        </div>

        {inputError && (
          <div className="rounded-lg border border-red-500/30 bg-red-500/10 px-3 py-2 text-xs text-red-300">
            {inputError}
          </div>
        )}

        {tab === "apps" && (
          <div className="space-y-4">
            <div className="flex gap-2">
              <input
                type="text"
                value={newProcess}
                onChange={(e) => setNewProcess(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "Enter") addApp(newProcess, newProcess, null);
                }}
                placeholder="Process name (e.g. firefox, chrome.exe, curl)"
                className="flex-1 rounded-lg border border-zinc-800 bg-zinc-900 px-3 py-2 text-xs text-zinc-100 placeholder:text-zinc-500 focus:border-emerald-500 focus:outline-none"
              />
              <button
                onClick={() => addApp(newProcess, newProcess, null)}
                className="inline-flex items-center gap-1 rounded-lg bg-zinc-800 px-3 py-2 text-xs font-medium text-zinc-200 hover:bg-zinc-700"
              >
                <Plus className="h-3.5 w-3.5" />
                Add Process
              </button>
            </div>

            {installedApps.length > 0 && (
              <div>
                <div className="mb-2 text-[11px] font-medium uppercase tracking-wider text-zinc-500">
                  Detected on this OS
                </div>
                <div className="flex flex-wrap gap-2">
                  {installedApps.map((app) => {
                    const added = st.apps.some(
                      (a) => a.process_name === app.process_name
                    );
                    return (
                      <button
                        key={app.process_name}
                        disabled={added}
                        onClick={() =>
                          addApp(
                            app.name,
                            app.process_name,
                            app.executable_path
                          )
                        }
                        className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1.5 text-xs transition ${
                          added
                            ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-300"
                            : "border-zinc-800 bg-zinc-900/70 text-zinc-300 hover:border-zinc-700"
                        }`}
                      >
                        {added ? (
                          <Check className="h-3 w-3" />
                        ) : (
                          <Plus className="h-3 w-3 text-zinc-500" />
                        )}
                        {app.name}
                      </button>
                    );
                  })}
                </div>
              </div>
            )}

            <div className="space-y-1.5">
              {st.apps.map((app) => (
                <div
                  key={app.id}
                  className="flex items-center justify-between rounded-lg border border-zinc-800/80 bg-zinc-900/50 px-3 py-2"
                >
                  <label className="flex cursor-pointer items-center gap-2.5">
                    <input
                      type="checkbox"
                      checked={app.enabled}
                      onChange={() =>
                        void commit({
                          ...st,
                          apps: st.apps.map((a) =>
                            a.id === app.id ? { ...a, enabled: !a.enabled } : a
                          ),
                        })
                      }
                      className="h-3.5 w-3.5 rounded border-zinc-700 bg-zinc-950 accent-emerald-500"
                    />
                    <span
                      className={`text-xs font-medium ${
                        app.enabled ? "text-zinc-200" : "text-zinc-500 line-through"
                      }`}
                    >
                      {app.display_name}
                    </span>
                    <span className="font-mono text-[11px] text-zinc-500">
                      {app.process_name}
                    </span>
                  </label>
                  <button
                    onClick={() =>
                      void commit({
                        ...st,
                        apps: st.apps.filter((a) => a.id !== app.id),
                      })
                    }
                    className="rounded p-1 text-zinc-500 hover:text-red-400"
                  >
                    <X className="h-3.5 w-3.5" />
                  </button>
                </div>
              ))}
            </div>
          </div>
        )}

        {tab === "cidrs" && (
          <div className="space-y-4">
            <div className="flex gap-2">
              <input
                type="text"
                value={newCidr}
                onChange={(e) => {
                  setNewCidr(e.target.value);
                  setInputError(null);
                }}
                onKeyDown={(e) => {
                  if (e.key === "Enter") addCidr();
                }}
                placeholder="IP or CIDR (e.g. 10.42.0.0/16 or 1.1.1.1)"
                className="flex-1 rounded-lg border border-zinc-800 bg-zinc-900 px-3 py-2 font-mono text-xs text-zinc-100 placeholder:text-zinc-500 focus:border-emerald-500 focus:outline-none"
              />
              <button
                onClick={addCidr}
                className="inline-flex items-center gap-1 rounded-lg bg-zinc-800 px-3 py-2 text-xs font-medium text-zinc-200 hover:bg-zinc-700"
              >
                <Plus className="h-3.5 w-3.5" />
                Add CIDR
              </button>
            </div>
            <div className="flex flex-wrap gap-2">
              {st.cidrs.map((cidr) => (
                <span
                  key={cidr}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-800 bg-zinc-900 px-2.5 py-1.5 font-mono text-xs text-zinc-200"
                >
                  {cidr}
                  <button
                    onClick={() =>
                      void commit({
                        ...st,
                        cidrs: st.cidrs.filter((c) => c !== cidr),
                      })
                    }
                    className="text-zinc-500 hover:text-red-400"
                  >
                    <X className="h-3 w-3" />
                  </button>
                </span>
              ))}
            </div>
          </div>
        )}

        {tab === "domains" && (
          <div className="space-y-4">
            <div className="flex gap-2">
              <input
                type="text"
                value={newDomain}
                onChange={(e) => {
                  setNewDomain(e.target.value);
                  setInputError(null);
                }}
                onKeyDown={(e) => {
                  if (e.key === "Enter") addDomain();
                }}
                placeholder="Domain or wildcard (e.g. *.ir, *.digikala.com, corp.internal)"
                className="flex-1 rounded-lg border border-zinc-800 bg-zinc-900 px-3 py-2 font-mono text-xs text-zinc-100 placeholder:text-zinc-500 focus:border-emerald-500 focus:outline-none"
              />
              <button
                onClick={addDomain}
                className="inline-flex items-center gap-1 rounded-lg bg-zinc-800 px-3 py-2 text-xs font-medium text-zinc-200 hover:bg-zinc-700"
              >
                <Plus className="h-3.5 w-3.5" />
                Add Domain
              </button>
            </div>
            <div className="flex flex-wrap gap-2">
              {st.domains.map((dom) => (
                <span
                  key={dom}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-800 bg-zinc-900 px-2.5 py-1.5 font-mono text-xs text-zinc-200"
                >
                  {dom}
                  <button
                    onClick={() =>
                      void commit({
                        ...st,
                        domains: st.domains.filter((d) => d !== dom),
                      })
                    }
                    className="text-zinc-500 hover:text-red-400"
                  >
                    <X className="h-3 w-3" />
                  </button>
                </span>
              ))}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
