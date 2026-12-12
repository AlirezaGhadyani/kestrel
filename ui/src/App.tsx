import { useCallback, useEffect, useRef, useState } from "react";
import { listen } from "@tauri-apps/api/event";
import {
  Shield,
  Network,
  GitFork,
  Activity,
  PowerOff,
  Layers,
  AlertTriangle,
  X,
} from "lucide-react";
import { kestrelApi } from "./api/kestrel";
import type {
  ActiveTunnelInfo,
  BinaryHealth,
  InstalledAppInfo,
  ParallelRole,
  ParallelRoutingPlan,
  Profile,
  SplitTunnelConfig,
} from "./types/kestrel";
import { TunnelsView } from "./components/TunnelsView";
import { SplitTunnelView } from "./components/SplitTunnelView";
import { ParallelRoutingView } from "./components/ParallelRoutingView";
import { DiagnosticsView } from "./components/DiagnosticsView";
import { ImportModal } from "./components/ImportModal";
import { CredentialsModal } from "./components/CredentialsModal";

type NavSection = "tunnels" | "split" | "parallel" | "diagnostics";

export default function App() {
  const [section, setSection] = useState<NavSection>("tunnels");
  const [profiles, setProfiles] = useState<Profile[]>([]);
  const [activeTunnels, setActiveTunnels] = useState<ActiveTunnelInfo[]>([]);
  const [plan, setPlan] = useState<ParallelRoutingPlan | null>(null);
  const [health, setHealth] = useState<BinaryHealth | null>(null);
  const [logs, setLogs] = useState<string[]>([]);
  const [installedApps, setInstalledApps] = useState<InstalledAppInfo[]>([]);
  const [selectedProfileId, setSelectedProfileId] = useState<string | null>(
    null
  );
  const [importOpen, setImportOpen] = useState(false);
  const [authModalProfile, setAuthModalProfile] = useState<Profile | null>(
    null
  );
  const [authConnectAfter, setAuthConnectAfter] = useState(false);
  const [errorBanner, setErrorBanner] = useState<string | null>(null);
  const [privNoticeDismissed, setPrivNoticeDismissed] = useState(false);
  const [elevating, setElevating] = useState(false);
  const [pendingActions, setPendingActions] = useState<
    Record<string, "connecting" | "disconnecting">
  >({});

  const setPending = useCallback(
    (profileId: string, state: "connecting" | "disconnecting" | null) => {
      setPendingActions((prev) => {
        if (!state) {
          if (!(profileId in prev)) return prev;
          const next = { ...prev };
          delete next[profileId];
          return next;
        }
        return { ...prev, [profileId]: state };
      });
    },
    []
  );

  const refreshAll = useCallback(async () => {
    const [p, active, routingPlan, binHealth, daemonLogs, apps] =
      await Promise.all([
        kestrelApi.listProfiles(),
        kestrelApi.getActiveTunnels(),
        kestrelApi.previewRoutingPlan(),
        kestrelApi.getHealth(),
        kestrelApi.getLogs(150),
        kestrelApi.listInstalledApps(),
      ]);
    setProfiles(p);
    setActiveTunnels(active);
    setPlan(routingPlan);
    setHealth(binHealth);
    setLogs(daemonLogs);
    setInstalledApps(apps);
  }, []);

  const profilesRef = useRef<Profile[]>([]);
  profilesRef.current = profiles;

  useEffect(() => {
    void refreshAll();
  }, [refreshAll]);

  // Listen for System Tray events (state toggles, auth prompt, tray errors)
  useEffect(() => {
    if (typeof window === "undefined" || !("__TAURI_INTERNALS__" in window)) {
      return;
    }
    let cancelled = false;
    const unlisteners: Array<() => void> = [];

    void Promise.all([
      listen("kestrel://state-changed", () => {
        void refreshAll();
      }),
      listen<string>("kestrel://prompt-auth", (event) => {
        setSection("tunnels");
        void refreshAll().then(() => {
          const target = profilesRef.current.find((p) => p.id === event.payload);
          if (target) {
            setAuthConnectAfter(true);
            setAuthModalProfile(target);
          }
        });
      }),
      listen<string>("kestrel://tray-error", (event) => {
        setErrorBanner(event.payload);
        void refreshAll();
      }),
    ]).then((fns) => {
      if (cancelled) {
        fns.forEach((fn) => fn());
      } else {
        unlisteners.push(...fns);
      }
    });

    return () => {
      cancelled = true;
      unlisteners.forEach((fn) => fn());
    };
  }, [refreshAll]);

  // Keep native WebView from navigating when dropping files anywhere outside the modal
  useEffect(() => {
    const prevent = (e: DragEvent) => {
      e.preventDefault();
    };
    window.addEventListener("dragover", prevent);
    window.addEventListener("drop", prevent);
    return () => {
      window.removeEventListener("dragover", prevent);
      window.removeEventListener("drop", prevent);
    };
  }, []);

  // Poll live tunnel health/logs while tunnels are active or on diagnostics
  useEffect(() => {
    if (activeTunnels.length === 0 && section !== "diagnostics") return;
    const id = window.setInterval(() => {
      void Promise.all([
        kestrelApi.getActiveTunnels(),
        kestrelApi.getLogs(150),
      ]).then(([active, daemonLogs]) => {
        setActiveTunnels(active);
        setLogs(daemonLogs);
      });
    }, 2000);
    return () => window.clearInterval(id);
  }, [activeTunnels.length, section]);

  const handleToggleConnect = async (
    profileId: string,
    currentlyActive: boolean
  ) => {
    setErrorBanner(null);
    if (!currentlyActive) {
      const target = profiles.find((p) => p.id === profileId);
      if (target?.protocol === "open_vpn" && target.config.requires_auth) {
        setAuthConnectAfter(true);
        setAuthModalProfile(target);
        return;
      }
    }
    setPending(profileId, currentlyActive ? "disconnecting" : "connecting");
    try {
      if (currentlyActive) {
        await kestrelApi.disconnectProfile(profileId);
      } else {
        await kestrelApi.connectProfile(profileId);
      }
      await refreshAll();
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      if (message.includes("AUTH_REQUIRED")) {
        const target = profiles.find((p) => p.id === profileId) ?? null;
        if (target) {
          setAuthConnectAfter(true);
          setAuthModalProfile(target);
          return;
        }
      }
      setErrorBanner(message);
      await refreshAll();
    } finally {
      setPending(profileId, null);
    }
  };

  const handleImport = async (
    name: string | null,
    raw: string,
    username?: string | null,
    password?: string | null
  ) => {
    setErrorBanner(null);
    await kestrelApi.importProfileRaw(name, raw, username, password);
    await refreshAll();
  };

  const handleSaveCredentials = async (
    profileId: string,
    username: string,
    password: string,
    connectNow: boolean
  ) => {
    setErrorBanner(null);
    if (connectNow) {
      setPending(profileId, "connecting");
      try {
        await kestrelApi.connectProfile(profileId, username, password);
      } catch (err) {
        const message = err instanceof Error ? err.message : String(err);
        setErrorBanner(message);
      } finally {
        setPending(profileId, null);
      }
    } else {
      await kestrelApi.updateOpenVpnAuth(profileId, username, password);
    }
    await refreshAll();
  };

  const handleRenameProfile = async (profileId: string, name: string) => {
    setErrorBanner(null);
    try {
      await kestrelApi.renameProfile(profileId, name);
      await refreshAll();
    } catch (err) {
      setErrorBanner(err instanceof Error ? err.message : String(err));
    }
  };

  const handleDelete = async (profileId: string) => {
    setErrorBanner(null);
    await kestrelApi.deleteProfile(profileId);
    await refreshAll();
  };

  const handleSaveSplit = async (
    profileId: string,
    config: SplitTunnelConfig
  ) => {
    setErrorBanner(null);
    await kestrelApi.updateSplitTunnel(profileId, config);
    await refreshAll();
  };

  const handleUpdatePolicy = async (
    profileId: string,
    role: ParallelRole,
    priority: number
  ) => {
    setErrorBanner(null);
    await kestrelApi.updateParallelPolicy(profileId, role, priority);
    await refreshAll();
  };

  const handleDisconnectAll = async () => {
    setErrorBanner(null);
    await kestrelApi.disconnectAll();
    await refreshAll();
  };

  const handleElevateDaemon = async () => {
    setErrorBanner(null);
    setElevating(true);
    try {
      await kestrelApi.startElevatedDaemon();
      await refreshAll();
    } catch (err) {
      setErrorBanner(err instanceof Error ? err.message : String(err));
    } finally {
      setElevating(false);
    }
  };

  const connectedCount = activeTunnels.filter(
    (t) => t.status === "connected"
  ).length;

  const navItems: {
    id: NavSection;
    label: string;
    icon: typeof Network;
  }[] = [
    { id: "tunnels", label: "Tunnels", icon: Network },
    { id: "split", label: "Split Tunneling", icon: GitFork },
    { id: "parallel", label: "Parallel Routing", icon: Layers },
    { id: "diagnostics", label: "Diagnostics", icon: Activity },
  ];

  return (
    <div className="flex h-screen w-screen overflow-hidden bg-zinc-950 text-zinc-100">
      {/* Left minimal sidebar */}
      <aside className="flex w-56 shrink-0 flex-col justify-between border-r border-zinc-800/80 bg-zinc-950 px-3 py-4">
        <div className="space-y-6">
          <div className="flex items-center gap-2.5 px-2">
            <div className="flex h-7 w-7 items-center justify-center rounded-lg bg-emerald-500/15 text-emerald-400">
              <Shield className="h-4 w-4" />
            </div>
            <div>
              <div className="text-sm font-semibold tracking-tight text-zinc-100">
                Kestrel
              </div>
              <div className="text-[10px] text-zinc-500">
                Multi-Protocol VPN
              </div>
            </div>
          </div>

          <nav className="space-y-1">
            {navItems.map((item) => {
              const Icon = item.icon;
              const active = section === item.id;
              return (
                <button
                  key={item.id}
                  onClick={() => setSection(item.id)}
                  className={`flex w-full items-center gap-2.5 rounded-lg px-2.5 py-2 text-xs font-medium transition ${
                    active
                      ? "bg-zinc-900 text-zinc-100 shadow-xs"
                      : "text-zinc-400 hover:bg-zinc-900/50 hover:text-zinc-200"
                  }`}
                >
                  <Icon
                    className={`h-4 w-4 ${
                      active ? "text-emerald-400" : "text-zinc-500"
                    }`}
                  />
                  {item.label}
                </button>
              );
            })}
          </nav>
        </div>

        <div className="space-y-2.5 border-t border-zinc-800/80 pt-3">
          <div className="rounded-lg border border-zinc-800/80 bg-zinc-900/50 px-3 py-2.5">
            <div className="flex items-center justify-between">
              <span className="text-[11px] text-zinc-400">Active Tunnels</span>
              <span
                className={`font-mono text-xs font-semibold ${
                  connectedCount > 0 ? "text-emerald-400" : "text-zinc-500"
                }`}
              >
                {connectedCount}
              </span>
            </div>
            <div className="mt-1 truncate text-[10px] text-zinc-500">
              {connectedCount > 0
                ? activeTunnels
                    .filter((t) => t.status === "connected")
                    .map((t) => t.interface_name)
                    .join(" · ")
                : "All tunnels idle"}
            </div>
          </div>

          {connectedCount > 0 && (
            <button
              onClick={() => void handleDisconnectAll()}
              className="flex w-full items-center justify-center gap-1.5 rounded-lg border border-red-500/30 bg-red-500/10 py-1.5 text-xs font-medium text-red-300 transition hover:bg-red-500/20"
            >
              <PowerOff className="h-3.5 w-3.5" />
              Disconnect All
            </button>
          )}
        </div>
      </aside>

      {/* Main workspace */}
      <main className="flex min-w-0 flex-1 flex-col bg-zinc-950/90">
        {health &&
          !health.elevated_privileges &&
          health.platform !== "browser-preview" &&
          !privNoticeDismissed && (
            <div className="flex items-center justify-between gap-3 border-b border-amber-500/20 bg-amber-500/[0.06] px-6 py-2 text-[11px] text-amber-200/90">
              <span>
                Running unprivileged — Administrator daemon is required to create
                VPN adapters and routes.
              </span>
              <div className="flex items-center gap-2">
                {health.platform === "windows" && (
                  <button
                    disabled={elevating}
                    onClick={() => void handleElevateDaemon()}
                    className="rounded-md border border-amber-400/40 bg-amber-500/20 px-2.5 py-1 text-[11px] font-medium text-amber-100 transition hover:bg-amber-500/30 disabled:opacity-50"
                  >
                    {elevating ? "Elevating..." : "Enable Admin Daemon"}
                  </button>
                )}
                <button
                  onClick={() => setPrivNoticeDismissed(true)}
                  className="rounded p-1 text-amber-300 hover:bg-amber-500/15"
                >
                  <X className="h-3.5 w-3.5" />
                </button>
              </div>
            </div>
          )}

        {errorBanner && (
          <div className="flex items-center justify-between gap-3 border-b border-red-500/30 bg-red-500/10 px-6 py-2.5 text-xs text-red-200">
            <div className="flex items-center gap-2">
              <AlertTriangle className="h-4 w-4 shrink-0 text-red-400" />
              <span>{errorBanner}</span>
            </div>
            <div className="flex items-center gap-2">
              {errorBanner.includes("ELEVATION_REQUIRED") &&
                health?.platform === "windows" && (
                  <button
                    disabled={elevating}
                    onClick={() => void handleElevateDaemon()}
                    className="rounded-md border border-red-400/40 bg-red-500/20 px-2.5 py-1 text-[11px] font-medium text-red-100 transition hover:bg-red-500/30 disabled:opacity-50"
                  >
                    {elevating ? "Elevating..." : "Enable Admin Daemon"}
                  </button>
                )}
              <button
                onClick={() => setErrorBanner(null)}
                className="rounded p-1 text-red-300 hover:bg-red-500/20"
              >
                <X className="h-3.5 w-3.5" />
              </button>
            </div>
          </div>
        )}

        <div className="min-h-0 flex-1">
          {section === "tunnels" && (
            <TunnelsView
              profiles={profiles}
              activeTunnels={activeTunnels}
              pendingActions={pendingActions}
              onToggleConnect={handleToggleConnect}
              onOpenImport={() => setImportOpen(true)}
              onEditSplitTunnel={(id) => {
                setSelectedProfileId(id);
                setSection("split");
              }}
              onEditCredentials={(prof) => {
                setAuthConnectAfter(false);
                setAuthModalProfile(prof);
              }}
              onRenameProfile={handleRenameProfile}
              onDeleteProfile={handleDelete}
            />
          )}

          {section === "split" && (
            <SplitTunnelView
              profiles={profiles}
              selectedProfileId={selectedProfileId}
              installedApps={installedApps}
              onSelectProfile={setSelectedProfileId}
              onSaveSplitTunnel={handleSaveSplit}
            />
          )}

          {section === "parallel" && (
            <ParallelRoutingView
              profiles={profiles}
              plan={plan}
              onUpdatePolicy={handleUpdatePolicy}
            />
          )}

          {section === "diagnostics" && (
            <DiagnosticsView
              health={health}
              logs={logs}
              onRefresh={refreshAll}
              onElevate={handleElevateDaemon}
              elevating={elevating}
            />
          )}
        </div>
      </main>

      <ImportModal
        open={importOpen}
        onClose={() => setImportOpen(false)}
        onImport={handleImport}
      />

      <CredentialsModal
        profile={authModalProfile}
        connectAfterSave={authConnectAfter}
        onClose={() => setAuthModalProfile(null)}
        onSave={handleSaveCredentials}
      />
    </div>
  );
}
