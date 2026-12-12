import { AlertTriangle, Layers, ArrowUp, ArrowDown } from "lucide-react";
import {
  PROTOCOL_LABELS,
  type ParallelRole,
  type ParallelRoutingPlan,
  type Profile,
} from "../types/kestrel";

interface ParallelRoutingViewProps {
  profiles: Profile[];
  plan: ParallelRoutingPlan | null;
  onUpdatePolicy: (
    profileId: string,
    role: ParallelRole,
    priority: number
  ) => Promise<void>;
}

export function ParallelRoutingView({
  profiles,
  plan,
  onUpdatePolicy,
}: ParallelRoutingViewProps) {
  const sorted = [...profiles].sort((a, b) => a.priority - b.priority);

  const nudgePriority = async (prof: Profile, delta: number) => {
    const next = Math.max(1, prof.priority + delta);
    await onUpdatePolicy(prof.id, prof.parallel_role, next);
  };

  return (
    <div className="flex h-full flex-col">
      <div className="border-b border-zinc-800/80 px-6 py-4">
        <h1 className="text-base font-semibold text-zinc-100">
          Parallel Multi-VPN Routing
        </h1>
        <p className="text-xs text-zinc-400">
          Run multiple VPNs concurrently like Ubuntu NetworkManager — assign one Primary Gateway and keep secondary tunnels Scoped Only.
        </p>
      </div>

      <div className="flex-1 space-y-6 overflow-y-auto p-6">
        {plan && plan.conflicts.length > 0 && (
          <div className="space-y-2">
            {plan.conflicts.map((c, i) => (
              <div
                key={`${c.profile_id}-${i}`}
                className="flex items-start gap-2.5 rounded-xl border border-amber-500/30 bg-amber-500/10 px-4 py-3 text-xs text-amber-200"
              >
                <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
                <span>{c.message}</span>
              </div>
            ))}
          </div>
        )}

        <div className="space-y-2.5">
          <div className="text-[11px] font-medium uppercase tracking-wider text-zinc-500">
            Coexistence Policy & Priority Order
          </div>
          {sorted.map((prof) => (
            <div
              key={prof.id}
              className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-zinc-800/80 bg-zinc-900/45 px-4 py-3"
            >
              <div className="min-w-0">
                <div className="flex items-center gap-2">
                  <span className="font-mono text-xs text-zinc-500">
                    #{prof.priority}
                  </span>
                  <span className="text-sm font-medium text-zinc-100">
                    {prof.name}
                  </span>
                  <span className="rounded bg-zinc-800 px-1.5 py-0.5 text-[10px] text-zinc-300">
                    {PROTOCOL_LABELS[prof.protocol]}
                  </span>
                </div>
              </div>

              <div className="flex items-center gap-2">
                <button
                  onClick={() => void nudgePriority(prof, -5)}
                  title="Higher priority"
                  className="rounded-md border border-zinc-800 p-1.5 text-zinc-400 hover:border-zinc-700 hover:text-zinc-200"
                >
                  <ArrowUp className="h-3.5 w-3.5" />
                </button>
                <button
                  onClick={() => void nudgePriority(prof, 5)}
                  title="Lower priority"
                  className="rounded-md border border-zinc-800 p-1.5 text-zinc-400 hover:border-zinc-700 hover:text-zinc-200"
                >
                  <ArrowDown className="h-3.5 w-3.5" />
                </button>

                <select
                  value={prof.parallel_role}
                  onChange={(e) =>
                    void onUpdatePolicy(
                      prof.id,
                      e.target.value as ParallelRole,
                      prof.priority
                    )
                  }
                  className="rounded-lg border border-zinc-800 bg-zinc-950 px-2.5 py-1.5 text-xs text-zinc-200 focus:border-emerald-500 focus:outline-none"
                >
                  <option value="primary_gateway">Primary Gateway (0.0.0.0/0)</option>
                  <option value="scoped_only">Scoped Only (Split / Subnet)</option>
                </select>
              </div>
            </div>
          ))}
        </div>

        <div className="space-y-2.5">
          <div className="flex items-center gap-2 text-[11px] font-medium uppercase tracking-wider text-zinc-500">
            <Layers className="h-3.5 w-3.5" />
            Active Interface & Route Table Plan
          </div>
          {!plan || plan.assignments.length === 0 ? (
            <div className="rounded-xl border border-dashed border-zinc-800 p-5 text-center text-xs text-zinc-500">
              Connect at least one tunnel to inspect live interface, fwmark, metric, and routing table assignments.
            </div>
          ) : (
            <div className="overflow-hidden rounded-xl border border-zinc-800/80">
              <table className="w-full text-left text-xs">
                <thead className="bg-zinc-900/90 text-[11px] text-zinc-400">
                  <tr>
                    <th className="px-3.5 py-2.5 font-medium">Profile</th>
                    <th className="px-3.5 py-2.5 font-medium">Interface</th>
                    <th className="px-3.5 py-2.5 font-medium">TUN Subnet</th>
                    <th className="px-3.5 py-2.5 font-medium">Table / Metric</th>
                    <th className="px-3.5 py-2.5 font-medium">Effective Scope</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-zinc-800/70 bg-zinc-950/60">
                  {plan.assignments.map((a) => (
                    <tr key={a.profile_id}>
                      <td className="px-3.5 py-2.5 font-medium text-zinc-200">
                        {a.profile_name}
                      </td>
                      <td className="px-3.5 py-2.5 font-mono text-emerald-400">
                        {a.interface_name}
                      </td>
                      <td className="px-3.5 py-2.5 font-mono text-zinc-400">
                        {a.tun_cidr_v4}
                      </td>
                      <td className="px-3.5 py-2.5 font-mono text-zinc-400">
                        tbl {a.routing_table_id} · m{a.windows_metric}
                      </td>
                      <td className="px-3.5 py-2.5 text-zinc-300">
                        {a.split_summary}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        {plan?.singbox_config && (
          <div className="space-y-2">
            <div className="text-[11px] font-medium uppercase tracking-wider text-zinc-500">
              Compiled sing-box Parallel Config Preview
            </div>
            <pre className="max-h-72 overflow-auto rounded-xl border border-zinc-800 bg-zinc-950 p-4 font-mono text-[11px] text-zinc-300">
              {JSON.stringify(plan.singbox_config, null, 2)}
            </pre>
          </div>
        )}
      </div>
    </div>
  );
}
