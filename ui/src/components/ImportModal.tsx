import { useMemo, useState } from "react";
import { Upload, X, FileText, KeyRound } from "lucide-react";

interface ImportModalProps {
  open: boolean;
  onClose: () => void;
  onImport: (
    name: string | null,
    raw: string,
    username?: string | null,
    password?: string | null
  ) => Promise<void>;
}

export function ImportModal({ open, onClose, onImport }: ImportModalProps) {
  const [name, setName] = useState("");
  const [raw, setRaw] = useState("");
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [dragging, setDragging] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const isOpenVpn = useMemo(() => {
    const t = raw.trim();
    return (
      t.includes("remote ") &&
      !t.includes("[Interface]") &&
      !t.startsWith("{")
    );
  }, [raw]);

  const needsAuth = useMemo(
    () =>
      isOpenVpn &&
      /^\s*auth-user-pass\b/im.test(raw) &&
      !/<auth-user-pass>/i.test(raw),
    [isOpenVpn, raw]
  );

  if (!open) return null;

  const handleFile = async (file: File) => {
    const text = await file.text();
    setRaw(text);
    setError(null);
    if (!name.trim()) {
      setName(file.name.replace(/\.(conf|ovpn|json|txt)$/i, ""));
    }
  };

  const handleDrop = (e: React.DragEvent) => {
    e.preventDefault();
    e.stopPropagation();
    setDragging(false);
    const file = e.dataTransfer?.files?.[0];
    if (file) {
      void handleFile(file);
    }
  };

  const handleDragOver = (e: React.DragEvent) => {
    e.preventDefault();
    e.stopPropagation();
    if (!dragging) setDragging(true);
  };

  const handleDragLeave = (e: React.DragEvent) => {
    e.preventDefault();
    e.stopPropagation();
    setDragging(false);
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!raw.trim()) {
      setError("Paste a config, URI, or drop/choose a file first.");
      return;
    }
    setBusy(true);
    setError(null);
    try {
      await onImport(
        name.trim() || null,
        raw.trim(),
        username.trim() || null,
        password || null
      );
      setName("");
      setRaw("");
      setUsername("");
      setPassword("");
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 backdrop-blur-xs p-4"
      onDragOver={handleDragOver}
      onDrop={handleDrop}
    >
      <div className="w-full max-w-xl rounded-xl border border-zinc-800 bg-zinc-900 shadow-2xl">
        <div className="flex items-center justify-between border-b border-zinc-800 px-5 py-3.5">
          <div>
            <h2 className="text-sm font-medium text-zinc-100">
              Import VPN / Proxy Profile
            </h2>
            <p className="text-xs text-zinc-400">
              WireGuard (.conf), OpenVPN (.ovpn), VLESS, VMess, Trojan, Shadowsocks, Hysteria2, or JSON
            </p>
          </div>
          <button
            onClick={onClose}
            className="rounded-md p-1.5 text-zinc-400 hover:bg-zinc-800 hover:text-zinc-100"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <form onSubmit={handleSubmit} className="space-y-4 p-5">
          <label
            onDragEnter={handleDragOver}
            onDragOver={handleDragOver}
            onDragLeave={handleDragLeave}
            onDrop={handleDrop}
            className={`flex cursor-pointer items-center justify-center gap-2 rounded-lg border border-dashed px-4 py-4 text-xs transition ${
              dragging
                ? "border-emerald-400 bg-emerald-500/10 text-emerald-200"
                : "border-zinc-700 bg-zinc-950/60 text-zinc-400 hover:border-emerald-500/60 hover:text-zinc-200"
            }`}
          >
            <Upload className="h-4 w-4 text-emerald-400" />
            <span>
              {dragging
                ? "Release to load config file"
                : "Drop or choose a .conf, .ovpn, or .json file"}
            </span>
            <input
              type="file"
              accept=".conf,.ovpn,.json,.txt"
              className="hidden"
              onChange={(e) => {
                const file = e.target.files?.[0];
                if (file) void handleFile(file);
              }}
            />
          </label>

          <div>
            <label className="mb-1.5 block text-xs font-medium text-zinc-300">
              Profile Name (optional)
            </label>
            <input
              type="text"
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="e.g., Frankfurt Office WireGuard"
              className="w-full rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 text-sm text-zinc-100 placeholder:text-zinc-600 focus:border-emerald-500 focus:outline-none"
            />
          </div>

          <div>
            <label className="mb-1.5 flex items-center gap-1.5 text-xs font-medium text-zinc-300">
              <FileText className="h-3.5 w-3.5 text-zinc-400" />
              Configuration or Share URI
            </label>
            <textarea
              rows={6}
              value={raw}
              onChange={(e) => setRaw(e.target.value)}
              placeholder="Paste [Interface]..., client/remote..., vless://..., vmess://..., trojan://..., ss://..., or JSON"
              className="w-full rounded-lg border border-zinc-800 bg-zinc-950 p-3 font-mono text-xs text-zinc-200 placeholder:text-zinc-600 focus:border-emerald-500 focus:outline-none"
            />
          </div>

          {isOpenVpn && (
            <div className="space-y-2.5 rounded-lg border border-zinc-800 bg-zinc-950/70 p-3">
              <div className="flex items-center gap-1.5 text-xs font-medium text-zinc-200">
                <KeyRound className="h-3.5 w-3.5 text-emerald-400" />
                <span>
                  OpenVPN Credentials{" "}
                  {needsAuth ? "(editable on every connect)" : "(optional)"}
                </span>
              </div>
              <div className="grid gap-2.5 sm:grid-cols-2">
                <input
                  type="text"
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  placeholder="Username (saved)"
                  className="rounded-lg border border-zinc-800 bg-zinc-900 px-3 py-1.5 text-xs text-zinc-100 placeholder:text-zinc-600 focus:border-emerald-500 focus:outline-none"
                />
                <input
                  type="password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="Password (optional, editable on connect)"
                  className="rounded-lg border border-zinc-800 bg-zinc-900 px-3 py-1.5 text-xs text-zinc-100 placeholder:text-zinc-600 focus:border-emerald-500 focus:outline-none"
                />
              </div>
            </div>
          )}

          {error && (
            <div className="rounded-lg border border-red-500/30 bg-red-500/10 px-3 py-2 text-xs text-red-300">
              {error}
            </div>
          )}

          <div className="flex items-center justify-end gap-2 pt-1">
            <button
              type="button"
              onClick={onClose}
              className="rounded-lg px-3.5 py-2 text-xs font-medium text-zinc-400 hover:bg-zinc-800 hover:text-zinc-200"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={busy}
              className="rounded-lg bg-emerald-500 px-4 py-2 text-xs font-semibold text-zinc-950 transition hover:bg-emerald-400 disabled:opacity-50"
            >
              {busy ? "Importing..." : "Save Profile"}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
