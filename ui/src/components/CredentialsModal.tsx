import { useEffect, useState } from "react";
import { KeyRound, X, Eye, EyeOff } from "lucide-react";
import type { Profile } from "../types/kestrel";

interface CredentialsModalProps {
  profile: Profile | null;
  connectAfterSave: boolean;
  onClose: () => void;
  onSave: (
    profileId: string,
    username: string,
    password: string,
    connectNow: boolean
  ) => Promise<void>;
}

export function CredentialsModal({
  profile,
  connectAfterSave,
  onClose,
  onSave,
}: CredentialsModalProps) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [showPass, setShowPass] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (profile) {
      setUsername((profile.config.username as string | undefined) ?? "");
      setPassword((profile.config.password as string | undefined) ?? "");
      setError(null);
    }
  }, [profile]);

  if (!profile) return null;

  const hasSavedUsername = Boolean(
    (profile.config.username as string | undefined)?.trim()
  );

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!username.trim()) {
      setError("Username is required.");
      return;
    }
    if (!password) {
      setError("Password is required.");
      return;
    }
    if (connectAfterSave) {
      setError(null);
      onClose();
      void onSave(profile.id, username.trim(), password, true);
      return;
    }
    setBusy(true);
    setError(null);
    try {
      await onSave(profile.id, username.trim(), password, false);
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 backdrop-blur-xs p-4">
      <div className="w-full max-w-md rounded-xl border border-zinc-800 bg-zinc-900 shadow-2xl">
        <div className="flex items-center justify-between border-b border-zinc-800 px-5 py-3.5">
          <div className="flex items-center gap-2">
            <KeyRound className="h-4 w-4 text-emerald-400" />
            <div>
              <h2 className="text-sm font-medium text-zinc-100">
                {connectAfterSave ? "Connect OpenVPN" : "OpenVPN Credentials"}
              </h2>
              <p className="text-xs text-zinc-400">{profile.name}</p>
            </div>
          </div>
          <button
            onClick={onClose}
            className="rounded-md p-1.5 text-zinc-400 hover:bg-zinc-800 hover:text-zinc-100"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <form onSubmit={handleSubmit} className="space-y-4 p-5">
          <div>
            <label className="mb-1.5 block text-xs font-medium text-zinc-300">
              Username
            </label>
            <input
              type="text"
              autoFocus={!hasSavedUsername}
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              placeholder="Enter OpenVPN username"
              className="w-full rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 text-xs text-zinc-100 placeholder:text-zinc-600 focus:border-emerald-500 focus:outline-none"
            />
          </div>

          <div>
            <label className="mb-1.5 block text-xs font-medium text-zinc-300">
              Password
            </label>
            <div className="relative">
              <input
                type={showPass ? "text" : "password"}
                autoFocus={hasSavedUsername}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="Enter or update password"
                className="w-full rounded-lg border border-zinc-800 bg-zinc-950 py-2 pl-3 pr-9 text-xs text-zinc-100 placeholder:text-zinc-600 focus:border-emerald-500 focus:outline-none"
              />
              <button
                type="button"
                onClick={() => setShowPass((v) => !v)}
                className="absolute right-2.5 top-1/2 -translate-y-1/2 text-zinc-500 hover:text-zinc-300"
              >
                {showPass ? (
                  <EyeOff className="h-3.5 w-3.5" />
                ) : (
                  <Eye className="h-3.5 w-3.5" />
                )}
              </button>
            </div>
            <p className="mt-1.5 text-[11px] text-zinc-500">
              Your latest username and password are saved automatically and can be edited before each connection.
            </p>
          </div>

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
              {busy
                ? "Connecting..."
                : connectAfterSave
                  ? "Connect"
                  : "Save Credentials"}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
