# Kestrel — Cross-Platform Parallel Multi-VPN & Split-Tunnel Manager

Kestrel is a high-performance Rust + Tauri v2 desktop & CLI VPN orchestrator designed to work smoothly across **Linux (any distro)**, **macOS**, and **Windows**.

## Key Capabilities
- **Multi-Protocol Support**:
  - **WireGuard** (`.conf`)
  - **OpenVPN** (`.ovpn`)
  - **V2Ray / Xray / sing-box** (`vless://`, `vmess://`, `trojan://`, `ss://`, `hy2://`, and outbound JSON)
- **Parallel Multi-VPN Connections** *(Ubuntu NetworkManager style on every OS)*:
  - Toggle multiple VPN tunnels simultaneously without route clobbering.
  - Designate one tunnel as **Primary Gateway** (`0.0.0.0/0`) and others as **Scoped Only** (with automatic conflict detection and priority ordering).
  - OpenVPN sidecars automatically receive `route-nopull` + scoped routes when running alongside a primary gateway.
- **Per-Profile Split Tunneling**:
  - **Include** ("only tunnel matching apps/CIDRs/domains") or **Exclude** ("tunnel everything except listed items") per profile.
  - Filter by **Process / Application**, **IP / CIDR**, and **Domain suffix** + **Bypass LAN**.
- **Minimal, Consistent Cross-Platform UI**:
  - Lightweight Tauri v2 desktop shell + React + Tailwind CSS UI + native system tray.
  - Core packet path and daemon (`kestreld`) run in pure Rust + `sing-box` / `openvpn`.

## Repository Layout
```text
kestrel/
├── Cargo.toml                  # Rust workspace
├── crates/
│   ├── kestrel-core/           # Models, parsers (.conf/.ovpn/URI), parallel & split-tunnel planner, IPC
│   ├── kestrel-daemon/         # Privileged daemon (kestreld), OS adapters (Linux/macOS/Windows), engine supervisor
│   └── kestrel-cli/            # Headless & power-user CLI (`kestrel`)
├── src-tauri/                  # Tauri v2 desktop backend + system tray
├── ui/                         # React + TypeScript + Vite + Tailwind minimal UI
├── docs/ARCHITECTURE.md        # Deep-dive into parallel & split-tunnel OS networking
└── packaging/                  # systemd unit & macOS launchd plist
```

## Prerequisites
1. **Rust Toolchain** (`rustup` / `cargo` >= 1.80)
   - Windows: `winget install Rustlang.Rustup`
   - macOS / Linux: `curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh`
2. **Node.js** (>= 20) for the UI (`ui/`)
3. **Runtime Tunnel Engines** (installed on `PATH`):
   - [`sing-box`](https://sing-box.sagernet.org/) (handles WireGuard, VLESS, VMess, Trojan, Shadowsocks, Hysteria2, and per-process/domain/CIDR split tunneling)
   - [`openvpn`](https://openvpn.net/) (handles `.ovpn` profiles)
4. **Linux Tauri Dependencies** (Debian/Ubuntu):
   ```bash
   sudo apt install libwebkit2gtk-4.1-dev build-essential curl wget file libxdo-dev libssl-dev libayatana-appindicator3-dev librsvg2-dev
   ```

## Quick Start
```bash
# 1. Install UI dependencies & build frontend
cd ui && npm install && npm run build && cd ..

# 2. Run Rust core unit tests
cargo test -p kestrel-core

# 3. Preview UI in browser (works even without Rust/Tauri)
cd ui && npm run dev

# 4. Run full Tauri desktop app
cargo tauri dev   # or: cargo run -p kestrel-desktop

# 5. Run privileged daemon / CLI
cargo run -p kestrel-daemon
cargo run -p kestrel-cli -- health
```
