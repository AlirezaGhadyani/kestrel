# Changelog

## 0.1.0 - 2026-12-12
- Initial cross-platform release of **Kestrel VPN** (Rust + Tauri v2 + React).
- Multi-protocol support: WireGuard (`.conf`), OpenVPN (`.ovpn`), VLESS, VMess, Trojan, Shadowsocks, Hysteria2, and Xray JSON.
- Parallel multi-VPN orchestration with automatic `tapctl` adapter provisioning on Windows and physical-gateway endpoint bypass routes.
- Per-profile split tunneling (apps, IP/CIDRs, wildcard domains `*.ir` / `*.digikala.com` + `dns.rules`) and Windows NRPT split-DNS for OpenVPN.
- Live RX/TX transfer counters and speeds via Clash API and OpenVPN status files.
- Cross-platform system tray quick-connect menu, inline profile renaming, bundled engines, and in-app engine updater.
- Multi-OS CI/CD release pipeline (Windows, Linux `.deb`/`.rpm`/`.AppImage`, macOS universal `.dmg`, Android `.apk`/`.aab`, iOS `.xcarchive`).
