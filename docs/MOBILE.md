# Mobile Targets (Android & iOS)

Kestrel shares `kestrel-core` (WireGuard/OpenVPN/V2Ray/Xray parsers + `sing-box` config compiler + parallel planner) and the React + Tauri v2 frontend across desktop and mobile. For desktop builds (especially Windows GNU targets where large dependency graphs exceed PE DLL export ordinal limits), `src-tauri/Cargo.toml` defaults to `crate-type = ["rlib"]`; switch it to `crate-type = ["staticlib", "cdylib", "rlib"]` before running `android init` or `ios init` (handled automatically in `.github/workflows/release.yml`).

Because Android and iOS sandboxes forbid spawning raw root CLI binaries (`openvpn`, `sing-box`), mobile TUN creation goes through native OS VPN APIs:

## Android (API 24+ / Android 7.0 – 15+)
1. Build or copy `libbox.aar` into `crates/tauri-plugin-kestrel-vpn/android/libs/libbox.aar` (handled automatically in `.github/workflows/release.yml` via `SagerNet/sing-box`'s `build_libbox -target android`).
2. Initialize Tauri Android once (on a host with Android SDK/NDK installed):
   ```bash
   npx @tauri-apps/cli android init
   ```
3. `crates/tauri-plugin-kestrel-vpn` automatically registers `KestrelVpnPlugin`, `KestrelVpnService`, `BIND_VPN_SERVICE`, and `FOREGROUND_SERVICE_SYSTEM_EXEMPTED` in AndroidManifest & Gradle.
4. Build APK / AAB:
   ```bash
   npx @tauri-apps/cli android build
   ```

## iOS (iOS 14.0+ – 18+)
1. Initialize Tauri iOS on macOS with Xcode installed:
   ```bash
   npx @tauri-apps/cli ios init
   ```
2. Add a **Network Extension (Packet Tunnel)** target (`io.kestrel.vpn.tunnel`) in Xcode using `mobile/ios/KestrelPacketTunnelProvider.swift` and link `Libbox.xcframework`.
3. Enable the **Network Extensions -> Packet Tunnel** entitlement on both app and extension targets (requires an Apple Developer provisioning profile for on-device installation).
4. Build IPA / archive:
   ```bash
   npx @tauri-apps/cli ios build
   ```
