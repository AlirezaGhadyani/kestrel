# Kestrel Technical Architecture

## 1. Why Privilege-Separated Rust Daemon + `sing-box` + `openvpn`?
1. **Packet Forwarding Performance**: The unprivileged UI never touches packets. All TUN I/O, encryption, and routing run inside `sing-box` (Go/epoll/kqueue/Wintun) and `openvpn`, supervised by `kestreld` (Rust/Tokio).
2. **Unified Cross-Platform Split Tunneling**: `sing-box` natively supports `process_name`, `process_path`, `ip_cidr`, `domain_suffix`, and `ip_is_private` across **Linux**, **macOS**, and **Windows** using a single compiled configuration.
3. **Zero Route Collisions in Parallel Mode**:
   - `kestrel-core::routing::build_parallel_routing_plan` orders active profiles by `priority`, assigns non-overlapping TUN `/30` subnets (`172.19.x.y/30`), deterministic interface names (`tun-kestrel0`, `tun-kestrel1`, ...), Linux policy routing table IDs (`1001+`) + `fwmark`s (`0x1001+`), and Windows adapter metrics (`15+`).
   - Only one active tunnel may own `PrimaryGateway` (`0.0.0.0/0`); any additional concurrent `PrimaryGateway` profiles are automatically downgraded to `ScopedOnly` with a warning surfaced in the UI.

## 2. Per-OS Networking Details

| OS | Tunnel Interface | Parallel Routing Mechanism | Split DNS |
|---|---|---|---|
| **Linux** (Ubuntu, Fedora, Arch, NixOS) | `/dev/net/tun` (`tun-kestrelN`) | `ip route replace ... table <id>` + `ip rule add fwmark <mark> lookup <id>` | `resolvectl dns` / `resolvectl domain ~<domain>` |
| **macOS** | `utun` | Interface-scoped routes (`route -n ... -ifscope utunX`) + sing-box `auto_route` | `/etc/resolver/kestrel-<iface>-<domain>` |
| **Windows** | Wintun adapter | Interface metric ordering (`netsh interface ipv4 set interface ... metric=`) + sing-box `process_name` | PowerShell `Add-DnsClientNrptRule` |

## 3. IPC Channel
- **Linux / macOS**: Unix Domain Socket at `$XDG_RUNTIME_DIR/kestrel.sock` (fallback `/tmp/kestrel.sock`)
- **Windows**: Named Pipe at `\\.\pipe\kestrel-daemon`
- Protocol: Newline-delimited JSON (`DaemonRequest` / `DaemonResponse` in `kestrel-core/src/ipc.rs`).
