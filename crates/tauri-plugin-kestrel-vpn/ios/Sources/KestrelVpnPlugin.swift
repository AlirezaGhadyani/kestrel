import Foundation
import NetworkExtension
import Tauri

private struct ConnectArgs: Decodable {
    let configJson: String
    let splitMode: String
    let splitApps: [String]
    let dnsServers: [String]
}

class KestrelVpnPlugin: Plugin {
    private let tunnelBundleId = "io.kestrel.vpn.tunnel"

    @objc public func connect(_ invoke: Invoke) throws {
        let args = try invoke.parseArgs(ConnectArgs.self)
        guard !args.configJson.isEmpty else {
            invoke.reject("Missing compiled sing-box configuration JSON")
            return
        }

        NETunnelProviderManager.loadAllFromPreferences { [weak self] managers, loadError in
            if let loadError = loadError {
                invoke.reject("Failed to load iOS VPN preferences: \(loadError.localizedDescription)")
                return
            }
            guard let self = self else { return }

            let manager = managers?.first ?? NETunnelProviderManager()
            let proto = (manager.protocolConfiguration as? NETunnelProviderProtocol) ?? NETunnelProviderProtocol()
            proto.providerBundleIdentifier = self.tunnelBundleId
            proto.serverAddress = "Kestrel Parallel Core"
            proto.providerConfiguration = [
                "singboxConfig": args.configJson,
                "splitMode": args.splitMode,
                "splitApps": args.splitApps,
                "dnsServers": args.dnsServers
            ]

            manager.protocolConfiguration = proto
            manager.localizedDescription = "Kestrel VPN"
            manager.isEnabled = true

            manager.saveToPreferences { saveError in
                if let saveError = saveError {
                    invoke.reject("Failed to save iOS VPN profile: \(saveError.localizedDescription)")
                    return
                }
                manager.loadFromPreferences { reloadError in
                    if let reloadError = reloadError {
                        invoke.reject("Failed to reload iOS VPN profile: \(reloadError.localizedDescription)")
                        return
                    }
                    do {
                        try manager.connection.startVPNTunnel()
                        invoke.resolve([
                            "connected": true,
                            "message": "Started NEPacketTunnelProvider session"
                        ])
                    } catch {
                        invoke.reject("Failed to start NEPacketTunnelProvider: \(error.localizedDescription)")
                    }
                }
            }
        }
    }

    @objc public func disconnect(_ invoke: Invoke) throws {
        NETunnelProviderManager.loadAllFromPreferences { managers, error in
            if let error = error {
                invoke.reject("Failed to stop iOS VPN tunnel: \(error.localizedDescription)")
                return
            }
            managers?.forEach { $0.connection.stopVPNTunnel() }
            invoke.resolve([
                "connected": false,
                "message": "Stopped iOS VPN tunnel"
            ])
        }
    }
}

@_cdecl("init_plugin_kestrel_vpn")
public func initPlugin() -> Plugin {
    return KestrelVpnPlugin()
}
