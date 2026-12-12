import Foundation
import NetworkExtension

/// Native iOS / macOS NetworkExtension Packet Tunnel Provider (iOS 14.0+ / macOS 11.0+).
///
/// Consumes the compiled `sing-box` JSON produced by `kestrel-core` and configures
/// `NEPacketTunnelNetworkSettings` before handing packets to `Libbox` (`Libbox.xcframework`).
final class KestrelPacketTunnelProvider: NEPacketTunnelProvider {
    private var isRunning = false

    override func startTunnel(
        options: [String: NSObject]?,
        completionHandler: @escaping (Error?) -> Void
    ) {
        let providerConfig = (protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration
        guard let configJson = providerConfig?["singboxConfig"] as? String, !configJson.isEmpty else {
            completionHandler(NSError(
                domain: "io.kestrel.vpn",
                code: 1,
                userInfo: [NSLocalizedDescriptionKey: "Missing compiled sing-box configuration"]
            ))
            return
        }

        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
        settings.mtu = 1400

        let ipv4 = NEIPv4Settings(addresses: ["172.19.0.1"], subnetMasks: ["255.255.255.252"])
        ipv4.includedRoutes = [NEIPv4Route.default()]
        settings.ipv4Settings = ipv4

        let dns = NEDNSSettings(servers: ["1.1.1.1", "8.8.8.8"])
        dns.matchDomains = [""]
        settings.dnsSettings = dns

        setTunnelNetworkSettings(settings) { [weak self] error in
            if let error = error {
                completionHandler(error)
                return
            }
            self?.isRunning = true
            // Pass `configJson` and `self.packetFlow` to `LibboxNewService` when linked
            // against `Libbox.xcframework`.
            completionHandler(nil)
        }
    }

    override func stopTunnel(
        with reason: NEProviderStopReason,
        completionHandler: @escaping () -> Void
    ) {
        isRunning = false
        completionHandler()
    }
}
