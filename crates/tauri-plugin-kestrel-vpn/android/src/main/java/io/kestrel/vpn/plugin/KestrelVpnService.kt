package io.kestrel.vpn.plugin

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.util.Log
import org.json.JSONArray
import org.json.JSONObject
import java.lang.reflect.Proxy

/**
 * Native Android VpnService (API 24+ / Android 7.0 - 15+).
 *
 * Receives compiled `sing-box` JSON and per-app split-tunnel rules from Kestrel,
 * establishes an Android TUN interface, and binds `io.nekohasekai.libbox.Libbox`
 * dynamically when `libs/libbox.aar` is packaged in the APK.
 */
class KestrelVpnService : VpnService() {
    companion object {
        const val ACTION_START = "io.kestrel.vpn.START"
        const val ACTION_STOP = "io.kestrel.vpn.STOP"
        const val EXTRA_CONFIG_JSON = "config_json"
        const val EXTRA_SPLIT_MODE = "split_mode"
        const val EXTRA_SPLIT_APPS = "split_apps"
        const val EXTRA_DNS_SERVERS = "dns_servers"
        private const val CHANNEL_ID = "kestrel_vpn_tunnel"
        private const val NOTIF_ID = 1042
        private const val TAG = "KestrelVpnService"
    }

    private var tunInterface: ParcelFileDescriptor? = null
    private var libboxService: Any? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopTunnel()
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
                    stopForeground(STOP_FOREGROUND_REMOVE)
                } else {
                    @Suppress("DEPRECATION")
                    stopForeground(true)
                }
                stopSelf()
                return START_NOT_STICKY
            }
            ACTION_START -> {
                ensureForegroundNotification()
                val configJson = intent.getStringExtra(EXTRA_CONFIG_JSON) ?: return START_NOT_STICKY
                val splitMode = intent.getStringExtra(EXTRA_SPLIT_MODE) ?: "exclude"
                val splitApps = intent.getStringArrayListExtra(EXTRA_SPLIT_APPS) ?: arrayListOf()
                val dnsServers = intent.getStringArrayListExtra(EXTRA_DNS_SERVERS) ?: arrayListOf()
                startTunnel(configJson, splitMode, splitApps, dnsServers)
            }
        }
        return START_STICKY
    }

    private fun ensureForegroundNotification() {
        val mgr = getSystemService(NotificationManager::class.java)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val ch = NotificationChannel(
                CHANNEL_ID,
                "Kestrel VPN Tunnel",
                NotificationManager.IMPORTANCE_LOW
            )
            mgr?.createNotificationChannel(ch)
            val notif = Notification.Builder(this, CHANNEL_ID)
                .setContentTitle("Kestrel VPN Active")
                .setContentText("Parallel split-tunnel protection is running")
                .setSmallIcon(android.R.drawable.ic_lock_lock)
                .setOngoing(true)
                .build()
            startForeground(NOTIF_ID, notif)
        }
    }

    private fun buildTunDescriptor(
        mtu: Int,
        splitMode: String,
        splitApps: List<String>,
        dnsServers: List<String>
    ): ParcelFileDescriptor? {
        val builder = Builder()
            .setSession("Kestrel VPN")
            .setMtu(if (mtu > 576) mtu else 1400)
            .addAddress("172.19.0.1", 30)
            .addRoute("0.0.0.0", 0)

        val servers = if (dnsServers.isNotEmpty()) dnsServers else listOf("1.1.1.1", "8.8.8.8")
        for (dns in servers) {
            runCatching { builder.addDnsServer(dns) }
        }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            builder.setMetered(false)
        }

        runCatching { builder.addDisallowedApplication(packageName) }

        for (pkg in splitApps) {
            runCatching {
                if (splitMode == "include") {
                    builder.addAllowedApplication(pkg)
                } else {
                    builder.addDisallowedApplication(pkg)
                }
            }.onFailure { err ->
                Log.w(TAG, "Skipped split-tunnel package $pkg: ${err.message}")
            }
        }

        return builder.establish()
    }

    private fun startTunnel(
        configJson: String,
        splitMode: String,
        splitApps: List<String>,
        dnsServers: List<String>
    ) {
        stopTunnel()

        val startedLibbox = runCatching {
            val libboxCls = Class.forName("io.nekohasekai.libbox.Libbox")
            val setupOptsCls = Class.forName("io.nekohasekai.libbox.SetupOptions")
            val opts = setupOptsCls.getDeclaredConstructor().newInstance()
            setupOptsCls.getMethod("setBasePath", String::class.java).invoke(opts, filesDir.absolutePath)
            setupOptsCls.getMethod("setWorkingPath", String::class.java).invoke(opts, filesDir.absolutePath)
            setupOptsCls.getMethod("setTempPath", String::class.java).invoke(opts, cacheDir.absolutePath)
            libboxCls.getMethod("setup", setupOptsCls).invoke(null, opts)

            val platformCls = Class.forName("io.nekohasekai.libbox.PlatformInterface")
            val proxy = Proxy.newProxyInstance(
                libboxCls.classLoader,
                arrayOf(platformCls)
            ) { _, method, args ->
                when (method.name) {
                    "usePlatformAutoDetectInterfaceControl" -> true
                    "autoDetectInterfaceControl" -> {
                        val fd = (args?.firstOrNull() as? Number)?.toInt() ?: -1
                        if (fd >= 0) protect(fd)
                        null
                    }
                    "openTun" -> {
                        val tunOpts = args?.firstOrNull()
                        val mtu = runCatching {
                            tunOpts?.javaClass?.getMethod("getMTU")?.invoke(tunOpts) as? Number
                        }.getOrNull()?.toInt() ?: 1400
                        val fd = buildTunDescriptor(mtu, splitMode, splitApps, dnsServers)
                            ?: throw IllegalStateException("VpnService.Builder.establish() returned null")
                        tunInterface = fd
                        fd.fd
                    }
                    "underNetworkExtension", "includeAllNetworks", "usePlatformShell", "usePlatformBridge" -> false
                    "tailscaleHostname" -> ""
                    "readSystemSSHHostKey" -> ""
                    else -> when (method.returnType) {
                        Boolean::class.javaPrimitiveType -> false
                        Int::class.javaPrimitiveType -> 0
                        Long::class.javaPrimitiveType -> 0L
                        String::class.java -> ""
                        else -> null
                    }
                }
            }

            val boxSvc = libboxCls.getMethod("newService", String::class.java, platformCls)
                .invoke(null, configJson, proxy)
            boxSvc?.javaClass?.getMethod("start")?.invoke(boxSvc)
            libboxService = boxSvc
            true
        }.getOrElse { err ->
            Log.w(TAG, "libbox unavailable or deferred (${err.message}); establishing VpnService TUN directly")
            false
        }

        if (!startedLibbox) {
            val tunFd = buildTunDescriptor(1400, splitMode, splitApps, dnsServers)
            if (tunFd == null) {
                Log.e(TAG, "VpnService.Builder.establish() returned null (VPN permission missing)")
                return
            }
            tunInterface = tunFd
            val summary = JSONObject(configJson)
            val outbounds = summary.optJSONArray("outbounds") ?: JSONArray()
            Log.i(
                TAG,
                "Established Android VpnService fd=${tunFd.fd}, outbounds=${outbounds.length()}, splitMode=$splitMode"
            )
        }
    }

    private fun stopTunnel() {
        runCatching { libboxService?.javaClass?.getMethod("close")?.invoke(libboxService) }
        libboxService = null
        runCatching { tunInterface?.close() }
        tunInterface = null
    }

    override fun onDestroy() {
        stopTunnel()
        super.onDestroy()
    }
}
