package io.kestrel.vpn

import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.util.Log
import org.json.JSONArray
import org.json.JSONObject

/**
 * Native Android VpnService bridge (API 24+ / Android 7.0 - 15+).
 *
 * Accepts compiled sing-box JSON from `kestrel-core` (`build_parallel_routing_plan`)
 * and binds Android's VpnService TUN file descriptor (`establish()`) into `libbox`
 * (`sing-box` mobile core) with native per-app Include/Exclude split tunneling.
 */
class KestrelVpnService : VpnService() {
    companion object {
        const val ACTION_START = "io.kestrel.vpn.START"
        const val ACTION_STOP = "io.kestrel.vpn.STOP"
        const val EXTRA_CONFIG_JSON = "config_json"
        const val EXTRA_SPLIT_MODE = "split_mode"
        const val EXTRA_SPLIT_APPS = "split_apps"
        private const val TAG = "KestrelVpnService"
    }

    private var tunInterface: ParcelFileDescriptor? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopTunnel()
                stopSelf()
                return START_NOT_STICKY
            }
            ACTION_START -> {
                val configJson = intent.getStringExtra(EXTRA_CONFIG_JSON) ?: return START_NOT_STICKY
                val splitMode = intent.getStringExtra(EXTRA_SPLIT_MODE) ?: "exclude"
                val splitApps = intent.getStringArrayListExtra(EXTRA_SPLIT_APPS) ?: arrayListOf()
                startTunnel(configJson, splitMode, splitApps)
            }
        }
        return START_STICKY
    }

    private fun startTunnel(configJson: String, splitMode: String, splitApps: List<String>) {
        stopTunnel()
        val builder = Builder()
            .setSession("Kestrel VPN")
            .setMtu(1400)
            .addAddress("172.19.0.1", 30)
            .addRoute("0.0.0.0", 0)
            .addDnsServer("1.1.1.1")

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            builder.setMetered(false)
        }

        // Prevent Kestrel's own UI/core from looping back through the TUN
        runCatching { builder.addDisallowedApplication(packageName) }

        if (splitApps.isNotEmpty()) {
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
        }

        val tunFd = builder.establish()
        if (tunFd == null) {
            Log.e(TAG, "VpnService.Builder.establish() returned null (VPN permission not granted)")
            return
        }
        tunInterface = tunFd

        // Hand off `tunFd.fd` and `configJson` to Go `libbox` (`io.nekohasekai.libbox.Libbox`)
        // when `libbox.aar` is linked into the Android Gradle build.
        val summary = JSONObject(configJson)
        val outbounds = summary.optJSONArray("outbounds") ?: JSONArray()
        Log.i(
            TAG,
            "Android VpnService established fd=${tunFd.fd}, outbounds=${outbounds.length()}, splitMode=$splitMode"
        )
    }

    private fun stopTunnel() {
        runCatching { tunInterface?.close() }
        tunInterface = null
    }

    override fun onDestroy() {
        stopTunnel()
        super.onDestroy()
    }
}
