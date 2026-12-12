package io.kestrel.vpn.plugin

import android.app.Activity
import android.content.Intent
import android.net.VpnService
import android.os.Build
import androidx.activity.result.ActivityResult
import app.tauri.annotation.ActivityCallback
import app.tauri.annotation.Command
import app.tauri.annotation.InvokeArg
import app.tauri.annotation.TauriPlugin
import app.tauri.plugin.Invoke
import app.tauri.plugin.JSObject
import app.tauri.plugin.Plugin

@InvokeArg
class ConnectArgs {
    var configJson: String = ""
    var splitMode: String = "exclude"
    var splitApps: List<String> = emptyList()
    var dnsServers: List<String> = emptyList()
}

@TauriPlugin
class KestrelVpnPlugin(private val activity: Activity) : Plugin(activity) {
    private var pendingArgs: ConnectArgs? = null

    @Command
    fun connect(invoke: Invoke) {
        val args = invoke.parseArgs(ConnectArgs::class.java)
        if (args.configJson.isBlank()) {
            invoke.reject("Missing compiled sing-box configuration JSON")
            return
        }

        val prepareIntent = VpnService.prepare(activity)
        if (prepareIntent != null) {
            pendingArgs = args
            startActivityForResult(invoke, prepareIntent, "onVpnPermissionResult")
            return
        }

        launchService(args)
        val res = JSObject()
        res.put("connected", true)
        res.put("message", "Started Android VpnService")
        invoke.resolve(res)
    }

    @ActivityCallback
    fun onVpnPermissionResult(invoke: Invoke, result: ActivityResult) {
        val args = pendingArgs
        pendingArgs = null
        if (result.resultCode != Activity.RESULT_OK || args == null) {
            invoke.reject("Android VPN permission was denied by user")
            return
        }
        launchService(args)
        val res = JSObject()
        res.put("connected", true)
        res.put("message", "VPN permission granted; started Android VpnService")
        invoke.resolve(res)
    }

    @Command
    fun disconnect(invoke: Invoke) {
        val intent = Intent(activity, KestrelVpnService::class.java).apply {
            action = KestrelVpnService.ACTION_STOP
        }
        activity.startService(intent)
        val res = JSObject()
        res.put("connected", false)
        res.put("message", "Stopped Android VpnService")
        invoke.resolve(res)
    }

    private fun launchService(args: ConnectArgs) {
        val intent = Intent(activity, KestrelVpnService::class.java).apply {
            action = KestrelVpnService.ACTION_START
            putExtra(KestrelVpnService.EXTRA_CONFIG_JSON, args.configJson)
            putExtra(KestrelVpnService.EXTRA_SPLIT_MODE, args.splitMode)
            putStringArrayListExtra(KestrelVpnService.EXTRA_SPLIT_APPS, ArrayList(args.splitApps))
            putStringArrayListExtra(KestrelVpnService.EXTRA_DNS_SERVERS, ArrayList(args.dnsServers))
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            activity.startForegroundService(intent)
        } else {
            activity.startService(intent)
        }
    }
}
