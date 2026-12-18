package dev.privacyshield

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService

/** Restarts the shield after reboot if the user enabled "start on boot" and VPN consent is still granted. */
class BootReceiver : BroadcastReceiver() {
    override fun onReceive(ctx: Context, intent: Intent) {
        if (intent.action != Intent.ACTION_BOOT_COMPLETED) return
        val prefs = ctx.getSharedPreferences("ps", Context.MODE_PRIVATE)
        if (prefs.getBoolean("boot", false) && VpnService.prepare(ctx) == null) ShieldVpnService.start(ctx)
    }
}
