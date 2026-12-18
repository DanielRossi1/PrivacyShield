package dev.privacyshield

import android.net.VpnService
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService

/** Quick Settings tile: one-tap on/off from the notification shade. */
class ShieldTileService : TileService() {
    override fun onStartListening() = refresh()

    override fun onClick() {
        if (ShieldVpnService.running) {
            ShieldVpnService.stop(this)
        } else if (VpnService.prepare(this) == null) {
            ShieldVpnService.start(this)
        } else {
            // VPN consent needed: open the app.
            val i = android.content.Intent(this, MainActivity::class.java)
                .addFlags(android.content.Intent.FLAG_ACTIVITY_NEW_TASK)
            if (android.os.Build.VERSION.SDK_INT >= 34) {
                startActivityAndCollapse(
                    android.app.PendingIntent.getActivity(this, 0, i, android.app.PendingIntent.FLAG_IMMUTABLE)
                )
            } else {
                @Suppress("DEPRECATION") startActivityAndCollapse(i)
            }
        }
        qsTile?.let { it.state = if (!ShieldVpnService.running) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE; it.updateTile() }
    }

    private fun refresh() {
        qsTile?.let { it.state = if (ShieldVpnService.running) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE; it.updateTile() }
    }
}
