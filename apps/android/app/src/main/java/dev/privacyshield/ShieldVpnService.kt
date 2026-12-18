package dev.privacyshield

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.ParcelFileDescriptor
import java.net.Inet4Address

/**
 * Local-only VPN: routes just a fake resolver address into the tunnel so every
 * DNS query on the device reaches the Rust filter. No traffic leaves through us.
 */
class ShieldVpnService : VpnService() {
    companion object {
        const val ACTION_START = "dev.privacyshield.START"
        const val ACTION_STOP = "dev.privacyshield.STOP"
        const val ACTION_OVERLAY = "dev.privacyshield.OVERLAY"
        private const val CHANNEL = "shield"
        private const val NOTIF_ID = 1
        private const val FAKE_DNS = "10.111.222.1"
        @Volatile var running = false
            private set

        fun start(ctx: Context) {
            val i = Intent(ctx, ShieldVpnService::class.java).setAction(ACTION_START)
            if (Build.VERSION.SDK_INT >= 26) ctx.startForegroundService(i) else ctx.startService(i)
        }

        fun stop(ctx: Context) {
            ctx.startService(Intent(ctx, ShieldVpnService::class.java).setAction(ACTION_STOP))
        }
    }

    private var tunThread: Thread? = null
    private var iface: ParcelFileDescriptor? = null
    private val ui = Handler(Looper.getMainLooper())
    private var overlay: OverlayController? = null

    private val ticker = object : Runnable {
        override fun run() {
            if (!running) return
            val st = ShieldNative.status()
            val stats = st?.optJSONObject("stats")
            val blocked = stats?.optLong("blocked") ?: 0
            val total = stats?.optLong("total_queries") ?: 0
            val level = st?.optJSONObject("policy")?.optString("level") ?: "?"
            val on = st?.optJSONObject("policy")?.optBoolean("enabled") ?: false
            getSystemService(NotificationManager::class.java)
                .notify(NOTIF_ID, notification("${if (on) "ON" else "OFF"} · $level · $blocked blocked / $total"))
            overlay?.update(on, blocked)
            ui.postDelayed(this, 2000)
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        ShieldNative.ensure(filesDir.absolutePath)
        when (intent?.action) {
            ACTION_STOP -> {
                shutdown()
                stopSelf()
                return START_NOT_STICKY
            }
            ACTION_OVERLAY -> {
                toggleOverlay()
                return START_STICKY
            }
        }
        val n = notification("starting…")
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(NOTIF_ID, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(NOTIF_ID, n)
        }
        if (!running) startTunnel()
        return START_STICKY
    }

    private fun upstreams(): String {
        val cm = getSystemService(ConnectivityManager::class.java)
        val net = cm.activeNetwork
        val lp = if (net != null) cm.getLinkProperties(net) else null
        val servers = lp?.dnsServers.orEmpty()
            .filter { it is Inet4Address && !it.isLoopbackAddress && it.hostAddress != FAKE_DNS }
            .mapNotNull { it.hostAddress }
        val prefs = getSharedPreferences("ps", MODE_PRIVATE)
        val custom = prefs.getString("upstreams", "")!!.trim()
        return if (custom.isNotEmpty()) custom else (servers + listOf("9.9.9.9")).joinToString(",")
    }

    private fun startTunnel() {
        val ups = upstreams()
        val pfd = Builder()
            .setSession("PrivacyShield")
            .addAddress("10.111.222.2", 32)
            .addDnsServer(FAKE_DNS)
            .addRoute(FAKE_DNS, 32)
            .setBlocking(false)
            .addDisallowedApplication(packageName)
            .setConfigureIntent(
                PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE)
            )
            .establish()
        if (pfd == null) {
            android.util.Log.w("PrivacyShield", "VPN permission missing: cannot establish TUN")
            running = false
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
            return
        }
        iface = pfd
        val fd = pfd.detachFd()
        running = true
        tunThread = Thread({
            val err = ShieldNative.runTun(fd, ups)
            running = false
            if (err.isNotEmpty()) {
                android.util.Log.w("PrivacyShield", "tun loop ended: $err")
                ui.post { if (!running) stopSelf() }
            }
        }, "ps-tun").also { it.start() }
        ui.post(ticker)
        if (getSharedPreferences("ps", MODE_PRIVATE).getBoolean("overlay", false)) toggleOverlay(forceOn = true)
    }

    private fun toggleOverlay(forceOn: Boolean = false) {
        val prefs = getSharedPreferences("ps", MODE_PRIVATE)
        if (overlay != null && !forceOn) {
            overlay?.hide(); overlay = null
            prefs.edit().putBoolean("overlay", false).apply()
        } else if (overlay == null && android.provider.Settings.canDrawOverlays(this)) {
            val c = OverlayController(this)
            val st = ShieldNative.status()
            val policy = st?.optJSONObject("policy")
            val stats = st?.optJSONObject("stats")
            c.update(policy?.optBoolean("enabled") ?: true, stats?.optLong("blocked") ?: 0)
            c.show()
            overlay = c
            prefs.edit().putBoolean("overlay", true).apply()
        }
    }

    private fun shutdown() {
        running = false
        ShieldNative.stopTun()
        tunThread?.join(1000)
        tunThread = null
        iface = null // fd ownership was transferred to Rust, which closes it
        overlay?.hide(); overlay = null
        ui.removeCallbacks(ticker)
        stopForeground(STOP_FOREGROUND_REMOVE)
    }

    override fun onRevoke() {
        shutdown()
        stopSelf()
    }

    override fun onDestroy() {
        shutdown()
        super.onDestroy()
    }

    private fun notification(text: String): Notification {
        val nm = getSystemService(NotificationManager::class.java)
        if (nm.getNotificationChannel(CHANNEL) == null) {
            nm.createNotificationChannel(NotificationChannel(CHANNEL, "Shield status", NotificationManager.IMPORTANCE_LOW))
        }
        val open = PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE)
        val stop = PendingIntent.getService(
            this, 1, Intent(this, ShieldVpnService::class.java).setAction(ACTION_STOP), PendingIntent.FLAG_IMMUTABLE
        )
        val ov = PendingIntent.getService(
            this, 2, Intent(this, ShieldVpnService::class.java).setAction(ACTION_OVERLAY), PendingIntent.FLAG_IMMUTABLE
        )
        return Notification.Builder(this, CHANNEL)
            .setSmallIcon(R.drawable.ic_shield)
            .setContentTitle("PrivacyShield")
            .setContentText(text)
            .setOngoing(true)
            .setContentIntent(open)
            .addAction(Notification.Action.Builder(null, "Stop", stop).build())
            .addAction(Notification.Action.Builder(null, "Overlay", ov).build())
            .build()
    }
}
