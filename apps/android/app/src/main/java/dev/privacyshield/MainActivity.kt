package dev.privacyshield

import android.app.Activity
import android.content.Intent
import android.graphics.Color
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.provider.Settings
import android.text.InputType
import android.view.Gravity
import android.view.View
import android.widget.AdapterView
import android.widget.ArrayAdapter
import android.widget.Button
import android.widget.CheckBox
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.Spinner
import android.widget.TextView
import android.widget.Toast
import org.json.JSONObject

/** Control panel built in code (no AndroidX dependency). */
class MainActivity : Activity() {
    private val levels = listOf("off", "essential", "balanced", "strict", "paranoid")
    private val levelHelp = mapOf(
        "off" to "Built-in lists disabled; only your custom block list applies.",
        "essential" to "Telemetry of AI tools and hosts from documented incidents (Qwen 3.8, DeepSeek).",
        "balanced" to "+ AI vendor clouds, prompt-capturing observability SaaS, analytics SDKs.",
        "strict" to "+ exfiltration sinks, tunnels, update/catalog phone-homes, whole vendor clouds.",
        "paranoid" to "+ every cloud AI API, model hubs, object storage. May break downloads."
    )
    private val categories = listOf(
        "telemetry", "analytics", "crash_reporting", "documented_incident", "vendor_cloud", "ai_api",
        "model_hub", "update_check", "observability", "exfil_sink", "tunnel", "cloud_storage",
        "cloud_metadata", "dns_bypass", "ai_company"
    )

    private val ui = Handler(Looper.getMainLooper())
    private lateinit var power: Button
    private lateinit var summary: TextView
    private lateinit var levelSpinner: Spinner
    private lateinit var levelText: TextView
    private lateinit var log: TextView
    private lateinit var top: TextView
    private lateinit var lists: TextView
    private val catBoxes = mutableMapOf<String, CheckBox>()
    private var updating = false

    private val tick = object : Runnable {
        override fun run() {
            refresh(); ui.postDelayed(this, 1500)
        }
    }

    private fun dp(v: Int) = (v * resources.displayMetrics.density).toInt()
    private fun header(t: String) = TextView(this).apply {
        text = t; textSize = 16f; setTextColor(Color.WHITE); setPadding(0, dp(18), 0, dp(6))
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        ShieldNative.ensure(filesDir.absolutePath)
        if (Build.VERSION.SDK_INT >= 33) requestPermissions(arrayOf("android.permission.POST_NOTIFICATIONS"), 1)

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL; setPadding(dp(18), dp(24), dp(18), dp(24))
            setBackgroundColor(Color.rgb(24, 26, 32))
        }
        root.addView(TextView(this).apply {
            text = "PrivacyShield"; textSize = 24f; setTextColor(Color.WHITE)
        })
        root.addView(TextView(this).apply {
            text = "Blocks telemetry and data exfiltration from local AI models & apps via an on-device DNS filter."
            setTextColor(Color.LTGRAY)
        })

        power = Button(this).apply { textSize = 18f; setOnClickListener { togglePower() } }
        root.addView(power, LinearLayout.LayoutParams(-1, dp(64)).apply { topMargin = dp(16) })
        summary = TextView(this).apply { setTextColor(Color.WHITE); setPadding(0, dp(8), 0, 0) }
        root.addView(summary)

        root.addView(header("Block level"))
        levelSpinner = Spinner(this).apply {
            adapter = ArrayAdapter(this@MainActivity, android.R.layout.simple_spinner_dropdown_item,
                levels.map { it.replaceFirstChar(Char::uppercase) })
            onItemSelectedListener = object : AdapterView.OnItemSelectedListener {
                override fun onItemSelected(p: AdapterView<*>?, v: View?, pos: Int, id: Long) {
                    if (!updating) ShieldNative.cmd("set_level", "level" to levels[pos])
                    levelText.text = levelHelp[levels[pos]]
                }
                override fun onNothingSelected(p: AdapterView<*>?) {}
            }
        }
        root.addView(levelSpinner)
        levelText = TextView(this).apply { setTextColor(Color.LTGRAY); textSize = 12f }
        root.addView(levelText)

        root.addView(header("Categories"))
        for (c in categories) {
            val cb = CheckBox(this).apply {
                text = c.replace('_', ' ').replaceFirstChar(Char::uppercase); setTextColor(Color.WHITE)
                setOnCheckedChangeListener { _, on -> if (!updating) ShieldNative.cmd("set_category", "category" to c, "enabled" to on) }
            }
            catBoxes[c] = cb; root.addView(cb)
        }

        root.addView(header("Allow / block a host"))
        val input = EditText(this).apply {
            hint = "host.example"; setTextColor(Color.WHITE); setHintTextColor(Color.GRAY)
            inputType = InputType.TYPE_TEXT_VARIATION_URI
        }
        root.addView(input)
        val row = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        fun hostAction(label: String, cmd: String) = Button(this).apply {
            text = label
            setOnClickListener {
                val h = input.text.toString().trim()
                if (h.isNotEmpty()) {
                    val r = ShieldNative.cmd(cmd, "host" to h)
                    if (r.optString("type") == "error") Toast.makeText(this@MainActivity, r.optString("data"), Toast.LENGTH_LONG).show()
                    input.setText("")
                    refresh()
                }
            }
        }
        row.addView(hostAction("Block", "block"), LinearLayout.LayoutParams(0, -2, 1f))
        row.addView(hostAction("Allow", "allow"), LinearLayout.LayoutParams(0, -2, 1f))
        row.addView(hostAction("Unblock", "remove_block"), LinearLayout.LayoutParams(0, -2, 1f))
        row.addView(hostAction("Unallow", "remove_allow"), LinearLayout.LayoutParams(0, -2, 1f))
        root.addView(row)
        lists = TextView(this).apply { setTextColor(Color.LTGRAY); textSize = 12f }
        root.addView(lists)

        root.addView(header("Top blocked"))
        top = TextView(this).apply { setTextColor(Color.WHITE); typeface = android.graphics.Typeface.MONOSPACE; textSize = 12f }
        root.addView(top)
        root.addView(header("Live log"))
        log = TextView(this).apply { setTextColor(Color.LTGRAY); typeface = android.graphics.Typeface.MONOSPACE; textSize = 11f }
        root.addView(log)

        root.addView(header("Options"))
        val prefs = getSharedPreferences("ps", MODE_PRIVATE)
        root.addView(CheckBox(this).apply {
            text = "Start on boot"; setTextColor(Color.WHITE); isChecked = prefs.getBoolean("boot", false)
            setOnCheckedChangeListener { _, on -> prefs.edit().putBoolean("boot", on).apply() }
        })
        root.addView(Button(this).apply {
            text = "Floating overlay on/off"
            setOnClickListener {
                if (!Settings.canDrawOverlays(this@MainActivity)) {
                    startActivity(Intent(Settings.ACTION_MANAGE_OVERLAY_PERMISSION, Uri.parse("package:$packageName")))
                } else if (ShieldVpnService.running) {
                    startService(Intent(this@MainActivity, ShieldVpnService::class.java).setAction(ShieldVpnService.ACTION_OVERLAY))
                } else {
                    prefs.edit().putBoolean("overlay", !prefs.getBoolean("overlay", false)).apply()
                    Toast.makeText(this@MainActivity, "Overlay will show when the shield starts", Toast.LENGTH_SHORT).show()
                }
            }
        })
        val ups = EditText(this).apply {
            hint = "Upstream DNS (blank = network default), e.g. 9.9.9.9,1.1.1.1"
            setText(prefs.getString("upstreams", "")); setTextColor(Color.WHITE); setHintTextColor(Color.GRAY)
        }
        root.addView(ups)
        root.addView(Button(this).apply {
            text = "Save upstream (restart shield to apply)"
            setOnClickListener { prefs.edit().putString("upstreams", ups.text.toString().trim()).apply() }
        })
        root.addView(Button(this).apply {
            text = "Reset statistics"; setOnClickListener { ShieldNative.cmd("reset_stats"); refresh() }
        })
        root.addView(TextView(this).apply {
            textSize = 11f; setTextColor(Color.GRAY); gravity = Gravity.START
            text = "Note: set Settings › Network › Private DNS to \"Off\" or \"Automatic\"; in strict Private-DNS mode " +
                "Android bypasses VPN DNS. Apps with built-in DNS-over-HTTPS can also bypass DNS filtering."
        })

        setContentView(ScrollView(this).apply { addView(root) })
        // Sync widgets with the stored policy before the spinner fires its initial selection event.
        refresh()
    }

    override fun onResume() {
        super.onResume(); ui.post(tick)
    }

    override fun onPause() {
        super.onPause(); ui.removeCallbacks(tick)
    }

    private fun togglePower() {
        if (ShieldVpnService.running) {
            val st = ShieldNative.status()
            val enabled = st?.optJSONObject("policy")?.optBoolean("enabled") ?: true
            if (enabled) {
                ShieldVpnService.stop(this)
            } else {
                ShieldNative.cmd("set_enabled", "enabled" to true)
            }
        } else {
            ShieldNative.cmd("set_enabled", "enabled" to true)
            val consent = VpnService.prepare(this)
            if (consent != null) startActivityForResult(consent, 42) else ShieldVpnService.start(this)
        }
        ui.postDelayed({ refresh() }, 400)
    }

    @Deprecated("Activity result API without AndroidX")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == 42 && resultCode == RESULT_OK) ShieldVpnService.start(this)
    }

    private fun refresh() {
        val st = ShieldNative.status() ?: return
        val policy = st.optJSONObject("policy") ?: JSONObject()
        val stats = st.optJSONObject("stats") ?: JSONObject()
        val on = ShieldVpnService.running && policy.optBoolean("enabled")
        power.text = if (on) "● SHIELD ON" else "○ SHIELD OFF"
        power.setBackgroundColor(if (on) Color.rgb(46, 204, 113) else Color.rgb(231, 76, 60))
        summary.text = "${stats.optLong("blocked")} blocked / ${stats.optLong("total_queries")} queries · " +
            "${st.optInt("active_rule_count")} of ${st.optInt("rule_count")} rules active"

        updating = true
        val lvl = levels.indexOf(policy.optString("level"))
        if (lvl >= 0 && levelSpinner.selectedItemPosition != lvl) levelSpinner.setSelection(lvl)
        val disabled = policy.optJSONArray("disabled_categories")
        val off = (0 until (disabled?.length() ?: 0)).map { disabled!!.getString(it) }.toSet()
        catBoxes.forEach { (c, cb) -> cb.isChecked = c !in off }
        updating = false

        fun arr(name: String) = policy.optJSONArray(name)?.let { a -> (0 until a.length()).map { a.getString(it) } } ?: emptyList()
        lists.text = "Allowed: ${arr("allowlist").joinToString(", ").ifEmpty { "—" }}\nBlocked: ${arr("blocklist").joinToString(", ").ifEmpty { "—" }}"

        val topArr = stats.optJSONArray("top_blocked")
        top.text = (0 until minOf(15, topArr?.length() ?: 0)).joinToString("\n") {
            val o = topArr!!.getJSONObject(it); "%5d  %s".format(o.optLong("count"), o.optString("host"))
        }.ifEmpty { "—" }
        val rec = stats.optJSONArray("recent")
        log.text = (0 until minOf(40, rec?.length() ?: 0)).joinToString("\n") {
            val o = rec!!.getJSONObject(it); (if (o.optBoolean("blocked")) "✘ " else "  ") + o.optString("host")
        }.ifEmpty { "—" }
    }
}
