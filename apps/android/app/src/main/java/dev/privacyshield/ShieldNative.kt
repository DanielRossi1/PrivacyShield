package dev.privacyshield

import org.json.JSONObject

/** JNI bridge to the Rust core (crates/android-ffi). Commands use the same JSON API as the desktop daemon. */
object ShieldNative {
    init {
        System.loadLibrary("privacyshield_android")
    }

    @JvmStatic external fun init(dataDir: String): Boolean
    @JvmStatic external fun command(json: String): String
    /** Blocks until [stopTun]. Takes ownership of [fd] (detached, non-blocking TUN fd). */
    @JvmStatic external fun runTun(fd: Int, upstreams: String): String
    @JvmStatic external fun stopTun()

    @Volatile private var ready = false

    fun ensure(dataDir: String) {
        if (!ready) ready = init(dataDir)
    }

    fun call(cmd: JSONObject): JSONObject = JSONObject(command(cmd.toString()))

    fun cmd(name: String, vararg kv: Pair<String, Any>): JSONObject {
        val o = JSONObject().put("cmd", name)
        kv.forEach { (k, v) -> o.put(k, v) }
        return call(o)
    }

    /** Returns the `data` object of a status response, or null. */
    fun status(): JSONObject? {
        val r = cmd("status")
        return if (r.optString("type") == "status") r.optJSONObject("data") else null
    }
}
