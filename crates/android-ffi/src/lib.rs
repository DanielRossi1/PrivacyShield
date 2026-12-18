//! JNI driving adapter for Android (`dev.privacyshield.ShieldNative`).
//!
//! The Kotlin `VpnService` creates a TUN interface that routes only a fake
//! resolver address, hands the fd to [`runTun`], and everything else (policy,
//! statistics, commands) goes through the same JSON `Command` API used on
//! desktop.

use jni::objects::{JClass, JString};
use jni::sys::{jboolean, jint, jstring, JNI_FALSE, JNI_TRUE};
use jni::JNIEnv;
use privacyshield_adapters::rules::{EmbeddedRules, ListDirectory};
use privacyshield_adapters::store::JsonPolicyStore;
use privacyshield_core::{Command, Response, Shield, ShieldControl, SystemClock};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex, OnceLock};

static SHIELD: OnceLock<Arc<Shield>> = OnceLock::new();
static STOP: Mutex<Option<Arc<AtomicBool>>> = Mutex::new(None);

/// Builds the shield for a data directory (idempotent). Exposed for tests.
pub fn init_shield(data_dir: &str) -> Arc<Shield> {
    SHIELD
        .get_or_init(|| {
            let dir = PathBuf::from(data_dir);
            let shield = Shield::builder(Arc::new(SystemClock))
                .source(EmbeddedRules)
                .source(ListDirectory { dir: dir.join("lists") })
                .store(JsonPolicyStore::new(dir.join("policy.json")))
                .build();
            shield.register_frontend("Android VPN DNS filter");
            Arc::new(shield)
        })
        .clone()
}

/// Executes a JSON-encoded `Command`, returns a JSON-encoded `Response`.
pub fn command_json(json: &str) -> String {
    let resp = match (SHIELD.get(), serde_json::from_str::<Command>(json)) {
        (None, _) => Response::Error("not initialised".into()),
        (_, Err(e)) => Response::Error(format!("bad command: {e}")),
        (Some(s), Ok(c)) => s.execute(c),
    };
    serde_json::to_string(&resp).unwrap_or_else(|e| format!("{{\"type\":\"error\",\"data\":\"{e}\"}}"))
}

pub fn parse_upstreams(csv: &str) -> Vec<SocketAddr> {
    let mut v: Vec<SocketAddr> = csv
        .split(',')
        .filter_map(|s| {
            let s = s.trim();
            s.parse::<SocketAddr>()
                .ok()
                .or_else(|| s.parse::<std::net::IpAddr>().ok().map(|ip| SocketAddr::new(ip, 53)))
        })
        .collect();
    if v.is_empty() {
        v.push(SocketAddr::from(([9, 9, 9, 9], 53)));
        v.push(SocketAddr::from(([149, 112, 112, 112], 53)));
    }
    v
}

#[cfg(unix)]
fn close_raw_fd(fd: jint) {
    if fd >= 0 {
        use std::os::fd::FromRawFd;
        // SAFETY: the JNI contract transfers ownership of the detached TUN fd.
        drop(unsafe { std::fs::File::from_raw_fd(fd) });
    }
}

#[cfg(not(unix))]
fn close_raw_fd(_fd: jint) {}

fn jstr(env: &mut JNIEnv, s: &JString) -> String {
    env.get_string(s).map(Into::into).unwrap_or_default()
}

fn out(env: &mut JNIEnv, s: String) -> jstring {
    env.new_string(s).map(|j| j.into_raw()).unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "system" fn Java_dev_privacyshield_ShieldNative_init<'l>(
    mut env: JNIEnv<'l>,
    _class: JClass<'l>,
    data_dir: JString<'l>,
) -> jboolean {
    let dir = jstr(&mut env, &data_dir);
    if dir.is_empty() {
        return JNI_FALSE;
    }
    let _ = init_shield(&dir);
    JNI_TRUE
}

#[no_mangle]
pub extern "system" fn Java_dev_privacyshield_ShieldNative_command<'l>(
    mut env: JNIEnv<'l>,
    _class: JClass<'l>,
    json: JString<'l>,
) -> jstring {
    let j = jstr(&mut env, &json);
    let r = command_json(&j);
    out(&mut env, r)
}

/// Blocking: runs until `stopTun` is called. Takes ownership of `fd`
/// (use `ParcelFileDescriptor.detachFd()`); the fd must be non-blocking.
#[no_mangle]
pub extern "system" fn Java_dev_privacyshield_ShieldNative_runTun<'l>(
    mut env: JNIEnv<'l>,
    _class: JClass<'l>,
    fd: jint,
    upstreams: JString<'l>,
) -> jstring {
    let ups = parse_upstreams(&jstr(&mut env, &upstreams));
    let Some(shield) = SHIELD.get().cloned() else {
        close_raw_fd(fd);
        return out(&mut env, "not initialised".into());
    };
    let stop = Arc::new(AtomicBool::new(false));
    *STOP.lock().unwrap_or_else(|e| e.into_inner()) = Some(stop.clone());
    #[cfg(unix)]
    let res = privacyshield_adapters::dns::tun::run_tun_loop(shield, fd, ups, stop);
    #[cfg(not(unix))]
    let res: std::io::Result<()> = {
        let _ = (shield, fd, ups, stop);
        Err(std::io::Error::other("TUN mode needs a unix target"))
    };
    let msg = res.err().map(|e| e.to_string()).unwrap_or_default();
    out(&mut env, msg)
}

#[no_mangle]
pub extern "system" fn Java_dev_privacyshield_ShieldNative_stopTun<'l>(_env: JNIEnv<'l>, _class: JClass<'l>) {
    if let Some(s) = STOP.lock().unwrap_or_else(|e| e.into_inner()).take() {
        s.store(true, std::sync::atomic::Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_api() {
        let dir = std::env::temp_dir().join(format!("ps-android-{}", std::process::id()));
        init_shield(dir.to_str().unwrap());
        assert_eq!(command_json(r#"{"cmd":"set_level","level":"strict"}"#), r#"{"type":"ok"}"#);
        let r = command_json(r#"{"cmd":"check","host":"webhook.site"}"#);
        assert!(r.contains("blocked"), "{r}");
        assert!(command_json(r#"{"cmd":"status"}"#).starts_with(r#"{"type":"status""#));
        assert!(command_json("nope").contains("error"));
        assert_eq!(parse_upstreams("1.1.1.1, [2606:4700::1111]:53,bad").len(), 2);
        assert_eq!(parse_upstreams("").len(), 2);
        let _ = std::fs::remove_dir_all(dir);
    }
}
