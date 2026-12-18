//! # PrivacyShield adapters
//!
//! Driven adapters (implement core ports):
//! * [`rules`]   – `EmbeddedRules`, `ListDirectory` (`RuleSource`)
//! * [`store`]   – `JsonPolicyStore` (`PolicyStore`)
//! * [`enforce`] – `HostsFileEnforcer`, `FirewallEnforcer` (`Enforcer`)
//! * [`redirect`] – system-wide capture of DNS traffic into the filter (Linux)
//!
//! Driving adapters (call into the core):
//! * [`dns`]     – UDP/TCP DNS filter proxy, TUN packet filter (Android VPN)
//! * [`control`] – local JSON control socket + `RemoteShield` client

pub mod control;
pub mod dns;
pub mod enforce;
pub mod redirect;
pub mod rules;
pub mod store;
