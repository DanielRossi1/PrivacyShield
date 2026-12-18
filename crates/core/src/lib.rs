//! # PrivacyShield core
//!
//! Hexagonal architecture:
//! * [`domain`] – entities and pure business rules (levels, categories, matching, policy, stats).
//! * [`ports`]  – traits the core needs (`RuleSource`, `PolicyStore`, `Enforcer`, `Clock`)
//!   and the driving port it offers (`ShieldControl`).
//! * [`app`]    – the `Shield` application service implementing the use cases.
//! * [`api`]    – serialisable command/response DTOs for the driving port.
//!
//! This crate performs no I/O; adapters live in `privacyshield-adapters`.

pub mod api;
pub mod app;
pub mod domain;
pub mod ports;

pub use api::{Command, Response, Status};
pub use app::{MemoryStore, Shield, ShieldBuilder, SystemClock, VERSION};
pub use ports::ShieldControl;
