//! DNS filtering adapters.

pub mod server;
pub mod wire;

pub use server::{DnsConfig, DnsServer};
