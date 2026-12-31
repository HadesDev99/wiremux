//! wiremux library: cross-platform WireGuard HTTP/SOCKS5 multiplexer core.

pub mod cdp;
pub mod config;
#[cfg(target_os = "linux")]
pub mod kernel;
pub mod proxy;
pub mod userspace;
pub mod vpn;
pub mod web;
