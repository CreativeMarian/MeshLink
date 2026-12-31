//! Ethernet data-plane primitives for a host-centered room.
//! This crate never changes IP addresses, routes, or physical adapter bindings.
pub mod frame;
pub mod arp;
pub mod control;
pub mod fragment;
pub mod switch;
pub mod plane;
#[cfg(windows)]
pub mod tap;
