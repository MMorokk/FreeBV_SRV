//! Client side of the FreeBV server protocol.
//!
//! The FreeBV app uses this crate to talk to FreeBV_SRV over HTTPS. It
//! checks every downloaded file against its BLAKE3 hash and unpacks
//! compressed files with a hard size limit.

#![forbid(unsafe_code)]

pub use freebv_api as api;
