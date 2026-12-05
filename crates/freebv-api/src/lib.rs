//! The FreeBV server wire protocol.
//!
//! Everything the FreeBV app and FreeBV_SRV say to each other is defined
//! here, so both sides are built from the same types. This crate does no I/O.
//!
//! The shared data model (notes, readings, devices) lives in the FreeBV
//! repository's `freebv-proto` crate; this crate holds the protocol around
//! it: server info, accounts, permissions, settings and blob transfer.

#![forbid(unsafe_code)]

pub mod admin;
pub mod auth;
pub mod blob;
pub mod error;
pub mod hash;
pub mod info;
pub mod join;
pub mod perm;
pub mod settings;

pub use error::{ApiError, ErrorCode};
pub use hash::BlobHash;

/// Version of the HTTP API. Every route lives under `/api/v{API_VERSION}`.
pub const API_VERSION: u32 = 1;

/// Path prefix of every API route.
pub const API_PREFIX: &str = "/api/v1";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefix_matches_version() {
        assert_eq!(API_PREFIX, format!("/api/v{API_VERSION}"));
    }
}
