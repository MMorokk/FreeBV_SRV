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
pub mod ai;
pub mod auth;
pub mod blob;
pub mod device;
pub mod error;
pub mod group;
pub mod info;
pub mod join;
pub mod lan;
pub mod moderation;
pub mod perm;
pub mod plugin;
pub mod search;
pub mod server_list;
pub mod settings;
pub mod storage;
pub mod submission;
pub mod sync;

pub use error::{ApiError, ErrorCode};
pub use freebv_proto;
/// File id: BLAKE3-256 of the original bytes, 64 lowercase hex characters.
/// The same type the FreeBV app uses, from the shared `freebv-proto` crate.
pub use freebv_proto::BlobId as BlobHash;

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
