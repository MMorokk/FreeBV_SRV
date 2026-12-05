//! The FreeBV server wire protocol.
//!
//! Everything the FreeBV app and FreeBV_SRV say to each other is defined
//! here, so both sides are built from the same types. This crate does no I/O.

#![forbid(unsafe_code)]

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
