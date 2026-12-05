//! FreeBV_SRV: the server library. The `freebv-srv` binary is a thin
//! command line over it, so tests can run the whole server in process.

#![forbid(unsafe_code)]

pub use freebv_api as api;
