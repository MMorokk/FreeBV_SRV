//! FreeBV_SRV: the server library. The `freebv-srv` binary is a thin
//! command line over it, so tests can run the whole server in process.

#![forbid(unsafe_code)]

pub mod ai;
pub mod app;
pub mod auth;
pub mod cleanup;
pub mod config;
pub mod db;
pub mod devices;
pub mod error;
pub mod extract;
pub mod groups;
pub mod jobs;
pub mod join;
pub mod lan;
pub mod moderation;
pub mod plugins;
pub mod routes;
pub mod sandbox;
pub mod search;
pub mod serve;
pub mod setup;
pub mod storage;
pub mod storage_move;
pub mod submissions;
pub mod submissions_db;
pub mod sync;
pub mod tls;
pub mod totp;

pub use freebv_api as api;
