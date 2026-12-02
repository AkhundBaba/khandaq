//! `khandaq-fleet`: the server Al-Khandaq agents report to, and its web console.
//!
//! - Agents enroll with an admin-issued token and then authenticate with a
//!   per-machine key (`api`).
//! - Admins sign in to a server-rendered UI (`web`, `ui`) styled with the
//!   Al-Rasid / Al-Khandaq CSS, under a strict CSP with no scripts at all.
//! - State is one SQLite file in WAL mode (`db`); fleet logic is pure and
//!   unit-tested (`model`).
//! - The console speaks English, Pashto and Dari (`i18n`); each admin's
//!   choice is stored with their account.
//! - TLS is always on (`tls`); `--dev` makes a self-signed certificate.

// Handlers return `Result<_, axum::Response>` so an early error is already the
// answer; boxing it would only add noise.
#![allow(clippy::result_large_err)]

pub mod api;
pub mod assets;
pub mod auth;
pub mod db;
pub mod i18n;
pub mod model;
pub mod notify;
pub mod server;
pub mod tls;
pub mod ui;
pub mod util;
pub mod web;

pub use server::{Running, ServerOptions, TlsSource, start};
