//! Helpers for code that runs commands or touches files as SYSTEM or root.
//!
//! - [`ids`]: strict validators for package ids before they reach an argv.
//! - `windows`: who may change a path (DACL and owner), whether we run as
//!   LocalSystem, Authenticode checks, and the signature-checked winget path.
//! - `authenticode`: who signed a file (embedded or catalog signature).
//! - `unix`: absolute paths of system tools, never found through `$PATH`.
//! - [`userfile`]: reading files in users' homes without following links.

#[cfg(windows)]
pub mod authenticode;
pub mod ids;
#[cfg(unix)]
pub mod unix;
pub mod userfile;
#[cfg(windows)]
pub mod windows;
