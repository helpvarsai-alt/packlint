//! Red-team test suite for the packlint CLI.
//!
//! The fixture builder lives in the repository-level `tests/hostile/` folder.

#[path = "../../../../tests/hostile/mod.rs"]
mod hostile;

mod entries;
mod paths;
mod repair;
mod reports;
mod support;
