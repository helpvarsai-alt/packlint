//! Red-team test suite for the packlint CLI.
//!
//! The fixture builder lives in the repository-level `tests/hostile/` folder.

#[path = "../../../../tests/hostile/mod.rs"]
mod hostile;

mod broken_pipe;
mod bombs;
mod cli;
mod corrupt;
mod entries;
mod non_regular;
mod paths;
mod repair;
mod reports;
mod support;
mod stats_hostile;
