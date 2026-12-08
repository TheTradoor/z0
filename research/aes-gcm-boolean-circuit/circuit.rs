//! Shared Boolean AES256 GCM entry and synthetic tests.
#![forbid(unsafe_code)]

#[path = "graph.rs"]
mod graph;
pub use graph::*;

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
