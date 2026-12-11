//! `rust_dedublicator_hex`: modular, bounded-RAM streaming deduplicator for fixed-width hex data.

pub mod bijection;
pub mod cli;
pub mod config;
pub mod filter;
pub mod format;
pub mod hex;
pub mod pipeline;
pub mod sys;
pub mod table;
