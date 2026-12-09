// SPDX-License-Identifier: GPL-2.0-only
//! Shared pieces of every NekoDrop Turbo protocol.
//!
//! Everything a sender in radio range controls (names, sizes, paths) passes
//! through here before it touches the disk, so every protocol stores files the
//! same safe way.
pub mod disk;
pub mod logger;
pub mod names;
pub mod store;
pub mod time;

pub const KIB: u64 = 1024;
pub const MIB: u64 = 1024 * KIB;
pub const GIB: u64 = 1024 * MIB;
