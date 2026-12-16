//! B2 — wire-level regtest scenario matrix harness (D6).
//!
//! Fake servers (blindbit HTTP, electrum/frigate TCP) with scriptable
//! per-block / per-request responses driving the REAL wire clients. No
//! dependency on any trait layer: integration runs the same scenarios
//! against the unified backends. Every race is staged in the fixture
//! (scripted responses), never real timing.
//!
//! Contract source: `Obsidian/0 Inbox/G-unified-chain-monitor-grill.md`,
//! rulings D1–D6. Scenarios live in `tests/scenarios.rs`; see README.md
//! for the scenario → clause → observable matrix.

pub mod bitcoind_fixture;
pub mod blindbit_fixture;
pub mod electrum_fixture;

pub use bitcoind_fixture::{BitcoindFixture, BitcoindScript};
pub use blindbit_fixture::{BlindbitBlock, BlindbitFixture, BlindbitScript};
pub use electrum_fixture::{
    chain_headers, ElectrumFixture, ElectrumScript, HistoryEntry, SpHistoryEntry,
};
