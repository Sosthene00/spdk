// WI-1/D-C: `MonitorEvent` carries spendable output material (`TxOut` +
// tweak `Scalar`), so the `Err` variant of the in-memory adapter folds
// exceeds clippy's 128-byte `result_large_err` heuristic. These errors are
// in-memory only; boxing would churn the FRB-mirrored event surface for
// nothing.
#![expect(clippy::result_large_err)]
// D-B: the deprecated scanner API (FrigateScanner/FrigateEvent) stays
// until Dana migrates; the run loop behind it is still this crate's
// engine, so its internal uses are expected here.
#![expect(deprecated)]
mod adapter;
pub mod attest;
mod client;
pub mod producer;
mod scanner;

pub use attest::BitcoindRpc;

pub use adapter::{
    FrigateAdapter, FrigateMonitor, SweepDiscovery, frigate_capabilities, frigate_extension,
};
pub use producer::FrigateObservationProducer;
pub use scanner::{FrigateEvent, FrigateScanner, FrigateStream, process_outputs};
