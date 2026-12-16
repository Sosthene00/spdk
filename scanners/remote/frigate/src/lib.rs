mod adapter;
pub mod attest;
mod client;
mod scanner;

pub use attest::BitcoindRpc;

pub use adapter::{
    FrigateAdapter, FrigateCore, FrigateMonitor, SweepDiscovery, frigate_capabilities,
    frigate_extension,
};
pub use scanner::{FrigateEvent, FrigateScanner, FrigateStream, process_outputs};
