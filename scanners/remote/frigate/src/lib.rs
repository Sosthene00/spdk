pub mod attest;
mod adapter;
mod client;
mod scanner;
pub use attest::BitcoindRpc;
pub use adapter::{
    FrigateAdapter, FrigateCore, FrigateMonitor, SweepDiscovery, frigate_capabilities,
    frigate_extension,
};
pub use scanner::FrigateScanner as Scanner;
