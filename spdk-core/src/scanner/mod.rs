mod matcher;
mod structs;
mod r#trait;

pub use matcher::{SpMatcher, output_key_to_secret_map};
pub use structs::{DiscoveredOutput, ScanResult};
pub use r#trait::Scanner;
