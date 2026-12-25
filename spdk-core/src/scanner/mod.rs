mod matcher;
mod structs;
mod r#trait;

pub use matcher::{SpMatcher, output_key_to_secret_map};
pub use structs::{DiscoveredOutput, ScanResult};
// D-B: the deprecated Scanner trait stays re-exported until Dana migrates.
#[expect(deprecated)]
pub use r#trait::Scanner;
