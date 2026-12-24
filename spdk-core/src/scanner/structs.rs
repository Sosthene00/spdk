use std::collections::{HashMap, HashSet};

use bitcoin::absolute::Height;
use bitcoin::secp256k1::Scalar;
use bitcoin::{BlockHash, OutPoint, TxOut};
use silentpayments::receiving::Label;

#[derive(Debug)]
pub struct ScanResult {
    pub blkheight: Height,
    pub blkhash: BlockHash,
    pub discovered_inputs: HashSet<OutPoint>,
    pub discovered_outputs: HashMap<OutPoint, DiscoveredOutput>,
}

/// The spend material of one owned silent-payment output (WI-1/D-C): what a
/// wallet needs to SPEND it. Carried inside the monitor event payload
/// (`OutputEvent::spend` / `MatchedOutput::spend`); the tweak scalar MAY
/// cross the FRB (owner ruling D-C — same sensitivity as `ScanResult` today,
/// which already crosses it).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredOutput {
    pub txout: TxOut,
    pub tweak: Scalar,
    pub label: Option<Label>,
}
