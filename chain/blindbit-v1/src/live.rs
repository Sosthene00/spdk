//! WI-7 (plan PR7): the first real [`LiveEventSource`] — the blindbit live
//! leg.
//!
//! D-H ruling: the live leg is a **consumer-driven tick with NO internal
//! timer**. One tick = one consumption of [`BlindbitLiveSource::live_events`]
//! through the session's `events()`: the source polls the backend-verified
//! tip once per tick, reports what the poll observed, and the stream ends;
//! the consumer re-opens `events()` for the next tick at its own cadence.
//! The monitor never retries, never schedules, never sleeps (CONTRACT rules
//! 4/8) — a quiet tick simply ends the stream with no facts.
//!
//! Per tick:
//!
//! - first observation: the connect-time [`MonitorEvent::Tip`] fact
//!   (CONTRACT rule 11);
//! - tip unchanged: no facts — a quiet tick, the stream just ends;
//! - tip advanced: the D5 depth-gated deltas of the newly observed blocks,
//!   served through [`BlindbitMonitor::live_delta_stream`] (cut-through
//!   `/tweaks` — the shared contract reserves cut-through for live deltas),
//!   then the [`MonitorEvent::Tip`] fact for the new tip; the session tags
//!   the whole leg `BackendExtension::Blindbit { cut_through: true }` (D1);
//! - same height, different hash (or a backwards tip): a reorg of the
//!   observed view — a terminal [`ChainError::Consistency`] fact (rule 11);
//!   the consumer re-sweeps from the checkpoint (rule 5, pull is truth).
//!
//! D5 depth gate (D-G): a live block's events (its `Confirmed`s and then
//! its `Spent`s — Confirmed-before-Spent, rule 1) are HELD until the block
//! is `confirm_depth` deep against the observed tip, then released in
//! height order — the same hold-and-drain the session's pull fold applies,
//! so the live leg never confirms shallower than history does. A spend
//! rides alongside its block (the conservative leg of D-G: the live source
//! has no fold state to distinguish already-confirmed outputs; the delay is
//! bounded by the confirm depth).

use std::collections::VecDeque;
use std::pin::Pin;

use bitcoin::absolute::Height;
use bitcoin::BlockHash;
use futures::{Stream, StreamExt as _};
use spdk_core::monitor::{
    BlockDataBundle, ChainError, DepthBuffer, LiveEventSource, MonitorEvent, OutputEvent,
    SpendEvent,
};

use crate::monitor::BlindbitMonitor;

/// The blindbit live leg (WI-7): a [`LiveEventSource`] that polls the
/// backend-verified tip per consumer tick (D-H — no internal timer) and
/// folds cut-through deltas of newly observed blocks into the unified
/// surface, tagged `Blindbit { cut_through: true }` by the session's opening
/// `Extension` fact. The source never re-tags: its provenance is always the
/// cut-through live delta, and the session owns the opening fact.
///
/// The source shares the monitor's `Arc`'d matcher (WI-6/WI-7): a live
/// delta can spend what the pull sweep discovered, with ONE rolling
/// owned-outpoint state.
#[derive(Debug)]
pub struct BlindbitLiveSource {
    monitor: BlindbitMonitor,
    /// D5 confirm depth for live deltas (default 6; regtest fixtures may
    /// lower it — the session fold's `with_confirm_depth` counterpart).
    confirm_depth: u32,
    /// Last tip observed in the backend's own data path (rule 11).
    observed: Option<(Height, BlockHash)>,
    /// Shallow discoveries held until the D5 depth gate releases them,
    /// ascending height order.
    pending: VecDeque<PendingBlock>,
    /// Set once a terminal fact was reported: the stream is over (D6).
    done: bool,
}

/// A held shallow block: its height and its contract-ordered events.
#[derive(Debug)]
struct PendingBlock {
    height: Height,
    events: Vec<MonitorEvent>,
}

impl BlindbitLiveSource {
    /// Bind the live source to a monitor (a clone sharing the matcher).
    #[must_use]
    pub const fn new(monitor: BlindbitMonitor) -> Self {
        Self {
            monitor,
            confirm_depth: 6,
            observed: None,
            pending: VecDeque::new(),
            done: false,
        }
    }

    /// Override the D5 confirm depth of the live leg (regtest fixtures).
    /// Production paths keep the default of 6.
    #[must_use]
    pub const fn with_confirm_depth(mut self, depth: u32) -> Self {
        self.confirm_depth = depth;
        self
    }

    /// One consumer tick (D-H): poll the verified tip once, report what the
    /// poll observed. `Ok(vec![])` is a quiet tick — the stream ends
    /// without facts. `Err` is a terminal fact (D6): the stream reports it
    /// and ends.
    ///
    /// # Errors
    /// The tip poll itself failed ([`ChainError::FetchFailed`] propagated
    /// from [`BlindbitMonitor::verified_tip`]), or the observation is a
    /// reorg of the observed view ([`ChainError::Consistency`]) — never
    /// swallowed, never silently resolved (rule 11).
    async fn tick(&mut self) -> Result<Vec<MonitorEvent>, ChainError> {
        let (tip_height, tip_hash) = self.monitor.verified_tip().await?;
        let Some((observed_height, observed_hash)) = self.observed else {
            // First observation: the connect-time tip report (rule 11).
            self.observed = Some((tip_height, tip_hash));
            return Ok(vec![MonitorEvent::Tip {
                height: tip_height,
                block_hash: tip_hash,
            }]);
        };
        if tip_height == observed_height {
            if tip_hash == observed_hash {
                // Quiet tick: no facts, the stream ends (D-H — the consumer
                // drives the next tick).
                return Ok(vec![]);
            }
            return Err(ChainError::Consistency {
                detail: format!(
                    "reorg of the observed view: height {} re-observed with {tip_hash} (was {observed_hash})",
                    observed_height.to_consensus_u32()
                ),
            });
        }
        if tip_height < observed_height {
            return Err(ChainError::Consistency {
                detail: format!(
                    "observed tip went backwards: {} -> {}",
                    observed_height.to_consensus_u32(),
                    tip_height.to_consensus_u32()
                ),
            });
        }

        // Advance (rule 11): drain what the new tip made deep, then serve
        // the newly observed blocks through the cut-through live stream.
        let tip_u32 = tip_height.to_consensus_u32();
        let depth = DepthBuffer::with_depth(tip_u32, self.confirm_depth);
        let mut events = Vec::new();
        let mut still_pending = VecDeque::new();
        while let Some(held) = self.pending.pop_front() {
            if depth.confirms(held.height.to_consensus_u32()) {
                events.extend(held.events);
            } else {
                still_pending.push_back(held);
            }
        }
        self.pending = still_pending;

        let start_u32 = observed_height
            .to_consensus_u32()
            .checked_add(1)
            .ok_or_else(|| ChainError::Consistency {
                detail: "observed tip height overflow".to_owned(),
            })?;
        let start = Height::from_consensus(start_u32).map_err(|e| ChainError::Consistency {
            detail: format!("invalid height {start_u32}: {e}"),
        })?;
        let mut deltas = self.monitor.live_delta_stream(start..=tip_height);
        while let Some(item) = deltas.next().await {
            let bundle = item?;
            let block_events = confirmed_then_spent(&bundle);
            if depth.confirms(bundle.height.to_consensus_u32()) {
                events.extend(block_events);
            } else if !block_events.is_empty() {
                self.pending
                    .push_back(PendingBlock {
                        height: bundle.height,
                        events: block_events,
                    });
            }
        }

        events.push(MonitorEvent::Tip {
            height: tip_height,
            block_hash: tip_hash,
        });
        self.observed = Some((tip_height, tip_hash));
        Ok(events)
    }
}

/// A live block's events in contract order: `Confirmed` for every matched
/// output, then `Spent` for every matched input — Confirmed-before-Spent
/// holds even for a receive-then-spend inside ONE live block (rule 1, WI-6).
fn confirmed_then_spent(bundle: &BlockDataBundle) -> Vec<MonitorEvent> {
    let mut events = Vec::with_capacity(
        bundle.matched_outputs.len() + bundle.matched_inputs.len(),
    );
    events.extend(bundle.matched_outputs.iter().map(
        |m| {
            MonitorEvent::Confirmed(OutputEvent {
                txid: m.txid,
                vout: m.vout,
                block_hash: Some(bundle.block_hash),
                confirmation_depth: bundle.confirmation_depth,
                spend: m.spend.clone(),
            })
        },
    ));
    events.extend(bundle.matched_inputs.iter().map(|i| {
        MonitorEvent::Spent(SpendEvent {
            spent_outpoint: i.outpoint,
            spent_by: i.spent_by,
            block_hash: Some(bundle.block_hash),
            confirmation_depth: bundle.confirmation_depth,
        })
    }));
    events
}

impl LiveEventSource for BlindbitLiveSource {
    fn live_events(
        &mut self,
    ) -> Pin<Box<dyn Stream<Item = Result<MonitorEvent, ChainError>> + Send + '_>> {
        Box::pin(futures::stream::unfold(
            (self, VecDeque::new()),
            |(src, mut queue)| async move {
                loop {
                    if let Some(event) = queue.pop_front() {
                        return Some((Ok(event), (src, queue)));
                    }
                    if src.done {
                        return None;
                    }
                    match src.tick().await {
                        Ok(events) => {
                            if events.is_empty() {
                                // Quiet tick: the stream ends with no facts
                                // (D-H — the consumer drives the next tick).
                                return None;
                            }
                            queue.extend(events);
                        }
                        Err(fact) => {
                            // Terminal fact: report it, end the stream (D6).
                            src.done = true;
                            return Some((Err(fact), (src, queue)));
                        }
                    }
                }
            },
        ))
    }
}

#[cfg(test)]
mod tests {
    use bitcoin::absolute::Height;
    use bitcoin::hashes::Hash as _;
    use bitcoin::{BlockHash, Txid};
    use spdk_core::monitor::{BlockDataBundle, MatchedInput, MatchedOutput};

    use super::confirmed_then_spent;

    fn h(n: u32) -> Height {
        Height::from_consensus(n).expect("valid height")
    }

    fn hash(byte: u8) -> BlockHash {
        BlockHash::from_byte_array([byte; 32])
    }

    /// Rule 1 on the live leg: a block that both receives and spends an
    /// owned output emits `Confirmed` immediately before its `Spent`.
    #[test]
    fn confirmed_before_spent_within_one_live_block() {
        let txid = Txid::from_byte_array([0xaa; 32]);
        let bundle = BlockDataBundle {
            height: h(101),
            block_hash: hash(1),
            tweaks: Vec::new(),
            matched_outputs: vec![MatchedOutput {
                txid,
                vout: 0,
                spend: None,
            }],
            matched_inputs: vec![MatchedInput {
                outpoint: bitcoin::OutPoint::new(txid, 0),
                spent_by: txid,
            }],
            confirmation_depth: 6,
        };
        let events = confirmed_then_spent(&bundle);
        assert_eq!(events.len(), 2, "{events:?}");
        assert!(
            matches!(&events[0], spdk_core::monitor::MonitorEvent::Confirmed(o)
                if o.txid == txid && o.block_hash == Some(hash(1)) && o.confirmation_depth == 6),
            "Confirmed first, {events:?}"
        );
        assert!(
            matches!(&events[1], spdk_core::monitor::MonitorEvent::Spent(s)
                if s.spent_outpoint.txid == txid && s.block_hash == Some(hash(1))),
            "Spent second, {events:?}"
        );
    }
}
