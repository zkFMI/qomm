//! Seats and server-side projections: a browser receives only its own business.

use crate::bots::{maker_filled, step_maker, step_taker};
use crate::model::{price_one, Policy, Request, BUY, DEMO_POLICY_VALID_UNTIL, FIELDS, SELL};
use crate::mpc::{
    is_corporate_queue_pending, MpcProductHandoff, MpcQuoteEngine, MpcSettlementInputs,
};
use crate::portfolio::{MakerReserve, Portfolio, SettlementRecord, TakerReservation};
use crate::protocol::{Session, BEHAVIOURS, HONEST, LIE_PRODUCT};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use serde::Serialize;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

pub const TAKER: &str = "taker";
pub const MAKER: &str = "maker";
pub const NODE: &str = "node";
pub const OBSERVER: &str = "observer";

#[derive(Clone, Debug)]
pub struct Asset {
    pub name: String,
    pub reference: i64,
    pub scale: i64,
}

pub fn default_assets() -> Vec<Asset> {
    vec![
        Asset {
            name: "USD/JPY".into(),
            reference: 15_750,
            scale: 100,
        },
        Asset {
            name: "EUR/USD".into(),
            reference: 10_850,
            scale: 10_000,
        },
        Asset {
            name: "BTC/USD".into(),
            reference: 6_420_000,
            scale: 100,
        },
    ]
}

#[derive(Clone, Debug)]
pub struct Seat {
    pub id: String,
    pub kind: String,
    pub index: usize,
    pub label: String,
    pub holder: Option<String>,
    pub forced_manual: bool,
}

impl Seat {
    pub fn mode(&self) -> &'static str {
        if self.holder.is_some() || self.forced_manual {
            "manual"
        } else {
            "auto"
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct Notice {
    pub at: f64,
    pub code: String,
    pub fields: Map<String, Value>,
    pub tone: String,
}

#[derive(Clone, Debug)]
pub struct RoundResult {
    pub number: u64,
    pub engine: String,
    pub request: Request,
    pub outcome: crate::model::Outcome,
    /// A verified no-fill remains a successful round but must not expose a
    /// counterparty or enter settlement as a trade.
    pub filled: bool,
    pub masked_key: i128,
    pub mask: u64,
    pub padded: usize,
    pub named: BTreeMap<usize, usize>,
    pub rejected: Vec<(usize, String, usize)>,
    pub reductions: usize,
    pub corrections: usize,
    pub aborted: bool,
    pub abort_reason: String,
    pub abort_code: String,
    pub abort_fields: BTreeMap<String, usize>,
    pub product_capacity: usize,
    pub open_capacity: usize,
    pub silent: Vec<usize>,
    pub corrupted_inputs: Vec<usize>,
    pub input_check: bool,
    pub elapsed_ms: f64,
    pub settled: bool,
    pub node_shares: BTreeMap<usize, Vec<String>>,
    pub used_policies: Vec<Policy>,
    pub verified: Option<bool>,
    pub verified_detail: String,
    pub engine_stats: Value,
    pub product_handoff: Option<MpcProductHandoff>,
}

impl RoundResult {
    pub fn unpack(&self) -> (Option<i64>, Option<usize>) {
        if !self.filled {
            return (None, None);
        }
        let Some(winner) = self.outcome.winner else {
            return (None, None);
        };
        let packed = self.masked_key - i128::from(self.mask);
        let padded = self.padded as i128;
        let cost = packed.div_euclid(padded);
        let maker = packed.rem_euclid(padded) as usize;
        if maker != winner {
            return (None, None);
        }
        (i64::try_from(cost).ok(), Some(maker))
    }
}

/// One step of a round as the browsers are shown it.
///
/// The round is computed in one go and the phases are a replay of what it
/// did: `name` is the machine key the page keys its network diagram on,
/// `note` is the English caption a transcript reader wants, and `fields`
/// carries the numbers the page needs to caption the step in its own
/// language.  Nothing in `fields` is private to a seat: the same phase is
/// broadcast to every connection.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct Phase {
    pub name: String,
    pub note: String,
    pub fields: Map<String, Value>,
}

impl Phase {
    fn new(name: &str, note: impl Into<String>, fields: Value) -> Self {
        Self {
            name: name.into(),
            note: note.into(),
            fields: fields.as_object().cloned().unwrap_or_default(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct DemoConfig {
    pub round_seconds: f64,
    pub step_ms: u64,
    pub auto_rounds: bool,
}

impl Default for DemoConfig {
    fn default() -> Self {
        Self {
            round_seconds: 8.0,
            step_ms: 350,
            auto_rounds: true,
        }
    }
}

pub struct Room {
    pub progress: crate::progress::ExecutionProgress,
    pub assets: Vec<Asset>,
    pub n_makers: usize,
    pub n_nodes: usize,
    pub threshold: usize,
    pub input_check: bool,
    pub policies: Vec<Policy>,
    pub maker_portfolios: Vec<Portfolio>,
    pub maker_reserves: Vec<MakerReserve>,
    pub taker_portfolio: Portfolio,
    pub taker_reservation: Option<TakerReservation>,
    pub request_limit: i64,
    pub settlements: Vec<SettlementRecord>,
    pub infrastructure: Value,
    pub behaviours: BTreeMap<usize, String>,
    pub request: Request,
    pub seats: BTreeMap<String, Seat>,
    pub sessions: BTreeMap<String, String>,
    /// Immutable receipts remain visible only to the session that submitted.
    pub completed_takers: BTreeMap<String, Value>,
    active_taker_session: Option<String>,
    pub last: Option<RoundResult>,
    pub history: Vec<RoundResult>,
    pub notices: BTreeMap<String, Vec<Notice>>,
    pub engine: Option<Box<dyn MpcQuoteEngine>>,
    pub phase: String,
    pub phase_note: String,
    pub phase_fields: Map<String, Value>,
    /// True from the moment a round has been computed until its phases have
    /// been shown and it has settled.  A second request to start a round in
    /// that window is refused rather than queued.
    pub busy: bool,
    round_number: u64,
    now: i64,
    rng: StdRng,
}

mod round;
mod setup;
mod view;
