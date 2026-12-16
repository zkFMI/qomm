//! Legal-entity participant service used by the Docker demonstration.
//!
//! The service owns five signature keys, one anonymous KYB key, and separate
//! note viewing/spending keys in the same encrypted Rust key store used by
//! deployed QOMM nodes. It signs only pre-trade policy or execution mandates.
//! There is deliberately no post-match approval route: an accepted MPC result
//! must settle under the standing mandate already registered with DeFMI.

use crate::asset_ids::cash_asset_id;
use crate::defmi_bootstrap::docker_rpc_client;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use curve25519_dalek::constants::RISTRETTO_BASEPOINT_POINT as G;
use curve25519_dalek::ristretto::RistrettoPoint;
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::Identity;
use defmi::avalanche::{AvalancheClient, CanonicalNoteClaim};
use defmi::facility::{
    CreditFacilityRelationProof, CreditFacilityTransition, CreditTransitionKind, ZERO,
};
use defmi::note_chain::{
    materialize_claim, ClaimOwnershipProof, NoteClaimKind, NoteClaimMaterialization, NoteOutput,
    NoteSpend,
};
use defmi::notes::{encode_spend_proof, Address, NoteLedger, Wallet};
use ed25519_dalek::Signer;
use qomm_mpc::program::PRODUCT_DVP_REMAINDER_BITS;
use qomm_transport::kyb_wire::{KybPresentationWire, KybRegistryWire};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use zkfmi_zk::pedersen::Pedersen;
use zkpi_committee::key_management::{EncryptedKeyStore, KeyKind};
use zkpi_committee::mandate::{decode_taker_mandate, Direction, TakerExecutionMandate};
use zkpi_defmi_sdk::corporate::{
    CanonicalReceipt, CorporateOutbox, CoverAction, EnqueueOutcome, MpcAdmissionReceipt,
    OutboxState,
};
use zkpi_proofs::kyb::{
    present, verify_presentation, verify_registry, BusinessAttributes, KybCredential,
};

const MAX_HTTP_BYTES: usize = 1 << 20;
const MAX_SIGNED_BODY: usize = 1 << 16;
const MAX_OUTBOX_REQUEST_BYTES: usize = 1 << 18;
const MAX_OUTBOX_ENTRIES: usize = 10_000;
const MAKER_DOMAIN: &[u8] = b"QOMM:MAKER:POLICY-MANDATE:v2";
const TAKER_DOMAIN: &[u8] = b"QOMM:TAKER:EXECUTION-MANDATE:v2";
const KYB_KEY_PURPOSE: &str = "kyb_entity";
const NOTE_VIEW_KEY_PURPOSE: &str = "note_view";
const NOTE_SPEND_KEY_PURPOSE: &str = "note_spend";
const NOTE_OPENING_KEY_PURPOSE: &str = "note_opening";
const KYB_MAX_TIER: u32 = 4;

/// A note reservation and its credit-facility hold use related, but distinct,
/// finality statements.  On consumption the reservation records the product
/// order statement while the credit hold records the nested settlement
/// statement.  On release only the reservation records the release statement;
/// the credit hold deliberately keeps a zero settlement digest.  Treating the
/// two digests as identical rejects valid canonical history after a restart.
fn reservation_and_facility_finality_agree(
    reservation_status: &str,
    reservation_settlement_digest: [u8; 32],
    hold_status: &str,
    hold_settlement_digest: [u8; 32],
) -> bool {
    if reservation_status != hold_status {
        return false;
    }
    match reservation_status {
        "active" => reservation_settlement_digest == ZERO && hold_settlement_digest == ZERO,
        "released" => reservation_settlement_digest != ZERO && hold_settlement_digest == ZERO,
        "consumed" => reservation_settlement_digest != ZERO && hold_settlement_digest != ZERO,
        _ => false,
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ParticipantRole {
    Maker,
    Taker,
    #[serde(alias = "mpcoperator")]
    MpcOperator,
}

impl ParticipantRole {
    fn as_str(self) -> &'static str {
        match self {
            Self::Maker => "maker",
            Self::Taker => "taker",
            Self::MpcOperator => "mpc_operator",
        }
    }
}

#[derive(Clone, Debug)]
pub struct ParticipantNodeConfig {
    pub role: ParticipantRole,
    pub label: String,
    pub participant_id: [u8; 32],
    pub listen_host: String,
    pub port: u16,
    pub state_root: PathBuf,
    pub initial_cash: u64,
    pub initial_inventory: u64,
    pub defmi_endpoint: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct ParticipantState {
    version: u8,
    role: ParticipantRole,
    label: String,
    participant_id: String,
    cash: u64,
    inventory: u64,
    reserved_cash: u64,
    reserved_inventory: u64,
    sequence: u64,
    defmi_endpoint: String,
    key_ids: BTreeMap<String, String>,
}

struct ParticipantService {
    config: ParticipantNodeConfig,
    store: EncryptedKeyStore,
    outbox: CorporateOutbox,
    state_path: PathBuf,
    state: Mutex<ParticipantState>,
}

#[derive(Debug, Deserialize)]
struct SignRequest {
    body: String,
    #[serde(default)]
    purpose: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct KybPresentRequest {
    registry: KybRegistryWire,
    trusted_issuer: String,
    scope: String,
    context: String,
    required_cohort: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct StandingPoolSpendRequest {
    asset_id: String,
    source_note_id: String,
    pool_id: String,
    maximum_amount_commitment: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct NoteReservationSpendRequest {
    asset_id: String,
    reserve_id: String,
    amount: u64,
    amount_blinding: u64,
    amount_commitment: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct NoteConsolidationRequest {
    asset_id: String,
    consolidation_id: String,
    minimum_amount: u64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct OutboxEnqueueRequest {
    request_id: String,
    signed_request: String,
    expires_at: u64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct OutboxClaimRequest {
    quorum_healthy: bool,
    retry_after_seconds: u64,
    interval_seconds: u64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct OutboxAdmissionRequest {
    request_id: String,
    request_digest: String,
    committee_id: String,
    job_id: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct OutboxReconcileRequest {
    request_id: String,
    request_digest: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct OutboxPreReserveAbortRequest {
    request_id: String,
    request_digest: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FacilityHoldEvidenceRequest {
    request_id: String,
    request_digest: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ClaimMaterializationRequest {
    request_id: String,
    request_digest: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CanonicalPortfolioRequest {
    asset_ids: Vec<String>,
}

/// Minimum projection needed to recover the signed Taker reserve identifier
/// from the exact encrypted outbox bytes. Unknown outer fields are ignored so
/// the corporate module need not duplicate the MPC coordinator's full schema.
#[derive(Debug, Deserialize)]
struct QueuedReservationEnvelope {
    maximum_amount: u64,
    maximum_blinding: u64,
    signed_taker_mandate: Vec<u8>,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct QueuedReserveTotals {
    cash: u64,
    inventory: u64,
}

mod http;
mod outbox;
mod portfolio;
mod signing;
#[cfg(test)]
mod tests;

pub use http::serve_participant_node;
use http::{
    atomic_private_write, bounded_hex, canonical_claim_amount, claim_materialization_json,
    deterministic_scalar, fixed_hex, hash_parts, participant_handle_scalar, scalar_to_u64,
    unix_seconds,
};
