//! Idempotent bootstrap for the public Docker demonstration's DeFMI domain.
//!
//! This module registers the legal entities and the service-specific 3-of-7
//! MPC committee on the actual Avalanche-backed DeFMI ledger.  Governance
//! signing keys here deliberately match the public local-development genesis;
//! they are never suitable for a production network.

use crate::participant_client::{
    approval_derivation_signature, KybPresentationRequest, ParticipantClient, ParticipantSnapshot,
};
use curve25519_dalek::constants::RISTRETTO_BASEPOINT_POINT as G;
use curve25519_dalek::ristretto::CompressedRistretto;
use curve25519_dalek::scalar::Scalar;
use defmi::asset_link::prove as prove_asset_link;
use defmi::avalanche::{
    AvalancheClient, AvalancheNoteBridge, AvalancheRpcClient, CanonicalCreditFacility,
    CanonicalCreditHold, CanonicalNoteReservation, CanonicalStandingNotePool,
    StandingNotePoolAllocationPreview, StandingPoolProductSettlementRequest,
};
use defmi::facility::{
    reserve_handle_for, AssetDefinition, AssetKind, CreditFacilityGrant, CreditTransitionKind,
    GuarantorDefinition, GuarantorKind, ReservationRole, ZERO,
};
use defmi::facility::{
    AdmissionBatchPlan, AdmissionCommitteePlan, CreditFacilityTransition, QuorumApproval,
    QuorumAuthorizer, ReservationAuthorization,
};
use defmi::note_chain::{
    standing_note_pool_delegation_digest, standing_note_pool_id,
    standing_pool_product_settlement_statement, verify_claim_materialization, CsdIssuerDefinition,
    NoteIssuance, NoteOutput, NoteReservationEscrow, NoteSettlementOrder, NoteSpend,
    ProductNoteNoFillReleaseOrder, ProductNoteReleaseOrder, ProductNoteSettlementOrder,
    StandingNotePoolAllocation, StandingNotePoolRegistration,
};
use defmi::notes::{Address, NoteLedger, Wallet};
use defmi::participant::{
    KeyPurpose, MpcService, MpcServiceKind, MpcServiceMember, ParticipantKeys, ParticipantRecord,
    ParticipantRole, ParticipantServiceBinding, ParticipantStatus, PurposeKey, RegisterParticipant,
    RegistryConfiguration, ServiceStatus,
};
use defmi::product::{verify_note_reservation, verify_taker_reservation, IdentityEvidence};
use defmi::product_evidence::{MpcNoFillEvidence, ProductSettlementEvidence};
use defmi::settlement_verifier::SettlementVerifierConfig;
use ed25519_dalek::{Signature, SigningKey};
use qomm_mpc::program::{
    PRODUCT_QUOTE_ELIGIBILITY_BITS, PRODUCT_QUOTE_SPAN_BITS, PRODUCT_ZKPI_AMOUNT_BITS,
    PRODUCT_ZKPI_PRICE_BITS,
};
use rand::rngs::StdRng;
use rand::SeedableRng;
use rand_core::OsRng;
use serde::Serialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::net::{Shutdown, TcpStream, ToSocketAddrs};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use zkfmi_zk::pedersen::Pedersen;
use zkpi::typed::{
    AuthorizationScope, ExecutionContext, OperationKind, TradeDirection, TypedInstruction,
};
use zkpi::{frost, typed_wire, Bounds, Issuer, Openings, Venue};
use zkpi_committee::frost_cluster::{
    sign_reserve_context, sign_reserve_payment, ReserveMandateRef,
};
use zkpi_committee::mandate::{Direction, MakerPolicyMandate, TakerExecutionMandate};
use zkpi_committee::order::{
    verify_admission_lane, CertifiedAdmissionLane, NodeAdmissionAttestation, OrderedAdmission,
};
use zkpi_committee::proof_client::ProofPartyRpc;
use zkpi_defmi_sdk::finality::{CanonicalReadback, ReadbackKind};
use zkpi_proofs::kyb::{cohort_id, KybPresentation, SignedCohortRegistry};

const MAX_RPC_BYTES: usize = 1 << 20;
const ACCEPTANCE_POLL: Duration = Duration::from_millis(200);
const DEMO_INFRASTRUCTURE_VALID_UNTIL: u64 = 4_102_444_800;
// Once a signed Taker mandate expires, the refund right must survive an
// arbitrarily long gateway or MPC outage.  A short grace period can strand a
// canonical reserve forever precisely when the recovery path is needed most.
const AUTOMATIC_EXPIRY_RELEASE_VALID_UNTIL: u64 = i64::MAX as u64;

/// Public-demo receipt authority shared by the local DeFMI container and the
/// seven proof nodes.  This deterministic key is intentionally non-secret and
/// must never be used outside the checked-in demonstration network.
pub fn development_receipt_signing_key() -> zkpi_committee::application_crypto::SigningKey {
    // Public demo-only fixture: two explicitly distinct seed domains.
    let mut seeds = [0; 64];
    seeds[..32].copy_from_slice(&digest("QOMM:DEMO:DEFMI-RESERVATION-RECEIPT:ED:v2"));
    seeds[32..].copy_from_slice(&digest("QOMM:DEMO:DEFMI-RESERVATION-RECEIPT:PQ:v2"));
    zkpi_committee::application_crypto::SigningKey::from_bytes(&seeds)
}

pub fn development_receipt_public() -> [u8; 32] {
    development_receipt_signing_key().verifying_key().to_bytes()
}

#[derive(Clone, Debug)]
pub struct DefmiBootstrapConfig {
    pub rpc_endpoint: String,
    pub maker_endpoints: Vec<String>,
    pub taker_endpoint: String,
    pub mpc_operator_endpoints: Vec<String>,
    pub program_digest: [u8; 32],
}

#[derive(Clone, Debug, Serialize)]
pub struct DefmiBootstrapReport {
    pub chain_id: String,
    pub defmi_id: String,
    pub domain_id: String,
    pub service_id: String,
    pub participant_count: usize,
    pub operator_count: usize,
    pub maker_participant_ids: Vec<String>,
    pub taker_participant_id: String,
    pub registered_transactions: Vec<String>,
    pub state_root: String,
    pub governance: &'static str,
    /// Participant-owned pre-trade capacities seed the browser projection;
    /// they are not part of the public infrastructure description.
    #[serde(skip_serializing)]
    pub maker_capacities: Vec<(u64, u64)>,
    #[serde(skip_serializing)]
    pub taker_capacity: (u64, u64),
    /// Native verifier inputs stay inside the Rust process and are omitted
    /// from the public infrastructure snapshot.  Only proof digests and
    /// scope-local commitments are shown in the browser.
    #[serde(skip_serializing)]
    pub kyb: DefmiKybBundle,
}

#[derive(Clone, Debug)]
pub struct DefmiKybBundle {
    pub registry: SignedCohortRegistry,
    pub trusted_issuer: zkpi_proofs::kyb::KybIssuerKey,
    pub scope: Vec<u8>,
    pub context: Vec<u8>,
    pub required_cohort: String,
    pub presentations: BTreeMap<[u8; 32], KybPresentation>,
}

/// Authoritative market epoch attached to the already-bootstrapped legal
/// entity registry.  It registers the governance-pinned proof key and each
/// fixed admission population before any private MPC input is executed.
pub struct DefmiMarketEpoch {
    rpc: std::sync::Arc<AvalancheRpcClient>,
    authorizer: QuorumAuthorizer,
    governance_keys: BTreeMap<String, defmi::governance::GovernanceSigner>,
    venue_id: [u8; 32],
    defmi_id: [u8; 32],
    epoch: u64,
    registry_digest: Option<[u8; 32]>,
    committee_keys: Option<Vec<[u8; 32]>>,
}

#[derive(Clone, Debug)]
pub struct DefmiAdmissionReceipt {
    pub epoch: u64,
    pub batch_id: [u8; 32],
    pub admission_digest: [u8; 32],
    pub after_state_root: [u8; 32],
}

#[derive(Clone, Debug)]
pub struct MakerStandingPoolReceipt {
    pub pool: CanonicalStandingNotePool,
    pub facility_id: [u8; 32],
    pub source_note_id: [u8; 32],
}

pub struct MakerStandingPoolRequest<'a> {
    pub participant: &'a ParticipantClient,
    pub snapshot: &'a ParticipantSnapshot,
    pub mandate: &'a MakerPolicyMandate,
    pub maximum_amount: u64,
    pub maximum_blinding: u64,
    pub now: u64,
    pub existing_only: bool,
}

#[derive(Clone, Debug)]
pub struct TakerFundingReceipt {
    pub source_note_id: [u8; 32],
    pub asset_id: [u8; 32],
    pub amount: u64,
}

#[derive(Clone, Debug)]
pub struct TakerNoteReservationReceipt {
    pub reservation: CanonicalNoteReservation,
    pub facility_id: [u8; 32],
    pub reserve_receipt_digest: [u8; 32],
}

#[derive(Clone, Debug)]
pub struct DefmiStandingPoolAllocationPreview {
    pub allocation: StandingNotePoolAllocationPreview,
    pub allocation_approval: QuorumApproval,
}

#[derive(Clone, Debug, Serialize)]
pub struct DefmiProductSettlementReceipt {
    pub transaction_id: String,
    pub block_id: String,
    pub height: u64,
    pub statement: [u8; 32],
    pub before_state_root: [u8; 32],
    pub after_state_root: [u8; 32],
    pub maker_hold_id: [u8; 32],
    pub taker_hold_id: [u8; 32],
    pub claim_ids: Vec<[u8; 32]>,
    /// Canonical resources re-read after consensus acceptance. Every entry is
    /// pinned to `after_state_root` and is consumed by the application SDK's
    /// finality gate.
    pub canonical_readbacks: Vec<CanonicalReadback>,
}

mod bootstrap;
mod funding;
mod maker;
mod reserve;
mod settle;
#[cfg(test)]
mod tests;

pub(crate) use bootstrap::docker_rpc_client;
use bootstrap::{
    approve, deterministic_scalar, development_committee, digest, hash_parts, not_found,
    shifted_commitment, verify_existing_pool,
};
pub use bootstrap::{bootstrap, service_binding_id};
