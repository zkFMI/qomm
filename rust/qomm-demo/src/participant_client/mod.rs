//! Authenticated client for one legal-entity participant module.
//!
//! The coordinator learns only public participant metadata and asks the
//! entity-owned service to sign a canonical pre-trade or registry body.  The
//! participant private key never enters the gateway container.

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use curve25519_dalek::constants::RISTRETTO_BASEPOINT_POINT as G;
use curve25519_dalek::ristretto::{CompressedRistretto, RistrettoPoint};
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::Identity;
use defmi::facility::{
    CreditFacilityRelationProof, CreditFacilityTransition, CreditTransitionKind,
};
use defmi::note_chain::{ClaimOwnershipProof, NoteClaimMaterialization, NoteOutput};
use defmi::notes::{decode_spend_proof, Address, SpendProof};
use defmi::participant::{EntityApproval, KeyPurpose};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use qomm_transport::kyb_wire::{KybPresentationWire, KybRegistryWire};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::net::{Shutdown, TcpStream, ToSocketAddrs};
use std::time::Duration;
use zkpi_committee::mandate::{MakerPolicyMandate, TakerExecutionMandate};
use zkpi_proofs::kyb::{verify_presentation, KybPresentation, SignedCohortRegistry};

const MAX_HTTP_BYTES: usize = 1 << 20;

/// Stable derivation material from an already verified hybrid approval.
///
/// The Ed25519 component is deterministic; the ML-DSA component is randomized
/// and must never be hashed into persistent facility/policy identifiers.
/// This is not an authorization check: callers obtain the approval through
/// `entity_approval`, which verifies BOTH enrolled keys against the same body.
/// Retaining the classical component here preserves the legacy derivation,
/// without changing the hybrid approval sent to or verified by DeFMI.
pub(crate) fn approval_derivation_signature(approval: &EntityApproval) -> Result<&[u8], String> {
    if approval.signature.len() != 64 + zkfmi_crypto::suite::ML_DSA_65_SIG_BYTES {
        return Err("derivation requires a complete hybrid entity approval".into());
    }
    Ok(&approval.signature[..64])
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ParticipantSnapshot {
    pub participant_id: [u8; 32],
    pub role: String,
    pub label: String,
    pub sequence: u64,
    pub public_keys: BTreeMap<String, [u8; 32]>,
    pub pq_public_keys: BTreeMap<String, Vec<u8>>,
    pub quote_application_key: zkpi_committee::application_crypto::VerifyingKey,
    pub settlement_application_key: zkpi_committee::application_crypto::VerifyingKey,
    pub kyb_public_point: [u8; 32],
    pub note_view_public: [u8; 32],
    pub note_opening_public: [u8; zkfmi_crypto::sealed::RECIPIENT_PUBLIC_BYTES],
    pub note_spend_public: [u8; 32],
    pub cash: u64,
    pub inventory: u64,
    /// Next durable corporate-request sequence. This survives gateway restarts
    /// and is the canonical source for one-time RFQ/admission identifiers.
    pub corporate_outbox_next_sequence: u64,
}

#[derive(Clone, Debug)]
pub struct ParticipantClient {
    authority: String,
    timeout: Duration,
}

pub struct KybPresentationRequest<'a> {
    pub snapshot: &'a ParticipantSnapshot,
    pub registry: &'a SignedCohortRegistry,
    pub trusted_issuer: &'a zkpi_proofs::kyb::KybIssuerKey,
    pub scope: &'a [u8],
    pub context: &'a [u8],
    pub required_cohort: &'a str,
    pub now: u64,
}

pub struct StandingPoolSpendEvidence {
    pub participant_id: [u8; 32],
    pub state_root: [u8; 32],
    pub asset_id: [u8; 32],
    pub ring: Vec<[u8; 32]>,
    pub proof: SpendProof,
    pub outputs: Vec<NoteOutput>,
    pub context: Vec<u8>,
}

pub struct NoteReservationSpendEvidence {
    pub participant_id: [u8; 32],
    pub state_root: [u8; 32],
    pub asset_id: [u8; 32],
    pub reserve_id: [u8; 32],
    pub ring: Vec<[u8; 32]>,
    pub proof: SpendProof,
    pub outputs: Vec<NoteOutput>,
    pub context: Vec<u8>,
}

pub struct NoteConsolidationSpendEvidence {
    pub ring: Vec<[u8; 32]>,
    pub proof: SpendProof,
    pub outputs: Vec<NoteOutput>,
    pub context: Vec<u8>,
}

pub struct NoteConsolidationEvidence {
    pub participant_id: [u8; 32],
    pub state_root: [u8; 32],
    pub asset_id: [u8; 32],
    pub consolidation_id: [u8; 32],
    pub spends: Vec<NoteConsolidationSpendEvidence>,
    pub consolidated_output: NoteOutput,
}

pub struct FacilityHoldEvidence {
    pub participant_id: [u8; 32],
    pub state_root: [u8; 32],
    pub transition: CreditFacilityTransition,
    pub relation_proof: CreditFacilityRelationProof,
}

pub struct ClaimMaterializationEvidence {
    pub rfq_nullifier: [u8; 32],
    pub recipient_handle: RistrettoPoint,
    pub destination: Address,
    pub materialization: NoteClaimMaterialization,
    pub ownership_proof: ClaimOwnershipProof,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CanonicalParticipantPortfolio {
    pub participant_id: [u8; 32],
    pub state_root: [u8; 32],
    pub cash: u64,
    pub inventory: BTreeMap<[u8; 32], u64>,
    pub consumed_settlements: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OutboxEnqueueReceipt {
    pub request_id: String,
    pub request_digest: [u8; 32],
    pub sequence: u64,
    pub already_present: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ClaimedCorporateRequest {
    pub slot: u64,
    pub due_at: u64,
    pub request_id: String,
    pub sequence: u64,
    pub accepted_at: u64,
    pub expires_at: u64,
    pub request_digest: [u8; 32],
    pub signed_request: Vec<u8>,
    pub attempt: u32,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CorporateOutboxAction {
    Real(ClaimedCorporateRequest),
    Dummy {
        slot: u64,
        due_at: u64,
    },
    NotDue,
    Expire {
        slot: u64,
        due_at: u64,
        request_id: String,
        request_digest: [u8; 32],
        signed_request: Vec<u8>,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CorporateRequestStatus {
    pub request_id: String,
    pub request_digest: [u8; 32],
    pub expires_at: u64,
    pub state: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CorporateReconciliation {
    pub request_id: String,
    pub request_digest: [u8; 32],
    pub status: String,
    pub hold_id: [u8; 32],
    pub state_root: [u8; 32],
    pub ledger_height: u64,
    pub queue_finalized: bool,
}

mod corporate;
mod ops;
#[cfg(test)]
mod tests;

#[derive(Clone, Debug)]
struct SignedBody {
    participant_id: [u8; 32],
    public_key: [u8; 32],
    signature: Vec<u8>,
}

fn fixed_hex(value: &str, label: &str) -> Result<[u8; 32], String> {
    let decoded = hex::decode(value).map_err(|_| format!("{label} is not hex"))?;
    decoded
        .try_into()
        .map_err(|_| format!("{label} is not 32 bytes"))
}

fn json_bytes32(value: &Value, label: &str) -> Result<[u8; 32], String> {
    let bytes = value
        .as_array()
        .ok_or_else(|| format!("{label} is not a byte array"))?;
    if bytes.len() != 32 {
        return Err(format!("{label} is not 32 bytes"));
    }
    let decoded = bytes
        .iter()
        .map(|byte| {
            byte.as_u64()
                .and_then(|value| u8::try_from(value).ok())
                .ok_or_else(|| format!("{label} contains a non-byte value"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    decoded
        .try_into()
        .map_err(|_| format!("{label} is not 32 bytes"))
}

fn credit_transition_from_body(value: &Value) -> Result<CreditFacilityTransition, String> {
    let object = value
        .as_object()
        .ok_or_else(|| "facility transition is not an object".to_string())?;
    let hex32 = |name: &str| -> Result<[u8; 32], String> {
        fixed_hex(
            object
                .get(name)
                .and_then(Value::as_str)
                .ok_or_else(|| format!("facility transition has no {name}"))?,
            name,
        )
    };
    let number = |name: &str| -> Result<u64, String> {
        object
            .get(name)
            .and_then(Value::as_u64)
            .ok_or_else(|| format!("facility transition has no {name}"))
    };
    let kind = match object.get("kind").and_then(Value::as_str) {
        Some("hold") => CreditTransitionKind::Hold,
        Some("release") => CreditTransitionKind::Release,
        Some("consume") => CreditTransitionKind::Consume,
        _ => return Err("facility transition has an invalid kind".into()),
    };
    let transition = CreditFacilityTransition {
        operation_id: hex32("operation_id")?,
        facility_id: hex32("facility_id")?,
        hold_id: hex32("hold_id")?,
        kind,
        query_commitment: hex32("query_commitment")?,
        amount_commitment: hex32("amount_commitment")?,
        consumed_commitment: hex32("consumed_commitment")?,
        refund_commitment: hex32("refund_commitment")?,
        before_available_commitment: hex32("before_available_commitment")?,
        after_available_commitment: hex32("after_available_commitment")?,
        before_held_commitment: hex32("before_held_commitment")?,
        after_held_commitment: hex32("after_held_commitment")?,
        before_outstanding_commitment: hex32("before_outstanding_commitment")?,
        after_outstanding_commitment: hex32("after_outstanding_commitment")?,
        before_sequence: number("before_sequence")?,
        expires_at: number("expires_at")?,
        settlement_digest: hex32("settlement_digest")?,
        relation_proof_digest: hex32("relation_proof_digest")?,
    };
    transition.body()?;
    Ok(transition)
}

fn body_hex32(object: &serde_json::Map<String, Value>, name: &str) -> Result<[u8; 32], String> {
    fixed_hex(
        object
            .get(name)
            .and_then(Value::as_str)
            .ok_or_else(|| format!("participant response has no {name}"))?,
        name,
    )
}

fn participant_handle_scalar(role: &[u8], participant_id: &[u8; 32]) -> u64 {
    let digest = Sha256::new()
        .chain_update(b"QOMM:DEMO:PARTICIPANT-HANDLE:v1")
        .chain_update(role)
        .chain_update(participant_id)
        .finalize();
    u64::from_be_bytes(digest[..8].try_into().expect("SHA-256 prefix")).max(1)
}

fn required_string(value: &Value, name: &str) -> Result<String, String> {
    value
        .get(name)
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
        .ok_or_else(|| format!("participant response has no {name}"))
}

fn purpose_name(purpose: KeyPurpose) -> &'static str {
    match purpose {
        KeyPurpose::Admin => "admin",
        KeyPurpose::Settlement => "settlement",
        KeyPurpose::Quote => "quote",
        KeyPurpose::MpcInput => "mpc_input",
        KeyPurpose::Emergency => "emergency",
    }
}
