//! Docker/WAN execution adapter for the browser demonstration.
//!
//! The browser coordinator creates the same MP-SPDZ party inputs as the local
//! demo engine, but sends only `Input-P<node>-0` to the corresponding node.
//! Every node independently verifies the pinned circuit digest and runs one
//! stock MP-SPDZ process.  A round succeeds only when all seven services return
//! the same public masked result.

use crate::asset_ids::{cash_asset_id, traded_asset_id};
use crate::defmi_bootstrap::{
    development_receipt_signing_key, DefmiAdmissionReceipt, DefmiMarketEpoch,
    MakerStandingPoolRequest,
};
use crate::model::{evaluate, Outcome, Policy, Request, DEMO_POLICY_VALID_UNTIL};
use crate::mpc::{
    is_corporate_queue_pending, verify_masked_execution, MaskedExecutionOpening, MpcProductHandoff,
    MpcQuoteEngine, MpcRound, MpcSettlementInputs, QueuedMpcRound, CORPORATE_QUEUE_RECONCILING,
    CORPORATE_QUEUE_UNAVAILABLE, CORPORATE_QUEUE_WAITING_SLOT,
};
use crate::participant_client::{
    approval_derivation_signature, ClaimedCorporateRequest, CorporateOutboxAction,
    ParticipantClient, ParticipantSnapshot,
};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use curve25519_dalek::constants::RISTRETTO_BASEPOINT_POINT as G;
use curve25519_dalek::ristretto::CompressedRistretto;
use curve25519_dalek::scalar::Scalar;
use defmi::claim_redemption::NoteClaimAuthorization;
use defmi::facility::{
    build_threshold_dvp_consumption_from_snapshot, reserve_handle_for, CreditFacilityTransition,
    CreditHoldSnapshot, CreditTransitionKind, ReservationAuthorization, ReservationConsumption,
    ReservationRole, ZERO,
};
use defmi::note_chain::{
    note_claim_recipient_commitment, standing_pool_product_settlement_statement,
    DelegatedClaimOpenings, DelegatedNoteLegProjection, NoteClaimKind, NoteOutput,
    ProductNoteBindings, StandingNotePoolAllocation, VerifiedDelegatedNoteSettlementProjection,
};
use defmi::participant::{EntityApproval, KeyPurpose};
use defmi::product_evidence::{MpcNoFillEvidence, ProductSettlementEvidence};
use defmi::settlement::{build_threshold_package_from_proofs, Sides};
use qomm_mpc::compiler::OfficialCompiler;
use qomm_mpc::inputs::{
    build_inputs, finish_reference, parse_policies, DvpInputs, InputConfig, QuoteProofInputs,
    QUOTE_POLICY_BLINDING_FIELDS,
};
use qomm_mpc::program::{
    build_program, pow2_ceil, CheckMode, Mode, ProgramConfig, Reference, StopAfter, ED25519_ORDER,
    PRODUCT_DVP_REMAINDER_BITS, PRODUCT_QUOTE_ELIGIBILITY_BITS, PRODUCT_QUOTE_SPAN_BITS,
    PRODUCT_ZKPI_AMOUNT_BITS, PRODUCT_ZKPI_PRICE_BITS,
};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream, ToSocketAddrs};
use std::os::unix::fs::symlink;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use zkfmi_zk::pedersen::Pedersen;
use zkpi::typed::{AuthorizationScope, ExecutionContext, OperationKind, TradeDirection};
use zkpi::{typed_wire, Bounds, Venue};
use zkpi_committee::application_crypto::{Signature, VerifyingKey};
use zkpi_committee::frost_coordinator::{distributed_frost_setup, recall_frost_group};
use zkpi_committee::mandate::{
    decode_maker_mandate, decode_taker_mandate, encode_maker_mandate, encode_taker_mandate,
    Direction, MakerPolicyMandate, TakerExecutionMandate,
};
use zkpi_committee::mpc_result::fill_mask_commitment;
use zkpi_committee::mpc_result::{
    decode_node_public_result_attestation, encode_node_public_result_attestation,
    encode_public_result_attestations, verify_public_result_lane, NodePublicResultAttestation,
};
use zkpi_committee::order::{
    encode_admission_attestations, principal_ticket_id, verify_admission_lane,
    NodeAdmissionAttestation, COMMITTEE_NODES,
};
use zkpi_committee::pretrade_authority::{
    PretradeAcknowledgement, PretradeReservationBinding, ReservationParty,
};
use zkpi_committee::proof_client::ProofPartyRpc;
use zkpi_committee::proof_codec::{encode_dvp_proofs, encode_threshold_range};
use zkpi_committee::proof_party::{ProofParty, ProofPartyConfig, ProofRequest, ProofResponse};
use zkpi_committee::resident_mpc::{
    combine_partial_commitments, commit_standing_pool_remainder_with_store, rebind_standing_pool,
    scalar_to_decimal, splice_standing_maker_shares, EncryptedMpcStateStore, InputSharing,
    MpcSecretState, StandingPoolBinding, StandingPoolCommitRequest, StandingPoolStateReceipt,
};
use zkpi_committee::settlement_handoff::encode_private_record;
use zkpi_committee::standing_pool::{
    standing_pool_reservation_metadata, threshold_dvp_package_digest, threshold_dvp_sides,
    threshold_range_proof_digest,
};
use zkpi_defmi_sdk::application::qomm_manifest_v1;
use zkpi_defmi_sdk::execution::{ApplicationExecutionPlan, ExecutionNodeDigest, ExecutionShape};
use zkpi_defmi_sdk::finality::{accept_canonical_transition, CanonicalTransition};
use zkpi_defmi_sdk::product::{
    authorize_standing_pool_allocation, complete_product_proof, complete_quote_request,
    finalize_product_settlement, prove_complete_quote, prove_product_settlement,
    CompleteQuotePublicInput, ProductSettlementRequest, RegisteredPolicyOpening,
};
use zkpi_proofs::kyb::{verify_presentation, KybPresentation, SignedCohortRegistry};
use zkpi_proofs::price_limit::{from_threshold as threshold_price_limit, PriceLimitDirection};
use zkpi_proofs::quote_proof::{registered_policy_digest, registry_digest, RegisteredPolicy};

const PROTOCOL_VERSION: u8 = 1;
const MAX_HTTP_BYTES: usize = 8 << 20;
const MAX_INPUT_BYTES: usize = 4 << 20;
const DEMO_MAKER_VALID_UNTIL: u64 = DEMO_POLICY_VALID_UNTIL as u64;
type GeneratedRoundInputs = (Vec<String>, Value, u64, BTreeMap<usize, Vec<String>>);

fn market_time_for_execution(wall_now: u64, replayed: Option<i64>) -> Result<i64, String> {
    let current = i64::try_from(wall_now)
        .map_err(|_| "distributed settlement time exceeds the signed market-time range")?;
    let Some(replayed) = replayed else {
        return Ok(current);
    };
    let replayed_unsigned =
        u64::try_from(replayed).map_err(|_| "queued RFQ has a negative market time".to_string())?;
    if replayed_unsigned > wall_now {
        return Err("queued RFQ market time is future-dated".into());
    }
    Ok(replayed)
}

fn execution_lane_for_admission(sequence: u64) -> Result<usize, String> {
    let lane = sequence
        .checked_sub(1)
        .ok_or_else(|| "admission sequence cannot identify an execution lane".to_string())?;
    usize::try_from(lane)
        .ok()
        .filter(|lane| *lane <= 4095)
        .ok_or_else(|| "admission sequence exceeds the execution-lane bound".to_string())
}

mod engine;
mod helpers;
mod maker_state;
mod node;
mod quote_execute;
mod quote_impl;
mod quote_prepare;
mod quote_prove;
mod quote_settle;
#[cfg(test)]
mod tests;
mod wire;

use engine::RoundInputGeneration;
pub use engine::{DistributedMpcEngine, TakerPretradeSignerConfig};
#[cfg(test)]
use helpers::execution_persistence_path;
use helpers::{
    atomic_private_write, decode_admission_receipt, decode_hex32, ensure_round_directory_link,
    ensure_round_programs, execution_directory, execution_input_digest, execution_receipt_path,
    json_u64, load_quote_parties, low_72_hex, opened_fill, opened_key, participant_handle_scalar,
    recall_frost_public, record_frost_public, signed_scalar, unpack_key,
};
pub use helpers::{remainder_note_id_of_execution, serve_mpc_node};
pub use node::MpcNodeConfig;
use node::PreparedNode;
#[cfg(test)]
use node::{pin_recipient_opening_directory, read_certified_admission};
use wire::{
    allocation_hash, allocation_note, deal_additive_shares, participant_derived_u64, standing_rail,
    AdmissionAttestationWire, AdmitRequest, CachedMakerAuthority, CachedMakerPool, Endpoint,
    ExecuteAdmission, ExecuteReceipt, ExecuteRequest, HttpProofPartyClient, MakerPretradeSigner,
    MakerStateBindingView, MakerStateCommitRequest, MakerStateCommitResponse,
    MakerStateRebindRequest, MakerStateSeedRequest, MakerStateView, NodeRoundReceiptView,
    PreparedAdmission, PretradeSigner, QueuedRfqEnvelope, MAKER_STATE_SHARING,
};
