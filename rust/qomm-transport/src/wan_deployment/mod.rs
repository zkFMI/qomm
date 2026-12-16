//! Split-knowledge provisioning for a seven-organisation QOMM WAN deployment.
//!
//! The workflow is intentionally asymmetric:
//! 1. an offline authority creates only governance/coordinator/client material;
//! 2. every node creates its TLS key, sealing keys and passphrases locally;
//! 3. the authority signs public CSRs and returns a signed public response;
//! 4. each node verifies that response against its local key before emitting
//!    runnable resident/proof-party configuration.
//!
//! FROST and MP-SPDZ policy shares are not created centrally. FROST is generated
//! by distributed DKG after all proof services are live. Every node also makes
//! a distinct MP-SPDZ transport key and CSR locally; the authority distributes
//! only the seven public peer certificates, so no node receives another
//! party's MP-SPDZ private key. The approved node-local MPC registry is named
//! explicitly and is never replaced by a permissive placeholder.

use curve25519_dalek::ristretto::{CompressedRistretto, RistrettoPoint};
use curve25519_dalek::scalar::Scalar;
use openssl::asn1::Asn1Time;
use openssl::pkey::{PKey, Private};
use openssl::sign::{Signer, Verifier};
use openssl::x509::{X509Req, X509};
use qomm_mpc::compiler::OfficialCompiler;
use qomm_mpc::program::{
    build_program, policy_rule_source, ProgramConfig, Reference, StopAfter, ED25519_ORDER,
    POLICY_RULE_NAME,
};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::net::IpAddr;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use zkfmi_zk::or_dleq::Proof;
use zkpi_committee::application_crypto::VerifyingKey;
use zkpi_committee::executor::{
    circuit_shape_digest, write_source_bound_runtime_executable, ProgramRegistry, RuntimeBinding,
};
use zkpi_committee::key_management::{
    create_ca, create_mutual_tls_request, issue_mutual_tls_certificate,
    issue_mutual_tls_certificate_from_csr, EncryptedKeyStore, KeyKind,
};
use zkpi_committee::node_service::certificate_fingerprint;
use zkpi_committee::resident_mpc::{EncryptedMpcStateStore, MpcSecretState, ResidentMpcConfig};
use zkpi_proofs::kyb::{
    cohort_id, present, verify_presentation, BusinessAttributes, KybIssuer, KybPresentation,
    SignedCohortRegistry,
};

const SPEC_VERSION: u8 = 1;
const NODE_COUNT: usize = 7;
const MAX_FILE_BYTES: u64 = 1 << 20;
const MAX_RUNTIME_FILE_BYTES: u64 = 1 << 31;
const RESPONSE_DOMAIN: &[u8] = b"QOMM:WAN:AUTHORITY-RESPONSE:v1";
const DEFAULT_RULE: &str = "param mid[99000,101000] half[1,200] slope[0,16]\ninput qty[1,1000]\nask = mid + half + slope * qty\n";

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct WanDeploymentSpec {
    pub version: u8,
    pub deployment_id: String,
    pub venue_scope: String,
    pub jurisdiction: String,
    pub entity_type: String,
    pub minimum_collateral_tier: u32,
    pub maximum_collateral_tier: u32,
    pub registry_epoch: u64,
    pub registry_expires_at: u64,
    pub ca_lifetime_days: u32,
    pub certificate_lifetime_days: u32,
    pub coordinator_common_name: String,
    pub client_common_name: String,
    pub client_control_group_id: String,
    pub trusted_defmi_receipt_public: String,
    pub recipient_opening_keys: Vec<zkpi_committee::proof_party::RecipientOpeningKey>,
    pub n_mm: usize,
    pub n_parties: usize,
    /// Shamir degree.  `2` means a 3-of-7 reconstruction/signing threshold.
    pub threshold: usize,
    pub amount_bits: usize,
    pub price_bits: usize,
    pub remainder_bits: usize,
    pub quote_eligibility_bits: usize,
    pub quote_span_bits: usize,
    pub mpc_program: ProgramConfig,
    pub nodes: Vec<WanNodeSpec>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct WanNodeSpec {
    pub node: u16,
    pub organization_id: String,
    pub host: String,
    #[serde(default = "default_bind_host")]
    pub bind_host: String,
    pub resident_port: u16,
    pub proof_port: u16,
    pub mpc_port: u16,
    pub state_root: PathBuf,
    pub program_registry: PathBuf,
    pub restart_argv: Vec<String>,
    pub restart_proof_argv: Vec<String>,
}

/// Node-local shares delivered directly to one organisation. This document is
/// never handled by the authority or coordinator and must be a mode-600 file
/// owned by the service account.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct NodeMpcShareBundle {
    pub version: u8,
    pub node: u16,
    pub generation: u64,
    pub source_sha256: String,
    /// Maker standing reserves, their blindings, and settlement handles only.
    /// Taker reserve shares are supplied per RFQ in the fixed-size frame.
    pub dvp_input_shares: Vec<String>,
    pub policy_input_shares: Vec<String>,
    #[serde(default)]
    pub quote_policy_blinding_input_shares: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct NodeMpcStateReceipt {
    pub version: u8,
    pub deployment_id: String,
    pub node: u16,
    pub generation: u64,
    pub source_sha256: String,
    pub encrypted_state: PathBuf,
    pub encrypted_state_sha256: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct NodeMpcRuntimeReceipt {
    pub version: u8,
    pub deployment_id: String,
    pub node: u16,
    pub program: String,
    pub source_sha256: String,
    pub runtime_config: PathBuf,
    pub runtime_config_sha256: String,
    pub launcher: PathBuf,
    pub launcher_sha256: String,
    pub program_registry: PathBuf,
    pub program_registry_sha256: String,
    pub public_peer_certificates: usize,
    pub local_private_keys: usize,
}

fn default_bind_host() -> String {
    "0.0.0.0".into()
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct NodeEnrollmentRequest {
    pub version: u8,
    pub deployment_id: String,
    pub node: u16,
    pub organization_id: String,
    pub host: String,
    pub common_name: String,
    pub csr_sha256: String,
    pub mpc_common_name: String,
    pub mpc_csr_sha256: String,
    /// SHA-256 of the offline CA certificate delivered to this node through a
    /// governance-controlled channel before any enrollment response exists.
    pub trusted_ca_certificate_sha256: String,
    pub admission_authority_key_id: String,
    pub ordering_beacon_key_id: String,
    pub node_receipt_key_id: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct KybRegistryDocument {
    pub cohort: String,
    pub registry_epoch: u64,
    pub expires_at: u64,
    pub points: Vec<String>,
    pub issuer: String,
    pub registry_id: String,
    pub signature: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct KybPresentationDocument {
    pub cohort: String,
    pub registry_id: String,
    pub scope: String,
    pub context_hash: String,
    pub nullifier: String,
    pub challenges: Vec<String>,
    pub responses: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct KybDeploymentDocument {
    pub venue_scope: String,
    pub required_cohort: String,
    pub trusted_issuer: String,
    pub client_certificate_fingerprint: String,
    pub scope_nullifier: String,
    pub registry: KybRegistryDocument,
    pub presentation: KybPresentationDocument,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct NodeAuthorityResponse {
    pub version: u8,
    pub deployment_id: String,
    pub node: u16,
    pub csr_sha256: String,
    pub mpc_csr_sha256: String,
    pub node_certificate_sha256: String,
    pub mpc_peer_certificate_sha256: BTreeMap<String, String>,
    pub ca_certificate_sha256: String,
    pub coordinator_certificate_sha256: String,
    pub client_certificate_sha256: String,
    pub client_frame_key_sha256: String,
    pub kyb_document_sha256: String,
    pub authority_signature: String,
}

impl NodeAuthorityResponse {
    fn unsigned(&self) -> Result<Vec<u8>, String> {
        let value = json!({
            "version": self.version,
            "deployment_id": self.deployment_id,
            "node": self.node,
            "csr_sha256": self.csr_sha256,
            "mpc_csr_sha256": self.mpc_csr_sha256,
            "node_certificate_sha256": self.node_certificate_sha256,
            "mpc_peer_certificate_sha256": self.mpc_peer_certificate_sha256,
            "ca_certificate_sha256": self.ca_certificate_sha256,
            "coordinator_certificate_sha256": self.coordinator_certificate_sha256,
            "client_certificate_sha256": self.client_certificate_sha256,
            "client_frame_key_sha256": self.client_frame_key_sha256,
            "kyb_document_sha256": self.kyb_document_sha256,
        });
        let mut bytes = RESPONSE_DOMAIN.to_vec();
        bytes.extend(serde_json::to_vec(&value).map_err(|error| error.to_string())?);
        Ok(bytes)
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct AuthorityManifest {
    version: u8,
    deployment_id: String,
    ca_certificate_sha256: String,
    coordinator_certificate_sha256: String,
    client_certificate_sha256: String,
    kyb_document_sha256: String,
    node_private_keys_received: bool,
    frost_secret_shares_created: bool,
    hardware_hsm_verified: bool,
}

fn now() -> Result<u64, String> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(|_| "system clock is before the Unix epoch".to_string())
}

fn node_common_name(spec: &WanDeploymentSpec, node: u16) -> String {
    format!("qomm-{}-node-{node}", spec.deployment_id)
}

fn mpc_common_name(spec: &WanDeploymentSpec, node: u16) -> String {
    format!("qomm-{}-mpc-{node}", spec.deployment_id)
}

fn is_hex_bytes(value: &str, bytes: usize) -> bool {
    value.len() == bytes.saturating_mul(2) && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn safe_absolute(path: &Path) -> bool {
    path.is_absolute()
        && path
            .components()
            .all(|part| !matches!(part, Component::ParentDir | Component::CurDir))
}

impl WanDeploymentSpec {
    pub fn validate(&self, at: u64) -> Result<(), String> {
        if self.version != SPEC_VERSION
            || self.deployment_id.trim().is_empty()
            || self.venue_scope.trim().is_empty()
            || self.jurisdiction.trim().is_empty()
            || self.entity_type.trim().is_empty()
            || self.coordinator_common_name.trim().is_empty()
            || self.client_common_name.trim().is_empty()
            || self.client_control_group_id.trim().is_empty()
        {
            return Err("WAN deployment identity and KYB fields are incomplete".into());
        }
        if self.minimum_collateral_tier == 0
            || self.maximum_collateral_tier < self.minimum_collateral_tier
            || self.registry_epoch == 0
            || self.registry_expires_at <= at.saturating_add(3600)
            || !(1..=3650).contains(&self.ca_lifetime_days)
            || !(1..=825).contains(&self.certificate_lifetime_days)
        {
            return Err("WAN certificate or KYB lifecycle is outside its bound".into());
        }
        let receipt: [u8; 32] = hex::decode(&self.trusted_defmi_receipt_public)
            .map_err(|_| "trusted DeFMI receipt key must be 32-byte hexadecimal".to_string())?
            .try_into()
            .map_err(|_| "trusted DeFMI receipt key must be 32-byte hexadecimal".to_string())?;
        VerifyingKey::from_bytes(&receipt)
            .map_err(|_| "trusted DeFMI receipt key is not a canonical Ed25519 key".to_string())?;
        if self.n_parties != NODE_COUNT
            || self.threshold != 2
            || self.n_mm == 0
            || self.n_mm > 64
            || !(1..=63).contains(&self.amount_bits)
            || !(1..=63).contains(&self.price_bits)
            || !(1..=63).contains(&self.remainder_bits)
            || !(1..=63).contains(&self.quote_eligibility_bits)
            || !(1..=63).contains(&self.quote_span_bits)
        {
            return Err("WAN proof shape must be the approved 3-of-7 bounded configuration".into());
        }
        if self.mpc_program.n_mm != self.n_mm
            || self.mpc_program.n_parties != self.n_parties
            || self.mpc_program.n_requests != 1
            || self.mpc_program.n_assets == 0
            || self.mpc_program.ref_table.len() != self.mpc_program.n_assets
            || self.mpc_program.maker_assets.len() != self.n_mm
            || self
                .mpc_program
                .maker_assets
                .iter()
                .any(|asset| *asset >= self.mpc_program.n_assets)
            || !self.mpc_program.public_maker_assets
            || !self.mpc_program.binding_limit
            || !self.mpc_program.persist_wires
            || !self.mpc_program.persist_zkpi_wires
            || !self.mpc_program.persist_quote_proof_wires
            || !self.mpc_program.persist_dvp_wires
            || self.mpc_program.stop_after != StopAfter::Tournament
            || self.mpc_program.zkpi_amount_bits != self.amount_bits
            || self.mpc_program.zkpi_price_bits != self.price_bits
            || self.mpc_program.dvp_remainder_bits != self.remainder_bits
            || self.mpc_program.quote_eligibility_bits != self.quote_eligibility_bits
            || self.mpc_program.quote_span_bits != self.quote_span_bits
            || build_program(&self.mpc_program).is_err()
        {
            return Err(
                "WAN MPC program is not the approved full-quote, bound-limit, DvP configuration"
                    .into(),
            );
        }
        if self.nodes.len() != NODE_COUNT {
            return Err("WAN deployment requires exactly seven nodes".into());
        }
        let expected = (0_u16..NODE_COUNT as u16).collect::<BTreeSet<_>>();
        let nodes = self
            .nodes
            .iter()
            .map(|node| node.node)
            .collect::<BTreeSet<_>>();
        let organizations = self
            .nodes
            .iter()
            .map(|node| node.organization_id.trim().to_string())
            .collect::<BTreeSet<_>>();
        let hosts = self
            .nodes
            .iter()
            .map(|node| node.host.trim().to_ascii_lowercase())
            .collect::<BTreeSet<_>>();
        if nodes != expected
            || organizations.len() != NODE_COUNT
            || organizations.contains("")
            || hosts.len() != NODE_COUNT
        {
            return Err("WAN nodes, organisations and hosts must be seven distinct entries".into());
        }
        for node in &self.nodes {
            let host = node.host.trim().to_ascii_lowercase();
            if node.resident_port == 0
                || node.proof_port == 0
                || node.mpc_port == 0
                || node.resident_port == node.proof_port
                || node.resident_port == node.mpc_port
                || node.proof_port == node.mpc_port
                || matches!(host.as_str(), "localhost" | "::1" | "0.0.0.0")
                || host.starts_with("127.")
                || node.bind_host.trim().is_empty()
                || !safe_absolute(&node.state_root)
                || !safe_absolute(&node.program_registry)
                || node.restart_argv.is_empty()
                || node.restart_proof_argv.is_empty()
                || node.restart_argv.iter().any(|part| part.is_empty())
                || node.restart_proof_argv.iter().any(|part| part.is_empty())
            {
                return Err(format!(
                    "WAN node {} has an unsafe deployment field",
                    node.node
                ));
            }
        }
        Ok(())
    }

    pub fn node(&self, node: u16) -> Result<&WanNodeSpec, String> {
        self.nodes
            .iter()
            .find(|entry| entry.node == node)
            .ok_or_else(|| format!("WAN deployment has no node {node}"))
    }
}

mod authority;
mod io;
mod runtime;

pub use authority::{initialize_authority, initialize_node, sign_node_requests};
use authority::{verify_request, verify_response_file, verify_response_signature};
pub use io::read_deployment_spec;
use io::{
    certificate, copy_file, create_directory, current_certificate, decode_kyb, digest, digest_file,
    digest_runtime_file, encode_presentation, encode_registry, fixed_hex, prepare_new_directory,
    private_key, random_secret, read_bounded, read_json, read_private_bounded, read_private_secret,
    request, write_file, write_json, write_or_verify_file,
};
pub use runtime::{
    apply_node_response, initialize_node_mpc_state, prepare_node_mpc_runtime, sync_directory,
    write_example_spec,
};
