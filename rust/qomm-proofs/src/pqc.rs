//! Post-quantum QOMM venue liquidity, quote-fill conservation, and policy audits
//! backed by `zkfmi-crypto::pqc_proof` (SHA-512 commitments + SHAKE256 VOLE-in-the-head).

use sha2::{Digest, Sha256};
use zkfmi_crypto::{
    commitment::HashCommitment,
    mode::{DeploymentCryptoPolicy, ProofSecurity},
    pqc_proof::{
        prove_balance, prove_difference, prove_range, verify_balance, verify_difference,
        verify_range, AmountOpening, BalanceStatement, BalanceWitness, CommittedValue,
        DifferenceStatement, DifferenceWitness, RangeStatement, DEFAULT_PQC_PROOF_LEVEL,
    },
};

const LIQUIDITY_CTX_DOMAIN: &[u8] = b"QOMM:PQC-LIQUIDITY-AUDIT:v1";
const QUOTE_FILL_CTX_DOMAIN: &[u8] = b"QOMM:PQC-QUOTE-FILL:v1";
const QUOTE_OUTPUT_SLOT_OFFSET: u32 = 0x8000_0000;

pub fn audit_context(
    domain: &[u8],
    venue_id: &[u8; 32],
    rfq_id: &[u8; 32],
    round_id: u64,
    slot: u32,
) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(domain);
    hash.update(venue_id);
    hash.update(rfq_id);
    hash.update(round_id.to_be_bytes());
    hash.update(slot.to_be_bytes());
    hash.finalize().into()
}

/// PQC liquidity audit proof: maker available balance covers quoted commitment
/// (`inventory >= quoted`, `remainder == inventory - quoted`, `quoted < 2^64`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PqcLiquidityAuditProof {
    pub policy: DeploymentCryptoPolicy,
    pub inventory: CommittedValue,
    pub quoted: CommittedValue,
    pub remaining: CommittedValue,
    pub coverage_proof: Vec<u8>,
    pub quoted_range_proof: Vec<u8>,
}

impl PqcLiquidityAuditProof {
    pub fn prove(
        policy: DeploymentCryptoPolicy,
        venue_id: &[u8; 32],
        rfq_id: &[u8; 32],
        round_id: u64,
        inventory: AmountOpening,
        quoted: AmountOpening,
        remaining: AmountOpening,
    ) -> Result<Self, String> {
        if *venue_id == [0u8; 32] || *rfq_id == [0u8; 32] {
            return Err(
                "QOMM PQC liquidity audit requires non-zero venue_id and rfq_id".to_owned(),
            );
        }
        policy
            .require_proof_security(ProofSecurity::PostQuantum)
            .map_err(|_| "QOMM PQC liquidity audit requires PqcMode::On".to_owned())?;
        let inv_ctx = audit_context(LIQUIDITY_CTX_DOMAIN, venue_id, rfq_id, round_id, 0);
        let q_ctx = audit_context(LIQUIDITY_CTX_DOMAIN, venue_id, rfq_id, round_id, 1);
        let rem_ctx = audit_context(LIQUIDITY_CTX_DOMAIN, venue_id, rfq_id, round_id, 2);

        let q_comm = quoted.commit(&policy, &q_ctx).map_err(|e| e.to_string())?;
        let range_stmt = RangeStatement {
            policy: policy.clone(),
            target: CommittedValue::new(q_ctx, q_comm),
            bit_width: 64,
        };
        let quoted_range_proof = prove_range(DEFAULT_PQC_PROOF_LEVEL, &range_stmt, &quoted)
            .map_err(|e| e.to_string())?;

        let diff_stmt = DifferenceStatement {
            policy: policy.clone(),
            before: CommittedValue::new(
                inv_ctx,
                inventory
                    .commit(&policy, &inv_ctx)
                    .map_err(|e| e.to_string())?,
            ),
            delta: range_stmt.target.clone(),
            after: CommittedValue::new(
                rem_ctx,
                remaining
                    .commit(&policy, &rem_ctx)
                    .map_err(|e| e.to_string())?,
            ),
        };
        let coverage_proof = prove_difference(
            DEFAULT_PQC_PROOF_LEVEL,
            &diff_stmt,
            &DifferenceWitness {
                before: inventory,
                delta: quoted,
                after: remaining,
            },
        )
        .map_err(|e| e.to_string())?;

        Ok(Self {
            policy,
            inventory: diff_stmt.before,
            quoted: diff_stmt.delta,
            remaining: diff_stmt.after,
            coverage_proof,
            quoted_range_proof,
        })
    }

    pub fn verify(
        &self,
        expected_policy: &DeploymentCryptoPolicy,
        expected_venue_id: &[u8; 32],
        expected_rfq_id: &[u8; 32],
        expected_round_id: u64,
        expected_inventory: HashCommitment,
        expected_quoted: HashCommitment,
    ) -> Result<(), String> {
        if *expected_venue_id == [0u8; 32] || *expected_rfq_id == [0u8; 32] {
            return Err(
                "QOMM PQC liquidity audit requires non-zero venue_id and rfq_id".to_owned(),
            );
        }
        expected_policy
            .require_proof_security(ProofSecurity::PostQuantum)
            .map_err(|_| "QOMM PQC liquidity audit requires PqcMode::On".to_owned())?;
        expected_policy
            .require_same(&self.policy)
            .map_err(|_| "QOMM PQC liquidity audit policy mismatch".to_owned())?;
        let inv_ctx = audit_context(
            LIQUIDITY_CTX_DOMAIN,
            expected_venue_id,
            expected_rfq_id,
            expected_round_id,
            0,
        );
        let q_ctx = audit_context(
            LIQUIDITY_CTX_DOMAIN,
            expected_venue_id,
            expected_rfq_id,
            expected_round_id,
            1,
        );
        let rem_ctx = audit_context(
            LIQUIDITY_CTX_DOMAIN,
            expected_venue_id,
            expected_rfq_id,
            expected_round_id,
            2,
        );
        if self.inventory.object_context != inv_ctx
            || self.inventory.commitment != expected_inventory.0.to_vec()
            || self.quoted.object_context != q_ctx
            || self.quoted.commitment != expected_quoted.0.to_vec()
            || self.remaining.object_context != rem_ctx
        {
            return Err(
                "QOMM PQC liquidity audit context or canonical commitment mismatch".to_owned(),
            );
        }
        verify_range(
            DEFAULT_PQC_PROOF_LEVEL,
            &RangeStatement {
                policy: self.policy.clone(),
                target: self.quoted.clone(),
                bit_width: 64,
            },
            &self.quoted_range_proof,
        )
        .map_err(|_| "invalid QOMM PQC quoted range proof".to_owned())?;
        verify_difference(
            DEFAULT_PQC_PROOF_LEVEL,
            &DifferenceStatement {
                policy: self.policy.clone(),
                before: self.inventory.clone(),
                delta: self.quoted.clone(),
                after: self.remaining.clone(),
            },
            &self.coverage_proof,
        )
        .map_err(|_| "invalid QOMM PQC liquidity coverage proof".to_owned())
    }
}

/// PQC conservation proof for a QOMM RFQ settlement batch.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PqcQuoteBatchProof {
    pub policy: DeploymentCryptoPolicy,
    pub inputs: Vec<CommittedValue>,
    pub outputs: Vec<CommittedValue>,
    pub proof: Vec<u8>,
}

impl PqcQuoteBatchProof {
    pub fn prove(
        policy: DeploymentCryptoPolicy,
        venue_id: &[u8; 32],
        rfq_id: &[u8; 32],
        round_id: u64,
        inputs: Vec<AmountOpening>,
        outputs: Vec<AmountOpening>,
    ) -> Result<Self, String> {
        if *venue_id == [0u8; 32] || *rfq_id == [0u8; 32] || inputs.is_empty() || outputs.is_empty()
        {
            return Err("QOMM PQC quote batch requires non-zero ids and non-empty legs".to_owned());
        }
        policy
            .require_proof_security(ProofSecurity::PostQuantum)
            .map_err(|_| "QOMM PQC quote batch requires PqcMode::On".to_owned())?;
        let mut in_comms = Vec::with_capacity(inputs.len());
        for (idx, opening) in inputs.iter().enumerate() {
            let ctx = audit_context(
                QUOTE_FILL_CTX_DOMAIN,
                venue_id,
                rfq_id,
                round_id,
                idx as u32,
            );
            let comm = opening.commit(&policy, &ctx).map_err(|e| e.to_string())?;
            in_comms.push(CommittedValue::new(ctx, comm));
        }
        let mut out_comms = Vec::with_capacity(outputs.len());
        for (idx, opening) in outputs.iter().enumerate() {
            let slot = QUOTE_OUTPUT_SLOT_OFFSET
                .checked_add(idx as u32)
                .ok_or_else(|| "QOMM PQC quote batch slot overflow".to_owned())?;
            let ctx = audit_context(QUOTE_FILL_CTX_DOMAIN, venue_id, rfq_id, round_id, slot);
            let comm = opening.commit(&policy, &ctx).map_err(|e| e.to_string())?;
            out_comms.push(CommittedValue::new(ctx, comm));
        }
        let stmt = BalanceStatement {
            policy: policy.clone(),
            inputs: in_comms.clone(),
            outputs: out_comms.clone(),
        };
        let proof = prove_balance(
            DEFAULT_PQC_PROOF_LEVEL,
            &stmt,
            &BalanceWitness { inputs, outputs },
        )
        .map_err(|e| e.to_string())?;
        Ok(Self {
            policy,
            inputs: in_comms,
            outputs: out_comms,
            proof,
        })
    }

    pub fn verify(
        &self,
        expected_policy: &DeploymentCryptoPolicy,
        expected_venue_id: &[u8; 32],
        expected_rfq_id: &[u8; 32],
        expected_round_id: u64,
        expected_inputs: &[HashCommitment],
        expected_outputs: &[HashCommitment],
    ) -> Result<(), String> {
        if *expected_venue_id == [0u8; 32]
            || *expected_rfq_id == [0u8; 32]
            || expected_inputs.is_empty()
            || expected_outputs.is_empty()
            || self.inputs.len() != expected_inputs.len()
            || self.outputs.len() != expected_outputs.len()
        {
            return Err("QOMM PQC quote batch leg count or id invalid".to_owned());
        }
        expected_policy
            .require_proof_security(ProofSecurity::PostQuantum)
            .map_err(|_| "QOMM PQC quote batch requires PqcMode::On".to_owned())?;
        expected_policy
            .require_same(&self.policy)
            .map_err(|_| "QOMM PQC quote batch policy mismatch".to_owned())?;
        for (idx, (actual, expected)) in self.inputs.iter().zip(expected_inputs).enumerate() {
            let ctx = audit_context(
                QUOTE_FILL_CTX_DOMAIN,
                expected_venue_id,
                expected_rfq_id,
                expected_round_id,
                idx as u32,
            );
            if actual.object_context != ctx || actual.commitment != expected.0.to_vec() {
                return Err("QOMM PQC quote batch input binding mismatch".to_owned());
            }
        }
        for (idx, (actual, expected)) in self.outputs.iter().zip(expected_outputs).enumerate() {
            let slot = QUOTE_OUTPUT_SLOT_OFFSET
                .checked_add(idx as u32)
                .ok_or_else(|| "QOMM PQC quote batch slot overflow".to_owned())?;
            let ctx = audit_context(
                QUOTE_FILL_CTX_DOMAIN,
                expected_venue_id,
                expected_rfq_id,
                expected_round_id,
                slot,
            );
            if actual.object_context != ctx || actual.commitment != expected.0.to_vec() {
                return Err("QOMM PQC quote batch output binding mismatch".to_owned());
            }
        }
        verify_balance(
            DEFAULT_PQC_PROOF_LEVEL,
            &BalanceStatement {
                policy: self.policy.clone(),
                inputs: self.inputs.clone(),
                outputs: self.outputs.clone(),
            },
            &self.proof,
        )
        .map_err(|_| "invalid QOMM PQC quote batch proof".to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zkfmi_crypto::{mode::PqcMode, suite::Version};

    #[test]
    fn qomm_pqc_liquidity_and_quote_batch_bind_rfq_and_canonical_commitments() {
        let policy = DeploymentCryptoPolicy {
            version: Version::V1,
            deployment_id: "qomm-pqc-on-e2e".to_owned(),
            mode: PqcMode::On,
        };
        let venue = [0x44; 32];
        let rfq = [0x55; 32];
        let liq = PqcLiquidityAuditProof::prove(
            policy.clone(),
            &venue,
            &rfq,
            1,
            AmountOpening::generate(1_000).unwrap(),
            AmountOpening::generate(250).unwrap(),
            AmountOpening::generate(750).unwrap(),
        )
        .unwrap();
        let inv_comm = HashCommitment(liq.inventory.commitment.clone().try_into().unwrap());
        let q_comm = HashCommitment(liq.quoted.commitment.clone().try_into().unwrap());
        liq.verify(&policy, &venue, &rfq, 1, inv_comm, q_comm)
            .unwrap();
        // Cross-RFQ or cross-round replay must fail.
        assert!(liq
            .verify(&policy, &venue, &[0x56; 32], 1, inv_comm, q_comm)
            .is_err());
        assert!(liq
            .verify(&policy, &venue, &rfq, 2, inv_comm, q_comm)
            .is_err());

        let batch = PqcQuoteBatchProof::prove(
            policy.clone(),
            &venue,
            &rfq,
            2,
            vec![AmountOpening::generate(250).unwrap()],
            vec![
                AmountOpening::generate(245).unwrap(),
                AmountOpening::generate(5).unwrap(),
            ],
        )
        .unwrap();
        let in_comms: Vec<HashCommitment> = batch
            .inputs
            .iter()
            .map(|c| HashCommitment(c.commitment.clone().try_into().unwrap()))
            .collect();
        let out_comms: Vec<HashCommitment> = batch
            .outputs
            .iter()
            .map(|c| HashCommitment(c.commitment.clone().try_into().unwrap()))
            .collect();
        batch
            .verify(&policy, &venue, &rfq, 2, &in_comms, &out_comms)
            .unwrap();
        assert!(batch
            .verify(&policy, &venue, &[0x99; 32], 2, &in_comms, &out_comms)
            .is_err());
    }
}
