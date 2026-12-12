//! QOMM venue-specific policy, pricing-rule, book-state and liquidity audits.
//! Shared threshold and settlement proofs are owned by `zkpi-proofs`.

pub mod liquidity;
pub mod policy_audit;
pub mod pqc;
pub mod rule_audit;
pub mod state_audit;

/// Fail-closed policy guard refusing classical Pedersen/Bulletproof QOMM audits
/// when a deployment runs under `PqcMode::On`.
pub fn require_classical_audit_allowed(
    policy: Option<&zkfmi_crypto::mode::DeploymentCryptoPolicy>,
    audit_name: &str,
) -> Result<(), String> {
    if let Some(active) = policy {
        active
            .require_proof_security(zkfmi_crypto::mode::ProofSecurity::Classical)
            .map_err(|_| {
                format!(
                    "PqcMode::On refuses classical Pedersen/Bulletproof {audit_name}; \
                     use qomm_proofs::pqc VOLE-in-the-head proofs"
                )
            })?;
    }
    Ok(())
}
