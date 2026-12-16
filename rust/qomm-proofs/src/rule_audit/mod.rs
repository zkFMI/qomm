//! Turn a checked rule into real proofs by walking it once.
//!
//! The same traversal that computes the value produces the proof for it. A maker
//! registers a rule and its secret parameters; this emits the commitments and
//! the sigma proofs showing every declared bound holds and every product and
//! comparison was evaluated correctly. Nothing here is written by hand, so a
//! rule that gains a term gains the matching proof automatically --- which is the
//! property that makes the language worth having.

use std::collections::BTreeMap;

use bulletproofs::RangeProof;
use curve25519_dalek::ristretto::{CompressedRistretto, RistrettoPoint};
use curve25519_dalek::scalar::Scalar;
use merlin::Transcript;
use qomm_dsl::interval::{Interval, RuleError};
use qomm_dsl::parse::{Cmp, Expr};
use qomm_dsl::rule::Rule;
use rand_core::{CryptoRng, RngCore};
use zkfmi_zk::pedersen::Pedersen;
use zkfmi_zk::range::RangeCtx;
use zkfmi_zk::sigma::{
    prove_bit, prove_product, prove_zero_opening, verify_bit, verify_product, verify_zero_opening,
    BitProof, OpeningProof, ProductProof,
};

fn scalar(value: i128) -> Scalar {
    if value < 0 {
        -Scalar::from(value.unsigned_abs())
    } else {
        Scalar::from(value as u128)
    }
}

/// A value as it travels up the tree: cleartext, blinding and commitment.
#[derive(Clone, Copy)]
struct Wire {
    value: i128,
    blinding: Scalar,
    commitment: RistrettoPoint,
    interval: Interval,
}

/// One step of the audit. Typed rather than tagged, so a verifier that forgets
/// a case does not compile.
#[derive(Debug)]
pub enum Step {
    /// `c = a * b` over three commitments.
    Product {
        label: String,
        a: Box<RistrettoPoint>,
        b: Box<RistrettoPoint>,
        c: Box<RistrettoPoint>,
        proof: Box<ProductProof>,
        tag: Vec<u8>,
    },
    /// A committed difference is not negative.
    Range {
        label: String,
        commitment: CompressedRistretto,
        proof: Box<RangeProof>,
        tag: Vec<u8>,
    },
    /// A committed value is 0 or 1.
    Bit {
        label: String,
        commitment: RistrettoPoint,
        proof: Box<BitProof>,
        tag: Vec<u8>,
    },
    /// A committed difference is zero: a pure power of `h`.
    Equality {
        label: String,
        commitment: RistrettoPoint,
        proof: Box<OpeningProof>,
        tag: Vec<u8>,
    },
    /// A committed difference is not zero: it has an inverse, and the product
    /// of the two commitments is pinned to `g`, a commitment to one.
    Inequality {
        label: String,
        commitment: RistrettoPoint,
        inverse: RistrettoPoint,
        proof: Box<ProductProof>,
        tag: Vec<u8>,
    },
}

impl Step {
    pub fn kind(&self) -> &'static str {
        match self {
            Step::Product { .. } => "product",
            Step::Range { .. } => "range",
            Step::Bit { .. } => "bit",
            Step::Equality { .. } => "equality",
            Step::Inequality { .. } => "inequality",
        }
    }
}

#[derive(Debug)]
pub struct RuleAudit {
    pub declared: BTreeMap<String, RistrettoPoint>,
    /// One aggregated range proof over every secret's declared band.
    pub declared_ranges: Option<(RangeProof, Vec<CompressedRistretto>, Vec<String>)>,
    pub steps: Vec<Step>,
    /// Cryptographically verified output commitments derived from the rule AST.
    pub outputs: BTreeMap<String, RistrettoPoint>,
    /// Prover-side cleartext evaluations for convenience; NOT verified by
    /// [`RuleVerifier`] (which checks committed relations without opening).
    pub output_values: BTreeMap<String, i128>,
}

impl RuleAudit {
    /// Returns the map of output commitments verified by [`RuleVerifier`].
    pub fn output_commitments(&self) -> &BTreeMap<String, RistrettoPoint> {
        &self.outputs
    }

    pub fn size(&self) -> BTreeMap<&'static str, usize> {
        let mut counts = BTreeMap::new();
        for step in &self.steps {
            *counts.entry(step.kind()).or_insert(0) += 1;
        }
        counts.insert(
            "declared_range",
            self.declared_ranges.as_ref().map_or(0, |(_, c, _)| c.len()),
        );
        counts
    }
}

/// Comparison widths are rounded up to what an aggregated range proof takes.
const STEP_BITS: usize = 64;

mod prover;
mod verifier;

use prover::transcript;
pub use prover::RuleProver;
pub use verifier::{RuleAuditCoverage, RuleVerifier};
