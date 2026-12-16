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

pub struct RuleProver {
    pub key: Pedersen,
    ranges: RangeCtx,
}

impl Default for RuleProver {
    fn default() -> Self {
        Self::new()
    }
}

fn transcript(tag: &[u8]) -> Transcript {
    let mut t = Transcript::new(b"qomm:rule:v1");
    t.append_message(b"tag", tag);
    t
}

impl RuleProver {
    pub fn new() -> Self {
        RuleProver {
            key: Pedersen::new(b"qomm:rule:v1"),
            ranges: RangeCtx::new(STEP_BITS, 1),
        }
    }

    pub fn prove<R: RngCore + CryptoRng>(
        &self,
        rule: &Rule,
        bindings: &BTreeMap<String, i128>,
        context: &[u8],
        rng: &mut R,
    ) -> Result<RuleAudit, RuleError> {
        let mut wires: BTreeMap<String, Wire> = BTreeMap::new();
        let mut declared = BTreeMap::new();
        let mut secret_names = Vec::new();
        let mut offsets = Vec::new();
        let mut offset_blindings = Vec::new();

        for (name, declaration) in &rule.declarations {
            let value = *bindings
                .get(name)
                .ok_or_else(|| RuleError(format!("no value supplied for '{name}'")))?;
            let (low, high) = (declaration.interval.lo, declaration.interval.hi);
            if value < low || value > high {
                return Err(RuleError(format!(
                    "'{name}' = {value} is outside its declared range [{low}, {high}]"
                )));
            }
            let blinding = Scalar::random(rng);
            let commitment = self.key.commit(&scalar(value), &blinding);
            if declaration.role.is_secret() {
                // A secret has to prove it sits inside the band it declared.
                secret_names.push(name.clone());
                let lower = value
                    .checked_sub(low)
                    .and_then(|v| u64::try_from(v).ok())
                    .ok_or_else(|| {
                        RuleError(format!(
                            "'{name}' lower offset exceeds the 64-bit range proof"
                        ))
                    })?;
                let upper = high
                    .checked_sub(value)
                    .and_then(|v| u64::try_from(v).ok())
                    .ok_or_else(|| {
                        RuleError(format!(
                            "'{name}' upper offset exceeds the 64-bit range proof"
                        ))
                    })?;
                offsets.extend([lower, upper]);
                offset_blindings.extend([blinding, -blinding]);
            }
            declared.insert(name.clone(), commitment);
            wires.insert(
                name.clone(),
                Wire {
                    value,
                    blinding,
                    commitment,
                    interval: declaration.interval,
                },
            );
        }

        let declared_ranges = if secret_names.is_empty() {
            None
        } else {
            let ranges = RangeCtx::new(STEP_BITS, offsets.len().next_power_of_two());
            let mut t = transcript(&[context, b":decl"].concat());
            let (proof, commitments) = ranges
                .prove(&mut t, &offsets, &offset_blindings)
                .map_err(|e| RuleError(e.into()))?;
            Some((proof, commitments, secret_names))
        };

        let mut steps = Vec::new();
        let mut outputs = BTreeMap::new();
        let mut output_values = BTreeMap::new();
        for (label, tree) in &rule.outputs {
            let wire = self.walk(tree, &wires, label, context, &mut steps, rng)?;
            outputs.insert(label.clone(), wire.commitment);
            output_values.insert(label.clone(), wire.value);
        }

        Ok(RuleAudit {
            declared,
            declared_ranges,
            steps,
            outputs,
            output_values,
        })
    }

    fn tag(context: &[u8], label: &str, n: usize, suffix: &str) -> Vec<u8> {
        let mut out = context.to_vec();
        out.extend_from_slice(b":");
        out.extend_from_slice(label.as_bytes());
        out.extend_from_slice(format!(":{n}:{suffix}").as_bytes());
        out
    }

    fn difference(&self, left: &Wire, right: &Wire) -> Result<Wire, RuleError> {
        Ok(Wire {
            value: left
                .value
                .checked_sub(right.value)
                .ok_or_else(|| RuleError("rule difference exceeds i128".into()))?,
            blinding: left.blinding - right.blinding,
            commitment: left.commitment - right.commitment,
            interval: left.interval.checked_minus(right.interval)?,
        })
    }

    fn prove_ge_zero<R: RngCore + CryptoRng>(
        &self,
        wire: &Wire,
        label: &str,
        tag: Vec<u8>,
        steps: &mut Vec<Step>,
        rng: &mut R,
    ) -> Result<(), RuleError> {
        let _ = rng;
        if wire.value < 0 {
            return Err(RuleError(
                "a difference the rule requires to be non-negative is not".into(),
            ));
        }
        let mut t = transcript(&tag);
        let value = u64::try_from(wire.value).map_err(|_| {
            RuleError("non-negative difference exceeds the 64-bit range proof".into())
        })?;
        let (proof, commitments) = self
            .ranges
            .prove(&mut t, &[value], &[wire.blinding])
            .map_err(|e| RuleError(e.into()))?;
        steps.push(Step::Range {
            label: label.into(),
            commitment: commitments[0],
            proof: Box::new(proof),
            tag,
        });
        Ok(())
    }

    /// `(left - result) * (right - result) == 0` pins the result to one of them,
    /// which is cheaper and simpler than proving which branch was taken.
    #[expect(
        clippy::too_many_arguments,
        reason = "the proof transcript inputs remain explicit at this security boundary"
    )]
    fn pin_to_one_of<R: RngCore + CryptoRng>(
        &self,
        left: &Wire,
        right: &Wire,
        result: &Wire,
        label: &str,
        tag: &[u8],
        steps: &mut Vec<Step>,
        rng: &mut R,
    ) -> Result<(), RuleError> {
        let gap_left = self.difference(left, result)?;
        let gap_right = self.difference(right, result)?;
        let zero_blinding = Scalar::random(rng);
        let pin_tag = [tag, b":pin"].concat();
        let proof = prove_product(
            &self.key,
            &mut transcript(&pin_tag),
            &gap_left.commitment,
            &scalar(gap_left.value),
            &gap_left.blinding,
            &scalar(gap_right.value),
            &gap_right.blinding,
            &zero_blinding,
            rng,
        );
        let zero_commitment = self.key.commit(
            &scalar(
                gap_left
                    .value
                    .checked_mul(gap_right.value)
                    .ok_or_else(|| RuleError("pin product exceeds i128".into()))?,
            ),
            &zero_blinding,
        );
        steps.push(Step::Product {
            label: label.into(),
            a: Box::new(gap_left.commitment),
            b: Box::new(gap_right.commitment),
            c: Box::new(zero_commitment),
            proof: Box::new(proof),
            tag: pin_tag,
        });
        let zero_tag = [tag, b":zero"].concat();
        let opening = prove_zero_opening(
            &self.key,
            &mut transcript(&zero_tag),
            &zero_commitment,
            &zero_blinding,
            rng,
        );
        steps.push(Step::Equality {
            label: label.into(),
            commitment: zero_commitment,
            proof: Box::new(opening),
            tag: zero_tag,
        });
        Ok(())
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "the proof transcript inputs remain explicit at this security boundary"
    )]
    fn select<R: RngCore + CryptoRng>(
        &self,
        left: Wire,
        right: Wire,
        take_min: bool,
        label: &str,
        tag: &[u8],
        steps: &mut Vec<Step>,
        rng: &mut R,
    ) -> Result<Wire, RuleError> {
        let value = if take_min {
            left.value.min(right.value)
        } else {
            left.value.max(right.value)
        };
        let blinding = Scalar::random(rng);
        let interval = if take_min {
            Interval {
                lo: left.interval.lo.min(right.interval.lo),
                hi: left.interval.hi.min(right.interval.hi),
            }
        } else {
            Interval {
                lo: left.interval.lo.max(right.interval.lo),
                hi: left.interval.hi.max(right.interval.hi),
            }
        };
        let result = Wire {
            value,
            blinding,
            commitment: self.key.commit(&scalar(value), &blinding),
            interval,
        };
        // The result is no worse than either input...
        let (a, b) = if take_min {
            (
                self.difference(&left, &result)?,
                self.difference(&right, &result)?,
            )
        } else {
            (
                self.difference(&result, &left)?,
                self.difference(&result, &right)?,
            )
        };
        self.prove_ge_zero(&a, label, [tag, b":a"].concat(), steps, rng)?;
        self.prove_ge_zero(&b, label, [tag, b":b"].concat(), steps, rng)?;
        // ...and equals one of them.
        self.pin_to_one_of(&left, &right, &result, label, tag, steps, rng)?;
        Ok(result)
    }

    /// Dispatch by construct. Each handler is the whole answer for one: the
    /// value, the commitment that carries it, and the proof it obliges.
    fn walk<R: RngCore + CryptoRng>(
        &self,
        node: &Expr,
        wires: &BTreeMap<String, Wire>,
        label: &str,
        context: &[u8],
        steps: &mut Vec<Step>,
        rng: &mut R,
    ) -> Result<Wire, RuleError> {
        let n = steps.len();
        match node {
            Expr::Const(v) => Ok(Wire {
                value: *v,
                blinding: Scalar::ZERO,
                commitment: self.key.commit(&scalar(*v), &Scalar::ZERO),
                interval: Interval::point(*v),
            }),
            Expr::Name(name) => wires
                .get(name)
                .copied()
                .ok_or_else(|| RuleError(format!("'{name}' has no wire"))),
            Expr::Neg(inner) => {
                let w = self.walk(inner, wires, label, context, steps, rng)?;
                Ok(Wire {
                    value: w
                        .value
                        .checked_neg()
                        .ok_or_else(|| RuleError("rule negation exceeds i128".into()))?,
                    blinding: -w.blinding,
                    commitment: -w.commitment,
                    interval: w.interval.checked_negated()?,
                })
            }
            Expr::Add(a, b) | Expr::Sub(a, b) => {
                let left = self.walk(a, wires, label, context, steps, rng)?;
                let right = self.walk(b, wires, label, context, steps, rng)?;
                self.additive(&left, &right, matches!(node, Expr::Add(_, _)))
            }
            Expr::Mul(a, b) => {
                let left = self.walk(a, wires, label, context, steps, rng)?;
                let right = self.walk(b, wires, label, context, steps, rng)?;
                self.multiply(
                    &left,
                    &right,
                    label,
                    Self::tag(context, label, n, "mul"),
                    steps,
                    rng,
                )
            }
            Expr::Compare(a, op, b) => {
                let left = self.walk(a, wires, label, context, steps, rng)?;
                let right = self.walk(b, wires, label, context, steps, rng)?;
                self.compare(
                    &left,
                    &right,
                    op,
                    label,
                    Self::tag(context, label, n, "cmp"),
                    steps,
                    rng,
                )
            }
            Expr::And(parts) => self.conjunction(parts, wires, label, context, steps, rng),
            Expr::Call(name, args) => {
                let mut evaluated = Vec::with_capacity(args.len());
                for argument in args {
                    evaluated.push(self.walk(argument, wires, label, context, steps, rng)?);
                }
                self.intrinsic(
                    name,
                    &evaluated,
                    label,
                    Self::tag(context, label, n, name),
                    steps,
                    rng,
                )
            }
        }
    }

    /// Addition on commitments is free: no proof, and no round in the circuit.
    fn additive(&self, left: &Wire, right: &Wire, adding: bool) -> Result<Wire, RuleError> {
        if !adding {
            return self.difference(left, right);
        }
        Ok(Wire {
            value: left
                .value
                .checked_add(right.value)
                .ok_or_else(|| RuleError("rule addition exceeds i128".into()))?,
            blinding: left.blinding + right.blinding,
            commitment: left.commitment + right.commitment,
            interval: left.interval.checked_plus(right.interval)?,
        })
    }

    /// The one step that costs a proof.
    fn multiply<R: RngCore + CryptoRng>(
        &self,
        left: &Wire,
        right: &Wire,
        label: &str,
        tag: Vec<u8>,
        steps: &mut Vec<Step>,
        rng: &mut R,
    ) -> Result<Wire, RuleError> {
        let blinding = Scalar::random(rng);
        let value = left
            .value
            .checked_mul(right.value)
            .ok_or_else(|| RuleError("rule product exceeds i128".into()))?;
        let proof = prove_product(
            &self.key,
            &mut transcript(&tag),
            &left.commitment,
            &scalar(left.value),
            &left.blinding,
            &scalar(right.value),
            &right.blinding,
            &blinding,
            rng,
        );
        let commitment = self.key.commit(&scalar(value), &blinding);
        steps.push(Step::Product {
            label: label.into(),
            a: Box::new(left.commitment),
            b: Box::new(right.commitment),
            c: Box::new(commitment),
            proof: Box::new(proof),
            tag,
        });
        Ok(Wire {
            value,
            blinding,
            commitment,
            interval: left.interval.checked_times(right.interval)?,
        })
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "the proof transcript inputs remain explicit at this security boundary"
    )]
    fn compare<R: RngCore + CryptoRng>(
        &self,
        left: &Wire,
        right: &Wire,
        op: &Cmp,
        label: &str,
        tag: Vec<u8>,
        steps: &mut Vec<Step>,
        rng: &mut R,
    ) -> Result<Wire, RuleError> {
        let result = match op {
            // Equality is a zero-opening of the difference; inequality is an
            // inverse, proved as a product pinned to a commitment to one. Like
            // the orderings below, a comparison the rule requires must hold:
            // a general opening of the difference would verify for any value
            // and bind nothing.
            Cmp::Eq | Cmp::Ne => {
                let diff = self.difference(left, right)?;
                let equal = diff.value == 0;
                if equal != matches!(op, Cmp::Eq) {
                    return Err(RuleError(
                        "a comparison the rule requires to hold does not".into(),
                    ));
                }
                if equal {
                    let opening = prove_zero_opening(
                        &self.key,
                        &mut transcript(&tag),
                        &diff.commitment,
                        &diff.blinding,
                        rng,
                    );
                    steps.push(Step::Equality {
                        label: label.into(),
                        commitment: diff.commitment,
                        proof: Box::new(opening),
                        tag: tag.clone(),
                    });
                } else {
                    let inverse = scalar(diff.value).invert();
                    let inverse_blinding = Scalar::random(rng);
                    let proof = prove_product(
                        &self.key,
                        &mut transcript(&tag),
                        &diff.commitment,
                        &scalar(diff.value),
                        &diff.blinding,
                        &inverse,
                        &inverse_blinding,
                        &Scalar::ZERO,
                        rng,
                    );
                    steps.push(Step::Inequality {
                        label: label.into(),
                        commitment: diff.commitment,
                        inverse: self.key.commit(&inverse, &inverse_blinding),
                        proof: Box::new(proof),
                        tag: tag.clone(),
                    });
                }
                1
            }
            // An ordering is "the difference is not negative", one range proof.
            _ => {
                let diff = if matches!(op, Cmp::Gt | Cmp::Ge) {
                    self.difference(left, right)?
                } else {
                    self.difference(right, left)?
                };
                let strict = matches!(op, Cmp::Gt | Cmp::Lt);
                let shifted = Wire {
                    value: diff
                        .value
                        .checked_sub(i128::from(strict))
                        .ok_or_else(|| RuleError("strict difference exceeds i128".into()))?,
                    blinding: diff.blinding,
                    commitment: if strict {
                        diff.commitment - self.key.g
                    } else {
                        diff.commitment
                    },
                    interval: diff.interval,
                };
                self.prove_ge_zero(&shifted, label, tag.clone(), steps, rng)?;
                1
            }
        };
        let _ = result;
        Ok(self.as_satisfied_bit(label, &tag, steps, rng))
    }

    /// Commit a satisfied comparison's result (`1`), prove it is a bit, and pin
    /// the commitment to `1` (`commitment - g == 0`) so a prover can never
    /// substitute `0` for a verified comparison in downstream `And`/`signed` ops.
    fn as_satisfied_bit<R: RngCore + CryptoRng>(
        &self,
        label: &str,
        tag: &[u8],
        steps: &mut Vec<Step>,
        rng: &mut R,
    ) -> Wire {
        let blinding = Scalar::random(rng);
        let commitment = self.key.commit(&scalar(1), &blinding);
        let bit_tag = [tag, b":bit"].concat();
        let proof = prove_bit(
            &self.key,
            &mut transcript(&bit_tag),
            &commitment,
            true,
            &blinding,
            rng,
        );
        steps.push(Step::Bit {
            label: label.into(),
            commitment,
            proof: Box::new(proof),
            tag: bit_tag,
        });
        let one_diff = commitment - self.key.g;
        let one_tag = [tag, b":one"].concat();
        let one_proof = prove_zero_opening(
            &self.key,
            &mut transcript(&one_tag),
            &one_diff,
            &blinding,
            rng,
        );
        steps.push(Step::Equality {
            label: label.into(),
            commitment: one_diff,
            proof: Box::new(one_proof),
            tag: one_tag,
        });
        Wire {
            value: 1,
            blinding,
            commitment,
            interval: Interval { lo: 1, hi: 1 },
        }
    }

    fn conjunction<R: RngCore + CryptoRng>(
        &self,
        parts: &[Expr],
        wires: &BTreeMap<String, Wire>,
        label: &str,
        context: &[u8],
        steps: &mut Vec<Step>,
        rng: &mut R,
    ) -> Result<Wire, RuleError> {
        let mut wire = self.walk(&parts[0], wires, label, context, steps, rng)?;
        for part in &parts[1..] {
            let other = self.walk(part, wires, label, context, steps, rng)?;
            let tag = Self::tag(context, label, steps.len(), "and");
            wire = self.multiply(&wire, &other, label, tag, steps, rng)?;
            wire.interval = Interval { lo: 0, hi: 1 };
        }
        Ok(wire)
    }

    fn intrinsic<R: RngCore + CryptoRng>(
        &self,
        name: &str,
        args: &[Wire],
        label: &str,
        tag: Vec<u8>,
        steps: &mut Vec<Step>,
        rng: &mut R,
    ) -> Result<Wire, RuleError> {
        match (name, args) {
            ("min", [a, b]) => self.select(*a, *b, true, label, &tag, steps, rng),
            ("max", [a, b]) => self.select(*a, *b, false, label, &tag, steps, rng),
            // A floor then a ceiling, which is max then min and nothing new.
            ("clamp", [value, lo, hi]) => {
                let lowered = self.select(
                    *value,
                    *lo,
                    false,
                    label,
                    &[tag.as_slice(), b":lo"].concat(),
                    steps,
                    rng,
                )?;
                self.select(
                    lowered,
                    *hi,
                    true,
                    label,
                    &[tag.as_slice(), b":hi"].concat(),
                    steps,
                    rng,
                )
            }
            ("signed", [side, magnitude]) => self.signed(side, magnitude, label, tag, steps, rng),
            _ => Err(RuleError(format!("the prover has no rule for {name}"))),
        }
    }

    /// `side ? magnitude : -magnitude`, written as arithmetic rather than as a
    /// branch, so nothing about which way the trade went has to be opened.
    fn signed<R: RngCore + CryptoRng>(
        &self,
        side: &Wire,
        magnitude: &Wire,
        label: &str,
        tag: Vec<u8>,
        steps: &mut Vec<Step>,
        rng: &mut R,
    ) -> Result<Wire, RuleError> {
        let blinding = Scalar::random(rng);
        let product_value = side
            .value
            .checked_mul(magnitude.value)
            .ok_or_else(|| RuleError("signed product exceeds i128".into()))?;
        let proof = prove_product(
            &self.key,
            &mut transcript(&tag),
            &side.commitment,
            &scalar(side.value),
            &side.blinding,
            &scalar(magnitude.value),
            &magnitude.blinding,
            &blinding,
            rng,
        );
        let product_commitment = self.key.commit(&scalar(product_value), &blinding);
        steps.push(Step::Product {
            label: label.into(),
            a: Box::new(side.commitment),
            b: Box::new(magnitude.commitment),
            c: Box::new(product_commitment),
            proof: Box::new(proof),
            tag,
        });
        let two = Scalar::from(2u64);
        Ok(Wire {
            value: if side.value == 1 {
                magnitude.value
            } else {
                magnitude
                    .value
                    .checked_neg()
                    .ok_or_else(|| RuleError("signed value exceeds i128".into()))?
            },
            blinding: two * blinding - magnitude.blinding,
            commitment: product_commitment * two - magnitude.commitment,
            interval: magnitude
                .interval
                .union(magnitude.interval.checked_negated()?),
        })
    }
}

pub struct RuleVerifier {
    pub key: Pedersen,
    ranges: RangeCtx,
}

/// Auditable summary produced by [`RuleVerifier::verify_with_coverage`]
/// recording exactly which registered rule declarations, secret bounds,
/// outputs, and proof steps were cryptographically verified from the rule AST.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RuleAuditCoverage {
    pub rule_name: String,
    pub verified_declarations: Vec<String>,
    pub verified_secret_ranges: Vec<String>,
    pub verified_outputs: Vec<String>,
    pub verified_step_count: usize,
    pub step_counts_by_kind: BTreeMap<&'static str, usize>,
}

impl Default for RuleVerifier {
    fn default() -> Self {
        Self::new()
    }
}

impl RuleVerifier {
    pub fn new() -> Self {
        RuleVerifier {
            key: Pedersen::new(b"qomm:rule:v1"),
            ranges: RangeCtx::new(STEP_BITS, 1),
        }
    }

    /// Nothing here opens anything. Every check is against a commitment the
    /// verifier already holds or reconstructs directly from the registered
    /// [`Rule`] AST (single source of truth).
    pub fn verify(&self, rule: &Rule, audit: &RuleAudit, context: &[u8]) -> Result<(), String> {
        self.verify_with_coverage(rule, audit, context).map(|_| ())
    }

    /// Walks the registered [`Rule`] as the single source of truth, deriving
    /// every expected step, transcript tag, operand commitment, and output
    /// commitment, verifying every proof, rejecting omitted or extraneous steps,
    /// and returning the exact verified coverage record.
    pub fn verify_with_coverage(
        &self,
        rule: &Rule,
        audit: &RuleAudit,
        context: &[u8],
    ) -> Result<RuleAuditCoverage, String> {
        // The declared bands, aggregated. The commitments the proof covers must
        // be the offsets of the very commitments the audit publishes, or the
        // range proof is about numbers nobody else constrained.
        let secret_names: Vec<_> = rule
            .declarations
            .iter()
            .filter(|(_, declaration)| declaration.role.is_secret())
            .map(|(name, _)| name.clone())
            .collect();
        if audit.declared.len() != rule.declarations.len()
            || audit.declared.keys().ne(rule.declarations.keys())
        {
            return Err("the declared commitments do not match the rule".into());
        }
        if audit.declared_ranges.is_some() != !secret_names.is_empty() {
            return Err("the declared range proof does not cover all secrets".into());
        }
        if let Some((proof, commitments, names)) = &audit.declared_ranges {
            if names != &secret_names {
                return Err("the declared range proof does not cover all secrets".into());
            }
            let mut expected = Vec::with_capacity(2 * names.len());
            for name in names {
                let declaration = &rule.declarations[name];
                let commitment = audit
                    .declared
                    .get(name)
                    .ok_or_else(|| format!("{name}: no commitment"))?;
                expected
                    .push((commitment - self.key.g * scalar(declaration.interval.lo)).compress());
                expected
                    .push((self.key.g * scalar(declaration.interval.hi) - commitment).compress());
            }
            if commitments.len() != expected.len().next_power_of_two()
                || commitments[..expected.len()] != expected[..]
            {
                return Err("a declared range proof is about the wrong commitment".into());
            }
            let ranges = RangeCtx::new(STEP_BITS, expected.len().next_power_of_two());
            let mut t = transcript(&[context, b":decl"].concat());
            if !ranges.verify(&mut t, proof, commitments) {
                return Err("a secret is outside its declared band".into());
            }
        }

        let expected_output_names: std::collections::BTreeSet<&str> = rule
            .outputs
            .iter()
            .map(|(label, _)| label.as_str())
            .collect();
        if audit.outputs.len() != expected_output_names.len()
            || audit
                .outputs
                .keys()
                .map(String::as_str)
                .ne(expected_output_names.iter().copied())
        {
            return Err("the published output commitments do not match the rule".into());
        }

        let mut cursor = 0usize;
        let mut step_counts_by_kind: BTreeMap<&'static str, usize> = BTreeMap::new();
        let mut verified_outputs = Vec::with_capacity(rule.outputs.len());

        for (label, tree) in &rule.outputs {
            let derived_commitment = self.walk_verify(
                tree,
                &audit.declared,
                label,
                context,
                &audit.steps,
                &mut cursor,
                &mut step_counts_by_kind,
            )?;
            let published = audit
                .outputs
                .get(label)
                .ok_or_else(|| format!("missing output commitment for '{label}'"))?;
            if *published != derived_commitment {
                return Err(format!(
                    "output commitment for '{label}' does not match rule derivation"
                ));
            }
            verified_outputs.push(label.clone());
        }

        if cursor != audit.steps.len() {
            return Err(format!(
                "audit contains {} extraneous step(s) not derived from the rule",
                audit.steps.len() - cursor
            ));
        }

        Ok(RuleAuditCoverage {
            rule_name: rule.name.clone(),
            verified_declarations: rule.declarations.keys().cloned().collect(),
            verified_secret_ranges: secret_names,
            verified_outputs,
            verified_step_count: cursor,
            step_counts_by_kind,
        })
    }

    fn next_step<'a>(
        steps: &'a [Step],
        cursor: &mut usize,
        expected_kind: &'static str,
        step_counts: &mut BTreeMap<&'static str, usize>,
    ) -> Result<&'a Step, String> {
        let step = steps
            .get(*cursor)
            .ok_or_else(|| format!("missing expected {expected_kind} step at index {}", *cursor))?;
        *cursor += 1;
        *step_counts.entry(step.kind()).or_insert(0) += 1;
        Ok(step)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "rule-driven verifier walk mirrors prover inputs explicitly"
    )]
    fn walk_verify(
        &self,
        node: &Expr,
        declared: &BTreeMap<String, RistrettoPoint>,
        label: &str,
        context: &[u8],
        steps: &[Step],
        cursor: &mut usize,
        step_counts: &mut BTreeMap<&'static str, usize>,
    ) -> Result<RistrettoPoint, String> {
        let n = *cursor;
        match node {
            Expr::Const(v) => Ok(self.key.commit(&scalar(*v), &Scalar::ZERO)),
            Expr::Name(name) => declared
                .get(name)
                .copied()
                .ok_or_else(|| format!("'{name}' has no declared commitment")),
            Expr::Neg(inner) => Ok(-self.walk_verify(
                inner,
                declared,
                label,
                context,
                steps,
                cursor,
                step_counts,
            )?),
            Expr::Add(a, b) => {
                let left =
                    self.walk_verify(a, declared, label, context, steps, cursor, step_counts)?;
                let right =
                    self.walk_verify(b, declared, label, context, steps, cursor, step_counts)?;
                Ok(left + right)
            }
            Expr::Sub(a, b) => {
                let left =
                    self.walk_verify(a, declared, label, context, steps, cursor, step_counts)?;
                let right =
                    self.walk_verify(b, declared, label, context, steps, cursor, step_counts)?;
                Ok(left - right)
            }
            Expr::Mul(a, b) => {
                let left =
                    self.walk_verify(a, declared, label, context, steps, cursor, step_counts)?;
                let right =
                    self.walk_verify(b, declared, label, context, steps, cursor, step_counts)?;
                let expected_tag = RuleProver::tag(context, label, n, "mul");
                self.verify_product_step(
                    left,
                    right,
                    label,
                    &expected_tag,
                    steps,
                    cursor,
                    step_counts,
                )
            }
            Expr::Compare(a, op, b) => {
                let left =
                    self.walk_verify(a, declared, label, context, steps, cursor, step_counts)?;
                let right =
                    self.walk_verify(b, declared, label, context, steps, cursor, step_counts)?;
                let expected_tag = RuleProver::tag(context, label, n, "cmp");
                self.verify_compare_steps(
                    left,
                    right,
                    op,
                    label,
                    &expected_tag,
                    steps,
                    cursor,
                    step_counts,
                )
            }
            Expr::And(parts) => {
                if parts.is_empty() {
                    return Err("empty conjunction in rule".into());
                }
                let mut acc = self.walk_verify(
                    &parts[0],
                    declared,
                    label,
                    context,
                    steps,
                    cursor,
                    step_counts,
                )?;
                for part in &parts[1..] {
                    let other = self.walk_verify(
                        part,
                        declared,
                        label,
                        context,
                        steps,
                        cursor,
                        step_counts,
                    )?;
                    let expected_tag = RuleProver::tag(context, label, *cursor, "and");
                    acc = self.verify_product_step(
                        acc,
                        other,
                        label,
                        &expected_tag,
                        steps,
                        cursor,
                        step_counts,
                    )?;
                }
                Ok(acc)
            }
            Expr::Call(name, args) => {
                let mut evaluated = Vec::with_capacity(args.len());
                for argument in args {
                    evaluated.push(self.walk_verify(
                        argument,
                        declared,
                        label,
                        context,
                        steps,
                        cursor,
                        step_counts,
                    )?);
                }
                let expected_tag = RuleProver::tag(context, label, n, name);
                self.verify_intrinsic_steps(
                    name,
                    &evaluated,
                    label,
                    &expected_tag,
                    steps,
                    cursor,
                    step_counts,
                )
            }
        }
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "step verification binds exact derived operands and transcript tags"
    )]
    fn verify_product_step(
        &self,
        expected_left: RistrettoPoint,
        expected_right: RistrettoPoint,
        expected_label: &str,
        expected_tag: &[u8],
        steps: &[Step],
        cursor: &mut usize,
        step_counts: &mut BTreeMap<&'static str, usize>,
    ) -> Result<RistrettoPoint, String> {
        let step = Self::next_step(steps, cursor, "product", step_counts)?;
        let Step::Product {
            label,
            a,
            b,
            c,
            proof,
            tag,
        } = step
        else {
            return Err(format!("expected product step, found {}", step.kind()));
        };
        if label != expected_label || tag.as_slice() != expected_tag {
            return Err("product step label or transcript tag does not match rule".into());
        }
        if **a != expected_left || **b != expected_right {
            return Err("product step operands do not match derived rule commitments".into());
        }
        if !verify_product(&self.key, &mut transcript(tag), a, b, c, proof) {
            return Err("a product step of the audit failed".into());
        }
        Ok(**c)
    }

    fn verify_range_step(
        &self,
        expected_commitment: RistrettoPoint,
        expected_label: &str,
        expected_tag: &[u8],
        steps: &[Step],
        cursor: &mut usize,
        step_counts: &mut BTreeMap<&'static str, usize>,
    ) -> Result<(), String> {
        let step = Self::next_step(steps, cursor, "range", step_counts)?;
        let Step::Range {
            label,
            commitment,
            proof,
            tag,
        } = step
        else {
            return Err(format!("expected range step, found {}", step.kind()));
        };
        if label != expected_label || tag.as_slice() != expected_tag {
            return Err("range step label or transcript tag does not match rule".into());
        }
        if *commitment != expected_commitment.compress() {
            return Err("range step commitment does not match derived rule difference".into());
        }
        if !self.ranges.verify(
            &mut transcript(tag),
            proof,
            std::slice::from_ref(commitment),
        ) {
            return Err("a range step of the audit failed".into());
        }
        Ok(())
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "step verification binds exact derived operands and transcript tags"
    )]
    fn verify_compare_steps(
        &self,
        left: RistrettoPoint,
        right: RistrettoPoint,
        op: &Cmp,
        expected_label: &str,
        expected_tag: &[u8],
        steps: &[Step],
        cursor: &mut usize,
        step_counts: &mut BTreeMap<&'static str, usize>,
    ) -> Result<RistrettoPoint, String> {
        match op {
            Cmp::Eq => {
                let diff = left - right;
                let step = Self::next_step(steps, cursor, "equality", step_counts)?;
                let Step::Equality {
                    label,
                    commitment,
                    proof,
                    tag,
                } = step
                else {
                    return Err(format!("expected equality step, found {}", step.kind()));
                };
                if label != expected_label || tag.as_slice() != expected_tag {
                    return Err("equality step label or transcript tag does not match rule".into());
                }
                if *commitment != diff {
                    return Err("equality step commitment does not match rule difference".into());
                }
                if !verify_zero_opening(&self.key, &mut transcript(tag), commitment, proof) {
                    return Err("an equality step of the audit failed".into());
                }
            }
            Cmp::Ne => {
                let diff = left - right;
                let step = Self::next_step(steps, cursor, "inequality", step_counts)?;
                let Step::Inequality {
                    label,
                    commitment,
                    inverse,
                    proof,
                    tag,
                } = step
                else {
                    return Err(format!("expected inequality step, found {}", step.kind()));
                };
                if label != expected_label || tag.as_slice() != expected_tag {
                    return Err(
                        "inequality step label or transcript tag does not match rule".into(),
                    );
                }
                if *commitment != diff {
                    return Err("inequality step commitment does not match rule difference".into());
                }
                if !verify_product(
                    &self.key,
                    &mut transcript(tag),
                    commitment,
                    inverse,
                    &self.key.g,
                    proof,
                ) {
                    return Err("an inequality step of the audit failed".into());
                }
            }
            _ => {
                let diff = if matches!(op, Cmp::Gt | Cmp::Ge) {
                    left - right
                } else {
                    right - left
                };
                let shifted = if matches!(op, Cmp::Gt | Cmp::Lt) {
                    diff - self.key.g
                } else {
                    diff
                };
                self.verify_range_step(
                    shifted,
                    expected_label,
                    expected_tag,
                    steps,
                    cursor,
                    step_counts,
                )?;
            }
        }

        let bit_tag = [expected_tag, b":bit"].concat();
        let bit_step = Self::next_step(steps, cursor, "bit", step_counts)?;
        let Step::Bit {
            label,
            commitment,
            proof,
            tag,
        } = bit_step
        else {
            return Err(format!("expected bit step, found {}", bit_step.kind()));
        };
        if label != expected_label || tag.as_slice() != bit_tag.as_slice() {
            return Err("bit step label or transcript tag does not match rule".into());
        }
        if !verify_bit(&self.key, &mut transcript(tag), commitment, proof) {
            return Err("a bit step of the audit failed".into());
        }
        let one_tag = [expected_tag, b":one"].concat();
        let one_step = Self::next_step(steps, cursor, "equality", step_counts)?;
        let Step::Equality {
            label: one_label,
            commitment: one_diff,
            proof: one_proof,
            tag: actual_one_tag,
        } = one_step
        else {
            return Err(format!(
                "expected equality step pinning comparison bit to 1, found {}",
                one_step.kind()
            ));
        };
        if one_label != expected_label || actual_one_tag.as_slice() != one_tag.as_slice() {
            return Err("comparison pin equality label or tag does not match rule".into());
        }
        if *one_diff != *commitment - self.key.g {
            return Err("comparison pin commitment does not equal bit - g".into());
        }
        if !verify_zero_opening(
            &self.key,
            &mut transcript(actual_one_tag),
            one_diff,
            one_proof,
        ) {
            return Err("comparison pin equality step failed".into());
        }
        Ok(*commitment)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "step verification binds exact derived operands and transcript tags"
    )]
    fn verify_select_steps(
        &self,
        left: RistrettoPoint,
        right: RistrettoPoint,
        take_min: bool,
        expected_label: &str,
        expected_tag: &[u8],
        steps: &[Step],
        cursor: &mut usize,
        step_counts: &mut BTreeMap<&'static str, usize>,
    ) -> Result<RistrettoPoint, String> {
        // Peek the pin product step (cursor + 2) to recover the candidate result
        // commitment = left - gap_left, then bind all 4 steps to that exact result.
        let pin_idx = *cursor + 2;
        let gap_left = match steps.get(pin_idx) {
            Some(Step::Product { a, .. }) => **a,
            _ => return Err("missing expected select pin product step".into()),
        };
        let result = left - gap_left;

        let (expected_a, expected_b) = if take_min {
            (left - result, right - result)
        } else {
            (result - left, result - right)
        };
        self.verify_range_step(
            expected_a,
            expected_label,
            &[expected_tag, b":a"].concat(),
            steps,
            cursor,
            step_counts,
        )?;
        self.verify_range_step(
            expected_b,
            expected_label,
            &[expected_tag, b":b"].concat(),
            steps,
            cursor,
            step_counts,
        )?;

        let zero_commitment = self.verify_product_step(
            left - result,
            right - result,
            expected_label,
            &[expected_tag, b":pin"].concat(),
            steps,
            cursor,
            step_counts,
        )?;

        let zero_tag = [expected_tag, b":zero"].concat();
        let zero_step = Self::next_step(steps, cursor, "equality", step_counts)?;
        let Step::Equality {
            label,
            commitment,
            proof,
            tag,
        } = zero_step
        else {
            return Err(format!(
                "expected equality step for select pin, found {}",
                zero_step.kind()
            ));
        };
        if label != expected_label || tag.as_slice() != zero_tag.as_slice() {
            return Err("select pin equality label or tag does not match rule".into());
        }
        if *commitment != zero_commitment {
            return Err("select pin equality commitment does not match product output".into());
        }
        if !verify_zero_opening(&self.key, &mut transcript(tag), commitment, proof) {
            return Err("select pin equality step failed".into());
        }
        Ok(result)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "step verification binds exact derived operands and transcript tags"
    )]
    fn verify_intrinsic_steps(
        &self,
        name: &str,
        args: &[RistrettoPoint],
        expected_label: &str,
        expected_tag: &[u8],
        steps: &[Step],
        cursor: &mut usize,
        step_counts: &mut BTreeMap<&'static str, usize>,
    ) -> Result<RistrettoPoint, String> {
        match (name, args) {
            ("min", [a, b]) => self.verify_select_steps(
                *a,
                *b,
                true,
                expected_label,
                expected_tag,
                steps,
                cursor,
                step_counts,
            ),
            ("max", [a, b]) => self.verify_select_steps(
                *a,
                *b,
                false,
                expected_label,
                expected_tag,
                steps,
                cursor,
                step_counts,
            ),
            ("clamp", [value, lo, hi]) => {
                let lowered = self.verify_select_steps(
                    *value,
                    *lo,
                    false,
                    expected_label,
                    &[expected_tag, b":lo"].concat(),
                    steps,
                    cursor,
                    step_counts,
                )?;
                self.verify_select_steps(
                    lowered,
                    *hi,
                    true,
                    expected_label,
                    &[expected_tag, b":hi"].concat(),
                    steps,
                    cursor,
                    step_counts,
                )
            }
            ("signed", [side, magnitude]) => {
                let product_commitment = self.verify_product_step(
                    *side,
                    *magnitude,
                    expected_label,
                    expected_tag,
                    steps,
                    cursor,
                    step_counts,
                )?;
                let two = Scalar::from(2u64);
                Ok(product_commitment * two - *magnitude)
            }
            _ => Err(format!("the verifier has no rule for {name}")),
        }
    }
}
