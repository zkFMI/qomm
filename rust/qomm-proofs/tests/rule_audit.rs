//! A rule's audit is a compiler output, so the test is that it holds for a rule
//! nobody wrote proofs for by hand — and that it fails when any part is moved.

use qomm_dsl::compile_rule;
use qomm_proofs::rule_audit::{RuleProver, RuleVerifier, Step};
use rand_core::OsRng;
use std::collections::BTreeMap;

const RULE: &str = "\
param ask_level[99000,101000] spread[2,400] slope[0,16] invcoef[0,8]
state inv[-4000,4000]
input qty[1,1000]
ask = ask_level + slope * qty + invcoef * inv
bid = ask_level - spread - slope * qty + invcoef * inv
";

const GATED: &str = "\
param cap[1,1000] base[1,200]
input qty[1,1000]
fits = qty <= cap
price = base + min(qty, cap)
";

fn bindings(pairs: &[(&str, i128)]) -> BTreeMap<String, i128> {
    pairs.iter().map(|(k, v)| (k.to_string(), *v)).collect()
}

fn honest() -> BTreeMap<String, i128> {
    bindings(&[
        ("ask_level", 100_012),
        ("spread", 24),
        ("slope", 3),
        ("invcoef", 2),
        ("inv", -250),
        ("qty", 100),
    ])
}

#[test]
fn an_honest_rule_audits_and_the_value_is_the_one_it_computes() {
    let rule = compile_rule(RULE, "policy").unwrap();
    let (prover, verifier) = (RuleProver::new(), RuleVerifier::new());
    let audit = prover.prove(&rule, &honest(), b"ctx", &mut OsRng).unwrap();
    assert_eq!(verifier.verify(&rule, &audit, b"ctx"), Ok(()));
    assert_eq!(audit.output_values["ask"], 100_012 + 3 * 100 + 2 * -250);
    assert_eq!(
        audit.output_values["bid"],
        100_012 - 24 - 3 * 100 + 2 * -250
    );
}

#[test]
fn the_audit_is_sized_by_the_rule_and_not_by_hand() {
    let rule = compile_rule(RULE, "policy").unwrap();
    let audit = RuleProver::new()
        .prove(&rule, &honest(), b"ctx", &mut OsRng)
        .unwrap();
    let size = audit.size();
    // Four secret-times-secret products in the source, four product steps here.
    assert_eq!(size["product"], 4);
    // Five secrets have two bounds each in one aggregated proof.
    assert_eq!(
        size["declared_range"], 16,
        "aggregation pads to a power of two"
    );
}

#[test]
fn a_value_outside_its_declared_band_cannot_be_proved() {
    let rule = compile_rule(RULE, "policy").unwrap();
    let mut over = honest();
    over.insert("spread".into(), 1_000); // band is [2, 400]
    let err = RuleProver::new()
        .prove(&rule, &over, b"ctx", &mut OsRng)
        .unwrap_err();
    assert!(err.0.contains("outside its declared range"), "{}", err.0);
}

#[test]
fn an_audit_does_not_carry_to_another_context() {
    let rule = compile_rule(RULE, "policy").unwrap();
    let audit = RuleProver::new()
        .prove(&rule, &honest(), b"ctx", &mut OsRng)
        .unwrap();
    assert!(RuleVerifier::new()
        .verify(&rule, &audit, b"another")
        .is_err());
}

#[test]
fn moving_a_committed_value_breaks_the_step_that_used_it() {
    let rule = compile_rule(RULE, "policy").unwrap();
    let mut audit = RuleProver::new()
        .prove(&rule, &honest(), b"ctx", &mut OsRng)
        .unwrap();
    let key = RuleProver::new().key;
    for step in audit.steps.iter_mut() {
        if let Step::Product { c, .. } = step {
            **c += key.g;
            break;
        }
    }
    assert!(RuleVerifier::new().verify(&rule, &audit, b"ctx").is_err());
}

#[test]
fn a_declared_commitment_swapped_for_another_is_caught() {
    let rule = compile_rule(RULE, "policy").unwrap();
    let mut audit = RuleProver::new()
        .prove(&rule, &honest(), b"ctx", &mut OsRng)
        .unwrap();
    let spread = audit.declared["spread"];
    audit.declared.insert("slope".into(), spread);
    assert!(RuleVerifier::new().verify(&rule, &audit, b"ctx").is_err());
}

#[test]
fn every_secret_has_both_bound_commitments() {
    let rule = compile_rule(RULE, "policy").unwrap();
    let prover = RuleProver::new();
    let verifier = RuleVerifier::new();
    let audit = prover.prove(&rule, &honest(), b"ctx", &mut OsRng).unwrap();
    assert_eq!(verifier.verify(&rule, &audit, b"ctx"), Ok(()));

    let mut omitted = prover.prove(&rule, &honest(), b"ctx", &mut OsRng).unwrap();
    omitted.declared_ranges.as_mut().unwrap().2.pop();
    assert!(verifier.verify(&rule, &omitted, b"ctx").is_err());

    let mut wrong_upper = prover.prove(&rule, &honest(), b"ctx", &mut OsRng).unwrap();
    wrong_upper.declared_ranges.as_mut().unwrap().1[1] =
        wrong_upper.declared_ranges.as_ref().unwrap().1[0];
    assert!(verifier.verify(&rule, &wrong_upper, b"ctx").is_err());
}

#[test]
fn an_offset_wider_than_the_range_proof_is_rejected() {
    let rule = compile_rule("param wide[0,18446744073709551616]\nout = wide\n", "wide").unwrap();
    let err = RuleProver::new()
        .prove(&rule, &bindings(&[("wide", 0)]), b"ctx", &mut OsRng)
        .unwrap_err();
    assert!(err.0.contains("upper offset exceeds"), "{}", err.0);
}

#[test]
fn signed_preserves_large_and_negative_magnitudes() {
    let rule = compile_rule(
        "param side[0,1]\ninput magnitude[-18446744073709551617,18446744073709551617]\nout = signed(side, magnitude)\n",
        "signed",
    ).unwrap();
    let prover = RuleProver::new();
    let verifier = RuleVerifier::new();
    for (side, magnitude, expected) in [
        (
            1,
            18_446_744_073_709_551_617i128,
            18_446_744_073_709_551_617i128,
        ),
        (0, -101i128, 101i128),
    ] {
        let audit = prover
            .prove(
                &rule,
                &bindings(&[("side", side), ("magnitude", magnitude)]),
                b"ctx",
                &mut OsRng,
            )
            .unwrap();
        assert_eq!(audit.output_values["out"], expected);
        assert_eq!(verifier.verify(&rule, &audit, b"ctx"), Ok(()));
    }
}

#[test]
fn comparisons_and_intrinsics_audit_too() {
    let rule = compile_rule(GATED, "gated").unwrap();
    let values = bindings(&[("cap", 400), ("base", 10), ("qty", 100)]);
    let audit = RuleProver::new()
        .prove(&rule, &values, b"ctx", &mut OsRng)
        .unwrap();
    assert_eq!(RuleVerifier::new().verify(&rule, &audit, b"ctx"), Ok(()));
    assert_eq!(audit.output_values["fits"], 1);
    assert_eq!(audit.output_values["price"], 10 + 100);
    let size = audit.size();
    assert!(
        size["range"] >= 3,
        "the comparison and min both need range steps"
    );
    assert!(size["bit"] >= 1);
}

#[test]
fn a_comparison_that_does_not_hold_cannot_be_proved() {
    let rule = compile_rule(GATED, "gated").unwrap();
    // qty above cap makes `qty <= cap` false, and a false comparison has no
    // non-negative difference to prove.
    let values = bindings(&[("cap", 50), ("base", 10), ("qty", 900)]);
    let err = RuleProver::new()
        .prove(&rule, &values, b"ctx", &mut OsRng)
        .unwrap_err();
    assert!(err.0.contains("non-negative"), "{}", err.0);
}

const EQUALITY: &str = "\
param cap[1,1000] base[1,200]
input qty[1,1000]
same = qty == cap
price = base + qty
";

const INEQUALITY: &str = "\
param cap[1,1000] base[1,200]
input qty[1,1000]
differs = qty != cap
price = base + qty
";

/// Regression for the 2026-09-07 finding: an equality step is a zero-relation
/// opening of the difference, and an inequality step is a product pinned to a
/// commitment to one. A comparison the rule requires and that does not hold
/// cannot be proved, as for the orderings.
#[test]
fn equality_and_inequality_are_bound_by_their_steps() {
    let (prover, verifier) = (RuleProver::new(), RuleVerifier::new());
    let equal = compile_rule(EQUALITY, "eq").unwrap();
    let audit = prover
        .prove(
            &equal,
            &bindings(&[("cap", 100), ("base", 5), ("qty", 100)]),
            b"ctx",
            &mut OsRng,
        )
        .unwrap();
    assert_eq!(verifier.verify(&equal, &audit, b"ctx"), Ok(()));
    assert!(audit
        .steps
        .iter()
        .any(|s| matches!(s, Step::Equality { .. })));
    assert!(prover
        .prove(
            &equal,
            &bindings(&[("cap", 100), ("base", 5), ("qty", 101)]),
            b"ctx",
            &mut OsRng
        )
        .is_err());

    let differs = compile_rule(INEQUALITY, "ne").unwrap();
    let audit = prover
        .prove(
            &differs,
            &bindings(&[("cap", 100), ("base", 5), ("qty", 101)]),
            b"ctx",
            &mut OsRng,
        )
        .unwrap();
    assert_eq!(verifier.verify(&differs, &audit, b"ctx"), Ok(()));
    assert!(audit
        .steps
        .iter()
        .any(|s| matches!(s, Step::Inequality { .. })));
    assert!(prover
        .prove(
            &differs,
            &bindings(&[("cap", 100), ("base", 5), ("qty", 100)]),
            b"ctx",
            &mut OsRng
        )
        .is_err());

    // Moving the difference commitment breaks the inequality step.
    let mut moved = prover
        .prove(
            &differs,
            &bindings(&[("cap", 100), ("base", 5), ("qty", 101)]),
            b"ctx",
            &mut OsRng,
        )
        .unwrap();
    for step in &mut moved.steps {
        if let Step::Inequality { commitment, .. } = step {
            *commitment += prover.key.g;
        }
    }
    assert!(verifier.verify(&differs, &moved, b"ctx").is_err());
}

#[test]
fn verifier_derives_every_step_and_output_from_rule_ast_and_reports_coverage() {
    let rule = compile_rule(GATED, "gated").unwrap();
    let (prover, verifier) = (RuleProver::new(), RuleVerifier::new());
    let values = bindings(&[("cap", 400), ("base", 10), ("qty", 100)]);
    let audit = prover.prove(&rule, &values, b"ctx", &mut OsRng).unwrap();

    let coverage = verifier
        .verify_with_coverage(&rule, &audit, b"ctx")
        .unwrap();
    assert_eq!(coverage.rule_name, "gated");
    assert_eq!(coverage.verified_outputs, vec!["fits", "price"]);
    assert_eq!(coverage.verified_secret_ranges, vec!["base", "cap"]);
    assert_eq!(coverage.verified_step_count, audit.steps.len());

    // Dropping all steps must fail (previously accepted by step-only loop!)
    let mut dropped = prover.prove(&rule, &values, b"ctx", &mut OsRng).unwrap();
    dropped.steps.clear();
    assert!(verifier.verify(&rule, &dropped, b"ctx").is_err());

    // Tampering a published output commitment must fail even when all steps are valid
    let mut forged_out = prover.prove(&rule, &values, b"ctx", &mut OsRng).unwrap();
    *forged_out.outputs.get_mut("price").unwrap() += prover.key.g;
    assert!(verifier.verify(&rule, &forged_out, b"ctx").is_err());

    // Swapping an audit proved for a different rule must fail
    let other_rule = compile_rule(EQUALITY, "eq").unwrap();
    assert!(verifier.verify(&other_rule, &audit, b"ctx").is_err());

    // Adding an extraneous valid step must fail
    let mut extra = prover.prove(&rule, &values, b"ctx", &mut OsRng).unwrap();
    let dup_step = prover.prove(&rule, &values, b"ctx", &mut OsRng).unwrap();
    extra.steps.push(dup_step.steps.into_iter().next().unwrap());
    assert!(verifier.verify(&rule, &extra, b"ctx").is_err());
}
