use super::*;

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
