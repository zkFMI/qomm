use super::quote_execute::{ExecutedQuoteRound, ReservedQuoteRound};
use super::quote_prepare::PreparedQuoteRound;
use super::*;
use crate::defmi_bootstrap::DefmiStandingPoolAllocationPreview;
use curve25519_dalek::ristretto::RistrettoPoint;
use zkpi_committee::product_proof_coordinator::ProductSettlementProof;

pub(super) struct ProvedFilledQuote {
    pub(super) application_manifest: zkpi_defmi_sdk::application::ApplicationManifest,
    pub(super) job_id: [u8; 32],
    pub(super) application_manifest_digest: [u8; 32],
    pub(super) application_binding: [u8; 32],
    pub(super) quote_digest: [u8; 32],
    pub(super) settlement_key: Pedersen,
    pub(super) proof: ProductSettlementProof,
    pub(super) required_direction: Direction,
    pub(super) maker_pool: CachedMakerPool,
    pub(super) mandate_digest: [u8; 32],
    pub(super) child: RistrettoPoint,
    pub(super) hold_id: [u8; 32],
    pub(super) transition: CreditFacilityTransition,
    pub(super) authorization: ReservationAuthorization,
    pub(super) allocation: StandingNotePoolAllocation,
    pub(super) allocation_preview: DefmiStandingPoolAllocationPreview,
}

impl DistributedMpcEngine {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn prove_filled_quote(
        &mut self,
        policies: &[Policy],
        request: &Request,
        settlement: &MpcSettlementInputs,
        prepared: &PreparedQuoteRound,
        reserved: &mut ReservedQuoteRound,
        executed: &ExecutedQuoteRound,
    ) -> Result<ProvedFilledQuote, String> {
        let receipts = &executed.receipts;
        let admission = &prepared.admission;
        let wall_now = prepared.wall_now;
        let now = prepared.now;
        let round_slot = prepared.round_slot;
        let round_id = &prepared.round_id;
        let input_count = prepared.input_count;
        let filled = executed.filled;
        let references = &executed.references;
        let opened_cost = executed.opened_cost;
        let opened_winner = executed.opened_winner;
        let outcome = &executed.outcome;
        let verified = executed.verified;
        let execution_generation = executed.execution_generation;
        let frost_public = &reserved.frost_public;
        let proof_parties = &mut reserved.proof_parties;
        let source_digest = decode_hex32(&self.source_sha256, "MPC source digest")?;
        let execution_nodes = receipts
            .iter()
            .map(|receipt| {
                Ok(ExecutionNodeDigest {
                    batch_digest: decode_hex32(&receipt.input_sha256, "MPC input digest")?,
                    source_digest,
                    stdout_digest: decode_hex32(&receipt.stdout_sha256, "MPC stdout digest")?,
                    stderr_digest: decode_hex32(&receipt.stderr_sha256, "MPC stderr digest")?,
                    persistence_digest: decode_hex32(
                        &receipt.persistence_sha256,
                        "MPC persistence digest",
                    )?,
                })
            })
            .collect::<Result<Vec<_>, String>>()?;
        let application_manifest = qomm_manifest_v1();
        let execution_plan = ApplicationExecutionPlan::new(
            &application_manifest,
            ExecutionShape {
                lane: execution_lane_for_admission(admission.envelope.sequence)?,
                slot: admission.envelope.slot,
                generation: u64::from(execution_generation),
                frame_count: 1,
                input_count,
                order_digest: decode_hex32(&admission.envelope.order_digest, "admission order")?,
                nodes: execution_nodes,
            },
        )
        .map_err(|error| error.to_string())?;
        // The job identifier is the canonical digest that DeFMI will
        // independently reconstruct from all seven signed receipts.
        // It must exist before quote/ZK/zkPI transcripts are loaded.
        let job_id = execution_plan.job_id();
        let application_manifest_digest = execution_plan.manifest_digest();
        let application_binding = execution_plan.binding_digest();
        let execution = execution_plan.into_product_request();
        let load_method = match self.assurance {
            zkpi_committee::optimistic::AssuranceSelection::Optimistic { .. } => {
                "load_or_resume_quote"
            }
            zkpi_committee::optimistic::AssuranceSelection::JointProof => "load",
        };
        load_quote_parties(
            proof_parties,
            round_id,
            execution_generation,
            job_id,
            job_id,
            load_method,
        )?;
        let request_context = admission.mandate_digest;
        let asset = usize::try_from(request.asset)
            .ok()
            .filter(|asset| *asset < references.len())
            .ok_or_else(|| "real request names an unknown asset".to_string())?;
        let biased_cost = opened_cost
            .checked_add(
                self.config
                    .packing_sentinel()
                    .map_err(|error| error.to_string())?,
            )
            .ok_or_else(|| "quote proof cost bias overflowed".to_string())?;
        let winner_value = biased_cost
            .checked_mul(self.config.n_mm as i128)
            .and_then(|value| value.checked_add(opened_winner as i128))
            .and_then(|value| u64::try_from(value).ok())
            .ok_or_else(|| "quote proof winner value exceeds u64".to_string())?;
        let policy_openings = policies
            .iter()
            .enumerate()
            .map(|(maker, policy)| {
                Ok(RegisteredPolicyOpening {
                    maker_asset: u32::try_from(policy.asset)
                        .map_err(|_| "Maker asset exceeds u32".to_string())?,
                    values: [
                        policy.ask_level,
                        policy.spread,
                        policy.slope,
                        policy.invcoef,
                        policy.inv,
                        policy.maxqty,
                        policy.expiry,
                        policy.active,
                        policy.use_ref,
                    ],
                    blindings: self.policy_blindings(maker)?,
                })
            })
            .collect::<Result<Vec<_>, String>>()?;
        let market_digest: [u8; 32] = Sha256::new()
            .chain_update(b"QOMM:DEMO:REFERENCE-MARKET:v1")
            .chain_update(self.references[asset].to_be_bytes())
            .chain_update(now.to_be_bytes())
            .finalize()
            .into();
        let quote_request = complete_quote_request(CompleteQuotePublicInput {
            job_id,
            request_context,
            quantity: request.qty,
            quantity_blinding: round_slot.saturating_add(151),
            now,
            sentinel: i64::try_from(
                self.config
                    .packing_sentinel()
                    .map_err(|error| error.to_string())?,
            )
            .map_err(|_| "quote sentinel exceeds i64")?,
            direction: u8::try_from(request.direction)
                .map_err(|_| "request direction exceeds u8".to_string())?,
            asset: u32::try_from(request.asset)
                .map_err(|_| "request asset exceeds u32".to_string())?,
            reference_price: references[asset],
            policies: policy_openings,
            market_digest,
            // DeFMI orders and consumes admissions by their one-based
            // sequence, not by the zero-based local slot counter.
            slot: admission.envelope.sequence,
            winner_index: opened_winner,
            winner_value,
            eligibility_bits: self.config.quote_eligibility_bits,
            span_bits: self.config.quote_span_bits,
        })?;
        self.progress.stage("proof");
        let (quote, recovery_admission) = match &self.assurance {
            zkpi_committee::optimistic::AssuranceSelection::JointProof => (
                prove_complete_quote(proof_parties, &quote_request)?.into(),
                None,
            ),
            zkpi_committee::optimistic::AssuranceSelection::Optimistic {
                policy,
                proposer_party,
            } => {
                let market = self
                    .defmi_market
                    .as_ref()
                    .ok_or("optimistic execution requires canonical DeFMI")?;
                let admission = market.admit_optimistic_quote(*policy, &quote_request, wall_now)?;
                let (quote, _) =
                    zkpi_committee::product_proof_coordinator::propose_optimistic_quote(
                        proof_parties,
                        &quote_request,
                        &admission,
                        *proposer_party,
                    )?;
                if let zkpi_committee::quote_authorization::QuoteAuthorization::Optimistic(q) =
                    &quote
                {
                    market.optimistic_client().propose(&q.proposal)?;
                    self.progress
                        .optimistic_claim(&market.optimistic_client().claim(q.proposal.id()?)?);
                    if verified && filled {
                        self.progress.provisional(json!({"asset":request.asset,"quantity":request.qty,"price":outcome.price,"settled":false}));
                    }
                }
                (quote, Some(admission))
            }
        };
        let optimistic_proposal = match &quote {
            zkpi_committee::quote_authorization::QuoteAuthorization::Optimistic(q) => {
                Some(q.proposal.clone())
            }
            _ => None,
        };
        let quote_digest = quote.verify()?;
        // Service challenges before beginning the financial proofs. Their
        // duration must not consume the challenge response window.
        if let Some(proposal) = &optimistic_proposal {
            let market = self
                .defmi_market
                .as_ref()
                .ok_or("optimistic execution requires canonical DeFMI")?;
            market.optimistic_client().await_finality(
                proposal,
                || {
                    load_quote_parties(
                        proof_parties,
                        round_id,
                        execution_generation,
                        job_id,
                        quote_digest,
                        "resume_quote",
                    )?;
                    let prepared =
                        zkpi_committee::product_proof_coordinator::prepare_complete_quote(
                            proof_parties,
                            &quote_request,
                        )?;
                    zkpi_committee::product_proof_coordinator::accept_optimistic_quote(
                        proof_parties,
                        job_id,
                        recovery_admission
                            .as_ref()
                            .ok_or("missing original optimistic admission")?,
                        &quote,
                    )?;
                    let proof = zkpi_committee::product_proof_coordinator::prove_prepared_quote(
                        proof_parties,
                        &quote_request,
                        prepared,
                    )?;
                    zkpi_committee::proof_codec::encode_quote_verification(&proof)
                },
                |claim| self.progress.optimistic_claim(claim),
            )?;
        }
        let settlement_key = Pedersen::new(b"qomm:defmi:v1");
        let limit_blinding = Scalar::from(round_slot.saturating_add(101));
        let limit_value = if settlement.user_limit < 0 {
            -Scalar::from(settlement.user_limit.unsigned_abs())
        } else {
            Scalar::from(settlement.user_limit as u64)
        };
        let limit_commitment = settlement_key.commit(&limit_value, &limit_blinding);
        let taker_handle = settlement_key.g * Scalar::from(self.taker_handle_scalar);
        let asset_id = traded_asset_id(request.asset);
        let admission_ticket_id = decode_hex32(&admission.envelope.ticket_id, "admission ticket")?;
        let now_u64 = wall_now;
        let limit_direction = match request.direction {
            0 => PriceLimitDirection::MaximumBuyPrice,
            1 => PriceLimitDirection::MinimumSellPrice,
            _ => return Err("distributed request direction is outside buy/sell".into()),
        };
        let proof = prove_product_settlement(
            proof_parties,
            frost_public,
            ProductSettlementRequest {
                job_id,
                admission_sequence: admission.envelope.sequence,
                admission_ticket_id,
                quote_verification: quote,
                limit_direction,
                limit_commitment,
                limit_context: request_context,
                taker_handle,
                asset_id,
                deadline: now_u64.saturating_add(3_590),
                now: now_u64,
                execution,
            },
        )?;
        if !verified || outcome.winner != Some(opened_winner) {
            return Err("MPC outcome and complete quote proof selected different Makers".into());
        }
        let required_direction = match request.direction {
            0 => Direction::TakerBuys,
            1 => Direction::TakerSells,
            _ => return Err("standing allocation request direction is outside buy/sell".into()),
        };
        let maker_pool = self
            .maker_authorities
            .get(opened_winner)
            .and_then(Option::as_ref)
            .and_then(|authority| {
                authority
                    .standing_pools
                    .iter()
                    .find(|pool| pool.mandate.direction == required_direction)
            })
            .cloned()
            .ok_or_else(|| {
                "winning Maker has no canonical standing pool for this direction".to_string()
            })?;
        let market = self
            .defmi_market
            .as_ref()
            .ok_or_else(|| "real MPC execution has no authoritative DeFMI market".to_string())?;
        let snapshot_root = market.state_root()?;
        let canonical_pool = market.standing_note_pool(maker_pool.pool_id)?;
        let parent_note = market.note_output(canonical_pool.current_pool_note_id)?;
        let canonical_facility = market.credit_facility(maker_pool.facility_id)?;
        if market.state_root()? != snapshot_root {
            return Err(
                "DeFMI standing-pool state changed while the allocation was prepared".into(),
            );
        }
        let mandate_digest = maker_pool.mandate.digest()?;
        if canonical_pool.pool_id != maker_pool.pool_id
            || canonical_pool.entity_commitment != maker_pool.mandate.entity_commitment
            || canonical_pool.policy_digest != maker_pool.mandate.policy_digest
            || canonical_pool.mandate_digest != mandate_digest
            || canonical_pool.asset_id != maker_pool.mandate.asset_id
            || canonical_pool.direction != maker_pool.mandate.direction as u8
            || parent_note.note_id != canonical_pool.current_pool_note_id
            || parent_note.asset_id != canonical_pool.asset_id
            || parent_note.lock_id != canonical_pool.pool_id
            || canonical_facility.facility.facility_id != maker_pool.facility_id
            || canonical_facility.facility.beneficiary_commitment
                != maker_pool.mandate.entity_commitment
            || canonical_facility.facility.rail_asset_id != maker_pool.mandate.asset_id
        {
            return Err("winning Maker pool, parent note, and aggregate facility diverged".into());
        }
        let child = match required_direction {
            Direction::TakerBuys => proof.handoff.securities_reserve,
            Direction::TakerSells => proof.handoff.cash_reserve,
        };
        let parent = CompressedRistretto(parent_note.value_commitment)
            .decompress()
            .ok_or_else(|| "Maker parent commitment is not canonical".to_string())?;
        let before_available =
            CompressedRistretto(canonical_facility.facility.available_commitment)
                .decompress()
                .ok_or_else(|| "Maker available commitment is not canonical".to_string())?;
        let before_held = CompressedRistretto(canonical_facility.facility.held_commitment)
            .decompress()
            .ok_or_else(|| "Maker held commitment is not canonical".to_string())?;
        let before_outstanding =
            CompressedRistretto(canonical_facility.facility.outstanding_commitment)
                .decompress()
                .ok_or_else(|| "Maker outstanding commitment is not canonical".to_string())?;
        if parent - child != proof.handoff.maker_pool_remainder {
            return Err("MPC pool remainder does not conserve the canonical parent note".into());
        }
        let hold_id = allocation_hash(&[
            b"QOMM:DEMO:STANDING-POOL-HOLD:v1",
            &maker_pool.pool_id,
            &canonical_pool.sequence.to_be_bytes(),
            &job_id,
        ]);
        let transition = CreditFacilityTransition {
            operation_id: allocation_hash(&[b"QOMM:DEMO:STANDING-POOL-ALLOCATION-OP:v1", &hold_id]),
            facility_id: maker_pool.facility_id,
            hold_id,
            kind: CreditTransitionKind::Hold,
            query_commitment: maker_pool.mandate.policy_digest,
            amount_commitment: child.compress().to_bytes(),
            consumed_commitment: ZERO,
            refund_commitment: ZERO,
            // The standing pool is a policy-specific sub-limit, while the
            // facility is the legal entity's larger aggregate limit. Both
            // atomically lose the same child commitment; equating their
            // balances would collapse the aggregate cap into one policy.
            before_available_commitment: before_available.compress().to_bytes(),
            after_available_commitment: (before_available - child).compress().to_bytes(),
            before_held_commitment: before_held.compress().to_bytes(),
            after_held_commitment: (before_held + child).compress().to_bytes(),
            before_outstanding_commitment: before_outstanding.compress().to_bytes(),
            after_outstanding_commitment: before_outstanding.compress().to_bytes(),
            before_sequence: canonical_facility.facility.sequence,
            expires_at: proof
                .handoff
                .instruction
                .deadline
                .min(maker_pool.mandate.valid_until),
            settlement_digest: ZERO,
            relation_proof_digest: allocation_hash(&[
                b"QOMM:DEMO:STANDING-POOL-CREDIT-RELATION:v1",
                &job_id,
                &quote_digest,
                &child.compress().to_bytes(),
                &proof.handoff.maker_pool_remainder.compress().to_bytes(),
            ]),
        };
        transition.body()?;
        let dvp_proof_digest = threshold_dvp_package_digest(
            &proof.handoff.instruction,
            &threshold_dvp_sides(&proof.handoff.instruction),
            &proof.handoff.cash_commitment,
            &proof.handoff.securities_remainder,
            &proof.handoff.cash_remainder,
            &proof.handoff.dvp_proofs,
        );
        let remainder_range_proof_digest =
            threshold_range_proof_digest(&proof.handoff.maker_pool_remainder_proof);
        let escrow_note = allocation_note(
            maker_pool.mandate.asset_id,
            child.compress().to_bytes(),
            hold_id,
            job_id,
            b"escrow",
        )?;
        let remainder_note = allocation_note(
            maker_pool.mandate.asset_id,
            proof.handoff.maker_pool_remainder.compress().to_bytes(),
            maker_pool.pool_id,
            job_id,
            b"remainder",
        )?;
        let mut authorization = ReservationAuthorization {
            role: ReservationRole::Maker,
            entity_commitment: maker_pool.mandate.entity_commitment,
            asset_id: maker_pool.mandate.asset_id,
            direction: maker_pool.mandate.direction as u8,
            authorization_digest: maker_pool.mandate.policy_digest,
            mandate_digest,
            typed_reserve_digest: [1; 32],
            reserve_nullifier: [1; 32],
            asset_link_proof_digest: [1; 32],
            limit_price_commitment: ZERO,
            escrow_digest: ZERO,
            rfq_nullifier: ZERO,
            policy_version: maker_pool.mandate.policy_version,
            admission_ticket_id: ZERO,
            admission_slot: 0,
            admission_receipt_digest: ZERO,
            admission_epoch: 0,
            admission_sequence: 0,
            admission_batch_id: ZERO,
        };
        let mut allocation = StandingNotePoolAllocation {
            pool_id: maker_pool.pool_id,
            delegation_digest: canonical_pool.delegation_digest,
            committee_epoch: canonical_pool.committee_epoch,
            expected_pool_sequence: canonical_pool.sequence,
            previous_pool_note_id: canonical_pool.current_pool_note_id,
            previous_amount_commitment: parent_note.value_commitment,
            escrow_note,
            remainder_note,
            proof_job_id: job_id,
            quote_proof_digest: quote_digest,
            dvp_proof_digest,
            remainder_range_proof_digest,
            committee_signature: Vec::new(),
            pq_authorization: None,
        };
        let metadata = standing_pool_reservation_metadata(
            allocation.pool_id,
            allocation.delegation_digest,
            allocation.expected_pool_sequence,
            allocation.previous_pool_note_id,
            allocation.proof_job_id,
            allocation.quote_proof_digest,
            allocation.dvp_proof_digest,
            transition.statement()?,
            authorization.entity_commitment,
            authorization.asset_id,
            authorization.direction,
            authorization.authorization_digest,
            authorization.mandate_digest,
            authorization.policy_version,
        )?;
        authorization.typed_reserve_digest = metadata.typed_reserve_digest;
        authorization.reserve_nullifier = metadata.reserve_nullifier;
        authorization.asset_link_proof_digest = metadata.asset_link_proof_digest;
        let binding = allocation.signing_binding(&transition, &authorization)?;
        let signature = authorize_standing_pool_allocation(
            proof_parties,
            &proof.handoff,
            &maker_pool.mandate,
            &binding,
        )?;
        allocation.pq_authorization = Some(signature.pq);
        allocation.committee_signature = signature
            .classical
            .serialize()
            .map_err(|_| "standing-pool FROST signature cannot be serialized")?;
        authorization.escrow_digest = allocation.statement(&transition, &authorization)?;

        // Preview the exact Maker split without changing canonical state.
        // The proof job must remain live until typed zkPI, DvP, and both
        // remainder proofs have been finalized below.
        let allocation_preview = market.preview_standing_note_pool_allocation(
            &transition,
            &authorization,
            &allocation,
        )?;
        Ok(ProvedFilledQuote {
            application_manifest,
            job_id,
            application_manifest_digest,
            application_binding,
            quote_digest,
            settlement_key,
            proof,
            required_direction,
            maker_pool: maker_pool.clone(),
            mandate_digest,
            child,
            hold_id,
            transition,
            authorization,
            allocation,
            allocation_preview,
        })
    }
}
