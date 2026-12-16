use super::quote_execute::{ExecutedQuoteRound, ReservedQuoteRound};
use super::quote_prepare::PreparedQuoteRound;
use super::quote_prove::ProvedFilledQuote;
use super::*;

pub(super) struct FilledSettlementOutcome {
    pub(super) proof_job_id: String,
    pub(super) quote_proof_digest: String,
    pub(super) settlement_record: Vec<u8>,
    pub(super) execution_attestations: Vec<u8>,
    pub(super) execution_node_keys: Vec<[u8; 32]>,
    pub(super) standing_pool_allocation: Value,
    pub(super) defmi_product_settlement: Value,
    pub(super) maker_state_commits: Value,
}

impl DistributedMpcEngine {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn settle_filled_quote(
        &mut self,
        prepared: &PreparedQuoteRound,
        reserved: &mut ReservedQuoteRound,
        executed: &ExecutedQuoteRound,
        proved: ProvedFilledQuote,
    ) -> Result<FilledSettlementOutcome, String> {
        let ProvedFilledQuote {
            application_manifest,
            job_id,
            application_manifest_digest,
            application_binding,
            quote_digest,
            settlement_key,
            mut proof,
            required_direction,
            maker_pool,
            mandate_digest,
            child,
            hold_id,
            transition,
            authorization,
            allocation,
            allocation_preview,
        } = proved;
        let market = self
            .defmi_market
            .as_ref()
            .ok_or_else(|| "filled MPC execution has no authoritative DeFMI market".to_string())?;
        let maker_preview = &allocation_preview.allocation;
        let taker_note_reservation_receipt = &reserved.taker_note_reservation_receipt;
        let admission = &prepared.admission;
        let defmi_admission = &reserved.defmi_admission;
        let wall_now = prepared.wall_now;
        let round_id = &prepared.round_id;
        let frost_public = &reserved.frost_public;
        let proof_parties = &mut reserved.proof_parties;
        let opened_winner = executed.opened_winner;
        let execution_generation = executed.execution_generation;
        let receipts = &executed.receipts;
        let taker_reservation_receipt = taker_note_reservation_receipt
            .as_ref()
            .ok_or_else(|| "filled MPC execution has no canonical Taker reservation".to_string())?;
        let taker_mandate = admission
            .taker_mandate
            .as_ref()
            .ok_or_else(|| "filled MPC execution omitted its signed Taker mandate".to_string())?;
        let admission_receipt = defmi_admission
            .as_ref()
            .ok_or_else(|| "filled MPC execution has no canonical admission batch".to_string())?;
        let maker_reserve_receipt_digest = authorization.statement(&transition)?;
        let settlement_root = maker_preview.after_state_root;
        let taker_reservation =
            market.note_reservation(taker_reservation_receipt.reservation.hold_id)?;
        let taker_hold = market.credit_hold(taker_reservation.hold_id)?;
        let taker_facility = market.credit_facility(taker_reservation_receipt.facility_id)?;
        if [
            taker_reservation.state_root,
            taker_hold.state_root,
            taker_facility.state_root,
        ]
        .iter()
        .any(|root| *root != maker_preview.before_state_root)
            || market.state_root()? != maker_preview.before_state_root
            || maker_preview.reservation_status != "active"
            || taker_reservation.status != "active"
            || maker_preview.hold_status != "active"
            || taker_hold.status != "active"
            || maker_preview.reserve_receipt_digest != maker_reserve_receipt_digest
            || taker_reservation.reserve_receipt_digest
                != taker_reservation_receipt.reserve_receipt_digest
            || maker_preview.reservation_amount_commitment != child.compress().to_bytes()
            || taker_reservation.amount_commitment
                != taker_reservation_receipt.reservation.amount_commitment
            || maker_preview.hold_amount_commitment != maker_preview.reservation_amount_commitment
            || taker_hold.amount_commitment != taker_reservation.amount_commitment
            || maker_preview.reservation_hold_id != hold_id
            || maker_preview.hold_facility_id != maker_pool.facility_id
        {
            return Err(
                "Maker preview and canonical Taker reservation do not share one DeFMI pre-state"
                    .into(),
            );
        }

        let maker_handle = CompressedRistretto(maker_pool.mandate.maker_handle)
            .decompress()
            .ok_or_else(|| "winning Maker handle is not canonical".to_string())?;
        let taker_handle = CompressedRistretto(taker_mandate.taker_handle)
            .decompress()
            .ok_or_else(|| "Taker handle is not canonical".to_string())?;
        let taker_mandate_digest = taker_mandate.digest()?;
        let authority_digest = allocation_hash(&[
            b"QOMM:DEMO:PRETRADE-AUTHORITY:v1",
            &job_id,
            &mandate_digest,
            &taker_mandate_digest,
            &admission_receipt.admission_digest,
            &settlement_root,
        ]);
        let receipt_key = development_receipt_signing_key();
        let acknowledgement = PretradeAcknowledgement {
            authority_digest,
            defmi_id: market.defmi_id(),
            after_state_root: settlement_root,
            bindings: vec![
                PretradeReservationBinding {
                    party: ReservationParty::Maker,
                    owner_index: u16::try_from(opened_winner)
                        .map_err(|_| "winning Maker index exceeds u16")?,
                    direction: required_direction,
                    owner_handle: maker_pool.mandate.maker_handle,
                    facility_id: maker_pool.facility_id,
                    reserve_id: hold_id,
                    mandate_digest,
                    policy_digest: maker_pool.mandate.policy_digest,
                    amount_commitment: maker_preview.reservation_amount_commitment,
                    reserve_receipt_digest: maker_reserve_receipt_digest,
                },
                PretradeReservationBinding {
                    party: ReservationParty::Taker,
                    owner_index: 0,
                    direction: required_direction,
                    owner_handle: taker_mandate.taker_handle,
                    facility_id: taker_reservation_receipt.facility_id,
                    reserve_id: taker_reservation.hold_id,
                    mandate_digest: taker_mandate_digest,
                    policy_digest: ZERO,
                    amount_commitment: taker_reservation.amount_commitment,
                    reserve_receipt_digest: taker_reservation_receipt.reserve_receipt_digest,
                },
            ],
            signer_public: receipt_key.verifying_key().to_bytes(),
            signature: Signature::from_bytes(&[0_u8; 64]),
        }
        .sign(&receipt_key)?;

        let joint_reserve_id = allocation_hash(&[
            b"QOMM:DEMO:JOINT-SETTLEMENT-RESERVE:v1",
            &maker_pool.facility_id,
            &taker_reservation_receipt.facility_id,
            &job_id,
        ]);
        let direction = match required_direction {
            Direction::TakerBuys => TradeDirection::TakerBuys,
            Direction::TakerSells => TradeDirection::TakerSells,
        };
        let context = ExecutionContext {
            operation: OperationKind::Settle,
            scope: AuthorizationScope::Joint,
            direction,
            venue_id: market.venue_id(),
            defmi_id: market.defmi_id(),
            maker_handle,
            taker_handle,
            reserve_handle: reserve_handle_for(&joint_reserve_id),
            maker_reservation_id: hold_id,
            maker_reservation_sequence: maker_preview.facility.sequence,
            taker_reservation_id: taker_reservation.hold_id,
            taker_reservation_sequence: taker_facility.facility.sequence,
            rfq_nullifier: taker_mandate.rfq_nullifier,
            taker_mandate_digest,
            maker_policy_digest: maker_pool.mandate.policy_digest,
            maker_mandate_digest: mandate_digest,
            maker_reserve_receipt_digest,
            taker_reserve_receipt_digest: taker_reservation_receipt.reserve_receipt_digest,
            quote_proof_digest: quote_digest,
            market_statement_digest: proof.handoff.quote_verification.public().market_digest,
            before_state_root: settlement_root,
        };
        // All one-use proof outputs now exist. Consume every signer and
        // observer transcript first so each node durably records the
        // completed MPC evidence used by `authorize_typed`.  The typed
        // settlement authorization is deliberately unavailable while the
        // proof job is merely active.
        complete_product_proof(proof_parties, job_id)?;
        finalize_product_settlement(
            proof_parties,
            &mut proof.handoff,
            context,
            &acknowledgement,
            &receipt_key.verifying_key(),
        )?;

        let typed = proof.handoff.typed_instruction()?;
        let bounds = Bounds {
            amount_bits: self.config.zkpi_amount_bits,
            price_bits: self.config.zkpi_price_bits,
            max_horizon: 3_600,
        };
        let settlement_venue = Venue::new(settlement_key.clone(), &bounds, frost_public.clone())
            .require_threshold_ranges()
            .require_pq_committee(market.registered_pq_committee(frost_public)?)
            .map_err(|error| error.to_string())?;
        let dvp = build_threshold_package_from_proofs(
            &settlement_key,
            typed.payment.clone(),
            Sides::of(&typed.payment),
            proof.handoff.securities_reserve,
            proof.handoff.cash_reserve,
            proof.handoff.cash_commitment,
            proof.handoff.dvp_proofs.clone(),
            self.config.dvp_remainder_bits,
        )?;
        if dvp.securities_remainder != proof.handoff.securities_remainder
            || dvp.cash_remainder != proof.handoff.cash_remainder
        {
            return Err("final DvP package differs from the proof-party handoff".into());
        }
        let maker_leg = DelegatedNoteLegProjection {
            asset_id: maker_preview.reservation_asset_id,
            hold_id,
            escrow_note_id: maker_preview.escrow_note_id,
            delegation_digest: maker_preview.reservation_delegation_digest,
            reserve_commitment: maker_preview.reservation_amount_commitment,
        };
        let taker_leg = DelegatedNoteLegProjection {
            asset_id: taker_reservation.asset_id,
            hold_id: taker_reservation.hold_id,
            escrow_note_id: taker_reservation.escrow_note_id,
            delegation_digest: taker_reservation.delegation_digest,
            reserve_commitment: taker_reservation.amount_commitment,
        };
        let (securities_leg, cash_leg) = match required_direction {
            Direction::TakerBuys => (maker_leg, taker_leg),
            Direction::TakerSells => (taker_leg, maker_leg),
        };
        let claim_authorization = |opening: &zkpi_proofs::opening_envelope::OpeningEnvelope,
                                   asset: [u8; 32],
                                   hold: [u8; 32],
                                   kind: NoteClaimKind| {
            NoteClaimAuthorization::generate(
                note_claim_recipient_commitment(
                    opening.recipient_view.compress().to_bytes(),
                    typed.context.rfq_nullifier,
                    asset,
                    hold,
                    kind,
                )?,
                wall_now,
                u64::MAX,
            )?
            .commitment()
        };
        let openings = DelegatedClaimOpenings {
            proof_job_id: job_id,
            securities_delivery: proof.handoff.securities_delivery_opening.clone(),
            securities_refund: proof.handoff.securities_refund_opening.clone(),
            cash_delivery: proof.handoff.cash_delivery_opening.clone(),
            cash_refund: proof.handoff.cash_refund_opening.clone(),
            authorizations: [
                claim_authorization(
                    &proof.handoff.securities_delivery_opening,
                    securities_leg.asset_id,
                    securities_leg.hold_id,
                    NoteClaimKind::Delivery,
                )?,
                claim_authorization(
                    &proof.handoff.securities_refund_opening,
                    securities_leg.asset_id,
                    securities_leg.hold_id,
                    NoteClaimKind::Refund,
                )?,
                claim_authorization(
                    &proof.handoff.cash_delivery_opening,
                    cash_leg.asset_id,
                    cash_leg.hold_id,
                    NoteClaimKind::Delivery,
                )?,
                claim_authorization(
                    &proof.handoff.cash_refund_opening,
                    cash_leg.asset_id,
                    cash_leg.hold_id,
                    NoteClaimKind::Refund,
                )?,
            ],
        };
        let operation_id = allocation_hash(&[
            b"QOMM:DEMO:PRODUCT-SETTLEMENT-OP:v1",
            &job_id,
            &quote_digest,
        ]);
        let projection = VerifiedDelegatedNoteSettlementProjection::verify_and_project(
            &settlement_venue,
            &typed,
            &dvp,
            operation_id,
            securities_leg,
            cash_leg,
            openings,
            proof.handoff.quote_verification.public().market_digest,
            wall_now,
        )?;
        let base_settlement_digest = projection.settlement.statement()?;
        let maker_hold_snapshot = CreditHoldSnapshot {
            hold_id: maker_preview.reservation_hold_id,
            facility_id: maker_preview.hold_facility_id,
            query_commitment: maker_preview.hold_query_commitment,
            amount_commitment: maker_preview.hold_amount_commitment,
            expires_at: maker_preview.hold_expires_at,
        };
        let taker_hold_snapshot = CreditHoldSnapshot {
            hold_id: taker_hold.hold_id,
            facility_id: taker_hold.facility_id,
            query_commitment: taker_hold.query_commitment,
            amount_commitment: taker_hold.amount_commitment,
            expires_at: taker_hold.expires_at,
        };
        let (maker_consumed, maker_refund, taker_consumed, taker_refund) = match required_direction
        {
            Direction::TakerBuys => (
                typed.payment.amount_commitment,
                dvp.securities_remainder,
                dvp.cash_commitment,
                dvp.cash_remainder,
            ),
            Direction::TakerSells => (
                dvp.cash_commitment,
                dvp.cash_remainder,
                typed.payment.amount_commitment,
                dvp.securities_remainder,
            ),
        };
        let maker_consumption = build_threshold_dvp_consumption_from_snapshot(
            allocation_hash(&[b"QOMM:DEMO:MAKER-CONSUME-OP:v1", &job_id]),
            &maker_hold_snapshot,
            &maker_preview.facility,
            ReservationRole::Maker,
            maker_consumed,
            maker_refund,
            base_settlement_digest,
            dvp.digest(),
        )?;
        let taker_consumption = build_threshold_dvp_consumption_from_snapshot(
            allocation_hash(&[b"QOMM:DEMO:TAKER-CONSUME-OP:v1", &job_id]),
            &taker_hold_snapshot,
            &taker_facility.facility,
            ReservationRole::Taker,
            taker_consumed,
            taker_refund,
            base_settlement_digest,
            dvp.digest(),
        )?;
        let price_limit = threshold_price_limit(
            &settlement_key,
            &typed.payment.price_commitment,
            &proof.handoff.limit_commitment,
            proof.handoff.limit_direction,
            self.config.zkpi_price_bits,
            &proof.handoff.limit_context,
            proof.handoff.price_limit_proof.clone(),
        )?;
        let price_limit_proof_digest = price_limit.digest(
            &typed.payment.price_commitment,
            &proof.handoff.limit_commitment,
            &proof.handoff.limit_context,
        );
        let asset_link = defmi::asset_link::prove(
            &settlement_key,
            proof.handoff.asset_id,
            &typed.payment.asset_commitment,
            &proof.handoff.asset_blinding,
            &mut OsRng,
        )?;
        let asset_link_proof_digest =
            asset_link.digest(&proof.handoff.asset_id, &typed.payment.asset_commitment);
        let order = projection.into_product(ProductNoteBindings {
            maker_entity_commitment: maker_pool.mandate.entity_commitment,
            taker_entity_commitment: taker_mandate.entity_commitment,
            traded_asset_id: proof.handoff.asset_id,
            price_limit_proof_digest,
            asset_link_proof_digest,
            admission_receipt_digest: admission_receipt.admission_digest,
            admission_epoch: admission_receipt.epoch,
            admission_sequence: admission.envelope.sequence,
            reservations: vec![
                ReservationConsumption {
                    role: ReservationRole::Maker,
                    reserve_receipt_digest: maker_reserve_receipt_digest,
                    transition: maker_consumption,
                },
                ReservationConsumption {
                    role: ReservationRole::Taker,
                    reserve_receipt_digest: taker_reservation_receipt.reserve_receipt_digest,
                    transition: taker_consumption,
                },
            ],
        })?;
        let evidence = ProductSettlementEvidence {
            typed_instruction: typed_wire::encode(&typed),
            quote_verification: zkpi_committee::quote_authorization::encode_quote_authorization(
                &proof.handoff.quote_verification,
            )?,
            price_limit_proof: encode_threshold_range(&proof.handoff.price_limit_proof)?,
            dvp_proofs: encode_dvp_proofs(&proof.handoff.dvp_proofs)?,
            mpc_execution_attestations: proof.execution_attestations.clone(),
            asset_link,
        };
        let expected_settlement_statement = standing_pool_product_settlement_statement(
            &transition,
            &authorization,
            &allocation,
            &order,
            evidence.digest()?,
        )?;
        self.progress.stage("settlement");
        let settled = market.settle_product_with_standing_pool(
            &transition,
            &authorization,
            &allocation,
            &allocation_preview,
            &order,
            &evidence,
        )?;
        let sdk_finality = accept_canonical_transition(
            application_binding,
            &CanonicalTransition {
                transaction_id: settled.transaction_id.clone(),
                block_id: settled.block_id.clone(),
                height: settled.height,
                statement: settled.statement,
                before_state_root: settled.before_state_root,
                after_state_root: settled.after_state_root,
            },
            expected_settlement_statement,
            allocation_preview.allocation.before_state_root,
            &settled.canonical_readbacks,
        )
        .map_err(|error| error.to_string())?;
        self.progress.stage("reconcile");
        // DeFMI has accepted the allocation.  Each node now commits its
        // own remainder shares from this execution's persistence under a
        // compare-and-swap on the generation it executed with.  A node
        // that misses this (crash, selective abort) is caught up by the
        // next reconciliation from the same accepted execution.
        let maker_state_generations = receipts
            .iter()
            .map(|receipt| receipt.maker_state_generation)
            .collect::<Vec<_>>();
        let commit_results = self.commit_maker_state_on_nodes(
            &(0..self.n_parties).collect::<Vec<_>>(),
            &maker_state_generations,
            round_id,
            execution_generation,
            opened_winner,
            standing_rail(required_direction),
            job_id,
            allocation.remainder_note.note_id,
            maker_pool.pool_id,
            allocation.expected_pool_sequence.saturating_add(1),
        );
        let mut committed_nodes = Vec::new();
        let mut failed_commits = Vec::new();
        for (node, result) in commit_results.into_iter().enumerate() {
            match result {
                Ok(response) => committed_nodes.push(json!({
                    "node": node,
                    "generation": response.receipt.after_generation,
                    "receipt_digest": hex::encode(response.receipt.receipt_digest),
                })),
                Err(error) => {
                    eprintln!(
                        "qomm-demo: MPC node {node} did not commit the accepted Maker remainder (it will be caught up before the next RFQ): {error}"
                    );
                    failed_commits.push(json!({"node": node, "error": error}));
                }
            }
        }
        let maker_state_commits = json!({
            "pool_id": hex::encode(maker_pool.pool_id),
            "pool_sequence": allocation.expected_pool_sequence.saturating_add(1),
            "committed": committed_nodes,
            "failed": failed_commits,
        });
        let defmi_product_settlement = json!({
            "application_id": application_manifest.application_id.as_str(),
            "application_manifest_digest": hex::encode(application_manifest_digest),
            "application_execution_binding": hex::encode(application_binding),
            "sdk_finality_receipt_digest": hex::encode(sdk_finality.receipt_digest),
            "canonical_readback_digest": hex::encode(sdk_finality.canonical_readback_digest),
            "canonical_readback_count": settled.canonical_readbacks.len(),
            "transaction_id": settled.transaction_id,
            "block_id": settled.block_id,
            "height": settled.height,
            "statement": hex::encode(settled.statement),
            "before_state_root": hex::encode(settled.before_state_root),
            "after_state_root": hex::encode(settled.after_state_root),
            "maker_hold_id": hex::encode(settled.maker_hold_id),
            "taker_hold_id": hex::encode(settled.taker_hold_id),
            "claim_ids": settled.claim_ids.iter().map(hex::encode).collect::<Vec<_>>(),
            "post_match_maker_signature": false,
            "post_match_taker_signature": false,
        });
        let standing_pool_allocation = json!({
            "maker": opened_winner,
            "pool_id": hex::encode(maker_preview.pool_id),
            "facility_id": hex::encode(maker_pool.facility_id),
            "hold_id": hex::encode(hold_id),
            "sequence": maker_preview.pool_sequence,
            "parent_note_id": hex::encode(allocation.previous_pool_note_id),
            "escrow_note_id": hex::encode(allocation.escrow_note.note_id),
            "remainder_note_id": hex::encode(maker_preview.current_pool_note_id),
            "authorization_statement": hex::encode(authorization.statement(&transition)?),
        });
        let proof_job_id = hex::encode(job_id);
        let quote_proof_digest = hex::encode(quote_digest);
        let settlement_record = encode_private_record(&proof.handoff)?;
        let execution_attestations = proof.execution_attestations;
        let execution_node_keys = proof.execution_node_keys;
        Ok(FilledSettlementOutcome {
            proof_job_id,
            quote_proof_digest,
            settlement_record,
            execution_attestations,
            execution_node_keys,
            standing_pool_allocation,
            defmi_product_settlement,
            maker_state_commits,
        })
    }

    pub(super) fn release_unfilled_quote(
        &self,
        prepared: &PreparedQuoteRound,
        reserved: &ReservedQuoteRound,
        executed: &ExecutedQuoteRound,
    ) -> Result<Value, String> {
        let admission = &prepared.admission;
        let taker_note_reservation_receipt = &reserved.taker_note_reservation_receipt;
        let defmi_admission = &reserved.defmi_admission;
        let public_result_attestations = &executed.public_result_attestations;
        let public_results = &executed.public_results;
        let fill_mask = prepared.fill_mask;
        let certified_admission = &reserved.certified_admission;
        let market = self.defmi_market.as_ref().ok_or_else(|| {
            "real no-fill execution has no authoritative DeFMI market".to_string()
        })?;
        let signer = self
            .pretrade_signer
            .as_ref()
            .ok_or_else(|| "real no-fill execution lost its Taker participant".to_string())?;
        let mandate = admission
            .taker_mandate
            .as_ref()
            .ok_or_else(|| "real no-fill execution omitted its signed Taker mandate".to_string())?;
        let signed_taker_mandate = admission.signed_mandate.clone().ok_or_else(|| {
            "real no-fill execution omitted its canonical Taker mandate bytes".to_string()
        })?;
        let reservation = taker_note_reservation_receipt.as_ref().ok_or_else(|| {
            "real no-fill execution has no canonical Taker reservation".to_string()
        })?;
        let admission_receipt = defmi_admission
            .as_ref()
            .ok_or_else(|| "real no-fill execution has no canonical admission batch".to_string())?;
        let evidence = MpcNoFillEvidence {
            signed_taker_mandate,
            public_result_attestations: public_result_attestations.clone(),
            fill_mask,
        };
        let release_now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| "system clock is before Unix epoch".to_string())?
            .as_secs();
        let released = market.release_taker_no_fill(
            &signer.snapshot,
            mandate,
            reservation,
            certified_admission,
            admission_receipt,
            admission.maximum_amount,
            admission.maximum_blinding,
            &evidence,
            release_now,
        )?;
        let taker_no_fill_release = json!({
            "reserve_id": hex::encode(released.hold_id),
            "escrow_note_id": hex::encode(released.escrow_note_id),
            "asset_id": hex::encode(released.asset_id),
            "status": released.status,
            "settlement_digest": hex::encode(released.settlement_digest),
            "state_root": hex::encode(released.state_root),
            "certified_nodes": public_results.len(),
            "post_match_taker_signature": false,
        });
        Ok(taker_no_fill_release)
    }
}
