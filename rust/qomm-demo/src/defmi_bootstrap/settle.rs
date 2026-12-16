use super::*;

impl DefmiMarketEpoch {
    /// Apply the already proof-committee-authorized split to the canonical
    /// Avalanche state. Governance signs only the exact reservation statement
    /// over the current root; a concurrent winner that consumed the same
    /// parent note or facility sequence is rejected by the VM compare-and-swap.
    pub fn allocate_standing_note_pool(
        &self,
        transition: &CreditFacilityTransition,
        authorization: &ReservationAuthorization,
        allocation: &StandingNotePoolAllocation,
    ) -> Result<CanonicalStandingNotePool, String> {
        let bridge = AvalancheNoteBridge::new(&self.authorizer, self.rpc.as_ref());
        let before = self.rpc.state_root()?;
        let statement = authorization.statement(transition)?;
        let approval = approve(&self.authorizer, &self.governance_keys, statement, before)?;
        let accepted =
            bridge.allocate_standing_note_pool(transition, authorization, allocation, &approval)?;
        let canonical = bridge.standing_note_pool(allocation.pool_id)?;
        if accepted.after_root != canonical.state_root
            || canonical.current_pool_note_id != allocation.remainder_note.note_id
            || canonical.sequence != allocation.expected_pool_sequence.saturating_add(1)
        {
            return Err("DeFMI accepted a different standing-pool successor".into());
        }
        Ok(canonical)
    }

    /// Replay the winning Maker allocation without committing it. The
    /// returned governance approval is retained byte-for-byte so the final
    /// atomic transaction can prove that both the preview and the committed
    /// split name the same canonical pre-state.
    pub fn preview_standing_note_pool_allocation(
        &self,
        transition: &CreditFacilityTransition,
        authorization: &ReservationAuthorization,
        allocation: &StandingNotePoolAllocation,
    ) -> Result<DefmiStandingPoolAllocationPreview, String> {
        let bridge = AvalancheNoteBridge::new(&self.authorizer, self.rpc.as_ref());
        let before = self.rpc.state_root()?;
        let statement = authorization.statement(transition)?;
        let allocation_approval =
            approve(&self.authorizer, &self.governance_keys, statement, before)?;
        let preview = bridge.preview_standing_note_pool_allocation(
            transition,
            authorization,
            allocation,
            &allocation_approval,
        )?;
        if self.rpc.state_root()? != before {
            return Err("standing-pool preview mutated canonical DeFMI state".into());
        }
        Ok(DefmiStandingPoolAllocationPreview {
            allocation: preview,
            allocation_approval,
        })
    }

    /// Submit one verifier-complete, account-free product settlement and then
    /// read every affected covenant back from canonical Avalanche state.  No
    /// Maker or Taker signature is requested here: both legs were delegated by
    /// their pre-trade reservations and the proof committee already authorized
    /// the typed zkPI.
    pub fn settle_product(
        &self,
        order: &ProductNoteSettlementOrder,
        evidence: &ProductSettlementEvidence,
    ) -> Result<DefmiProductSettlementReceipt, String> {
        order.body()?;
        evidence.validate_encoding()?;
        if order.venue_id != self.venue_id || order.defmi_id != self.defmi_id {
            return Err("product settlement belongs to another DeFMI market".into());
        }
        let maker = order
            .reservations
            .iter()
            .find(|reservation| reservation.role == ReservationRole::Maker)
            .ok_or_else(|| "product settlement has no Maker reservation".to_string())?;
        let taker = order
            .reservations
            .iter()
            .find(|reservation| reservation.role == ReservationRole::Taker)
            .ok_or_else(|| "product settlement has no Taker reservation".to_string())?;
        let bridge = AvalancheNoteBridge::new(&self.authorizer, self.rpc.as_ref());
        let before = self.rpc.state_root()?;
        let statement = order.statement()?;
        let approval = approve(&self.authorizer, &self.governance_keys, statement, before)?;
        let accepted = bridge.settle_product(order, evidence, &approval)?;
        if accepted.statement != statement || accepted.before_root != before {
            return Err("DeFMI accepted another product-settlement statement".into());
        }

        let maker_reservation = bridge.note_reservation(maker.transition.hold_id)?;
        let taker_reservation = bridge.note_reservation(taker.transition.hold_id)?;
        let maker_hold = bridge.credit_hold(maker.transition.hold_id)?;
        let taker_hold = bridge.credit_hold(taker.transition.hold_id)?;
        let mut canonical_readbacks = Vec::new();
        for (name, reservation, hold) in [
            ("Maker", &maker_reservation, &maker_hold),
            ("Taker", &taker_reservation, &taker_hold),
        ] {
            if reservation.state_root != accepted.after_root
                || reservation.status != "consumed"
                || reservation.settlement_digest != statement
                || hold.state_root != accepted.after_root
                || hold.status != "consumed"
                || hold.settlement_digest != order.settlement.statement()?
            {
                return Err(format!(
                    "canonical {name} reservation did not reach consumed finality"
                ));
            }
            canonical_readbacks.push(
                CanonicalReadback::new(
                    ReadbackKind::NoteReservation,
                    reservation.hold_id,
                    reservation.state_root,
                )
                .map_err(|error| error.to_string())?,
            );
            canonical_readbacks.push(
                CanonicalReadback::new(ReadbackKind::CreditHold, hold.hold_id, hold.state_root)
                    .map_err(|error| error.to_string())?,
            );
        }
        let mut claim_ids = Vec::new();
        for spend in &order.settlement.spends {
            for claim in &spend.claims {
                let canonical = bridge.note_claim(claim.claim_id)?;
                if canonical.state_root != accepted.after_root
                    || canonical.status != "active"
                    || canonical.settlement_digest != statement
                    || canonical.source_hold_id != spend.hold_id
                {
                    return Err("DeFMI stored another confidential settlement claim".into());
                }
                claim_ids.push(canonical.claim_id);
                canonical_readbacks.push(
                    CanonicalReadback::new(
                        ReadbackKind::NoteClaim,
                        canonical.claim_id,
                        canonical.state_root,
                    )
                    .map_err(|error| error.to_string())?,
                );
            }
        }
        if claim_ids.len() != 4 {
            return Err("product settlement did not create four delivery/refund claims".into());
        }
        Ok(DefmiProductSettlementReceipt {
            transaction_id: accepted.tx_id,
            block_id: accepted.block_id,
            height: accepted.height,
            statement,
            before_state_root: accepted.before_root,
            after_state_root: accepted.after_root,
            maker_hold_id: maker.transition.hold_id,
            taker_hold_id: taker.transition.hold_id,
            claim_ids,
            canonical_readbacks,
        })
    }

    /// Commit the Maker standing-pool split and both anonymous DvP legs as one
    /// Avalanche transaction. A stale pool sequence, concurrent reservation,
    /// invalid typed zkPI, or invalid DvP proof rejects the whole transaction;
    /// no Maker child hold can survive a failed settlement.
    pub fn settle_product_with_standing_pool(
        &self,
        transition: &CreditFacilityTransition,
        authorization: &ReservationAuthorization,
        allocation: &StandingNotePoolAllocation,
        preview: &DefmiStandingPoolAllocationPreview,
        order: &ProductNoteSettlementOrder,
        evidence: &ProductSettlementEvidence,
    ) -> Result<DefmiProductSettlementReceipt, String> {
        order.body()?;
        evidence.validate_encoding()?;
        if order.venue_id != self.venue_id || order.defmi_id != self.defmi_id {
            return Err("product settlement belongs to another DeFMI market".into());
        }
        let current_root = self.rpc.state_root()?;
        if preview.allocation.before_state_root != current_root
            || preview.allocation_approval.before_root != current_root
        {
            return Err("standing-pool allocation preview is stale".into());
        }
        let maker = order
            .reservations
            .iter()
            .find(|reservation| reservation.role == ReservationRole::Maker)
            .ok_or_else(|| "product settlement has no Maker reservation".to_string())?;
        let taker = order
            .reservations
            .iter()
            .find(|reservation| reservation.role == ReservationRole::Taker)
            .ok_or_else(|| "product settlement has no Taker reservation".to_string())?;
        let statement = standing_pool_product_settlement_statement(
            transition,
            authorization,
            allocation,
            order,
            evidence.digest()?,
        )?;
        let approval = approve(
            &self.authorizer,
            &self.governance_keys,
            statement,
            current_root,
        )?;
        let bridge = AvalancheNoteBridge::new(&self.authorizer, self.rpc.as_ref());
        let accepted = bridge.settle_standing_pool_product(
            StandingPoolProductSettlementRequest {
                allocation_transition: transition,
                allocation_authorization: authorization,
                allocation,
                allocation_approval: &preview.allocation_approval,
                order,
                evidence,
            },
            &approval,
        )?;
        if accepted.statement != statement || accepted.before_root != current_root {
            return Err("DeFMI accepted another atomic product-settlement statement".into());
        }

        let order_statement = order.statement()?;
        let settlement_statement = order.settlement.statement()?;
        let maker_reservation = bridge.note_reservation(maker.transition.hold_id)?;
        let taker_reservation = bridge.note_reservation(taker.transition.hold_id)?;
        let maker_hold = bridge.credit_hold(maker.transition.hold_id)?;
        let taker_hold = bridge.credit_hold(taker.transition.hold_id)?;
        let mut canonical_readbacks = Vec::new();
        for (name, reservation, hold) in [
            ("Maker", &maker_reservation, &maker_hold),
            ("Taker", &taker_reservation, &taker_hold),
        ] {
            if reservation.state_root != accepted.after_root
                || reservation.status != "consumed"
                || reservation.settlement_digest != order_statement
                || hold.state_root != accepted.after_root
                || hold.status != "consumed"
                || hold.settlement_digest != settlement_statement
            {
                return Err(format!(
                    "canonical {name} reservation did not reach atomic consumed finality"
                ));
            }
            canonical_readbacks.push(
                CanonicalReadback::new(
                    ReadbackKind::NoteReservation,
                    reservation.hold_id,
                    reservation.state_root,
                )
                .map_err(|error| error.to_string())?,
            );
            canonical_readbacks.push(
                CanonicalReadback::new(ReadbackKind::CreditHold, hold.hold_id, hold.state_root)
                    .map_err(|error| error.to_string())?,
            );
        }
        let canonical_pool = bridge.standing_note_pool(allocation.pool_id)?;
        if canonical_pool.state_root != accepted.after_root
            || canonical_pool.current_pool_note_id != allocation.remainder_note.note_id
            || canonical_pool.sequence != allocation.expected_pool_sequence.saturating_add(1)
        {
            return Err("canonical Maker standing pool differs from its atomic successor".into());
        }
        canonical_readbacks.push(
            CanonicalReadback::new(
                ReadbackKind::StandingNotePool,
                canonical_pool.pool_id,
                canonical_pool.state_root,
            )
            .map_err(|error| error.to_string())?,
        );
        let mut claim_ids = Vec::new();
        for spend in &order.settlement.spends {
            for claim in &spend.claims {
                let canonical = bridge.note_claim(claim.claim_id)?;
                if canonical.state_root != accepted.after_root
                    || canonical.status != "active"
                    || canonical.settlement_digest != order_statement
                    || canonical.source_hold_id != spend.hold_id
                {
                    return Err("DeFMI stored another atomic confidential settlement claim".into());
                }
                claim_ids.push(canonical.claim_id);
                canonical_readbacks.push(
                    CanonicalReadback::new(
                        ReadbackKind::NoteClaim,
                        canonical.claim_id,
                        canonical.state_root,
                    )
                    .map_err(|error| error.to_string())?,
                );
            }
        }
        if claim_ids.len() != 4 {
            return Err("atomic product settlement did not create four claims".into());
        }
        Ok(DefmiProductSettlementReceipt {
            transaction_id: accepted.tx_id,
            block_id: accepted.block_id,
            height: accepted.height,
            statement,
            before_state_root: accepted.before_root,
            after_state_root: accepted.after_root,
            maker_hold_id: maker.transition.hold_id,
            taker_hold_id: taker.transition.hold_id,
            claim_ids,
            canonical_readbacks,
        })
    }

    /// Read the committee enrolled in canonical governance state, independently
    /// of any settlement or signature response.
    pub fn registered_pq_committee(
        &self,
        public: &frost::keys::PublicKeyPackage,
    ) -> Result<zkpi::QuorumPolicy, String> {
        let saved = self
            .rpc
            .settlement_verifier_snapshot(self.venue_id, self.epoch)?;
        saved.config.validate()?;
        if saved.statement != saved.config.statement()?
            || saved.config.venue_id != self.venue_id
            || saved.config.defmi_id != self.defmi_id
            || saved.config.epoch != self.epoch
            || Some(saved.config.quote_registry_digest) != self.registry_digest
            || saved.config.frost_public_package != public.serialize().map_err(|e| e.to_string())?
        {
            return Err("canonical settlement committee differs from this market".into());
        }
        Ok(saved.config.pq_committee)
    }

    pub fn register_verifier(
        &mut self,
        registry_digest: [u8; 32],
        frost_public: &frost::keys::PublicKeyPackage,
        pq_committee: &zkpi::QuorumPolicy,
        _now: u64,
        existing_only: bool,
    ) -> Result<[u8; 32], String> {
        if registry_digest == [0; 32] {
            return Err("DeFMI settlement verifier has an empty policy registry".into());
        }
        let frost_public_package = frost_public
            .serialize()
            .map_err(|_| "FROST public package cannot be serialized")?;
        let verifier_eligibility_bits = (PRODUCT_QUOTE_ELIGIBILITY_BITS - 2) as u16;
        let verifier_span_bits = PRODUCT_QUOTE_SPAN_BITS as u16;
        let verifier_amount_bits = PRODUCT_ZKPI_AMOUNT_BITS as u16;
        let verifier_price_bits = PRODUCT_ZKPI_PRICE_BITS as u16;
        let epoch_digest = hash_parts(&[
            b"QOMM:DEMO:MARKET-EPOCH:v4",
            &self.venue_id,
            &self.defmi_id,
            &registry_digest,
            &frost_public_package,
            &pq_committee.digest().map_err(|error| error.to_string())?,
            &verifier_eligibility_bits.to_be_bytes(),
            &verifier_span_bits.to_be_bytes(),
            &verifier_amount_bits.to_be_bytes(),
            &verifier_price_bits.to_be_bytes(),
        ]);
        self.epoch = u64::from_be_bytes(
            epoch_digest[..8]
                .try_into()
                .map_err(|_| "DeFMI market epoch digest is malformed")?,
        )
        .max(1);
        self.committee_keys = None;
        let config = SettlementVerifierConfig {
            venue_id: self.venue_id,
            defmi_id: self.defmi_id,
            epoch: self.epoch,
            quote_registry_digest: registry_digest,
            // The complete-quote circuit consumes two sign bits internally.
            quote_eligibility_bits: verifier_eligibility_bits,
            quote_span_bits: verifier_span_bits,
            amount_bits: verifier_amount_bits,
            price_bits: verifier_price_bits,
            max_horizon: 3_600,
            frost_public_package,
            pq_committee: pq_committee.clone(),
            valid_from: 1,
            valid_until: DEMO_INFRASTRUCTURE_VALID_UNTIL,
        };
        match self
            .rpc
            .settlement_verifier_snapshot(self.venue_id, self.epoch)
        {
            Ok(existing) => {
                if existing.config != config || existing.statement != config.statement()? {
                    return Err(
                        "canonical settlement verifier differs from the local MPC market".into(),
                    );
                }
                self.registry_digest = Some(registry_digest);
                return Ok(existing.state_root);
            }
            Err(error) if not_found(&error) && existing_only => {
                return Err(
                    "queued RFQ refers to a settlement verifier that was not registered before the outage"
                        .into(),
                )
            }
            Err(error) if not_found(&error) => {}
            Err(error) => return Err(error),
        }
        let bridge = AvalancheNoteBridge::new(&self.authorizer, self.rpc.as_ref());
        let before = self.rpc.state_root()?;
        let approval = approve(
            &self.authorizer,
            &self.governance_keys,
            config.statement()?,
            before,
        )?;
        bridge.register_settlement_verifier(&config, &approval)?;
        self.registry_digest = Some(registry_digest);
        self.rpc.state_root()
    }

    pub fn register_admission(
        &mut self,
        attestations: &[NodeAdmissionAttestation],
        node_keys: &[zkpi_committee::application_crypto::VerifyingKey],
        expires_at: u64,
    ) -> Result<DefmiAdmissionReceipt, String> {
        if self.registry_digest.is_none() {
            return Err("DeFMI verifier must be registered before admission".into());
        }
        let certified = verify_admission_lane(attestations, node_keys)?;
        let raw_keys = node_keys
            .iter()
            .map(zkpi_committee::application_crypto::VerifyingKey::to_bytes)
            .collect::<Vec<_>>();
        let bridge = AvalancheNoteBridge::new(&self.authorizer, self.rpc.as_ref());
        if self.committee_keys.as_deref() != Some(raw_keys.as_slice()) {
            if self.committee_keys.is_some() {
                return Err("DeFMI admission node keys changed inside one market epoch".into());
            }
            let committee = AdmissionCommitteePlan {
                operation_id: hash_parts(&[
                    b"QOMM:DEMO:ADMISSION-COMMITTEE:OP:v1",
                    &self.venue_id,
                    &self.epoch.to_be_bytes(),
                ]),
                venue_id: self.venue_id,
                epoch: self.epoch,
                node_keys: raw_keys.clone(),
                // Committee membership belongs to the registered market
                // epoch, not to one coordinator process or RFQ. Stable bounds
                // make an exact restart retry byte-for-byte idempotent.
                valid_from: 1,
                valid_until: DEMO_INFRASTRUCTURE_VALID_UNTIL,
            };
            let before = self.rpc.state_root()?;
            let approval = approve(
                &self.authorizer,
                &self.governance_keys,
                committee.statement()?,
                before,
            )?;
            bridge.register_admission_committee(&committee, &approval)?;
            self.committee_keys = Some(raw_keys);
        }
        let admission_digest = certified.digest(self.venue_id, self.epoch)?;
        let batch_id = hash_parts(&[
            b"QOMM:DEMO:ADMISSION-BATCH:v1",
            &self.venue_id,
            &self.epoch.to_be_bytes(),
            &certified.slot.to_be_bytes(),
            &certified.sequence.to_be_bytes(),
            &certified.cluster_digest,
        ]);
        let batch = AdmissionBatchPlan {
            operation_id: hash_parts(&[b"QOMM:DEMO:ADMISSION-BATCH:OP:v1", &batch_id]),
            batch_id,
            venue_id: self.venue_id,
            epoch: self.epoch,
            slot: certified.slot,
            batch_digest: certified.cluster_digest,
            order_digest: certified.order_digest,
            first_sequence: certified.sequence,
            admission_digests: vec![admission_digest],
            expires_at,
        };
        let before = self.rpc.state_root()?;
        let approval = approve(
            &self.authorizer,
            &self.governance_keys,
            batch.statement()?,
            before,
        )?;
        bridge.register_admission_batch(&batch, &[attestations.to_vec()], &approval)?;
        Ok(DefmiAdmissionReceipt {
            epoch: self.epoch,
            batch_id,
            admission_digest,
            after_state_root: self.rpc.state_root()?,
        })
    }
}
