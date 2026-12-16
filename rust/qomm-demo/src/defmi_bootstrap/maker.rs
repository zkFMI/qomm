use super::*;

impl DefmiMarketEpoch {
    /// Refund an anonymous Taker covenant after its signed RFQ deadline. The
    /// expiry is the authorization: neither trading party nor the MPC
    /// coordinator can block the refund by withholding a post-match signature.
    pub fn release_expired_taker(
        &self,
        snapshot: &ParticipantSnapshot,
        mandate: &TakerExecutionMandate,
        maximum_amount: u64,
        maximum_blinding: u64,
        now: u64,
    ) -> Result<CanonicalNoteReservation, String> {
        mandate.verify_signature()?;
        let release_deadline = AUTOMATIC_EXPIRY_RELEASE_VALID_UNTIL;
        if now <= mandate.deadline {
            return Err("Taker reservation has not reached its expiry-release time".into());
        }
        if snapshot.role != "taker" {
            return Err("expired release was not submitted by a Taker participant".into());
        }
        if snapshot.participant_id == ZERO {
            return Err("expired release has no Taker participant identity".into());
        }
        // The MPC service id is deliberately upgradeable.  A queued request
        // remains bound to the non-zero venue that signed it, while the
        // canonical DeFMI hold and its query commitment prevent substitution.
        // Requiring the retired service id to equal the current one would
        // strand valid reservations after every gateway deployment.
        if mandate.venue_id == ZERO {
            return Err("expired release has no signed venue".into());
        }
        if mandate.defmi_id != self.defmi_id {
            return Err("expired release targets another DeFMI domain".into());
        }
        if mandate.taker_public != snapshot.settlement_application_key.to_bytes() {
            return Err("expired release uses another Taker settlement key".into());
        }
        if maximum_amount == 0 {
            return Err("expired release has an empty signed maximum".into());
        }
        let key = Pedersen::new(b"qomm:defmi:v1");
        let amount_blinding = Scalar::from(maximum_blinding);
        if key
            .commit_u64(maximum_amount, &amount_blinding)
            .compress()
            .to_bytes()
            != mandate.maximum_amount_commitment
        {
            return Err("expired release opening differs from the signed maximum".into());
        }
        let facility_id = hash_parts(&[
            b"QOMM:DEMO:TAKER-FACILITY:v1",
            &self.defmi_id,
            &mandate.entity_commitment,
            &mandate.reserve_asset_id,
        ]);
        let bridge = AvalancheNoteBridge::new(&self.authorizer, self.rpc.as_ref());
        let canonical_reservation = bridge.note_reservation(mandate.reserve_id)?;
        if canonical_reservation.status == "released" {
            return Ok(canonical_reservation);
        }
        if canonical_reservation.status != "active"
            || canonical_reservation.asset_id != mandate.reserve_asset_id
            || canonical_reservation.amount_commitment != mandate.maximum_amount_commitment
            || canonical_reservation.reserve_receipt_digest == ZERO
        {
            return Err("canonical Taker reservation is not available for expiry refund".into());
        }
        let facility = bridge.credit_facility(facility_id)?;
        let hold = bridge.credit_hold(mandate.reserve_id)?;
        let proof_root = self.rpc.state_root()?;
        if facility.state_root != proof_root
            || hold.state_root != proof_root
            || canonical_reservation.state_root != proof_root
            || hold.status != "active"
            || hold.facility_id != facility_id
            || hold.query_commitment != mandate.digest()?
            || hold.amount_commitment != mandate.maximum_amount_commitment
            || hold.expires_at != mandate.deadline
        {
            return Err("expired refund was prepared over stale or different DeFMI state".into());
        }
        let cap_amount = match mandate.direction {
            Direction::TakerBuys => snapshot.cash,
            Direction::TakerSells => snapshot.inventory,
        };
        if maximum_amount > cap_amount {
            return Err("Taker reserve exceeds its aggregate facility".into());
        }
        let cap_blinding =
            deterministic_scalar(&[b"QOMM:DEMO:TAKER-FACILITY-CAP-BLINDING:v1", &facility_id]);
        // Only the cap is opened here.  Earlier settled RFQs have moved value
        // from this facility's available balance into its outstanding balance,
        // so the release is expressed homomorphically against the canonical
        // before-commitments instead of assuming an untouched facility.
        if facility.facility.cap_commitment
            != key
                .commit_u64(cap_amount, &cap_blinding)
                .compress()
                .to_bytes()
        {
            return Err("expired refund cannot open the aggregate facility state".into());
        }
        let covenant_scalar = |label: &[u8]| {
            let mut value = Scalar::from_bytes_mod_order(
                Sha256::new()
                    .chain_update(b"QOMM:DEMO:NOTE-RESERVATION-ADDRESS:v1")
                    .chain_update(label)
                    .chain_update(mandate.reserve_id)
                    .finalize()
                    .into(),
            );
            if value == Scalar::ZERO {
                value = Scalar::ONE;
            }
            value
        };
        let (note_root, ledger, canonical_notes) =
            bridge.note_ledger(mandate.reserve_asset_id, key.clone(), 64, 16_384)?;
        if note_root != proof_root {
            return Err("expired refund note pool changed after its facility snapshot".into());
        }
        let escrow_index = canonical_notes
            .iter()
            .position(|output| output.note_id == canonical_reservation.escrow_note_id)
            .ok_or_else(|| "Taker escrow note is absent from canonical DeFMI state".to_string())?;
        let escrow = &ledger.notes[escrow_index];
        let expected_one_time = G * defmi::notes::note_serial(
            &covenant_scalar(b"view"),
            &covenant_scalar(b"spend"),
            &escrow.ephemeral,
        );
        if escrow.one_time != expected_one_time
            || escrow.value_commitment != key.commit_u64(maximum_amount, &amount_blinding)
        {
            return Err("canonical covenant differs from the authorized reserve opening".into());
        }
        let opening = defmi::notes::Opening {
            value: maximum_amount,
            blinding: amount_blinding,
            serial: defmi::notes::note_serial(
                &covenant_scalar(b"view"),
                &covenant_scalar(b"spend"),
                &escrow.ephemeral,
            ),
        };
        if opening.value != maximum_amount || opening.blinding != amount_blinding {
            return Err("expired escrow differs from the pre-RFQ reserve opening".into());
        }
        let serial = defmi::notes::note_nullifier(&opening.serial)
            .compress()
            .to_bytes();
        let serial_status = self.rpc.note_serial_snapshot(serial)?;
        if serial_status.state_root != proof_root || serial_status.spent {
            return Err("expired Taker escrow serial was already consumed".into());
        }
        let decoy_index = canonical_notes
            .iter()
            .enumerate()
            .filter(|(index, _)| *index != escrow_index)
            .min_by_key(|(_, output)| output.note_id)
            .map(|(index, _)| index)
            .ok_or_else(|| "expired Taker refund has no anonymity decoy".to_string())?;
        let mut ring = vec![escrow_index, decoy_index];
        ring.sort_by_key(|index| canonical_notes[*index].note_id);
        let ring_locks = ring
            .iter()
            .map(|index| canonical_notes[*index].lock_id)
            .collect::<Vec<_>>();
        let eligibility = ring_locks
            .iter()
            .map(|lock| *lock == mandate.reserve_id)
            .collect::<Vec<_>>();
        let recipient = Address {
            opening_public: snapshot.note_opening_public,
            view: CompressedRistretto(snapshot.note_view_public)
                .decompress()
                .ok_or_else(|| "Taker refund view key is not canonical".to_string())?,
            spend: CompressedRistretto(snapshot.note_spend_public)
                .decompress()
                .ok_or_else(|| "Taker refund spend key is not canonical".to_string())?,
        };
        let expiry_digest = hash_parts(&[
            b"QOMM:DEMO:TAKER-EXPIRY-RELEASE:v1",
            &mandate.reserve_id,
            &mandate.deadline.to_be_bytes(),
        ]);
        let output_blinding = deterministic_scalar(&[
            b"QOMM:DEMO:EXPIRY-REFUND-BLINDING:v1",
            &mandate.reserve_id,
            &expiry_digest,
        ]);
        let context = [
            b"QOMM:DEMO:NOTE-EXPIRY-RELEASE:v1".as_slice(),
            &mandate.reserve_id,
            &expiry_digest,
        ]
        .concat();
        let mut proof_rng = StdRng::from_seed(hash_parts(&[
            b"QOMM:DEMO:EXPIRY-REFUND-PROOF-RNG:v1",
            &mandate.reserve_id,
            &expiry_digest,
        ]));
        let generated = ledger
            .build_spend_constrained_with_blindings(
                &ring,
                escrow_index,
                &opening,
                &key.g,
                &Scalar::ZERO,
                &[(recipient, maximum_amount)],
                &[output_blinding],
                &eligibility,
                &context,
                &mut proof_rng,
            )
            .map_err(str::to_string)?;
        let spend = NoteSpend::from_verified(
            &ledger,
            &ring,
            &generated.proof,
            &generated.notes,
            mandate.reserve_asset_id,
            &ring_locks,
            mandate.reserve_id,
            &[ZERO],
            &context,
            &mut proof_rng,
        )?;
        let transition = CreditFacilityTransition {
            operation_id: hash_parts(&[
                b"QOMM:DEMO:TAKER-EXPIRY-RELEASE-OP:v1",
                &mandate.reserve_id,
            ]),
            facility_id,
            hold_id: mandate.reserve_id,
            kind: CreditTransitionKind::Release,
            query_commitment: mandate.digest()?,
            amount_commitment: mandate.maximum_amount_commitment,
            consumed_commitment: ZERO,
            refund_commitment: ZERO,
            before_available_commitment: facility.facility.available_commitment,
            after_available_commitment: shifted_commitment(
                facility.facility.available_commitment,
                mandate.maximum_amount_commitment,
                true,
            )?,
            before_held_commitment: facility.facility.held_commitment,
            after_held_commitment: shifted_commitment(
                facility.facility.held_commitment,
                mandate.maximum_amount_commitment,
                false,
            )?,
            before_outstanding_commitment: facility.facility.outstanding_commitment,
            after_outstanding_commitment: facility.facility.outstanding_commitment,
            before_sequence: facility.facility.sequence,
            expires_at: mandate.deadline,
            settlement_digest: ZERO,
            relation_proof_digest: hash_parts(&[
                b"QOMM:DEMO:TAKER-EXPIRY-CREDIT-RELATION:v1",
                &mandate.reserve_id,
            ]),
        };
        transition.body()?;
        let order = ProductNoteReleaseOrder {
            transition,
            role: ReservationRole::Taker,
            reserve_receipt_digest: canonical_reservation.reserve_receipt_digest,
            typed_instruction_digest: expiry_digest,
            release_nullifier: hash_parts(&[
                b"QOMM:DEMO:TAKER-EXPIRY-RELEASE-NULLIFIER:v1",
                &mandate.rfq_nullifier,
            ]),
            release_deadline,
            asset_id: mandate.reserve_asset_id,
            asset_link_proof_digest: hash_parts(&[
                b"QOMM:DEMO:TAKER-EXPIRY-ASSET-LINK:v1",
                &mandate.reserve_asset_id,
                &expiry_digest,
            ]),
            escrow_note_id: canonical_reservation.escrow_note_id,
            spend,
        };
        let statement = order.statement()?;
        if self.rpc.state_root()? != proof_root {
            return Err("DeFMI changed before the expiry refund was authorized".into());
        }
        let approval = approve(
            &self.authorizer,
            &self.governance_keys,
            statement,
            proof_root,
        )?;
        let accepted = bridge.release_product(&order, &approval)?;
        let released = bridge.note_reservation(mandate.reserve_id)?;
        let released_hold = bridge.credit_hold(mandate.reserve_id)?;
        let released_facility = bridge.credit_facility(facility_id)?;
        if accepted.after_root != released.state_root
            || released.state_root != released_hold.state_root
            || released.state_root != released_facility.state_root
            || released.status != "released"
            || released.settlement_digest != statement
            || released_hold.status != "released"
            || released_facility.facility.available_commitment
                != shifted_commitment(
                    facility.facility.available_commitment,
                    mandate.maximum_amount_commitment,
                    true,
                )?
            || released_facility.facility.held_commitment
                != shifted_commitment(
                    facility.facility.held_commitment,
                    mandate.maximum_amount_commitment,
                    false,
                )?
            || released_facility.facility.outstanding_commitment
                != facility.facility.outstanding_commitment
        {
            return Err("DeFMI accepted a different Taker expiry refund".into());
        }
        Ok(released)
    }

    /// Materialize one signed Maker maximum as an anonymous parent note on
    /// the canonical DeFMI ledger. The Maker participant service creates the
    /// spend proof with its own view/spend keys; this coordinator sees only
    /// the public proof and independently verifies it against one immutable
    /// Avalanche root before governance signs the registration.
    pub fn ensure_maker_standing_pool(
        &self,
        request: MakerStandingPoolRequest<'_>,
    ) -> Result<MakerStandingPoolReceipt, String> {
        let MakerStandingPoolRequest {
            participant,
            snapshot,
            mandate,
            maximum_amount,
            maximum_blinding,
            now,
            existing_only,
        } = request;
        mandate.verify_signature_at(now)?;
        if snapshot.role != "maker"
            || snapshot.participant_id == ZERO
            || mandate.venue_id != self.venue_id
            || mandate.defmi_id != self.defmi_id
            // The mandate names the Maker's hybrid quote application key (its
            // 32-byte fingerprint), which is what the participant signs with.
            || mandate.maker_public != snapshot.quote_application_key.to_bytes()
            || maximum_amount == 0
        {
            return Err("Maker pool request differs from its signed participant scope".into());
        }
        let participant_capacity = match mandate.direction {
            zkpi_committee::mandate::Direction::TakerBuys => snapshot.inventory,
            zkpi_committee::mandate::Direction::TakerSells => snapshot.cash,
        };
        if maximum_amount > participant_capacity {
            return Err(
                "Maker signed maximum exceeds the participant-owned inventory or cash capacity"
                    .into(),
            );
        }
        let key = Pedersen::new(b"qomm:defmi:v1");
        let amount_blinding = Scalar::from(maximum_blinding);
        let expected_maximum = key
            .commit_u64(maximum_amount, &amount_blinding)
            .compress()
            .to_bytes();
        if expected_maximum != mandate.maximum_amount_commitment {
            return Err("Maker pool opening differs from the signed maximum".into());
        }
        let mandate_digest = mandate.digest()?;
        let pool_id = standing_note_pool_id(
            mandate.entity_commitment,
            mandate.policy_digest,
            mandate_digest,
            mandate.asset_id,
            mandate.direction as u8,
        )?;
        // DeFMI permits one aggregate guarantor facility for one legal entity
        // and rail.  Quote policies are replaceable children of that stable
        // capacity; creating another facility for every price tick would
        // duplicate the Maker's guarantee.
        let facility_id = Self::maker_facility_id(mandate.entity_commitment, mandate.asset_id)?;
        let facility_domain = hash_parts(&[
            b"QOMM:DEMO:MAKER-FACILITY-BLINDING-DOMAIN:v1",
            &self.defmi_id,
            &mandate.entity_commitment,
            &mandate.asset_id,
        ]);
        let facility_statement = hash_parts(&[
            b"QOMM:DEMO:MAKER-FACILITY-CAP:v1",
            &facility_id,
            &participant_capacity.to_be_bytes(),
        ]);
        let facility_approval = participant.entity_approval(
            snapshot,
            facility_domain,
            KeyPurpose::Quote,
            facility_statement,
        )?;
        let mut facility_blinding = Scalar::from_bytes_mod_order(hash_parts(&[
            b"QOMM:DEMO:MAKER-FACILITY-BLINDING:v1",
            &facility_approval.participant_id,
            &facility_approval.statement,
            approval_derivation_signature(&facility_approval)?,
        ]));
        if facility_blinding == Scalar::ZERO {
            facility_blinding = Scalar::ONE;
        }
        match self.standing_note_pool(pool_id) {
            Ok(existing) => {
                // The market epoch is derived from the whole quote registry, so
                // another Maker's policy change moves the epoch while this pool
                // is unchanged.  The pool stays valid as long as the committee
                // that delegated it is the committee registered for the current
                // epoch; the VM verifies its allocations under the pool's own
                // epoch and the quote proof under the order's epoch.
                if existing.committee_epoch != self.epoch {
                    let current = self
                        .rpc
                        .settlement_verifier_snapshot(self.venue_id, self.epoch)?;
                    let delegated = self
                        .rpc
                        .settlement_verifier_snapshot(self.venue_id, existing.committee_epoch)?;
                    if delegated.config.frost_public_package != current.config.frost_public_package
                        || delegated.config.defmi_id != current.config.defmi_id
                        || delegated.config.venue_id != current.config.venue_id
                    {
                        return Err(
                            "canonical standing pool was delegated to another proof committee"
                                .into(),
                        );
                    }
                }
                verify_existing_pool(
                    &existing,
                    mandate,
                    mandate_digest,
                    expected_maximum,
                    existing.committee_epoch,
                )?;
                self.verify_or_create_facility(
                    facility_id,
                    mandate,
                    participant_capacity,
                    facility_blinding,
                    !existing_only,
                )?;
                return Ok(MakerStandingPoolReceipt {
                    source_note_id: existing.current_pool_note_id,
                    pool: existing,
                    facility_id,
                });
            }
            Err(error) if not_found(&error) && existing_only => {
                return Err(
                    "queued RFQ refers to a Maker standing pool that was not registered before the outage"
                        .into(),
                )
            }
            Err(error) if not_found(&error) => {}
            Err(error) => return Err(error),
        }

        let asset = AssetDefinition {
            asset_id: mandate.asset_id,
            code: match mandate.direction {
                zkpi_committee::mandate::Direction::TakerBuys => {
                    format!("QOMM-DEMO-SEC-{}", &hex::encode(mandate.asset_id)[..8])
                }
                zkpi_committee::mandate::Direction::TakerSells => "QOMM-DEMO-CASH".into(),
            },
            kind: match mandate.direction {
                zkpi_committee::mandate::Direction::TakerBuys => AssetKind::Security,
                zkpi_committee::mandate::Direction::TakerSells => AssetKind::Cash,
            },
            decimals: 0,
            terms_digest: hash_parts(&[b"QOMM:DEMO:ASSET-TERMS:v1", &mandate.asset_id]),
        };
        self.verify_or_register_asset(&asset)?;

        let csd_key = SigningKey::from_bytes(&hash_parts(&[
            b"QOMM:DEMO:CSD-ISSUER-KEY:v1",
            &self.defmi_id,
            &mandate.asset_id,
        ]));
        let csd = CsdIssuerDefinition {
            issuer_id: hash_parts(&[
                b"QOMM:DEMO:CSD-ISSUER:v1",
                &self.defmi_id,
                &mandate.asset_id,
            ]),
            code: format!("DEFMI-DEMO-CSD-{}", &hex::encode(mandate.asset_id)[..8]),
            jurisdiction: "JP".into(),
            operator_entity_commitment: hash_parts(&[b"QOMM:DEMO:CSD-OPERATOR:v1", &self.defmi_id]),
            public_key: csd_key.verifying_key().to_bytes(),
            pq_public_key: zkfmi_crypto::traits::Signer::public_key(
                &zkfmi_crypto::test_support::entity_pq_signer(&csd_key.to_bytes()),
            ),
            permitted_asset_ids: vec![mandate.asset_id],
            policy_digest: hash_parts(&[
                b"QOMM:DEMO:CSD-POLICY:v1",
                &self.defmi_id,
                &mandate.asset_id,
            ]),
            valid_from: 1,
            valid_until: DEMO_INFRASTRUCTURE_VALID_UNTIL,
        };
        self.verify_or_register_csd(&csd)?;
        self.verify_or_create_facility(
            facility_id,
            mandate,
            participant_capacity,
            facility_blinding,
            true,
        )?;

        let source = self.verify_or_issue_note(
            snapshot,
            mandate.asset_id,
            maximum_amount,
            amount_blinding,
            pool_id,
            false,
            &csd,
            &csd_key,
            now,
        )?;
        self.verify_or_issue_note(
            snapshot,
            mandate.asset_id,
            maximum_amount
                .checked_add(1)
                .ok_or_else(|| "Maker decoy amount overflowed".to_string())?,
            deterministic_scalar(&[b"QOMM:DEMO:MAKER-DECOY-BLINDING:v1", &pool_id]),
            pool_id,
            true,
            &csd,
            &csd_key,
            now,
        )?;

        let evidence = participant.create_standing_pool_spend(
            snapshot,
            mandate.asset_id,
            source.note_id,
            pool_id,
            expected_maximum,
        )?;
        let bridge = AvalancheNoteBridge::new(&self.authorizer, self.rpc.as_ref());
        let (proof_root, ledger, canonical) =
            bridge.note_ledger(mandate.asset_id, key, 64, 16_384)?;
        if evidence.state_root != proof_root {
            return Err("Maker proof was built over another DeFMI root".into());
        }
        let ring = evidence
            .ring
            .iter()
            .map(|note_id| {
                canonical
                    .iter()
                    .position(|output| output.note_id == *note_id)
                    .ok_or_else(|| {
                        "Maker proof ring is absent from canonical DeFMI state".to_string()
                    })
            })
            .collect::<Result<Vec<_>, _>>()?;
        let ring_locks = ring
            .iter()
            .map(|index| canonical[*index].lock_id)
            .collect::<Vec<_>>();
        let notes = evidence
            .outputs
            .iter()
            .map(NoteOutput::to_note)
            .collect::<Result<Vec<_>, _>>()?;
        let spend = NoteSpend::from_verified(
            &ledger,
            &ring,
            &evidence.proof,
            &notes,
            mandate.asset_id,
            &ring_locks,
            ZERO,
            &[pool_id, ZERO],
            &evidence.context,
            &mut OsRng,
        )?;
        if spend.ring != evidence.ring || spend.outputs != evidence.outputs {
            return Err("Maker proof projection differs from the participant evidence".into());
        }
        let delegation_digest = standing_note_pool_delegation_digest(
            pool_id,
            self.venue_id,
            self.defmi_id,
            self.epoch,
            mandate.valid_until,
        )?;
        let registration = StandingNotePoolRegistration {
            operation_id: hash_parts(&[b"QOMM:DEMO:STANDING-POOL-OP:v1", &pool_id]),
            pool_id,
            venue_id: self.venue_id,
            defmi_id: self.defmi_id,
            entity_commitment: mandate.entity_commitment,
            policy_digest: mandate.policy_digest,
            mandate_digest,
            asset_id: mandate.asset_id,
            direction: mandate.direction as u8,
            maximum_amount_commitment: expected_maximum,
            pool_note_id: spend.outputs[0].note_id,
            delegation_digest,
            committee_epoch: self.epoch,
            valid_until: mandate.valid_until,
            spend,
        };
        let before = self.rpc.state_root()?;
        let approval = approve(
            &self.authorizer,
            &self.governance_keys,
            registration.statement()?,
            before,
        )?;
        bridge.register_standing_note_pool(&registration, &approval)?;
        let pool = self.standing_note_pool(pool_id)?;
        verify_existing_pool(&pool, mandate, mandate_digest, expected_maximum, self.epoch)?;
        Ok(MakerStandingPoolReceipt {
            pool,
            facility_id,
            source_note_id: source.note_id,
        })
    }

    pub(super) fn verify_or_register_asset(&self, asset: &AssetDefinition) -> Result<(), String> {
        match self.rpc.asset_snapshot(asset.asset_id) {
            Ok(existing) => {
                if existing.definition != *asset || !existing.active {
                    return Err("canonical DeFMI asset differs from the Maker mandate rail".into());
                }
                Ok(())
            }
            Err(error) if not_found(&error) => {
                let bridge = AvalancheNoteBridge::new(&self.authorizer, self.rpc.as_ref());
                let before = self.rpc.state_root()?;
                let approval = approve(
                    &self.authorizer,
                    &self.governance_keys,
                    asset.statement()?,
                    before,
                )?;
                bridge.register_asset(asset, &approval)?;
                let existing = self.rpc.asset_snapshot(asset.asset_id)?;
                if existing.definition != *asset || !existing.active {
                    return Err("registered DeFMI asset differs from canonical state".into());
                }
                Ok(())
            }
            Err(error) => Err(error),
        }
    }

    pub(super) fn verify_or_register_csd(
        &self,
        issuer: &CsdIssuerDefinition,
    ) -> Result<(), String> {
        let bridge = AvalancheNoteBridge::new(&self.authorizer, self.rpc.as_ref());
        match bridge.csd_issuer(issuer.issuer_id) {
            Ok(existing) => {
                if existing.definition != *issuer || existing.status != "active" {
                    return Err("canonical CSD issuer differs from the demo issuer".into());
                }
                Ok(())
            }
            Err(error) if not_found(&error) => {
                let before = self.rpc.state_root()?;
                let approval = approve(
                    &self.authorizer,
                    &self.governance_keys,
                    issuer.statement()?,
                    before,
                )?;
                bridge.register_csd_issuer(issuer, &approval)?;
                let existing = bridge.csd_issuer(issuer.issuer_id)?;
                if existing.definition != *issuer || existing.status != "active" {
                    return Err("registered CSD issuer differs from canonical state".into());
                }
                Ok(())
            }
            Err(error) => Err(error),
        }
    }

    pub(super) fn verify_or_create_facility(
        &self,
        facility_id: [u8; 32],
        mandate: &MakerPolicyMandate,
        maximum_amount: u64,
        maximum_blinding: Scalar,
        allow_create: bool,
    ) -> Result<CanonicalCreditFacility, String> {
        let guarantor_key = SigningKey::from_bytes(&hash_parts(&[
            b"QOMM:DEMO:MAKER-GUARANTOR-KEY:v1",
            &self.defmi_id,
            &mandate.entity_commitment,
            &mandate.asset_id,
        ]));
        let guarantor = GuarantorDefinition {
            guarantor_id: hash_parts(&[
                b"QOMM:DEMO:MAKER-GUARANTOR:v1",
                &self.defmi_id,
                &mandate.entity_commitment,
                &mandate.asset_id,
            ]),
            kind: GuarantorKind::SelfGuaranteed,
            name: format!(
                "Maker reserve {}",
                &hex::encode(mandate.entity_commitment)[..12]
            ),
            public_key: guarantor_key.verifying_key().to_bytes(),
            pq_public_key: zkfmi_crypto::traits::Signer::public_key(
                &zkfmi_crypto::test_support::entity_pq_signer(&guarantor_key.to_bytes()),
            ),
            risk_policy_digest: hash_parts(&[
                b"QOMM:DEMO:MAKER-RISK-POLICY:v1",
                &self.defmi_id,
                &mandate.asset_id,
            ]),
        };
        match self.rpc.guarantor_snapshot(guarantor.guarantor_id) {
            Ok(existing) => {
                if existing.definition != guarantor || !existing.active {
                    return Err("canonical guarantor differs from the Maker facility".into());
                }
            }
            Err(error) if not_found(&error) && !allow_create => return Err(
                "queued RFQ refers to a Maker guarantor that was not registered before the outage"
                    .into(),
            ),
            Err(error) if not_found(&error) => {
                let bridge = AvalancheNoteBridge::new(&self.authorizer, self.rpc.as_ref());
                let before = self.rpc.state_root()?;
                let approval = approve(
                    &self.authorizer,
                    &self.governance_keys,
                    guarantor.statement()?,
                    before,
                )?;
                bridge.register_guarantor(&guarantor, &approval)?;
            }
            Err(error) => return Err(error),
        }
        let expected_cap = Pedersen::new(b"qomm:defmi:v1")
            .commit_u64(maximum_amount, &maximum_blinding)
            .compress()
            .to_bytes();
        let bridge = AvalancheNoteBridge::new(&self.authorizer, self.rpc.as_ref());
        match bridge.credit_facility(facility_id) {
            Ok(existing) => {
                let facility = &existing.facility;
                if facility.guarantor_id != guarantor.guarantor_id
                    || facility.beneficiary_commitment != mandate.entity_commitment
                    || facility.rail_asset_id != mandate.asset_id
                    || facility.cap_commitment != expected_cap
                    || facility.risk_policy_digest != guarantor.risk_policy_digest
                    || facility.status != defmi::facility::CreditFacilityStatus::Active
                {
                    return Err("canonical Maker facility differs from its signed maximum".into());
                }
                Ok(existing)
            }
            Err(error) if not_found(&error) && !allow_create => Err(
                "queued RFQ refers to a Maker facility that was not registered before the outage"
                    .into(),
            ),
            Err(error) if not_found(&error) => {
                let collateral_blinding = maximum_blinding + Scalar::ONE;
                let mut grant = CreditFacilityGrant {
                    operation_id: hash_parts(&[b"QOMM:DEMO:MAKER-FACILITY-OP:v1", &facility_id]),
                    facility_id,
                    guarantor_id: guarantor.guarantor_id,
                    beneficiary_commitment: mandate.entity_commitment,
                    rail_asset_id: mandate.asset_id,
                    cap_commitment: expected_cap,
                    available_commitment: expected_cap,
                    held_commitment: ZERO,
                    outstanding_commitment: ZERO,
                    collateral_commitment: Pedersen::new(b"qomm:defmi:v1")
                        .commit_u64(
                            maximum_amount
                                .checked_add(1)
                                .ok_or_else(|| "Maker collateral amount overflowed".to_string())?,
                            &collateral_blinding,
                        )
                        .compress()
                        .to_bytes(),
                    risk_policy_digest: guarantor.risk_policy_digest,
                    relation_proof_digest: hash_parts(&[
                        b"QOMM:DEMO:MAKER-FACILITY-GRANT-PROOF:v1",
                        &facility_id,
                    ]),
                    valid_from: 1,
                    valid_until: DEMO_INFRASTRUCTURE_VALID_UNTIL,
                    nonce: hash_parts(&[b"QOMM:DEMO:MAKER-FACILITY-NONCE:v1", &facility_id]),
                    guarantor_signature: Vec::new(),
                };
                grant.guarantor_signature = defmi::facility::sign_guarantor_message(
                    &guarantor_key,
                    &zkfmi_crypto::test_support::entity_pq_signer(&guarantor_key.to_bytes()),
                    &grant.guarantor_message()?,
                )?;
                let before = self.rpc.state_root()?;
                let approval = approve(
                    &self.authorizer,
                    &self.governance_keys,
                    grant.statement()?,
                    before,
                )?;
                bridge.grant_credit_facility(&grant, &approval)?;
                bridge.credit_facility(facility_id)
            }
            Err(error) => Err(error),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn verify_or_issue_note(
        &self,
        snapshot: &ParticipantSnapshot,
        asset_id: [u8; 32],
        amount: u64,
        blinding: Scalar,
        pool_id: [u8; 32],
        decoy: bool,
        issuer: &CsdIssuerDefinition,
        issuer_key: &SigningKey,
        now: u64,
    ) -> Result<NoteOutput, String> {
        let key = Pedersen::new(b"qomm:defmi:v1");
        let address = if decoy {
            // The demonstration decoy retains its stable public identity.
            // Its unused recipient key is independent of those public labels.
            Address {
                view: G * deterministic_scalar(&[b"QOMM:DEMO:MAKER-DECOY-VIEW:v1", &pool_id]),
                spend: G * deterministic_scalar(&[b"QOMM:DEMO:MAKER-DECOY-SPEND:v1", &pool_id]),
                opening_public: Wallet::new(&mut rand::rngs::OsRng).address.opening_public,
            }
        } else {
            Address {
                opening_public: snapshot.note_opening_public,
                view: CompressedRistretto(snapshot.note_view_public)
                    .decompress()
                    .ok_or("Maker note view key is not canonical")?,
                spend: CompressedRistretto(snapshot.note_spend_public)
                    .decompress()
                    .ok_or("Maker note spend key is not canonical")?,
            }
        };
        let discriminator = if decoy {
            b"decoy".as_slice()
        } else {
            b"source".as_slice()
        };
        let seed = hash_parts(&[b"QOMM:DEMO:MAKER-NOTE-RNG:v1", &pool_id, discriminator]);
        let mut rng = StdRng::from_seed(seed);
        let ledger = NoteLedger::new(key.clone(), 64);
        let note = ledger.build_note(
            &address,
            amount,
            key.commit_u64(amount, &blinding),
            &blinding,
            &mut rng,
        )?;
        let output = NoteOutput::from_note(&note, asset_id, ZERO)?;
        let mut after = None;
        let mut observed_root = None;
        let mut found = None;
        let mut count = 0_usize;
        loop {
            let page = self.rpc.note_page(asset_id, after, 256)?;
            if observed_root.is_some_and(|root| root != page.state_root) {
                return Err("note issuance recovery observed changing state".into());
            }
            observed_root = Some(page.state_root);
            for existing in page.notes {
                count += 1;
                if count > 16_384 {
                    return Err("note issuance recovery exceeds its bound".into());
                }
                // The issuer's deterministic one-time key identifies this
                // issuance. Preserve its original authenticated ciphertext.
                if existing.one_time == output.one_time
                    && existing.ephemeral == output.ephemeral
                    && (existing.asset_id != output.asset_id
                        || existing.value_commitment != output.value_commitment
                        || existing.lock_id != output.lock_id
                        || found.replace(existing).is_some())
                {
                    return Err("note issuance recovery found conflicting contents".into());
                }
            }
            match page.next {
                Some(next) if after != Some(next) => after = Some(next),
                Some(_) => return Err("note issuance recovery cursor did not advance".into()),
                None => break,
            }
        }
        if let Some(existing) = found {
            if observed_root != Some(self.rpc.state_root()?) {
                return Err("note issuance recovery state changed".into());
            }
            return Ok(existing);
        }
        let mut issuance = NoteIssuance {
            operation_id: hash_parts(&[b"QOMM:DEMO:MAKER-NOTE-OP:v1", &pool_id, discriminator]),
            issuance_nonce: hash_parts(&[
                b"QOMM:DEMO:MAKER-NOTE-NONCE:v1",
                &pool_id,
                discriminator,
            ]),
            issuer_id: issuer.issuer_id,
            issued_at: now,
            output: output.clone(),
            proof_digest: hash_parts(&[
                b"QOMM:DEMO:CSD-ISSUANCE-EVIDENCE:v1",
                &pool_id,
                discriminator,
            ]),
            issuer_signature: Signature::from_bytes(&[0; 64]),
            issuer_pq_signature: vec![0; 3309],
        };
        issuance = issuance.sign_issuer(
            issuer_key,
            &zkfmi_crypto::test_support::entity_pq_signer(&issuer_key.to_bytes()),
        )?;
        issuance.verify_issuer(issuer, now)?;
        let bridge = AvalancheNoteBridge::new(&self.authorizer, self.rpc.as_ref());
        let before = self.rpc.state_root()?;
        let approval = approve(
            &self.authorizer,
            &self.governance_keys,
            issuance.statement()?,
            before,
        )?;
        bridge.issue_note(&issuance, &approval)?;
        let canonical = self.rpc.note_snapshot(output.note_id)?;
        if canonical.output != output {
            return Err("issued source note differs from canonical state".into());
        }
        Ok(output)
    }
}
