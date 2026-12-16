use super::*;

impl DefmiMarketEpoch {
    /// Lock the Taker's exact maximum on DeFMI before any private MPC input is
    /// revealed. The participant service owns the note keys; proof parties own
    /// the 3-of-7 reserve key; this coordinator receives only public proofs.
    #[allow(clippy::too_many_arguments)]
    pub fn reserve_taker_note<T: ProofPartyRpc>(
        &self,
        participant: &ParticipantClient,
        snapshot: &ParticipantSnapshot,
        corporate_request_id: &str,
        corporate_request_digest: [u8; 32],
        mandate: &TakerExecutionMandate,
        maximum_amount: u64,
        maximum_blinding: u64,
        admission: &CertifiedAdmissionLane,
        admission_receipt: &DefmiAdmissionReceipt,
        presentation: &KybPresentation,
        registry: &SignedCohortRegistry,
        trusted_issuer: &zkpi_proofs::kyb::KybIssuerKey,
        identity_scope: &[u8],
        identity_context: &[u8],
        required_cohort: &str,
        proof_parties: &mut [T],
        frost_public: &frost::keys::PublicKeyPackage,
        now: u64,
    ) -> Result<TakerNoteReservationReceipt, String> {
        mandate.verify(
            presentation,
            registry,
            trusted_issuer,
            identity_scope,
            identity_context,
            required_cohort,
            now,
        )?;
        if snapshot.role != "taker"
            || snapshot.participant_id == ZERO
            // Expiry cleanup deliberately survives an immutable MPC-service
            // upgrade.  The old venue remains bound by the Taker signature
            // and by the canonical hold's `query_commitment == mandate.digest`;
            // requiring it to equal the coordinator's current venue would
            // strand every active reserve created by the prior program.
            || mandate.venue_id == ZERO
            || mandate.defmi_id != self.defmi_id
            || mandate.entity_commitment != presentation.entity_commitment()
            // The mandate names the Taker's hybrid settlement application
            // key (its 32-byte fingerprint), not the classical settlement key.
            || mandate.taker_public != snapshot.settlement_application_key.to_bytes()
            || maximum_amount == 0
        {
            return Err("Taker note reservation differs from its signed participant scope".into());
        }
        let amount_blinding = Scalar::from(maximum_blinding);
        let key = Pedersen::new(b"qomm:defmi:v1");
        let amount_commitment = key
            .commit_u64(maximum_amount, &amount_blinding)
            .compress()
            .to_bytes();
        if amount_commitment != mandate.maximum_amount_commitment {
            return Err("Taker note opening differs from its signed maximum".into());
        }
        let mandate_digest = mandate.digest()?;
        let asset_kind = match mandate.direction {
            Direction::TakerBuys => AssetKind::Cash,
            Direction::TakerSells => AssetKind::Security,
        };
        self.ensure_taker_funding(
            snapshot,
            mandate.entity_commitment,
            mandate.reserve_asset_id,
            asset_kind,
            now,
        )?;
        let (facility, _, _) = self.ensure_taker_facility(
            snapshot,
            mandate.entity_commitment,
            mandate.reserve_asset_id,
            asset_kind,
        )?;
        let facility_id = facility.facility.facility_id;
        let bridge = AvalancheNoteBridge::new(&self.authorizer, self.rpc.as_ref());
        match bridge.note_reservation(mandate.reserve_id) {
            Ok(existing) => {
                let hold = bridge.credit_hold(mandate.reserve_id)?;
                if existing.status != "active"
                    || existing.asset_id != mandate.reserve_asset_id
                    || existing.amount_commitment != amount_commitment
                    || existing.reserve_receipt_digest == ZERO
                    || hold.facility_id != facility_id
                    || hold.query_commitment != mandate_digest
                    || hold.amount_commitment != amount_commitment
                    || hold.expires_at != mandate.deadline
                {
                    return Err("existing Taker reservation belongs to another RFQ".into());
                }
                return Ok(TakerNoteReservationReceipt {
                    reserve_receipt_digest: existing.reserve_receipt_digest,
                    reservation: existing,
                    facility_id,
                });
            }
            Err(error) if not_found(&error) => {}
            Err(error) => return Err(error),
        }
        // A crashed coordinator may have committed the anonymous covenant and
        // failed only during MPC proof completion. Check that idempotent hold
        // before looking for another unlocked source note: the original value
        // is then correctly absent from the wallet because it is already in
        // the DeFMI escrow output.
        self.materialize_taker_claims(
            participant,
            snapshot,
            corporate_request_id,
            corporate_request_digest,
        )?;
        self.consolidate_notes_if_needed(
            participant,
            snapshot,
            mandate.reserve_asset_id,
            mandate.reserve_id,
            maximum_amount,
            mandate.deadline,
        )?;
        let ordered = OrderedAdmission {
            venue_id: self.venue_id,
            epoch: admission_receipt.epoch,
            slot: admission.slot,
            sequence: admission.sequence,
            ticket_id: admission.ticket_id,
            batch_digest: admission.cluster_digest,
            order_digest: admission.order_digest,
            rfq_nullifier: mandate.rfq_nullifier,
            taker_entity_commitment: mandate.entity_commitment,
            taker_mandate_digest: mandate_digest,
            expires_at: mandate.deadline,
        };
        if ordered.certified_digest()? != admission_receipt.admission_digest
            || admission.digest(self.venue_id, admission_receipt.epoch)?
                != admission_receipt.admission_digest
        {
            return Err("Taker reserve is bound to another ordered admission".into());
        }
        if corporate_request_id != hex::encode(mandate.rfq_nullifier) {
            return Err("Taker reserve names another participant-owned corporate RFQ".into());
        }
        let facility_evidence = participant.create_facility_hold_evidence(
            snapshot,
            corporate_request_id,
            corporate_request_digest,
        )?;
        let transition = facility_evidence.transition;
        let relation_proof = facility_evidence.relation_proof;
        let before = self.rpc.state_root()?;
        let facility = bridge.credit_facility(facility_id)?;
        if facility_evidence.participant_id != snapshot.participant_id
            || facility_evidence.state_root != before
            || facility.state_root != before
            || transition.operation_id
                != hash_parts(&[b"QOMM:DEMO:TAKER-HOLD-OP:v1", &mandate.reserve_id])
            || transition.facility_id != facility_id
            || transition.hold_id != mandate.reserve_id
            || transition.kind != CreditTransitionKind::Hold
            || transition.query_commitment != mandate_digest
            || transition.amount_commitment != amount_commitment
            || transition.before_available_commitment != facility.facility.available_commitment
            || transition.before_held_commitment != facility.facility.held_commitment
            || transition.before_outstanding_commitment != facility.facility.outstanding_commitment
            || transition.before_sequence != facility.facility.sequence
            || transition.expires_at != mandate.deadline
            || transition.consumed_commitment != ZERO
            || transition.refund_commitment != ZERO
            || transition.settlement_digest != ZERO
        {
            return Err(
                "participant facility proof differs from canonical DeFMI or the RFQ".into(),
            );
        }
        relation_proof.verify(&transition)?;
        let evidence = participant.create_note_reservation_spend(
            snapshot,
            mandate.reserve_asset_id,
            mandate.reserve_id,
            maximum_amount,
            maximum_blinding,
            amount_commitment,
        )?;
        let (proof_root, ledger, canonical) =
            bridge.note_ledger(mandate.reserve_asset_id, key.clone(), 64, 16_384)?;
        if proof_root != before || evidence.state_root != before || self.rpc.state_root()? != before
        {
            return Err(
                "Taker note proof and facility transition use different DeFMI roots".into(),
            );
        }
        let ring = evidence
            .ring
            .iter()
            .map(|note_id| {
                canonical
                    .iter()
                    .position(|output| output.note_id == *note_id)
                    .ok_or_else(|| {
                        "Taker proof ring is absent from canonical DeFMI state".to_string()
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
        let delegation_digest = hash_parts(&[
            b"QOMM:DEMO:DELEGATED-TAKER-RESERVATION:v1",
            &mandate.reserve_id,
            &mandate_digest,
            &self.venue_id,
            &self.defmi_id,
            &mandate.reserve_asset_id,
            &[mandate.direction as u8],
            &mandate.deadline.to_be_bytes(),
        ]);
        let escrow = NoteReservationEscrow::from_verified(
            &ledger,
            &ring,
            &evidence.proof,
            &notes,
            mandate.reserve_asset_id,
            &ring_locks,
            &[mandate.reserve_id, ZERO],
            &transition,
            delegation_digest,
            &evidence.context,
            &mut OsRng,
        )?;
        if escrow.spend.ring != evidence.ring || escrow.spend.outputs != evidence.outputs {
            return Err("Taker escrow projection differs from the participant proof".into());
        }
        let issuer = Issuer::new(key.clone(), Bounds::default());
        let taker_handle = CompressedRistretto(mandate.taker_handle)
            .decompress()
            .ok_or_else(|| "Taker handle is not canonical".to_string())?;
        let reserve_handle = reserve_handle_for(&facility_id);
        let nonce = hash_parts(&[
            b"QOMM:DEMO:TAKER-RESERVE-ZKPI-NONCE:v1",
            &mandate.reserve_id,
        ]);
        let quote_key = u64::from_be_bytes(
            hash_parts(&[b"QOMM:DEMO:TAKER-RESERVE-QUOTE-KEY:v1", &mandate.reserve_id])[..8]
                .try_into()
                .expect("eight bytes"),
        )
        .max(1);
        let (payment_digest, payment_openings, partial) = issuer
            .build_for_asset_id_with_openings(
                maximum_amount,
                1,
                mandate.reserve_asset_id,
                taker_handle,
                reserve_handle,
                mandate.deadline,
                nonce,
                quote_key,
                Openings {
                    amount: amount_blinding,
                    price: Scalar::random(&mut OsRng),
                    asset: Scalar::random(&mut OsRng),
                },
                &mut OsRng,
            )
            .map_err(|error| error.to_string())?;
        if partial.digest().as_slice() != payment_digest.as_slice() {
            return Err("reserve issuer returned a mismatched payment digest".into());
        }
        let pq_committee = self.registered_pq_committee(frost_public)?;
        let payment_signature = sign_reserve_payment(
            proof_parties,
            &[1, 4, 7],
            frost_public,
            &pq_committee,
            &partial,
            ReserveMandateRef::Taker(mandate),
        )?;
        let payment = partial.sealed_hybrid(payment_signature.classical, payment_signature.pq);
        let context = ExecutionContext {
            operation: OperationKind::Reserve,
            scope: AuthorizationScope::Taker,
            direction: match mandate.direction {
                Direction::TakerBuys => TradeDirection::TakerBuys,
                Direction::TakerSells => TradeDirection::TakerSells,
            },
            venue_id: self.venue_id,
            defmi_id: self.defmi_id,
            maker_handle: G * deterministic_scalar(&[
                b"QOMM:DEMO:TAKER-RESERVE-MAKER-PLACEHOLDER:v1",
                &mandate.reserve_id,
            ]),
            taker_handle,
            reserve_handle,
            maker_reservation_id: ZERO,
            maker_reservation_sequence: 0,
            taker_reservation_id: mandate.reserve_id,
            taker_reservation_sequence: transition.before_sequence,
            rfq_nullifier: mandate.rfq_nullifier,
            taker_mandate_digest: mandate_digest,
            maker_policy_digest: ZERO,
            maker_mandate_digest: ZERO,
            maker_reserve_receipt_digest: ZERO,
            taker_reserve_receipt_digest: ZERO,
            quote_proof_digest: ZERO,
            market_statement_digest: ZERO,
            before_state_root: before,
        };
        let authorization = sign_reserve_context(
            proof_parties,
            &[1, 4, 7],
            frost_public,
            &pq_committee,
            &payment,
            &context,
            ReserveMandateRef::Taker(mandate),
        )?;
        let typed = TypedInstruction {
            pq_authorization: Some(authorization.pq),
            authorization: authorization.classical,
            payment,
            context,
        };
        let asset_link = prove_asset_link(
            &issuer.key,
            mandate.reserve_asset_id,
            &typed.payment.asset_commitment,
            &payment_openings.asset,
            &mut OsRng,
        )?;
        let mut authorization = ReservationAuthorization {
            role: ReservationRole::Taker,
            entity_commitment: mandate.entity_commitment,
            asset_id: mandate.reserve_asset_id,
            direction: mandate.direction as u8,
            authorization_digest: mandate_digest,
            mandate_digest,
            typed_reserve_digest: Sha256::digest(typed_wire::encode(&typed)).into(),
            reserve_nullifier: typed.payment.nullifier(),
            asset_link_proof_digest: asset_link
                .digest(&mandate.reserve_asset_id, &typed.payment.asset_commitment),
            limit_price_commitment: mandate.limit_price_commitment,
            escrow_digest: ZERO,
            rfq_nullifier: mandate.rfq_nullifier,
            policy_version: 0,
            admission_ticket_id: ordered.ticket_id,
            admission_slot: ordered.slot,
            admission_receipt_digest: ordered.certified_digest()?,
            admission_epoch: ordered.epoch,
            admission_sequence: ordered.sequence,
            admission_batch_id: admission_receipt.batch_id,
        };
        authorization.escrow_digest = escrow.statement(&transition, &authorization)?;
        let identity = IdentityEvidence {
            presentation,
            registry,
            trusted_issuer,
            scope: identity_scope,
            context: identity_context,
            required_cohort,
        };
        verify_taker_reservation(
            &transition,
            &authorization,
            &typed,
            mandate,
            &ordered,
            &identity,
            now,
        )?;
        let venue = Venue::new(issuer.key.clone(), &issuer.bounds, frost_public.clone())
            .require_pq_committee(pq_committee)
            .map_err(|error| error.to_string())?;
        verify_note_reservation(
            &transition,
            &relation_proof,
            &authorization,
            &escrow,
            &typed,
            &venue,
            &asset_link,
            Some(&ordered),
            now,
        )?;
        let reserve_receipt_digest = authorization.statement(&transition)?;
        let approval = approve(
            &self.authorizer,
            &self.governance_keys,
            reserve_receipt_digest,
            before,
        )?;
        let accepted = bridge.reserve_product(&transition, &authorization, &escrow, &approval)?;
        let reservation = bridge.note_reservation(mandate.reserve_id)?;
        if accepted.after_root != reservation.state_root
            || reservation.status != "active"
            || reservation.escrow_note_id != escrow.escrow_note_id
            || reservation.delegation_digest != delegation_digest
        {
            return Err("DeFMI accepted a different Taker note reservation".into());
        }
        Ok(TakerNoteReservationReceipt {
            reservation,
            facility_id,
            reserve_receipt_digest,
        })
    }

    /// Release an admitted Taker reservation as soon as the registered seven
    /// node committee certifies zero fills. No post-match Taker signature is
    /// requested: the pre-RFQ mandate already committed the one-time fill mask,
    /// and every validator checks its opening plus all resident signatures.
    #[allow(clippy::too_many_arguments)]
    pub fn release_taker_no_fill(
        &self,
        snapshot: &ParticipantSnapshot,
        mandate: &TakerExecutionMandate,
        reservation_receipt: &TakerNoteReservationReceipt,
        admission: &CertifiedAdmissionLane,
        admission_receipt: &DefmiAdmissionReceipt,
        maximum_amount: u64,
        maximum_blinding: u64,
        evidence: &MpcNoFillEvidence,
        now: u64,
    ) -> Result<CanonicalNoteReservation, String> {
        evidence.validate_encoding()?;
        mandate.verify_signature_at(now)?;
        if evidence.mandate()?.digest()? != mandate.digest()?
            || snapshot.role != "taker"
            || snapshot.participant_id == ZERO
            || mandate.venue_id != self.venue_id
            || mandate.defmi_id != self.defmi_id
            || mandate.reserve_id != reservation_receipt.reservation.hold_id
            || mandate.reserve_asset_id != reservation_receipt.reservation.asset_id
            || mandate.maximum_amount_commitment
                != reservation_receipt.reservation.amount_commitment
            || mandate.admission_slot != admission.slot
            || admission.sequence == 0
            || admission_receipt.epoch != self.epoch
            || admission_receipt.admission_digest != admission.digest(self.venue_id, self.epoch)?
        {
            return Err(
                "no-fill release differs from its participant, reserve, or admission".into(),
            );
        }
        let bridge = AvalancheNoteBridge::new(&self.authorizer, self.rpc.as_ref());
        let canonical_reservation = bridge.note_reservation(mandate.reserve_id)?;
        if canonical_reservation.status == "released" {
            return Ok(canonical_reservation);
        }
        if canonical_reservation.status != "active"
            || canonical_reservation.escrow_note_id
                != reservation_receipt.reservation.escrow_note_id
            || canonical_reservation.asset_id != mandate.reserve_asset_id
            || canonical_reservation.amount_commitment != mandate.maximum_amount_commitment
            || canonical_reservation.reserve_receipt_digest
                != reservation_receipt.reserve_receipt_digest
        {
            return Err("canonical Taker reservation is not available for a no-fill refund".into());
        }

        let key = Pedersen::new(b"qomm:defmi:v1");
        let amount_blinding = Scalar::from(maximum_blinding);
        if maximum_amount == 0
            || key
                .commit_u64(maximum_amount, &amount_blinding)
                .compress()
                .to_bytes()
                != mandate.maximum_amount_commitment
        {
            return Err("no-fill refund opening differs from the signed Taker maximum".into());
        }
        let facility = bridge.credit_facility(reservation_receipt.facility_id)?;
        let hold = bridge.credit_hold(mandate.reserve_id)?;
        let proof_root = self.rpc.state_root()?;
        if facility.state_root != proof_root
            || hold.state_root != proof_root
            || canonical_reservation.state_root != proof_root
            || hold.status != "active"
            || hold.facility_id != reservation_receipt.facility_id
            || hold.query_commitment != mandate.digest()?
            || hold.amount_commitment != mandate.maximum_amount_commitment
            || hold.expires_at != mandate.deadline
        {
            return Err("Taker refund was prepared over stale or different DeFMI state".into());
        }
        let cap_amount = match mandate.direction {
            Direction::TakerBuys => snapshot.cash,
            Direction::TakerSells => snapshot.inventory,
        };
        if maximum_amount > cap_amount {
            return Err("Taker reserve exceeds its aggregate facility".into());
        }
        let cap_blinding = deterministic_scalar(&[
            b"QOMM:DEMO:TAKER-FACILITY-CAP-BLINDING:v1",
            &reservation_receipt.facility_id,
        ]);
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
            return Err("Taker refund cannot open the aggregate facility state".into());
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
            return Err("Taker refund note pool changed after its facility snapshot".into());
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
            return Err("Taker escrow note differs from the pre-RFQ reserve opening".into());
        }
        let serial = defmi::notes::note_nullifier(&opening.serial)
            .compress()
            .to_bytes();
        let serial_status = self.rpc.note_serial_snapshot(serial)?;
        if serial_status.state_root != proof_root || serial_status.spent {
            return Err("Taker escrow serial was already consumed".into());
        }
        let decoy_index = canonical_notes
            .iter()
            .enumerate()
            .filter(|(index, _)| *index != escrow_index)
            .min_by_key(|(_, output)| output.note_id)
            .map(|(index, _)| index)
            .ok_or_else(|| "Taker refund has no canonical anonymity decoy".to_string())?;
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
        let evidence_digest = evidence.digest()?;
        let output_blinding = deterministic_scalar(&[
            b"QOMM:DEMO:NO-FILL-REFUND-BLINDING:v1",
            &mandate.reserve_id,
            &evidence_digest,
        ]);
        let context = [
            b"QOMM:DEMO:NOTE-NO-FILL-RELEASE:v1".as_slice(),
            &mandate.reserve_id,
            &evidence_digest,
        ]
        .concat();
        let mut proof_rng = StdRng::from_seed(hash_parts(&[
            b"QOMM:DEMO:NO-FILL-REFUND-PROOF-RNG:v1",
            &mandate.reserve_id,
            &evidence_digest,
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
                b"QOMM:DEMO:TAKER-NO-FILL-RELEASE-OP:v1",
                &mandate.reserve_id,
                &evidence_digest,
            ]),
            facility_id: reservation_receipt.facility_id,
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
                b"QOMM:DEMO:TAKER-NO-FILL-CREDIT-RELATION:v1",
                &mandate.reserve_id,
                &evidence_digest,
            ]),
        };
        transition.body()?;
        let release_deadline = mandate
            .deadline
            .checked_add(3_600)
            .ok_or_else(|| "Taker no-fill release deadline overflowed".to_string())?;
        let release = ProductNoteReleaseOrder {
            transition,
            role: ReservationRole::Taker,
            reserve_receipt_digest: reservation_receipt.reserve_receipt_digest,
            typed_instruction_digest: hash_parts(&[
                b"QOMM:DEMO:TAKER-NO-FILL-TYPED-EVIDENCE:v1",
                &evidence_digest,
            ]),
            release_nullifier: hash_parts(&[
                b"QOMM:DEMO:TAKER-NO-FILL-RELEASE-NULLIFIER:v1",
                &mandate.rfq_nullifier,
            ]),
            release_deadline,
            asset_id: mandate.reserve_asset_id,
            asset_link_proof_digest: hash_parts(&[
                b"QOMM:DEMO:TAKER-NO-FILL-ASSET-LINK:v1",
                &mandate.reserve_asset_id,
                &evidence_digest,
            ]),
            escrow_note_id: canonical_reservation.escrow_note_id,
            spend,
        };
        let order = ProductNoteNoFillReleaseOrder {
            release,
            venue_id: self.venue_id,
            defmi_id: self.defmi_id,
            admission_epoch: admission_receipt.epoch,
            admission_sequence: admission.sequence,
            no_fill_evidence_digest: evidence_digest,
        };
        let statement = order.statement()?;
        if self.rpc.state_root()? != proof_root {
            return Err("DeFMI changed before the Taker no-fill refund was authorized".into());
        }
        let approval = approve(
            &self.authorizer,
            &self.governance_keys,
            statement,
            proof_root,
        )?;
        let accepted = bridge.release_product_no_fill(&order, evidence, &approval)?;
        let released = bridge.note_reservation(mandate.reserve_id)?;
        let released_hold = bridge.credit_hold(mandate.reserve_id)?;
        let released_facility = bridge.credit_facility(reservation_receipt.facility_id)?;
        if accepted.after_root != released.state_root
            || released.state_root != released_hold.state_root
            || released.state_root != released_facility.state_root
            || released.status != "released"
            || released.settlement_digest != statement
            || released_hold.status != "released"
            || released_hold.settlement_digest != ZERO
            || released_facility.facility.available_commitment
                != order.release.transition.after_available_commitment
            || released_facility.facility.held_commitment
                != order.release.transition.after_held_commitment
            || released_facility.facility.outstanding_commitment
                != order.release.transition.after_outstanding_commitment
            || released_facility.facility.sequence
                != order.release.transition.before_sequence.saturating_add(1)
        {
            return Err("DeFMI accepted a different Taker no-fill refund".into());
        }
        Ok(released)
    }
}
