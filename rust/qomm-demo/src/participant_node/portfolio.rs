use super::*;

impl ParticipantService {
    pub(super) fn initialize(config: ParticipantNodeConfig) -> Result<Self, String> {
        if config.label.trim().is_empty()
            || config.participant_id == [0; 32]
            || config.port == 0
            || !config.defmi_endpoint.starts_with("http://")
        {
            return Err("participant identity, endpoint, or port is invalid".into());
        }
        fs::create_dir_all(&config.state_root).map_err(|error| error.to_string())?;
        fs::set_permissions(&config.state_root, fs::Permissions::from_mode(0o700))
            .map_err(|error| error.to_string())?;
        let passphrase_path = config.state_root.join("participant-store.passphrase");
        if !passphrase_path.exists() {
            let mut entropy = [0_u8; 32];
            OsRng.fill_bytes(&mut entropy);
            atomic_private_write(&passphrase_path, hex::encode(entropy).as_bytes())?;
            entropy.fill(0);
        }
        let mut passphrase = fs::read(&passphrase_path).map_err(|error| error.to_string())?;
        if passphrase.len() < 12 {
            return Err("participant key-store passphrase is invalid".into());
        }
        let store_path = config.state_root.join("participant-keys.qks");
        let store = EncryptedKeyStore::new(&store_path, &passphrase)?;
        let outbox = CorporateOutbox::new(
            config.state_root.join("corporate-outbox.qob"),
            &passphrase,
            MAX_OUTBOX_ENTRIES,
            MAX_OUTBOX_REQUEST_BYTES,
        )?;
        outbox.initialize_if_missing()?;
        passphrase.fill(0);
        let state_path = config.state_root.join("participant-state.json");
        let mut state = if state_path.exists() {
            let state: ParticipantState =
                serde_json::from_slice(&fs::read(&state_path).map_err(|error| error.to_string())?)
                    .map_err(|error| error.to_string())?;
            if state.version != 3
                || !state.key_ids.contains_key("quote_application")
                || !state.key_ids.contains_key("settlement_application")
                || !state.key_ids.contains_key(NOTE_OPENING_KEY_PURPOSE)
                || state.role != config.role
                || state.participant_id != hex::encode(config.participant_id)
            {
                return Err("participant state belongs to another legal entity or role".into());
            }
            state
        } else {
            store.initialize()?;
            let now = unix_seconds()?;
            let lifetime = 3650_u64 * 24 * 60 * 60;
            let metadata = || {
                BTreeMap::from([
                    (
                        "participant_id".into(),
                        Value::String(hex::encode(config.participant_id)),
                    ),
                    ("role".into(), Value::String(config.role.as_str().into())),
                ])
            };
            let mut key_ids = BTreeMap::new();
            for purpose in ["admin", "settlement", "quote", "mpc_input", "emergency"] {
                key_ids.insert(
                    purpose.into(),
                    store.generate(purpose, KeyKind::Ed25519, now, lifetime, metadata())?,
                );
                let pq_purpose = format!("{purpose}_pq");
                key_ids.insert(
                    pq_purpose.clone(),
                    store.generate(&pq_purpose, KeyKind::MlDsa65, now, lifetime, metadata())?,
                );
            }
            for purpose in ["quote_application", "settlement_application"] {
                key_ids.insert(
                    purpose.into(),
                    store.generate(purpose, KeyKind::HybridSignature, now, lifetime, metadata())?,
                );
            }
            key_ids.insert(
                KYB_KEY_PURPOSE.into(),
                store.generate(
                    KYB_KEY_PURPOSE,
                    KeyKind::Ristretto,
                    now,
                    lifetime,
                    metadata(),
                )?,
            );
            for purpose in [NOTE_VIEW_KEY_PURPOSE, NOTE_SPEND_KEY_PURPOSE] {
                key_ids.insert(
                    purpose.into(),
                    store.generate(purpose, KeyKind::Ristretto, now, lifetime, metadata())?,
                );
            }
            key_ids.insert(
                NOTE_OPENING_KEY_PURPOSE.into(),
                store.generate(
                    NOTE_OPENING_KEY_PURPOSE,
                    KeyKind::HybridKem,
                    now,
                    lifetime,
                    metadata(),
                )?,
            );
            let state = ParticipantState {
                version: 3,
                role: config.role,
                label: config.label.clone(),
                participant_id: hex::encode(config.participant_id),
                cash: config.initial_cash,
                inventory: config.initial_inventory,
                reserved_cash: 0,
                reserved_inventory: 0,
                sequence: 0,
                defmi_endpoint: config.defmi_endpoint.clone(),
                key_ids,
            };
            atomic_private_write(
                &state_path,
                &serde_json::to_vec_pretty(&state).map_err(|error| error.to_string())?,
            )?;
            state
        };
        // Migrate participant volumes created before anonymous KYB credentials
        // were introduced.  If key generation completed but the process died
        // before the state file rename, reuse the active key instead of
        // rotating the legal entity's venue-scoped nullifier.
        let missing_ristretto = [
            KYB_KEY_PURPOSE,
            NOTE_VIEW_KEY_PURPOSE,
            NOTE_SPEND_KEY_PURPOSE,
        ]
        .into_iter()
        .filter(|purpose| !state.key_ids.contains_key(*purpose))
        .collect::<Vec<_>>();
        if !missing_ristretto.is_empty() {
            let active = store
                .snapshot()?
                .keys
                .into_iter()
                .filter(|record| record.state == "active")
                .map(|record| (record.purpose, record.key_id))
                .collect::<BTreeMap<_, _>>();
            let now = unix_seconds()?;
            for purpose in missing_ristretto {
                let key_id = match active.get(purpose) {
                    Some(key_id) => key_id.clone(),
                    None => store.generate(
                        purpose,
                        KeyKind::Ristretto,
                        now,
                        3650_u64 * 24 * 60 * 60,
                        BTreeMap::from([
                            (
                                "participant_id".into(),
                                Value::String(hex::encode(config.participant_id)),
                            ),
                            ("role".into(), Value::String(config.role.as_str().into())),
                        ]),
                    )?,
                };
                state.key_ids.insert(purpose.into(), key_id);
            }
            atomic_private_write(
                &state_path,
                &serde_json::to_vec_pretty(&state).map_err(|error| error.to_string())?,
            )?;
        }
        for purpose in ["admin", "settlement", "quote", "mpc_input", "emergency"] {
            if !state.key_ids.contains_key(&format!("{purpose}_pq")) {
                return Err("participant requires explicit independently enrolled PQ keys before live recovery".into());
            }
        }
        Ok(Self {
            config,
            store,
            outbox,
            state_path,
            state: Mutex::new(state),
        })
    }

    pub(super) fn active_application_fingerprint(&self, purpose: &str) -> Result<[u8; 32], String> {
        let record = self
            .store
            .snapshot()?
            .keys
            .into_iter()
            .find(|record| record.purpose == purpose && record.state == "active")
            .ok_or_else(|| format!("participant has no active {purpose} key"))?;
        if record.kind != KeyKind::HybridSignature {
            return Err(format!(
                "participant {purpose} key requires hybrid re-enrollment"
            ));
        }
        let fingerprint: [u8; 32] = BASE64
            .decode(record.public)
            .map_err(|_| format!("participant {purpose} key is not base64"))?
            .try_into()
            .map_err(|_| format!("participant {purpose} fingerprint is not 32 bytes"))?;
        zkpi_committee::application_crypto::VerifyingKey::from_bytes(&fingerprint)
            .map_err(|_| format!("participant {purpose} fingerprint is invalid"))?;
        Ok(fingerprint)
    }

    pub(super) fn queued_reservation(
        signed_request: &[u8],
        request_id: &str,
        expires_at: u64,
        taker_public: [u8; 32],
    ) -> Result<(Direction, u64, [u8; 32]), String> {
        let queued: QueuedReservationEnvelope = serde_json::from_slice(signed_request)
            .map_err(|_| "queued RFQ has no canonical reserve envelope".to_string())?;
        if queued.maximum_amount == 0 {
            return Err("queued RFQ cannot reserve an empty amount".into());
        }
        let mandate = decode_taker_mandate(&queued.signed_taker_mandate)?;
        mandate.verify_signature()?;
        if mandate.taker_public != taker_public
            || request_id != hex::encode(mandate.rfq_nullifier)
            || expires_at != mandate.deadline
            || Pedersen::new(b"qomm:defmi:v1")
                .commit_u64(
                    queued.maximum_amount,
                    &Scalar::from(queued.maximum_blinding),
                )
                .compress()
                .to_bytes()
                != mandate.maximum_amount_commitment
        {
            return Err("queued RFQ reserve differs from its signed Taker mandate".into());
        }
        Ok((mandate.direction, queued.maximum_amount, mandate.reserve_id))
    }

    pub(super) fn queued_reserve_totals(
        &self,
        taker_public: [u8; 32],
    ) -> Result<QueuedReserveTotals, String> {
        let mut totals = QueuedReserveTotals::default();
        for entry in self.outbox.summaries()? {
            if matches!(
                entry.state,
                OutboxState::Settled { .. }
                    | OutboxState::Released { .. }
                    | OutboxState::AbortedBeforeReserve { .. }
            ) {
                continue;
            }
            let mut signed = self
                .outbox
                .signed_request(&entry.request_id, entry.request_digest)?;
            let reserve = Self::queued_reservation(
                &signed,
                &entry.request_id,
                entry.expires_at,
                taker_public,
            );
            signed.fill(0);
            let (direction, amount, reserve_id) = reserve?;
            if matches!(entry.state, OutboxState::Expired { .. }) {
                let rpc = docker_rpc_client(&self.config.defmi_endpoint, Duration::from_secs(30))?;
                match rpc.note_reservation_snapshot(reserve_id) {
                    Ok(reservation) if reservation.status == "active" => {}
                    Ok(_) => continue,
                    Err(error) if error.to_ascii_lowercase().contains("not found") => continue,
                    Err(error) => return Err(error),
                }
            }
            match direction {
                Direction::TakerBuys => {
                    totals.cash = totals
                        .cash
                        .checked_add(amount)
                        .ok_or_else(|| "queued cash reserve overflowed".to_string())?;
                }
                Direction::TakerSells => {
                    totals.inventory = totals
                        .inventory
                        .checked_add(amount)
                        .ok_or_else(|| "queued inventory reserve overflowed".to_string())?;
                }
            }
        }
        Ok(totals)
    }

    pub(super) fn queued_envelope_and_mandate(
        &self,
        request_id: &str,
        request_digest: [u8; 32],
    ) -> Result<(QueuedReservationEnvelope, TakerExecutionMandate), String> {
        let mut signed = self.outbox.signed_request(request_id, request_digest)?;
        let envelope = serde_json::from_slice::<QueuedReservationEnvelope>(&signed)
            .map_err(|_| "queued RFQ envelope is not canonical JSON".to_string());
        signed.fill(0);
        let mut envelope = envelope?;
        let mandate = decode_taker_mandate(&envelope.signed_taker_mandate);
        envelope.signed_taker_mandate.fill(0);
        let mandate = mandate?;
        mandate.verify_signature()?;
        let amount_blinding = Scalar::from(envelope.maximum_blinding);
        if request_id != hex::encode(mandate.rfq_nullifier)
            || envelope.maximum_amount == 0
            || Pedersen::new(b"qomm:defmi:v1")
                .commit_u64(envelope.maximum_amount, &amount_blinding)
                .compress()
                .to_bytes()
                != mandate.maximum_amount_commitment
        {
            return Err("queued RFQ differs from its signed Taker mandate".into());
        }
        Ok((envelope, mandate))
    }

    /// Rebuild the Taker's economic holdings from final DeFMI claims and the
    /// exact corporate RFQs that created them.  The static participant values
    /// are genesis holdings only; returning those values after a gateway
    /// restart would silently erase prior DvP from the browser projection.
    pub(super) fn canonical_taker_portfolio(
        &self,
        request: CanonicalPortfolioRequest,
    ) -> Result<Value, String> {
        if self.config.role != ParticipantRole::Taker {
            return Err("only a Taker participant can reconstruct this portfolio".into());
        }
        if request.asset_ids.is_empty() || request.asset_ids.len() > 64 {
            return Err("canonical portfolio asset count is outside product bounds".into());
        }
        let mut requested_assets = BTreeSet::new();
        for encoded in request.asset_ids {
            let asset_id = fixed_hex(&encoded, "canonical portfolio asset")?;
            if asset_id == ZERO || !requested_assets.insert(asset_id) {
                return Err("canonical portfolio assets are empty or repeated".into());
            }
        }
        let (initial_cash, initial_inventory) = {
            let state = self
                .state
                .lock()
                .map_err(|_| "participant state lock poisoned")?;
            (state.cash, state.inventory)
        };
        let mut cash = initial_cash;
        let mut inventory = requested_assets
            .iter()
            .map(|asset_id| (*asset_id, initial_inventory))
            .collect::<BTreeMap<_, _>>();
        let rpc = docker_rpc_client(&self.config.defmi_endpoint, Duration::from_secs(30))?;
        let before = rpc.state_root()?;
        let recipient_secret = Scalar::from(participant_handle_scalar(
            b"taker",
            &self.config.participant_id,
        ));
        let recipient_view = (G * recipient_secret).compress();
        let mut claims_by_settlement = BTreeMap::<[u8; 32], Vec<CanonicalNoteClaim>>::new();
        let mut after = None;
        loop {
            let page = rpc.note_claim_recipient_page(recipient_view.to_bytes(), after, 256)?;
            if page.state_root != before {
                return Err("DeFMI changed while reading the Taker portfolio".into());
            }
            for claim in page.claims {
                claim.claim()?;
                if claim.opening_envelope.recipient_view.compress() != recipient_view
                    || claim.settlement_digest == ZERO
                {
                    return Err("canonical Taker claim has another recipient or settlement".into());
                }
                claims_by_settlement
                    .entry(claim.settlement_digest)
                    .or_default()
                    .push(claim);
            }
            let Some(next) = page.next else { break };
            if after == Some(next) {
                return Err("recipient-claim pagination cursor did not advance".into());
            }
            after = Some(next);
        }

        let key = Pedersen::new(b"qomm:defmi:v1");
        let cash_asset = cash_asset_id();
        let mut consumed_settlements = 0_u64;
        for entry in self.outbox.summaries()? {
            let (envelope, mandate) =
                self.queued_envelope_and_mandate(&entry.request_id, entry.request_digest)?;
            if !requested_assets.contains(&mandate.asset_id) {
                return Err(
                    "a settled RFQ names an asset omitted from the portfolio request".into(),
                );
            }
            let reservation = match rpc.note_reservation_snapshot(mandate.reserve_id) {
                Ok(reservation) => reservation,
                Err(error) if error.to_ascii_lowercase().contains("not found") => continue,
                Err(error) => return Err(error),
            };
            if reservation.state_root != before
                || reservation.hold_id != mandate.reserve_id
                || reservation.asset_id != mandate.reserve_asset_id
                || reservation.amount_commitment != mandate.maximum_amount_commitment
            {
                return Err("canonical Taker reservation differs from its signed RFQ".into());
            }
            if reservation.status != "consumed" {
                if !matches!(reservation.status.as_str(), "active" | "released") {
                    return Err("canonical Taker reservation has an unknown status".into());
                }
                continue;
            }
            let claims = claims_by_settlement
                .remove(&reservation.settlement_digest)
                .ok_or_else(|| "settled Taker RFQ has no recipient claims".to_string())?;
            let mut refund = None;
            let mut delivery = None;
            for claim in claims {
                if claim.source_hold_id == mandate.reserve_id && claim.kind == NoteClaimKind::Refund
                {
                    if refund.replace(claim).is_some() {
                        return Err("settled Taker RFQ has duplicate refund claims".into());
                    }
                } else if claim.source_hold_id != mandate.reserve_id
                    && claim.kind == NoteClaimKind::Delivery
                {
                    if delivery.replace(claim).is_some() {
                        return Err("settled Taker RFQ has duplicate delivery claims".into());
                    }
                } else {
                    return Err("settled Taker RFQ has an unexpected recipient claim".into());
                }
            }
            let refund =
                refund.ok_or_else(|| "settled Taker RFQ has no refund claim".to_string())?;
            let delivery =
                delivery.ok_or_else(|| "settled Taker RFQ has no delivery claim".to_string())?;
            let refund_amount = canonical_claim_amount(
                &refund,
                &recipient_secret,
                self.note_opening_key()?.as_ref(),
                &key,
            )?;
            let delivery_amount = canonical_claim_amount(
                &delivery,
                &recipient_secret,
                self.note_opening_key()?.as_ref(),
                &key,
            )?;
            let consumed = envelope
                .maximum_amount
                .checked_sub(refund_amount)
                .ok_or_else(|| "Taker refund exceeds its signed maximum".to_string())?;
            match mandate.direction {
                Direction::TakerBuys => {
                    if mandate.reserve_asset_id != cash_asset
                        || delivery.asset_id != mandate.asset_id
                        || refund.asset_id != cash_asset
                    {
                        return Err("Taker buy claims cross the cash and securities rails".into());
                    }
                    cash = cash
                        .checked_sub(consumed)
                        .ok_or_else(|| "canonical Taker cash balance underflowed".to_string())?;
                    let value = inventory.get_mut(&mandate.asset_id).ok_or_else(|| {
                        "Taker buy asset is absent from its portfolio".to_string()
                    })?;
                    *value = value
                        .checked_add(delivery_amount)
                        .ok_or_else(|| "canonical Taker inventory overflowed".to_string())?;
                }
                Direction::TakerSells => {
                    if mandate.reserve_asset_id != mandate.asset_id
                        || refund.asset_id != mandate.asset_id
                        || delivery.asset_id != cash_asset
                    {
                        return Err("Taker sell claims cross the cash and securities rails".into());
                    }
                    let value = inventory.get_mut(&mandate.asset_id).ok_or_else(|| {
                        "Taker sell asset is absent from its portfolio".to_string()
                    })?;
                    *value = value
                        .checked_sub(consumed)
                        .ok_or_else(|| "canonical Taker inventory underflowed".to_string())?;
                    cash = cash
                        .checked_add(delivery_amount)
                        .ok_or_else(|| "canonical Taker cash balance overflowed".to_string())?;
                }
            }
            consumed_settlements = consumed_settlements
                .checked_add(1)
                .ok_or_else(|| "canonical settlement count overflowed".to_string())?;
        }
        if !claims_by_settlement.is_empty() || rpc.state_root()? != before {
            return Err("Taker portfolio has an unbound claim or stale DeFMI root".into());
        }
        Ok(json!({
            "version": 1,
            "participant_id": hex::encode(self.config.participant_id),
            "state_root": hex::encode(before),
            "cash": cash,
            "inventory": inventory.into_iter().map(|(asset_id, amount)| json!({
                "asset_id": hex::encode(asset_id),
                "amount": amount,
            })).collect::<Vec<_>>(),
            "consumed_settlements": consumed_settlements,
            "source": "defmi_final_claims_and_corporate_outbox",
            "private_openings_disclosed": false,
        }))
    }

    /// Build a hold transition from the participant's exact encrypted RFQ
    /// history and current DeFMI state.  The coordinator receives a range proof
    /// and public commitments, never the aggregate available, held, or
    /// outstanding openings.
    pub(super) fn facility_hold_evidence(
        &self,
        request: FacilityHoldEvidenceRequest,
    ) -> Result<Value, String> {
        if self.config.role != ParticipantRole::Taker {
            return Err("only a Taker participant can prove an aggregate facility hold".into());
        }
        let request_digest = fixed_hex(&request.request_digest, "outbox request digest")?;
        let summary = self
            .outbox
            .summaries()?
            .into_iter()
            .find(|entry| {
                entry.request_id == request.request_id && entry.request_digest == request_digest
            })
            .ok_or_else(|| "corporate outbox request was not found".to_string())?;
        if matches!(
            summary.state,
            OutboxState::Settled { .. }
                | OutboxState::Released { .. }
                | OutboxState::AbortedBeforeReserve { .. }
        ) {
            return Err("a finalized corporate RFQ cannot create a new facility hold".into());
        }
        let (envelope, mandate) =
            self.queued_envelope_and_mandate(&request.request_id, request_digest)?;
        let mandate_digest = mandate.digest()?;
        let rpc = docker_rpc_client(&self.config.defmi_endpoint, Duration::from_secs(30))?;
        match rpc.note_reservation_snapshot(mandate.reserve_id) {
            Ok(_) => return Err("canonical DeFMI already contains this Taker reserve".into()),
            Err(error) if error.to_ascii_lowercase().contains("not found") => {}
            Err(error) => return Err(error),
        }
        let facility_id = hash_parts(&[
            b"QOMM:DEMO:TAKER-FACILITY:v1",
            &mandate.defmi_id,
            &mandate.entity_commitment,
            &mandate.reserve_asset_id,
        ]);
        let cap_amount = {
            let state = self
                .state
                .lock()
                .map_err(|_| "participant state lock poisoned")?;
            match mandate.direction {
                Direction::TakerBuys => state.cash,
                Direction::TakerSells => state.inventory,
            }
        };
        if cap_amount == 0 {
            return Err("Taker aggregate facility cannot have an empty cap".into());
        }
        let cap_blinding =
            deterministic_scalar(&[b"QOMM:DEMO:TAKER-FACILITY-CAP-BLINDING:v1", &facility_id]);
        let key = Pedersen::new(b"qomm:defmi:v1");
        let expected_cap = key
            .commit_u64(cap_amount, &cap_blinding)
            .compress()
            .to_bytes();
        let initial_facility = rpc.credit_facility_snapshot(facility_id)?;
        if initial_facility.facility.facility_id != facility_id
            || initial_facility.facility.beneficiary_commitment != mandate.entity_commitment
            || initial_facility.facility.rail_asset_id != mandate.reserve_asset_id
            || initial_facility.facility.cap_commitment != expected_cap
        {
            return Err("canonical Taker facility differs from the queued legal entity".into());
        }

        let recipient_secret = Scalar::from(participant_handle_scalar(
            b"taker",
            &self.config.participant_id,
        ));
        let recipient_view = G * recipient_secret;
        let mut held_amount = 0_u64;
        let mut held_blinding = Scalar::ZERO;
        let mut outstanding_amount = 0_u64;
        let mut outstanding_blinding = Scalar::ZERO;
        for entry in self.outbox.summaries()? {
            let (prior_envelope, prior_mandate) =
                self.queued_envelope_and_mandate(&entry.request_id, entry.request_digest)?;
            if prior_mandate.defmi_id != mandate.defmi_id
                || prior_mandate.entity_commitment != mandate.entity_commitment
                || prior_mandate.reserve_asset_id != mandate.reserve_asset_id
            {
                continue;
            }
            let reservation = match rpc.note_reservation_snapshot(prior_mandate.reserve_id) {
                Ok(reservation) => reservation,
                Err(error) if error.to_ascii_lowercase().contains("not found") => continue,
                Err(error) => return Err(error),
            };
            let hold = rpc.credit_hold_snapshot(prior_mandate.reserve_id)?;
            if reservation.hold_id != prior_mandate.reserve_id
                || reservation.asset_id != prior_mandate.reserve_asset_id
                || reservation.amount_commitment != prior_mandate.maximum_amount_commitment
                || reservation.state_root != initial_facility.state_root
                || hold.hold_id != reservation.hold_id
                || hold.facility_id != facility_id
                || hold.query_commitment != prior_mandate.digest()?
                || hold.amount_commitment != reservation.amount_commitment
                || hold.expires_at != prior_mandate.deadline
                || hold.state_root != initial_facility.state_root
                || !reservation_and_facility_finality_agree(
                    &reservation.status,
                    reservation.settlement_digest,
                    &hold.status,
                    hold.settlement_digest,
                )
            {
                return Err("canonical Taker reservation and facility hold disagree".into());
            }
            let maximum_blinding = Scalar::from(prior_envelope.maximum_blinding);
            match reservation.status.as_str() {
                "active" => {
                    held_amount = held_amount
                        .checked_add(prior_envelope.maximum_amount)
                        .ok_or_else(|| "aggregate held amount overflowed".to_string())?;
                    held_blinding += maximum_blinding;
                }
                "released" => {}
                "consumed" => {
                    let mut after = None;
                    let mut refund = None;
                    let mut claim_root = None;
                    loop {
                        let page = rpc.note_claim_page(prior_mandate.reserve_id, after, 64)?;
                        if page.state_root != initial_facility.state_root {
                            return Err(
                                "DeFMI note claims and facility use different state roots".into()
                            );
                        }
                        match claim_root {
                            None => claim_root = Some(page.state_root),
                            Some(root) if root != page.state_root => {
                                return Err(
                                    "DeFMI note claims changed while rebuilding the facility"
                                        .into(),
                                )
                            }
                            Some(_) => {}
                        }
                        for claim in page.claims {
                            if claim.source_hold_id != prior_mandate.reserve_id
                                || claim.settlement_digest != reservation.settlement_digest
                            {
                                return Err(
                                    "canonical note claim differs from its consumed hold".into()
                                );
                            }
                            if claim.kind == NoteClaimKind::Refund
                                && refund.replace(claim).is_some()
                            {
                                return Err(
                                    "consumed Taker hold has more than one refund claim".into()
                                );
                            }
                        }
                        let Some(next) = page.next else { break };
                        if after == Some(next) {
                            return Err("note-claim pagination cursor did not advance".into());
                        }
                        after = Some(next);
                    }
                    let refund = refund
                        .ok_or_else(|| "consumed Taker hold has no refund claim".to_string())?;
                    refund.claim()?;
                    if refund.opening_envelope.recipient_view.compress()
                        != recipient_view.compress()
                    {
                        return Err("Taker refund opening belongs to another recipient".into());
                    }
                    let quorum = refund
                        .opening_envelope
                        .shares
                        .iter()
                        .take(refund.opening_envelope.threshold)
                        .map(|share| share.party)
                        .collect::<Vec<_>>();
                    let (refund_scalar, refund_blinding) = refund.opening_envelope.decrypt(
                        &recipient_secret,
                        self.note_opening_key()?.as_ref(),
                        &quorum,
                    )?;
                    let refund_amount = scalar_to_u64(refund_scalar)?;
                    if refund_amount > prior_envelope.maximum_amount
                        || key
                            .commit_u64(refund_amount, &refund_blinding)
                            .compress()
                            .to_bytes()
                            != refund.value_commitment
                    {
                        return Err("Taker refund opening differs from its final claim".into());
                    }
                    let consumed = prior_envelope.maximum_amount - refund_amount;
                    outstanding_amount = outstanding_amount
                        .checked_add(consumed)
                        .ok_or_else(|| "aggregate outstanding amount overflowed".to_string())?;
                    outstanding_blinding += maximum_blinding - refund_blinding;
                }
                _ => return Err("canonical Taker reservation has an unknown status".into()),
            }
        }
        let encumbered = held_amount
            .checked_add(outstanding_amount)
            .ok_or_else(|| "aggregate facility usage overflowed".to_string())?;
        let available_amount = cap_amount
            .checked_sub(encumbered)
            .ok_or_else(|| "canonical Taker facility exceeds its aggregate cap".to_string())?;
        let available_blinding = cap_blinding - held_blinding - outstanding_blinding;
        let canonical = rpc.credit_facility_snapshot(facility_id)?;
        if canonical != initial_facility
            || rpc.state_root()? != canonical.state_root
            || canonical.facility.available_commitment
                != key
                    .commit_u64(available_amount, &available_blinding)
                    .compress()
                    .to_bytes()
            || canonical.facility.held_commitment
                != key
                    .commit_u64(held_amount, &held_blinding)
                    .compress()
                    .to_bytes()
            || canonical.facility.outstanding_commitment
                != key
                    .commit_u64(outstanding_amount, &outstanding_blinding)
                    .compress()
                    .to_bytes()
        {
            return Err("participant reconstruction differs from canonical facility state".into());
        }
        if envelope.maximum_amount > available_amount {
            return Err("Taker RFQ exceeds the remaining legal-entity facility".into());
        }
        let amount_blinding = Scalar::from(envelope.maximum_blinding);
        let after_available = available_amount - envelope.maximum_amount;
        let after_held = held_amount
            .checked_add(envelope.maximum_amount)
            .ok_or_else(|| "post-hold aggregate amount overflowed".to_string())?;
        let after_available_blinding = available_blinding - amount_blinding;
        let after_held_blinding = held_blinding + amount_blinding;
        let mut transition = CreditFacilityTransition {
            operation_id: hash_parts(&[b"QOMM:DEMO:TAKER-HOLD-OP:v1", &mandate.reserve_id]),
            facility_id,
            hold_id: mandate.reserve_id,
            kind: CreditTransitionKind::Hold,
            query_commitment: mandate_digest,
            amount_commitment: mandate.maximum_amount_commitment,
            consumed_commitment: ZERO,
            refund_commitment: ZERO,
            before_available_commitment: canonical.facility.available_commitment,
            after_available_commitment: key
                .commit_u64(after_available, &after_available_blinding)
                .compress()
                .to_bytes(),
            before_held_commitment: canonical.facility.held_commitment,
            after_held_commitment: key
                .commit_u64(after_held, &after_held_blinding)
                .compress()
                .to_bytes(),
            before_outstanding_commitment: canonical.facility.outstanding_commitment,
            after_outstanding_commitment: canonical.facility.outstanding_commitment,
            before_sequence: canonical.facility.sequence,
            expires_at: mandate.deadline,
            settlement_digest: ZERO,
            relation_proof_digest: ZERO,
        };
        let relation_proof = CreditFacilityRelationProof::prove(
            &mut transition,
            [
                after_available,
                after_held,
                outstanding_amount,
                envelope.maximum_amount,
            ],
            [
                after_available_blinding,
                after_held_blinding,
                outstanding_blinding,
                amount_blinding,
            ],
            [0, 0],
            [Scalar::ZERO, Scalar::ZERO],
            &mut OsRng,
        )?;
        relation_proof.verify(&transition)?;
        Ok(json!({
            "version": 1,
            "participant_id": hex::encode(self.config.participant_id),
            "request_id": request.request_id,
            "request_digest": hex::encode(request_digest),
            "state_root": hex::encode(canonical.state_root),
            "transition": transition.body()?,
            "relation_proof": BASE64.encode(relation_proof.to_bytes()?),
            "private_openings_disclosed": false,
        }))
    }

    /// Convert every final entitlement addressed to this legal entity into a
    /// spendable confidential note.  This is a recipient withdrawal proof, not
    /// a second trade signature: settlement is already final and the operation
    /// cannot alter its amount or beneficiary.
    pub(super) fn claim_materializations(
        &self,
        request: ClaimMaterializationRequest,
    ) -> Result<Value, String> {
        if self.config.role != ParticipantRole::Taker {
            return Err("only a Taker participant can recover Taker settlement claims".into());
        }
        let request_digest = fixed_hex(&request.request_digest, "outbox request digest")?;
        self.queued_envelope_and_mandate(&request.request_id, request_digest)?;
        let rpc = docker_rpc_client(&self.config.defmi_endpoint, Duration::from_secs(30))?;
        let mut settlement_requests = BTreeMap::new();
        for entry in self.outbox.summaries()? {
            let (_, mandate) =
                self.queued_envelope_and_mandate(&entry.request_id, entry.request_digest)?;
            let reservation = match rpc.note_reservation_snapshot(mandate.reserve_id) {
                Ok(reservation) => reservation,
                Err(error) if error.to_ascii_lowercase().contains("not found") => continue,
                Err(error) => return Err(error),
            };
            if reservation.status == "consumed" {
                if reservation.settlement_digest == ZERO {
                    return Err("consumed Taker reservation has no settlement digest".into());
                }
                match settlement_requests
                    .insert(reservation.settlement_digest, mandate.rfq_nullifier)
                {
                    Some(existing) if existing != mandate.rfq_nullifier => {
                        return Err("one settlement digest is bound to multiple Taker RFQs".into())
                    }
                    _ => {}
                }
            }
        }
        let (view_key_id, spend_key_id) = {
            let state = self
                .state
                .lock()
                .map_err(|_| "participant state lock poisoned")?;
            (
                state
                    .key_ids
                    .get(NOTE_VIEW_KEY_PURPOSE)
                    .cloned()
                    .ok_or_else(|| "participant has no note view key".to_string())?,
                state
                    .key_ids
                    .get(NOTE_SPEND_KEY_PURPOSE)
                    .cloned()
                    .ok_or_else(|| "participant has no note spend key".to_string())?,
            )
        };
        let now = unix_seconds()?;
        let view = self
            .store
            .private_key(&view_key_id, now, false)?
            .ristretto_scalar()
            .copied()
            .ok_or_else(|| "participant note view key is not Ristretto".to_string())?;
        let spend = self
            .store
            .private_key(&spend_key_id, now, false)?
            .ristretto_scalar()
            .copied()
            .ok_or_else(|| "participant note spend key is not Ristretto".to_string())?;
        let destination = Wallet::from_parts(view, spend, self.note_opening_key()?).address;
        let recipient_secret = Scalar::from(participant_handle_scalar(
            b"taker",
            &self.config.participant_id,
        ));
        let recipient_view = G * recipient_secret;
        let recipient_encoded = recipient_view.compress().to_bytes();
        let mut root = None;
        let mut after = None;
        let mut active = Vec::new();
        loop {
            let page = rpc.note_claim_recipient_page(recipient_encoded, after, 256)?;
            match root {
                None => root = Some(page.state_root),
                Some(expected) if expected != page.state_root => {
                    return Err("DeFMI recipient claims changed during materialization".into())
                }
                Some(_) => {}
            }
            active.extend(
                page.claims
                    .into_iter()
                    .filter(|claim| claim.status == "active"),
            );
            if active.len() > 4_096 {
                return Err("active recipient claims exceed the participant bound".into());
            }
            let Some(next) = page.next else { break };
            if after == Some(next) {
                return Err("recipient-claim pagination cursor did not advance".into());
            }
            after = Some(next);
        }
        let state_root = root.unwrap_or(rpc.state_root()?);
        if rpc.state_root()? != state_root {
            return Err("DeFMI changed before recipient proofs were sealed".into());
        }
        let key = Pedersen::new(b"qomm:defmi:v1");
        let mut values = Vec::with_capacity(active.len());
        for canonical in active {
            let rfq_nullifier = *settlement_requests
                .get(&canonical.settlement_digest)
                .ok_or_else(|| {
                    "recipient claim is not bound to this Taker's settled RFQ".to_string()
                })?;
            let claim = canonical.claim()?;
            let quorum = claim
                .opening_envelope
                .shares
                .iter()
                .take(claim.opening_envelope.threshold)
                .map(|share| share.party)
                .collect::<Vec<_>>();
            let operation_id = hash_parts(&[
                b"QOMM:DEMO:TAKER-CLAIM-MATERIALIZATION:v1",
                &self.config.participant_id,
                &claim.claim_id,
            ]);
            let (materialization, proof) = materialize_claim(
                &claim,
                &key,
                PRODUCT_DVP_REMAINDER_BITS,
                rfq_nullifier,
                &recipient_secret,
                self.note_opening_key()?.as_ref(),
                &destination,
                &quorum,
                operation_id,
                &mut OsRng,
            )?;
            values.push(claim_materialization_json(
                &materialization,
                &proof,
                rfq_nullifier,
                recipient_encoded,
                &destination,
            )?);
        }
        Ok(json!({
            "version": 1,
            "participant_id": hex::encode(self.config.participant_id),
            "request_id": request.request_id,
            "request_digest": hex::encode(request_digest),
            "state_root": hex::encode(state_root),
            "materializations": values,
            "post_match_signature": false,
            "private_openings_disclosed": false,
        }))
    }
}
