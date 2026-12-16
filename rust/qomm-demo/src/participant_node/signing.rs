use super::*;

impl ParticipantService {
    pub(super) fn sign(&self, operation: &str, request: SignRequest) -> Result<Value, String> {
        let mut body = BASE64
            .decode(request.body)
            .map_err(|_| "mandate body is not base64".to_string())?;
        if body.is_empty() || body.len() > MAX_SIGNED_BODY {
            body.fill(0);
            return Err("mandate body is empty or outside its bound".into());
        }
        let (purpose, domain) = match (self.config.role, operation) {
            (ParticipantRole::Maker, "policy-mandate") => ("quote_application", MAKER_DOMAIN),
            (ParticipantRole::Taker, "execution-mandate") => {
                ("settlement_application", TAKER_DOMAIN)
            }
            (_, "entity-approval") => {
                let purpose = request
                    .purpose
                    .as_deref()
                    .filter(|purpose| {
                        matches!(
                            *purpose,
                            "admin" | "settlement" | "quote" | "mpc_input" | "emergency"
                        )
                    })
                    .ok_or_else(|| {
                        "entity approval requires a supported purpose-specific key".to_string()
                    })?;
                (purpose, b"QOMM:DEFMI:ENTITY-SIGNATURE:v1".as_slice())
            }
            (_, "settlement") => {
                body.fill(0);
                return Err(
                    "post-match signatures are forbidden; DeFMI must execute the standing mandate"
                        .into(),
                );
            }
            _ => {
                body.fill(0);
                return Err("this participant role cannot sign that mandate".into());
            }
        };
        if !body.starts_with(domain) {
            body.fill(0);
            return Err("mandate body has the wrong canonical domain".into());
        }
        let now = unix_seconds()?;
        let key_id = {
            let state = self
                .state
                .lock()
                .map_err(|_| "participant state lock poisoned")?;
            state
                .key_ids
                .get(purpose)
                .cloned()
                .ok_or_else(|| format!("participant has no {purpose} key"))?
        };
        let key = self.store.private_key(&key_id, now, false)?;
        let (public_key, mut signature) = if operation == "entity-approval" {
            let signing = key
                .ed25519()
                .ok_or("entity approval classical key is not Ed25519")?;
            (
                signing.verifying_key().to_bytes(),
                signing.sign(&body).to_bytes().to_vec(),
            )
        } else {
            let signing = key
                .hybrid_signature()
                .ok_or("participant application key requires explicit hybrid enrollment")?;
            // A Maker mandate's digest includes its complete hybrid signature.
            // ML-DSA is randomized, so re-signing an identical policy after a
            // gateway/participant restart would name a different standing pool.
            // Persist the first signature, not the private key or the body, and
            // verify BOTH components before returning an idempotent retry.
            let signed = if operation == "policy-mandate" {
                let _guard = self
                    .state
                    .lock()
                    .map_err(|_| "participant state lock poisoned")?;
                let cache_id = Sha256::new()
                    .chain_update(b"QOMM:PARTICIPANT:POLICY-SIGNATURE:v1")
                    .chain_update((key_id.len() as u64).to_be_bytes())
                    .chain_update(key_id.as_bytes())
                    .chain_update(&body)
                    .finalize();
                let path = self
                    .config
                    .state_root
                    .join(format!("policy-signature-{}.bin", hex::encode(cache_id)));
                match fs::read(&path) {
                    Ok(bytes) => {
                        let signature = zkpi_committee::application_crypto::Signature::try_from(
                            bytes.as_slice(),
                        )
                        .map_err(|_| "stored Maker policy signature is malformed")?;
                        signing
                            .verifying_key()
                            .verify(&body, &signature)
                            .map_err(|_| "stored Maker policy signature does not verify")?;
                        signature
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                        let signature = signing.try_sign(&body)?;
                        atomic_private_write(&path, &signature.to_bytes())?;
                        fs::File::open(&self.config.state_root)
                            .and_then(|directory| directory.sync_all())
                            .map_err(|error| error.to_string())?;
                        signature
                    }
                    Err(error) => return Err(error.to_string()),
                }
            } else {
                signing.try_sign(&body)?
            };
            (signing.verifying_key().to_bytes(), signed.to_bytes())
        };
        if operation == "entity-approval" {
            use zkfmi_crypto::traits::Signer as _;
            let pq_id = self
                .state
                .lock()
                .map_err(|_| "participant state lock poisoned")?
                .key_ids
                .get(&format!("{purpose}_pq"))
                .cloned()
                .ok_or("participant has no independently enrolled PQ purpose key")?;
            let pq = self.store.private_key(&pq_id, now, false)?;
            signature.extend(
                pq.ml_dsa65()
                    .ok_or("participant PQ purpose key has wrong suite")?
                    .sign(zkfmi_crypto::key::KeyPurpose::Attestation, &body)
                    .map_err(|error| error.to_string())?,
            );
        }
        let digest = hex::encode(Sha256::digest(&body));
        body.fill(0);
        let mut state = self
            .state
            .lock()
            .map_err(|_| "participant state lock poisoned")?;
        state.sequence = state
            .sequence
            .checked_add(1)
            .ok_or_else(|| "participant sequence overflow".to_string())?;
        atomic_private_write(
            &self.state_path,
            &serde_json::to_vec_pretty(&*state).map_err(|error| error.to_string())?,
        )?;
        Ok(json!({
            "version": 1,
            "participant_id": state.participant_id,
            "role": state.role,
            "operation": operation,
            "key_id": key_id,
            "public_key": hex::encode(public_key),
            "body_sha256": digest,
            "signature": hex::encode(signature),
            "sequence": state.sequence,
            "post_match_signature": false,
        }))
    }

    pub(super) fn present_kyb(&self, request: KybPresentRequest) -> Result<Value, String> {
        let trusted = zkpi_proofs::kyb::KybIssuerKey::from_bytes(
            &hex::decode(&request.trusted_issuer)
                .map_err(|_| "malformed hybrid issuer key".to_string())?,
        )
        .map_err(|_| "trusted KYB issuer is not a hybrid key".to_string())?;
        let registry = request.registry.into_registry()?;
        let now = unix_seconds()?;
        verify_registry(&registry, &trusted, now)
            .map_err(|error| format!("KYB registry was rejected: {error:?}"))?;
        if registry.cohort != request.required_cohort {
            return Err("KYB registry does not satisfy the requested cohort".into());
        }
        let scope = bounded_hex(&request.scope, "KYB scope", 256)?;
        let context = bounded_hex(&request.context, "KYB context", 512)?;
        let (key_id, role, participant_id) = {
            let state = self
                .state
                .lock()
                .map_err(|_| "participant state lock poisoned")?;
            (
                state
                    .key_ids
                    .get(KYB_KEY_PURPOSE)
                    .cloned()
                    .ok_or_else(|| "participant has no anonymous KYB credential".to_string())?,
                state.role,
                state.participant_id.clone(),
            )
        };
        let attributes = match role {
            ParticipantRole::Maker | ParticipantRole::Taker => BusinessAttributes {
                jurisdiction: "JP".into(),
                entity_type: "regulated-dealer".into(),
                collateral_tier: 3,
            },
            ParticipantRole::MpcOperator => BusinessAttributes {
                jurisdiction: "JP".into(),
                entity_type: "regulated-infrastructure".into(),
                collateral_tier: 3,
            },
        };
        let stored = self.store.private_key(&key_id, now, false)?;
        let secret = stored
            .ristretto_scalar()
            .copied()
            .ok_or_else(|| "participant KYB credential is not a Ristretto scalar".to_string())?;
        let credential =
            KybCredential::from_secret_scalar(&participant_id, attributes, KYB_MAX_TIER, secret)
                .map_err(str::to_string)?;
        if !registry.points.contains(&credential.public_point) {
            return Err("participant KYB credential is absent from the signed cohort".into());
        }
        let presentation = present(&credential, &registry, &scope, &context, &mut OsRng)
            .map_err(str::to_string)?;
        verify_presentation(
            &presentation,
            &registry,
            &trusted,
            &scope,
            &context,
            now,
            &request.required_cohort,
        )
        .map_err(|error| format!("generated KYB presentation was rejected: {error:?}"))?;
        Ok(json!({
            "version": 1,
            "participant_id": participant_id,
            "presentation": KybPresentationWire::from_presentation(&presentation),
            "entity_commitment": hex::encode(presentation.entity_commitment()),
            "presentation_digest": hex::encode(presentation.digest()),
            "raw_legal_entity_id_disclosed": false,
        }))
    }

    /// Spend one canonical Maker-owned source note into a policy-locked parent
    /// pool without exporting the participant's view key, spend key, amount or
    /// blinding. The response contains the complete public proof so DeFMI's
    /// governance path can independently verify it before signing.
    pub(super) fn standing_pool_spend(
        &self,
        request: StandingPoolSpendRequest,
    ) -> Result<Value, String> {
        if self.config.role != ParticipantRole::Maker {
            return Err("only a Maker participant can create a standing pool".into());
        }
        let asset_id = fixed_hex(&request.asset_id, "standing-pool asset")?;
        let source_note_id = fixed_hex(&request.source_note_id, "standing-pool source note")?;
        let pool_id = fixed_hex(&request.pool_id, "standing-pool id")?;
        let maximum_amount_commitment = fixed_hex(
            &request.maximum_amount_commitment,
            "standing-pool maximum amount commitment",
        )?;
        if [asset_id, source_note_id, pool_id, maximum_amount_commitment].contains(&ZERO) {
            return Err("standing-pool request contains an empty identifier".into());
        }
        let (view_key_id, spend_key_id, participant_id) = {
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
                state.participant_id.clone(),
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
        let wallet = Wallet::from_parts(view, spend, self.note_opening_key()?);
        let rpc = docker_rpc_client(&self.config.defmi_endpoint, Duration::from_secs(30))?;
        let key = Pedersen::new(b"qomm:defmi:v1");
        let mut ledger = NoteLedger::new(key.clone(), 64);
        let mut canonical = Vec::new();
        let mut root = None;
        let mut after = None;
        loop {
            let page = rpc.note_page(asset_id, after, 256)?;
            match root {
                None => root = Some(page.state_root),
                Some(expected) if expected != page.state_root => {
                    return Err(
                        "DeFMI note pool changed while the Maker was proving ownership".into(),
                    )
                }
                Some(_) => {}
            }
            for output in page.notes {
                ledger.add(output.to_note()?);
                canonical.push(output);
            }
            match page.next {
                Some(next) if after != Some(next) => after = Some(next),
                Some(_) => return Err("DeFMI note pagination cursor did not advance".into()),
                None => break,
            }
            if canonical.len() > 16_384 {
                return Err("DeFMI note pool exceeds the participant proof bound".into());
            }
        }
        let state_root = root.ok_or_else(|| "DeFMI returned no note state root".to_string())?;
        if rpc.state_root()? != state_root {
            return Err("DeFMI note pool changed before the Maker proof was sealed".into());
        }
        let source_index = canonical
            .iter()
            .position(|output| output.note_id == source_note_id)
            .ok_or_else(|| "Maker source note is absent from DeFMI".to_string())?;
        if canonical[source_index].lock_id != ZERO
            || canonical[source_index].value_commitment != maximum_amount_commitment
        {
            return Err("Maker source note is locked or differs from the signed maximum".into());
        }
        let opening = ledger
            .scan(&wallet, &key)
            .into_iter()
            .find_map(|(index, opening)| (index == source_index).then_some(opening))
            .ok_or_else(|| "Maker cannot open the canonical source note".to_string())?;
        let decoy_index = canonical
            .iter()
            .enumerate()
            .find_map(|(index, output)| {
                (index != source_index && output.lock_id == ZERO).then_some(index)
            })
            .ok_or_else(|| "standing-pool proof has no unlocked decoy note".to_string())?;
        let mut ring = vec![source_index, decoy_index];
        ring.sort_by_key(|index| canonical[*index].note_id);
        let scalar = |label: &[u8]| {
            let mut value = Scalar::from_bytes_mod_order(
                Sha256::new()
                    .chain_update(b"QOMM:DEMO:STANDING-POOL-ADDRESS:v1")
                    .chain_update(label)
                    .chain_update(pool_id)
                    .finalize()
                    .into(),
            );
            if value == Scalar::ZERO {
                value = Scalar::ONE;
            }
            value
        };
        let covenant = Address {
            view: G * scalar(b"view"),
            spend: G * scalar(b"spend"),
            opening_public: wallet.address.opening_public,
        };
        let change_blinding = Scalar::random(&mut OsRng);
        let context = [b"QOMM:DEMO:STANDING-POOL-SPEND:v1".as_slice(), &pool_id].concat();
        let generated = ledger
            .build_spend_constrained_with_blindings(
                &ring,
                source_index,
                &opening,
                &key.g,
                &Scalar::ZERO,
                &[(covenant, opening.value), (wallet.address, 0)],
                &[opening.blinding, change_blinding],
                &[true, true],
                &context,
                &mut OsRng,
            )
            .map_err(str::to_string)?;
        let output_locks = [pool_id, ZERO];
        let projected = NoteSpend::from_verified(
            &ledger,
            &ring,
            &generated.proof,
            &generated.notes,
            asset_id,
            &vec![ZERO; ring.len()],
            ZERO,
            &output_locks,
            &context,
            &mut OsRng,
        )?;
        if projected.outputs[0].value_commitment != maximum_amount_commitment
            || projected.outputs[0].lock_id != pool_id
        {
            return Err("Maker proof did not create the signed parent commitment".into());
        }
        Ok(json!({
            "version": 1,
            "participant_id": participant_id,
            "state_root": hex::encode(state_root),
            "asset_id": hex::encode(asset_id),
            "ring": projected.ring.iter().map(hex::encode).collect::<Vec<_>>(),
            "proof": BASE64.encode(encode_spend_proof(&generated.proof)?),
            "proof_digest": hex::encode(generated.proof.digest()),
            "outputs": projected.outputs.iter().map(NoteOutput::body).collect::<Result<Vec<_>, _>>()?,
            "input_lock_id": hex::encode(ZERO),
            "context": hex::encode(context),
            "secrets_disclosed": false,
        }))
    }

    /// Merge several unlocked notes owned by this participant into one note
    /// without revealing which ring member was spent or any value opening.
    /// Every source has its own verified spend proof; DeFMI inserts only the
    /// public commitment-sum output in the same atomic transaction.
    pub(super) fn note_consolidation(
        &self,
        request: NoteConsolidationRequest,
    ) -> Result<Value, String> {
        if !matches!(
            self.config.role,
            ParticipantRole::Maker | ParticipantRole::Taker
        ) {
            return Err("only a corporate participant can consolidate notes".into());
        }
        let asset_id = fixed_hex(&request.asset_id, "consolidation asset")?;
        let consolidation_id = fixed_hex(&request.consolidation_id, "consolidation id")?;
        if asset_id == ZERO || consolidation_id == ZERO || request.minimum_amount == 0 {
            return Err("note consolidation contains an empty asset, id, or amount".into());
        }
        let (view_key_id, spend_key_id, participant_id) = {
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
                state.participant_id.clone(),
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
        let wallet = Wallet::from_parts(view, spend, self.note_opening_key()?);
        let rpc = docker_rpc_client(&self.config.defmi_endpoint, Duration::from_secs(30))?;
        let key = Pedersen::new(b"qomm:defmi:v1");
        let mut ledger = NoteLedger::new(key.clone(), 64);
        let mut canonical = Vec::new();
        let mut root = None;
        let mut after = None;
        loop {
            let page = rpc.note_page(asset_id, after, 256)?;
            match root {
                None => root = Some(page.state_root),
                Some(expected) if expected != page.state_root => {
                    return Err("DeFMI note pool changed during consolidation selection".into())
                }
                Some(_) => {}
            }
            for output in page.notes {
                ledger.add(output.to_note()?);
                canonical.push(output);
            }
            match page.next {
                Some(next) if after != Some(next) => after = Some(next),
                Some(_) => return Err("DeFMI note pagination cursor did not advance".into()),
                None => break,
            }
            if canonical.len() > 16_384 {
                return Err("DeFMI note pool exceeds the participant proof bound".into());
            }
        }
        let state_root = root.ok_or_else(|| "DeFMI returned no note state root".to_string())?;
        let mut owned = Vec::new();
        for (index, opening) in ledger.scan(&wallet, &key) {
            if !canonical
                .get(index)
                .is_some_and(|output| output.lock_id == ZERO)
            {
                continue;
            }
            let serial = defmi::notes::note_nullifier(&opening.serial)
                .compress()
                .to_bytes();
            let status = rpc.note_serial_snapshot(serial)?;
            if status.state_root != state_root {
                return Err("DeFMI changed while checking consolidation inputs".into());
            }
            if !status.spent {
                owned.push((index, opening));
            }
        }
        if owned
            .iter()
            .any(|(_, opening)| opening.value >= request.minimum_amount)
        {
            return Ok(json!({
                "version": 1,
                "participant_id": participant_id,
                "state_root": hex::encode(state_root),
                "asset_id": hex::encode(asset_id),
                "consolidation_id": hex::encode(consolidation_id),
                "needed": false,
                "secrets_disclosed": false,
            }));
        }
        owned.sort_by_key(|(index, opening)| {
            (std::cmp::Reverse(opening.value), canonical[*index].note_id)
        });
        let mut selected = Vec::new();
        let mut total = 0_u64;
        for item in owned {
            total = total
                .checked_add(item.1.value)
                .ok_or_else(|| "participant note total overflowed".to_string())?;
            selected.push(item);
            if total >= request.minimum_amount {
                break;
            }
            if selected.len() == 8 {
                break;
            }
        }
        if selected.len() < 2 || total < request.minimum_amount {
            return Err("participant total unspent notes are below the requested reserve".into());
        }
        let mut spend_values = Vec::with_capacity(selected.len());
        let mut merged_commitment = RistrettoPoint::identity();
        let mut merged_blinding = Scalar::ZERO;
        for (lane, (source_index, opening)) in selected.into_iter().enumerate() {
            let decoy_index = canonical
                .iter()
                .enumerate()
                .find_map(|(index, output)| {
                    (index != source_index && output.lock_id == ZERO).then_some(index)
                })
                .ok_or_else(|| "note consolidation has no unlocked anonymity decoy".to_string())?;
            let mut ring = vec![source_index, decoy_index];
            ring.sort_by_key(|index| canonical[*index].note_id);
            let context = [
                b"QOMM:DEMO:NOTE-CONSOLIDATION-SPEND:v1".as_slice(),
                &consolidation_id,
                &(lane as u64).to_be_bytes(),
            ]
            .concat();
            let eligibility = vec![true; ring.len()];
            let generated = ledger
                .build_spend_constrained_with_blindings(
                    &ring,
                    source_index,
                    &opening,
                    &key.g,
                    &Scalar::ZERO,
                    &[(wallet.address, opening.value)],
                    &[opening.blinding],
                    &eligibility,
                    &context,
                    &mut OsRng,
                )
                .map_err(str::to_string)?;
            let projected = NoteSpend::from_verified(
                &ledger,
                &ring,
                &generated.proof,
                &generated.notes,
                asset_id,
                &vec![ZERO; ring.len()],
                ZERO,
                &[ZERO],
                &context,
                &mut OsRng,
            )?;
            merged_commitment += projected.outputs[0].to_note()?.value_commitment;
            merged_blinding += opening.blinding;
            spend_values.push(json!({
                "ring": projected.ring.iter().map(hex::encode).collect::<Vec<_>>(),
                "proof": BASE64.encode(encode_spend_proof(&generated.proof)?),
                "proof_digest": hex::encode(generated.proof.digest()),
                "outputs": projected.outputs.iter().map(NoteOutput::body).collect::<Result<Vec<_>, _>>()?,
                "context": hex::encode(context),
            }));
        }
        let merged_note = ledger.build_note(
            &wallet.address,
            total,
            merged_commitment,
            &merged_blinding,
            &mut OsRng,
        )?;
        let consolidated_output = NoteOutput::from_note(&merged_note, asset_id, ZERO)?;
        if rpc.state_root()? != state_root {
            return Err("DeFMI changed before consolidation proofs were sealed".into());
        }
        Ok(json!({
            "version": 1,
            "participant_id": participant_id,
            "state_root": hex::encode(state_root),
            "asset_id": hex::encode(asset_id),
            "consolidation_id": hex::encode(consolidation_id),
            "needed": true,
            "spends": spend_values,
            "consolidated_output": consolidated_output.body()?,
            "secrets_disclosed": false,
        }))
    }

    /// Spend an unspent corporate note into one exact RFQ covenant. The
    /// participant, not the coordinator, selects the source note and checks its
    /// serial against canonical DeFMI state. Private note keys and the source
    /// opening never leave this service.
    pub(super) fn note_reservation_spend(
        &self,
        request: NoteReservationSpendRequest,
    ) -> Result<Value, String> {
        if !matches!(
            self.config.role,
            ParticipantRole::Maker | ParticipantRole::Taker
        ) {
            return Err("only a corporate participant can reserve a note".into());
        }
        let asset_id = fixed_hex(&request.asset_id, "reservation asset")?;
        let reserve_id = fixed_hex(&request.reserve_id, "reservation id")?;
        let amount_commitment = fixed_hex(&request.amount_commitment, "reservation amount")?;
        if asset_id == ZERO || reserve_id == ZERO || request.amount == 0 {
            return Err("note reservation contains an empty asset, id, or amount".into());
        }
        let key = Pedersen::new(b"qomm:defmi:v1");
        let amount_blinding = Scalar::from(request.amount_blinding);
        if key
            .commit_u64(request.amount, &amount_blinding)
            .compress()
            .to_bytes()
            != amount_commitment
        {
            return Err("note reservation opening differs from its signed commitment".into());
        }
        let (view_key_id, spend_key_id, participant_id) = {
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
                state.participant_id.clone(),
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
        let wallet = Wallet::from_parts(view, spend, self.note_opening_key()?);
        let rpc = docker_rpc_client(&self.config.defmi_endpoint, Duration::from_secs(30))?;
        let mut ledger = NoteLedger::new(key.clone(), 64);
        let mut canonical = Vec::new();
        let mut root = None;
        let mut after = None;
        loop {
            let page = rpc.note_page(asset_id, after, 256)?;
            match root {
                None => root = Some(page.state_root),
                Some(expected) if expected != page.state_root => {
                    return Err("DeFMI note pool changed while selecting a reserve".into())
                }
                Some(_) => {}
            }
            for output in page.notes {
                ledger.add(output.to_note()?);
                canonical.push(output);
            }
            match page.next {
                Some(next) if after != Some(next) => after = Some(next),
                Some(_) => return Err("DeFMI note pagination cursor did not advance".into()),
                None => break,
            }
            if canonical.len() > 16_384 {
                return Err("DeFMI note pool exceeds the participant proof bound".into());
            }
        }
        let state_root = root.ok_or_else(|| "DeFMI returned no note state root".to_string())?;
        let mut owned = ledger
            .scan(&wallet, &key)
            .into_iter()
            .filter(|(index, opening)| {
                canonical
                    .get(*index)
                    .is_some_and(|output| output.lock_id == ZERO)
                    && opening.value >= request.amount
            })
            .collect::<Vec<_>>();
        owned.sort_by_key(|(index, opening)| (opening.value, canonical[*index].note_id));
        let mut source = None;
        for (index, opening) in owned {
            let serial_point = defmi::notes::note_nullifier(&opening.serial)
                .compress()
                .to_bytes();
            let status = rpc.note_serial_snapshot(serial_point)?;
            if status.state_root != state_root {
                return Err("DeFMI changed while checking the source-note serial".into());
            }
            if !status.spent {
                source = Some((index, opening));
                break;
            }
        }
        let (source_index, source_opening) = source.ok_or_else(|| {
            "participant has no unspent note large enough for the reserve".to_string()
        })?;
        let decoy_index = canonical
            .iter()
            .enumerate()
            .find_map(|(index, output)| {
                (index != source_index && output.lock_id == ZERO).then_some(index)
            })
            .ok_or_else(|| "note reservation has no unlocked anonymity decoy".to_string())?;
        let mut ring = vec![source_index, decoy_index];
        ring.sort_by_key(|index| canonical[*index].note_id);
        let covenant_scalar = |label: &[u8]| {
            let mut value = Scalar::from_bytes_mod_order(
                Sha256::new()
                    .chain_update(b"QOMM:DEMO:NOTE-RESERVATION-ADDRESS:v1")
                    .chain_update(label)
                    .chain_update(reserve_id)
                    .finalize()
                    .into(),
            );
            if value == Scalar::ZERO {
                value = Scalar::ONE;
            }
            value
        };
        let covenant = Address {
            view: G * covenant_scalar(b"view"),
            spend: G * covenant_scalar(b"spend"),
            opening_public: wallet.address.opening_public,
        };
        let change = source_opening
            .value
            .checked_sub(request.amount)
            .ok_or_else(|| "source note is smaller than the requested reserve".to_string())?;
        let change_blinding = Scalar::random(&mut OsRng);
        let context = [
            b"QOMM:DEMO:NOTE-RESERVATION-SPEND:v1".as_slice(),
            &reserve_id,
        ]
        .concat();
        let generated = ledger
            .build_spend_constrained_with_blindings(
                &ring,
                source_index,
                &source_opening,
                &key.g,
                &Scalar::ZERO,
                &[(covenant, request.amount), (wallet.address, change)],
                &[amount_blinding, change_blinding],
                &[true, true],
                &context,
                &mut OsRng,
            )
            .map_err(str::to_string)?;
        let projected = NoteSpend::from_verified(
            &ledger,
            &ring,
            &generated.proof,
            &generated.notes,
            asset_id,
            &vec![ZERO; ring.len()],
            ZERO,
            &[reserve_id, ZERO],
            &context,
            &mut OsRng,
        )?;
        if projected.outputs[0].value_commitment != amount_commitment
            || projected.outputs[0].lock_id != reserve_id
        {
            return Err("participant proof did not create the signed reserve covenant".into());
        }
        if rpc.state_root()? != state_root {
            return Err("DeFMI changed before the note-reservation proof was sealed".into());
        }
        Ok(json!({
            "version": 1,
            "participant_id": participant_id,
            "state_root": hex::encode(state_root),
            "asset_id": hex::encode(asset_id),
            "reserve_id": hex::encode(reserve_id),
            "ring": projected.ring.iter().map(hex::encode).collect::<Vec<_>>(),
            "proof": BASE64.encode(encode_spend_proof(&generated.proof)?),
            "proof_digest": hex::encode(generated.proof.digest()),
            "outputs": projected.outputs.iter().map(NoteOutput::body).collect::<Result<Vec<_>, _>>()?,
            "input_lock_id": hex::encode(ZERO),
            "context": hex::encode(context),
            "secrets_disclosed": false,
        }))
    }
}
