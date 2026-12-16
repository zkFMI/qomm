use super::*;

impl ParticipantClient {
    pub fn new(endpoint: &str, timeout: Duration) -> Result<Self, String> {
        let authority = endpoint
            .strip_prefix("http://")
            .ok_or_else(|| {
                "participant endpoint must use http:// inside the Docker network".to_string()
            })?
            .trim_end_matches('/');
        if authority.is_empty()
            || authority.contains('/')
            || authority.contains('@')
            || !authority.contains(':')
            || timeout.is_zero()
            || timeout > Duration::from_secs(60)
        {
            return Err("participant endpoint or timeout is invalid".into());
        }
        Ok(Self {
            authority: authority.to_string(),
            timeout,
        })
    }

    pub fn snapshot(&self) -> Result<ParticipantSnapshot, String> {
        let value = self.request("GET", "/v1/snapshot", None)?;
        let participant_id = fixed_hex(
            value
                .get("participant_id")
                .and_then(Value::as_str)
                .ok_or_else(|| "participant snapshot has no participant id".to_string())?,
            "participant id",
        )?;
        let role = required_string(&value, "role")?;
        let label = required_string(&value, "label")?;
        let sequence = value
            .get("sequence")
            .and_then(Value::as_u64)
            .ok_or_else(|| "participant snapshot has no sequence".to_string())?;
        let cash = value
            .pointer("/portfolio/cash")
            .and_then(Value::as_u64)
            .ok_or_else(|| "participant snapshot has no cash balance".to_string())?;
        let inventory = value
            .pointer("/portfolio/inventory")
            .and_then(Value::as_u64)
            .ok_or_else(|| "participant snapshot has no inventory balance".to_string())?;
        let outbox_entries = value
            .pointer("/mpc_outbox/entries")
            .and_then(Value::as_array)
            .ok_or_else(|| "participant snapshot has no corporate outbox".to_string())?;
        let mut outbox_sequences = BTreeSet::new();
        for entry in outbox_entries {
            let outbox_sequence = entry
                .get("sequence")
                .and_then(Value::as_u64)
                .ok_or_else(|| "corporate outbox entry has no sequence".to_string())?;
            if !outbox_sequences.insert(outbox_sequence) {
                return Err("corporate outbox repeats a sequence".into());
            }
        }
        let corporate_outbox_next_sequence = outbox_sequences
            .last()
            .copied()
            .map(|sequence| {
                sequence
                    .checked_add(1)
                    .ok_or_else(|| "corporate outbox sequence is exhausted".to_string())
            })
            .transpose()?
            .unwrap_or(0);
        let records = value
            .pointer("/keys/keys")
            .and_then(Value::as_array)
            .ok_or_else(|| "participant snapshot has no public keys".to_string())?;
        let mut public_keys = BTreeMap::new();
        let mut pq_public_keys = BTreeMap::new();
        let mut application_keys = BTreeMap::new();
        let mut kyb_public_point = None;
        let mut note_view_public = None;
        let mut note_spend_public = None;
        let mut note_opening_public = None;
        for record in records {
            if record.get("state").and_then(Value::as_str) != Some("active") {
                continue;
            }
            let purpose = required_string(record, "purpose")?;
            let kind = required_string(record, "kind")?;
            let encoded = required_string(record, "public")?;
            let decoded = BASE64
                .decode(encoded)
                .map_err(|_| "participant public key is not base64".to_string())?;
            if let Some(base) = purpose.strip_suffix("_pq") {
                if !matches!(
                    base,
                    "admin" | "settlement" | "quote" | "mpc_input" | "emergency"
                ) || kind != "mldsa65"
                    || decoded.len() != zkfmi_crypto::suite::ML_DSA_65_PK_BYTES
                    || pq_public_keys.insert(base.to_string(), decoded).is_some()
                {
                    return Err("participant PQ key enrollment is invalid or repeated".into());
                }
                continue;
            }
            if purpose == "note_opening" {
                if kind != "x25519_mlkem768" || note_opening_public.is_some() {
                    return Err("participant hybrid note key is malformed or repeated".into());
                }
                let public: [u8; zkfmi_crypto::sealed::RECIPIENT_PUBLIC_BYTES] = decoded
                    .try_into()
                    .map_err(|_| "participant hybrid note key has wrong length")?;
                zkpi_committee::selective_disclosure::WinnerPublicKey::from_raw(&public)?;
                note_opening_public = Some(public);
                continue;
            }
            let public: [u8; 32] = decoded
                .try_into()
                .map_err(|_| "participant public key is not 32 bytes".to_string())?;
            if matches!(
                purpose.as_str(),
                "quote_application" | "settlement_application"
            ) {
                if kind != "ed25519_mldsa65"
                    || application_keys
                        .insert(
                            purpose.clone(),
                            zkpi_committee::application_crypto::VerifyingKey::from_bytes(&public)
                                .map_err(|error| error.to_string())?,
                        )
                        .is_some()
                {
                    return Err("invalid or repeated participant application enrollment".into());
                }
                continue;
            }
            if purpose == "kyb_entity" {
                if kind != "ristretto"
                    || CompressedRistretto(public).decompress().is_none()
                    || kyb_public_point.replace(public).is_some()
                {
                    return Err("participant anonymous KYB key is malformed or repeated".into());
                }
                continue;
            }
            if matches!(purpose.as_str(), "note_view" | "note_spend") {
                if kind != "ristretto" || CompressedRistretto(public).decompress().is_none() {
                    return Err(format!(
                        "participant {purpose} key is not canonical Ristretto"
                    ));
                }
                let target = if purpose == "note_view" {
                    &mut note_view_public
                } else {
                    &mut note_spend_public
                };
                if target.replace(public).is_some() {
                    return Err(format!("participant repeats its active {purpose} key"));
                }
                continue;
            }
            if kind != "ed25519" {
                return Err(format!(
                    "participant {purpose} key has unsupported kind {kind}"
                ));
            }
            VerifyingKey::from_bytes(&public)
                .map_err(|_| "participant public key is not valid Ed25519".to_string())?;
            if public_keys.insert(purpose, public).is_some() {
                return Err("participant snapshot repeats an active key purpose".into());
            }
        }
        for purpose in ["admin", "settlement", "quote", "mpc_input", "emergency"] {
            if !public_keys.contains_key(purpose) || !pq_public_keys.contains_key(purpose) {
                return Err(format!("participant snapshot has no active {purpose} key"));
            }
        }
        let kyb_public_point = kyb_public_point
            .ok_or_else(|| "participant snapshot has no anonymous KYB key".to_string())?;
        let note_opening_public =
            note_opening_public.ok_or("participant has no hybrid note opening key")?;
        let note_view_public = note_view_public
            .ok_or_else(|| "participant snapshot has no note viewing key".to_string())?;
        let note_spend_public = note_spend_public
            .ok_or_else(|| "participant snapshot has no note spending key".to_string())?;
        if value.pointer("/note_address/view").and_then(Value::as_str)
            != Some(BASE64.encode(note_view_public).as_str())
            || value
                .pointer("/note_address/opening")
                .and_then(Value::as_str)
                != Some(BASE64.encode(note_opening_public).as_str())
            || value.pointer("/note_address/spend").and_then(Value::as_str)
                != Some(BASE64.encode(note_spend_public).as_str())
        {
            return Err("participant note address differs from its active key records".into());
        }
        Ok(ParticipantSnapshot {
            participant_id,
            role,
            label,
            sequence,
            public_keys,
            pq_public_keys,
            quote_application_key: *application_keys
                .get("quote_application")
                .ok_or("missing enrolled quote application key")?,
            settlement_application_key: *application_keys
                .get("settlement_application")
                .ok_or("missing enrolled settlement application key")?,
            kyb_public_point,
            note_view_public,
            note_opening_public,
            note_spend_public,
            cash,
            inventory,
            corporate_outbox_next_sequence,
        })
    }

    /// Ask the entity-owned module to open only its aggregate economic
    /// holdings at one canonical DeFMI root. Individual claim openings and
    /// note keys never leave that module.
    pub fn canonical_portfolio(
        &self,
        snapshot: &ParticipantSnapshot,
        asset_ids: &[[u8; 32]],
    ) -> Result<CanonicalParticipantPortfolio, String> {
        if snapshot.role != "taker" || asset_ids.is_empty() || asset_ids.len() > 64 {
            return Err("canonical portfolio needs one Taker and a bounded asset set".into());
        }
        let expected = asset_ids.iter().copied().collect::<BTreeSet<_>>();
        if expected.len() != asset_ids.len() || expected.contains(&[0; 32]) {
            return Err("canonical portfolio assets are empty or repeated".into());
        }
        let value = self.request(
            "POST",
            "/v1/portfolio/canonical",
            Some(&json!({
                "asset_ids": asset_ids.iter().map(hex::encode).collect::<Vec<_>>(),
            })),
        )?;
        let participant_id = fixed_hex(
            &required_string(&value, "participant_id")?,
            "canonical portfolio participant",
        )?;
        let state_root = fixed_hex(
            &required_string(&value, "state_root")?,
            "canonical portfolio state root",
        )?;
        if participant_id != snapshot.participant_id
            || state_root == [0; 32]
            || value.get("source").and_then(Value::as_str)
                != Some("defmi_final_claims_and_corporate_outbox")
            || value
                .get("private_openings_disclosed")
                .and_then(Value::as_bool)
                != Some(false)
        {
            return Err("canonical portfolio metadata is not participant-bound".into());
        }
        let cash = value
            .get("cash")
            .and_then(Value::as_u64)
            .ok_or_else(|| "canonical portfolio has no cash balance".to_string())?;
        let consumed_settlements = value
            .get("consumed_settlements")
            .and_then(Value::as_u64)
            .ok_or_else(|| "canonical portfolio has no settlement count".to_string())?;
        let rows = value
            .get("inventory")
            .and_then(Value::as_array)
            .ok_or_else(|| "canonical portfolio has no inventory".to_string())?;
        let mut inventory = BTreeMap::new();
        for row in rows {
            let asset_id = fixed_hex(
                &required_string(row, "asset_id")?,
                "canonical portfolio inventory asset",
            )?;
            let amount = row
                .get("amount")
                .and_then(Value::as_u64)
                .ok_or_else(|| "canonical inventory row has no amount".to_string())?;
            if inventory.insert(asset_id, amount).is_some() {
                return Err("canonical portfolio repeats an inventory asset".into());
            }
        }
        if inventory.keys().copied().collect::<BTreeSet<_>>() != expected {
            return Err("canonical portfolio returned another asset set".into());
        }
        Ok(CanonicalParticipantPortfolio {
            participant_id,
            state_root,
            cash,
            inventory,
            consumed_settlements,
        })
    }

    /// Ask the legal-entity service to prove membership in the signed cohort.
    /// The response is verified locally; the participant identifier is used
    /// only to authenticate the service response and is not embedded in the
    /// proof or the later DeFMI reservation.
    pub fn kyb_presentation(
        &self,
        request: KybPresentationRequest<'_>,
    ) -> Result<KybPresentation, String> {
        let KybPresentationRequest {
            snapshot,
            registry,
            trusted_issuer,
            scope,
            context,
            required_cohort,
            now,
        } = request;
        let value = self.request(
            "POST",
            "/v1/kyb/present",
            Some(&json!({
                "registry": KybRegistryWire::from_registry(registry),
                "trusted_issuer": hex::encode(trusted_issuer.to_bytes()),
                "scope": hex::encode(scope),
                "context": hex::encode(context),
                "required_cohort": required_cohort,
            })),
        )?;
        let participant_id = fixed_hex(
            &required_string(&value, "participant_id")?,
            "KYB participant id",
        )?;
        if participant_id != snapshot.participant_id {
            return Err("KYB presentation came from another participant service".into());
        }
        let wire: KybPresentationWire = serde_json::from_value(
            value
                .get("presentation")
                .cloned()
                .ok_or_else(|| "KYB response has no presentation".to_string())?,
        )
        .map_err(|_| "KYB response presentation is not canonical".to_string())?;
        let presentation = wire.into_presentation()?;
        verify_presentation(
            &presentation,
            registry,
            trusted_issuer,
            scope,
            context,
            now,
            required_cohort,
        )
        .map_err(|error| format!("participant KYB presentation was rejected: {error:?}"))?;
        if required_string(&value, "entity_commitment")?
            != hex::encode(presentation.entity_commitment())
            || required_string(&value, "presentation_digest")? != hex::encode(presentation.digest())
            || value
                .get("raw_legal_entity_id_disclosed")
                .and_then(Value::as_bool)
                != Some(false)
        {
            return Err("participant KYB response metadata does not match its proof".into());
        }
        Ok(presentation)
    }

    pub fn entity_approval(
        &self,
        snapshot: &ParticipantSnapshot,
        domain_id: [u8; 32],
        purpose: KeyPurpose,
        statement: [u8; 32],
    ) -> Result<EntityApproval, String> {
        let purpose_name = purpose_name(purpose);
        let body = EntityApproval::signing_body(&domain_id, purpose, 1, &statement);
        let value = self.request(
            "POST",
            "/v1/sign/entity-approval",
            Some(&json!({
                "body": BASE64.encode(&body), "purpose": purpose_name,
            })),
        )?;
        let signature = hex::decode(required_string(&value, "signature")?)
            .map_err(|_| "participant approval is not hex")?;
        if signature.len() != 64 + zkfmi_crypto::suite::ML_DSA_65_SIG_BYTES {
            return Err("participant approval requires both signature components".into());
        }
        let signed = SignedBody {
            participant_id: fixed_hex(
                &required_string(&value, "participant_id")?,
                "participant id",
            )?,
            public_key: fixed_hex(&required_string(&value, "public_key")?, "public key")?,
            signature: signature[..64].to_vec(),
        };
        self.verify_signature(snapshot, purpose_name, &body, &signed)?;
        zkfmi_crypto::traits::Verifier::verify(
            &zkfmi_crypto::backend::MlDsa65Verifier,
            zkfmi_crypto::key::KeyPurpose::Attestation,
            snapshot
                .pq_public_keys
                .get(purpose_name)
                .ok_or("missing enrolled PQ purpose key")?,
            &body,
            &signature[64..],
        )
        .map_err(|error| error.to_string())?;
        Ok(EntityApproval {
            participant_id: snapshot.participant_id,
            key_purpose: purpose,
            key_epoch: 1,
            statement,
            signature,
        })
    }

    pub fn sign_maker_mandate(
        &self,
        snapshot: &ParticipantSnapshot,
        mandate: &MakerPolicyMandate,
    ) -> Result<MakerPolicyMandate, String> {
        if snapshot.role != "maker" || snapshot.participant_id == [0; 32] {
            return Err("maker mandate was routed to a non-Maker participant".into());
        }
        let body = mandate.unsigned()?;
        let signed = self.sign("policy-mandate", &body, None)?;
        self.verify_application_signature(
            snapshot,
            &snapshot.quote_application_key,
            &body,
            &signed,
        )?;
        MakerPolicyMandate::from_signed_bytes(&body, signed.signature)
    }

    pub fn sign_taker_mandate(
        &self,
        snapshot: &ParticipantSnapshot,
        mandate: &TakerExecutionMandate,
    ) -> Result<TakerExecutionMandate, String> {
        if snapshot.role != "taker" || snapshot.participant_id == [0; 32] {
            return Err("taker mandate was routed to a non-Taker participant".into());
        }
        let body = mandate.unsigned()?;
        let signed = self.sign("execution-mandate", &body, None)?;
        self.verify_application_signature(
            snapshot,
            &snapshot.settlement_application_key,
            &body,
            &signed,
        )?;
        TakerExecutionMandate::from_signed_bytes(&body, signed.signature)
    }

    pub fn create_standing_pool_spend(
        &self,
        snapshot: &ParticipantSnapshot,
        asset_id: [u8; 32],
        source_note_id: [u8; 32],
        pool_id: [u8; 32],
        maximum_amount_commitment: [u8; 32],
    ) -> Result<StandingPoolSpendEvidence, String> {
        if snapshot.role != "maker" {
            return Err("standing-pool spend was routed to a non-Maker participant".into());
        }
        let value = self.request(
            "POST",
            "/v1/notes/standing-pool-spend",
            Some(&json!({
                "asset_id": hex::encode(asset_id),
                "source_note_id": hex::encode(source_note_id),
                "pool_id": hex::encode(pool_id),
                "maximum_amount_commitment": hex::encode(maximum_amount_commitment),
            })),
        )?;
        let participant_id = fixed_hex(
            &required_string(&value, "participant_id")?,
            "standing-pool participant id",
        )?;
        let state_root = fixed_hex(
            &required_string(&value, "state_root")?,
            "standing-pool state root",
        )?;
        let returned_asset =
            fixed_hex(&required_string(&value, "asset_id")?, "standing-pool asset")?;
        if participant_id != snapshot.participant_id
            || returned_asset != asset_id
            || value.get("secrets_disclosed").and_then(Value::as_bool) != Some(false)
        {
            return Err("standing-pool proof came from another participant or asset".into());
        }
        let ring = value
            .get("ring")
            .and_then(Value::as_array)
            .ok_or_else(|| "standing-pool proof has no ring".to_string())?
            .iter()
            .map(|entry| {
                fixed_hex(
                    entry
                        .as_str()
                        .ok_or_else(|| "standing-pool ring member is not hex".to_string())?,
                    "standing-pool ring member",
                )
            })
            .collect::<Result<Vec<_>, _>>()?;
        if ring.len() < 2
            || !ring.len().is_power_of_two()
            || !ring.contains(&source_note_id)
            || ring.windows(2).any(|pair| pair[0] >= pair[1])
        {
            return Err("standing-pool proof ring is incomplete or non-canonical".into());
        }
        let proof_wire = BASE64
            .decode(required_string(&value, "proof")?)
            .map_err(|_| "standing-pool proof is not base64".to_string())?;
        let proof = decode_spend_proof(&proof_wire)?;
        if required_string(&value, "proof_digest")? != hex::encode(proof.digest()) {
            return Err("standing-pool proof digest differs from its complete wire".into());
        }
        let outputs = value
            .get("outputs")
            .and_then(Value::as_array)
            .ok_or_else(|| "standing-pool proof has no outputs".to_string())?
            .iter()
            .map(NoteOutput::from_body)
            .collect::<Result<Vec<_>, _>>()?;
        if outputs.len() != 2
            || outputs[0].asset_id != asset_id
            || outputs[0].lock_id != pool_id
            || outputs[0].value_commitment != maximum_amount_commitment
            || outputs[1].asset_id != asset_id
            || outputs[1].lock_id != [0; 32]
        {
            return Err("standing-pool proof outputs differ from the signed parent".into());
        }
        let context = hex::decode(required_string(&value, "context")?)
            .map_err(|_| "standing-pool proof context is not hex".to_string())?;
        let expected_context = [b"QOMM:DEMO:STANDING-POOL-SPEND:v1".as_slice(), &pool_id].concat();
        if context != expected_context {
            return Err("standing-pool proof uses another transcript context".into());
        }
        Ok(StandingPoolSpendEvidence {
            participant_id,
            state_root,
            asset_id,
            ring,
            proof,
            outputs,
            context,
        })
    }

    /// Ask the entity-owned wallet to merge several anonymous unlocked notes.
    /// The coordinator receives complete spend proofs and commitments, but no
    /// value opening and not even the merged wallet balance.
    pub fn create_note_consolidation(
        &self,
        snapshot: &ParticipantSnapshot,
        asset_id: [u8; 32],
        consolidation_id: [u8; 32],
        minimum_amount: u64,
    ) -> Result<Option<NoteConsolidationEvidence>, String> {
        if !matches!(snapshot.role.as_str(), "maker" | "taker")
            || asset_id == [0; 32]
            || consolidation_id == [0; 32]
            || minimum_amount == 0
        {
            return Err("note consolidation has no eligible participant or scope".into());
        }
        let value = self.request(
            "POST",
            "/v1/notes/consolidation",
            Some(&json!({
                "asset_id": hex::encode(asset_id),
                "consolidation_id": hex::encode(consolidation_id),
                "minimum_amount": minimum_amount,
            })),
        )?;
        let participant_id = fixed_hex(
            &required_string(&value, "participant_id")?,
            "note-consolidation participant id",
        )?;
        let state_root = fixed_hex(
            &required_string(&value, "state_root")?,
            "note-consolidation state root",
        )?;
        let returned_asset = fixed_hex(
            &required_string(&value, "asset_id")?,
            "note-consolidation asset",
        )?;
        let returned_id = fixed_hex(
            &required_string(&value, "consolidation_id")?,
            "note-consolidation id",
        )?;
        let needed = value
            .get("needed")
            .and_then(Value::as_bool)
            .ok_or_else(|| "note-consolidation response has no decision".to_string())?;
        if participant_id != snapshot.participant_id
            || returned_asset != asset_id
            || returned_id != consolidation_id
            || value.get("secrets_disclosed").and_then(Value::as_bool) != Some(false)
            || value.get("total").is_some()
        {
            return Err("note-consolidation proof came from another participant or scope".into());
        }
        if !needed {
            if value.get("spends").is_some() || value.get("consolidated_output").is_some() {
                return Err("unneeded note consolidation returned spend material".into());
            }
            return Ok(None);
        }
        let spend_values = value
            .get("spends")
            .and_then(Value::as_array)
            .ok_or_else(|| "note-consolidation response has no spends".to_string())?;
        if !(2..=8).contains(&spend_values.len()) {
            return Err("note consolidation is outside the atomic input bound".into());
        }
        let mut serials = BTreeSet::new();
        let mut output_ids = BTreeSet::new();
        let mut commitment_sum = RistrettoPoint::identity();
        let mut spends = Vec::with_capacity(spend_values.len());
        for (lane, entry) in spend_values.iter().enumerate() {
            let ring = entry
                .get("ring")
                .and_then(Value::as_array)
                .ok_or_else(|| "note-consolidation spend has no ring".to_string())?
                .iter()
                .map(|member| {
                    fixed_hex(
                        member.as_str().ok_or_else(|| {
                            "note-consolidation ring member is not hex".to_string()
                        })?,
                        "note-consolidation ring member",
                    )
                })
                .collect::<Result<Vec<_>, _>>()?;
            if ring.len() < 2
                || !ring.len().is_power_of_two()
                || ring.windows(2).any(|pair| pair[0] >= pair[1])
            {
                return Err("note-consolidation ring is incomplete or non-canonical".into());
            }
            let proof_wire = BASE64
                .decode(required_string(entry, "proof")?)
                .map_err(|_| "note-consolidation proof is not base64".to_string())?;
            let proof = decode_spend_proof(&proof_wire)?;
            if required_string(entry, "proof_digest")? != hex::encode(proof.digest())
                || !serials.insert(proof.serial_point.compress().to_bytes())
            {
                return Err("note-consolidation proof digest or serial is invalid".into());
            }
            let outputs = entry
                .get("outputs")
                .and_then(Value::as_array)
                .ok_or_else(|| "note-consolidation spend has no output".to_string())?
                .iter()
                .map(NoteOutput::from_body)
                .collect::<Result<Vec<_>, _>>()?;
            if outputs.len() != 1
                || outputs[0].asset_id != asset_id
                || outputs[0].lock_id != [0; 32]
                || !output_ids.insert(outputs[0].note_id)
            {
                return Err("note-consolidation spend output is incompatible".into());
            }
            commitment_sum += CompressedRistretto(outputs[0].value_commitment)
                .decompress()
                .ok_or_else(|| {
                    "note-consolidation output commitment is not canonical".to_string()
                })?;
            let context = hex::decode(required_string(entry, "context")?)
                .map_err(|_| "note-consolidation context is not hex".to_string())?;
            let expected_context = [
                b"QOMM:DEMO:NOTE-CONSOLIDATION-SPEND:v1".as_slice(),
                &consolidation_id,
                &(lane as u64).to_be_bytes(),
            ]
            .concat();
            if context != expected_context {
                return Err("note-consolidation proof uses another transcript context".into());
            }
            spends.push(NoteConsolidationSpendEvidence {
                ring,
                proof,
                outputs,
                context,
            });
        }
        let consolidated_output = NoteOutput::from_body(
            value
                .get("consolidated_output")
                .ok_or_else(|| "note-consolidation response has no final output".to_string())?,
        )?;
        if consolidated_output.asset_id != asset_id
            || consolidated_output.lock_id != [0; 32]
            || output_ids.contains(&consolidated_output.note_id)
            || consolidated_output.value_commitment != commitment_sum.compress().to_bytes()
        {
            return Err("note-consolidation final output changes the committed value".into());
        }
        Ok(Some(NoteConsolidationEvidence {
            participant_id,
            state_root,
            asset_id,
            consolidation_id,
            spends,
            consolidated_output,
        }))
    }

    pub fn create_note_reservation_spend(
        &self,
        snapshot: &ParticipantSnapshot,
        asset_id: [u8; 32],
        reserve_id: [u8; 32],
        amount: u64,
        amount_blinding: u64,
        amount_commitment: [u8; 32],
    ) -> Result<NoteReservationSpendEvidence, String> {
        if !matches!(snapshot.role.as_str(), "maker" | "taker") {
            return Err("note reservation was routed to a non-corporate participant".into());
        }
        let value = self.request(
            "POST",
            "/v1/notes/reservation-spend",
            Some(&json!({
                "asset_id": hex::encode(asset_id),
                "reserve_id": hex::encode(reserve_id),
                "amount": amount,
                "amount_blinding": amount_blinding,
                "amount_commitment": hex::encode(amount_commitment),
            })),
        )?;
        let participant_id = fixed_hex(
            &required_string(&value, "participant_id")?,
            "note-reservation participant id",
        )?;
        let state_root = fixed_hex(
            &required_string(&value, "state_root")?,
            "note-reservation state root",
        )?;
        let returned_asset = fixed_hex(
            &required_string(&value, "asset_id")?,
            "note-reservation asset",
        )?;
        let returned_reserve = fixed_hex(
            &required_string(&value, "reserve_id")?,
            "note-reservation id",
        )?;
        if participant_id != snapshot.participant_id
            || returned_asset != asset_id
            || returned_reserve != reserve_id
            || value.get("secrets_disclosed").and_then(Value::as_bool) != Some(false)
        {
            return Err("note-reservation proof came from another participant or scope".into());
        }
        let ring = value
            .get("ring")
            .and_then(Value::as_array)
            .ok_or_else(|| "note-reservation proof has no ring".to_string())?
            .iter()
            .map(|entry| {
                fixed_hex(
                    entry
                        .as_str()
                        .ok_or_else(|| "note-reservation ring member is not hex".to_string())?,
                    "note-reservation ring member",
                )
            })
            .collect::<Result<Vec<_>, _>>()?;
        if ring.len() < 2
            || !ring.len().is_power_of_two()
            || ring.windows(2).any(|pair| pair[0] >= pair[1])
        {
            return Err("note-reservation proof ring is incomplete or non-canonical".into());
        }
        let proof_wire = BASE64
            .decode(required_string(&value, "proof")?)
            .map_err(|_| "note-reservation proof is not base64".to_string())?;
        let proof = decode_spend_proof(&proof_wire)?;
        if required_string(&value, "proof_digest")? != hex::encode(proof.digest()) {
            return Err("note-reservation proof digest differs from its complete wire".into());
        }
        let outputs = value
            .get("outputs")
            .and_then(Value::as_array)
            .ok_or_else(|| "note-reservation proof has no outputs".to_string())?
            .iter()
            .map(NoteOutput::from_body)
            .collect::<Result<Vec<_>, _>>()?;
        if outputs.len() != 2
            || outputs[0].asset_id != asset_id
            || outputs[0].lock_id != reserve_id
            || outputs[0].value_commitment != amount_commitment
            || outputs[1].asset_id != asset_id
            || outputs[1].lock_id != [0; 32]
        {
            return Err("note-reservation proof outputs differ from the signed reserve".into());
        }
        let context = hex::decode(required_string(&value, "context")?)
            .map_err(|_| "note-reservation proof context is not hex".to_string())?;
        let expected_context = [
            b"QOMM:DEMO:NOTE-RESERVATION-SPEND:v1".as_slice(),
            &reserve_id,
        ]
        .concat();
        if context != expected_context {
            return Err("note-reservation proof uses another transcript context".into());
        }
        Ok(NoteReservationSpendEvidence {
            participant_id,
            state_root,
            asset_id,
            reserve_id,
            ring,
            proof,
            outputs,
            context,
        })
    }
}
