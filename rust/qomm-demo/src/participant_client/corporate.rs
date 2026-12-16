use super::*;

impl ParticipantClient {
    pub fn enqueue_corporate_request(
        &self,
        snapshot: &ParticipantSnapshot,
        request_id: &str,
        signed_request: &[u8],
        expires_at: u64,
    ) -> Result<OutboxEnqueueReceipt, String> {
        if !matches!(snapshot.role.as_str(), "maker" | "taker")
            || request_id.is_empty()
            || signed_request.is_empty()
        {
            return Err("corporate outbox enqueue has no eligible origin or payload".into());
        }
        let value = self.request(
            "POST",
            "/v1/outbox/requests",
            Some(&json!({
                "request_id": request_id,
                "signed_request": BASE64.encode(signed_request),
                "expires_at": expires_at,
            })),
        )?;
        let participant_id = fixed_hex(
            &required_string(&value, "participant_id")?,
            "outbox participant id",
        )?;
        let returned_id = required_string(&value, "request_id")?;
        let request_digest = fixed_hex(
            &required_string(&value, "request_digest")?,
            "outbox request digest",
        )?;
        let sequence = value
            .get("sequence")
            .and_then(Value::as_u64)
            .ok_or_else(|| "outbox response has no sequence".to_string())?;
        let status = required_string(&value, "status")?;
        if participant_id != snapshot.participant_id
            || returned_id != request_id
            || request_digest != <[u8; 32]>::from(Sha256::digest(signed_request))
            || !matches!(status.as_str(), "enqueued" | "already_present")
            || value
                .get("local_execution_fallback")
                .and_then(Value::as_bool)
                != Some(false)
        {
            return Err("corporate outbox returned another request or unsafe policy".into());
        }
        Ok(OutboxEnqueueReceipt {
            request_id: returned_id,
            request_digest,
            sequence,
            already_present: status == "already_present",
        })
    }

    pub fn create_facility_hold_evidence(
        &self,
        snapshot: &ParticipantSnapshot,
        request_id: &str,
        request_digest: [u8; 32],
    ) -> Result<FacilityHoldEvidence, String> {
        if snapshot.role != "taker" || request_id.is_empty() {
            return Err("facility hold evidence needs a Taker corporate request".into());
        }
        let value = self.request(
            "POST",
            "/v1/facility/hold-evidence",
            Some(&json!({
                "request_id": request_id,
                "request_digest": hex::encode(request_digest),
            })),
        )?;
        let participant_id = fixed_hex(
            &required_string(&value, "participant_id")?,
            "facility participant id",
        )?;
        let returned_id = required_string(&value, "request_id")?;
        let returned_digest = fixed_hex(
            &required_string(&value, "request_digest")?,
            "facility request digest",
        )?;
        let state_root = fixed_hex(
            &required_string(&value, "state_root")?,
            "facility state root",
        )?;
        if participant_id != snapshot.participant_id
            || returned_id != request_id
            || returned_digest != request_digest
            || value
                .get("private_openings_disclosed")
                .and_then(Value::as_bool)
                != Some(false)
        {
            return Err("facility hold evidence came from another participant or request".into());
        }
        let transition_value = value
            .get("transition")
            .ok_or_else(|| "facility hold evidence has no transition".to_string())?;
        let transition = credit_transition_from_body(transition_value)?;
        let proof_wire = BASE64
            .decode(required_string(&value, "relation_proof")?)
            .map_err(|_| "facility relation proof is not base64".to_string())?;
        let relation_proof = CreditFacilityRelationProof::from_bytes(&proof_wire)?;
        relation_proof.verify(&transition)?;
        Ok(FacilityHoldEvidence {
            participant_id,
            state_root,
            transition,
            relation_proof,
        })
    }

    pub fn create_claim_materializations(
        &self,
        snapshot: &ParticipantSnapshot,
        request_id: &str,
        request_digest: [u8; 32],
    ) -> Result<([u8; 32], Vec<ClaimMaterializationEvidence>), String> {
        let value = self.request(
            "POST",
            "/v1/claims/materializations",
            Some(&json!({
                "request_id": request_id,
                "request_digest": hex::encode(request_digest),
            })),
        )?;
        if fixed_hex(
            &required_string(&value, "participant_id")?,
            "claim participant id",
        )? != snapshot.participant_id
            || required_string(&value, "request_id")? != request_id
            || fixed_hex(
                &required_string(&value, "request_digest")?,
                "claim request digest",
            )? != request_digest
            || value.get("post_match_signature").and_then(Value::as_bool) != Some(false)
            || value
                .get("private_openings_disclosed")
                .and_then(Value::as_bool)
                != Some(false)
        {
            return Err("claim materializations came from another participant or request".into());
        }
        let state_root = fixed_hex(
            &required_string(&value, "state_root")?,
            "claim materialization state root",
        )?;
        let values = value
            .get("materializations")
            .and_then(Value::as_array)
            .ok_or_else(|| "claim response has no materialization array".to_string())?;
        if values.len() > 4_096 {
            return Err("claim response exceeds the participant materialization bound".into());
        }
        let expected_recipient = G * Scalar::from(participant_handle_scalar(
            b"taker",
            &snapshot.participant_id,
        ));
        let expected_view = CompressedRistretto(snapshot.note_view_public)
            .decompress()
            .ok_or_else(|| "participant note view key is not canonical".to_string())?;
        let expected_spend = CompressedRistretto(snapshot.note_spend_public)
            .decompress()
            .ok_or_else(|| "participant note spend key is not canonical".to_string())?;
        let mut evidence = Vec::with_capacity(values.len());
        let mut claims = BTreeSet::new();
        for value in values {
            let object = value
                .as_object()
                .ok_or_else(|| "claim materialization entry is not an object".to_string())?;
            let rfq_nullifier = body_hex32(object, "rfq_nullifier")?;
            let recipient_handle = CompressedRistretto(body_hex32(object, "recipient_handle")?)
                .decompress()
                .ok_or_else(|| "claim recipient handle is not canonical".to_string())?;
            let destination_value = object
                .get("destination")
                .and_then(Value::as_object)
                .ok_or_else(|| "claim materialization has no destination".to_string())?;
            let destination = Address {
                opening_public: hex::decode(
                    destination_value
                        .get("opening")
                        .and_then(Value::as_str)
                        .ok_or("claim destination lacks hybrid key")?,
                )
                .map_err(|e| e.to_string())?
                .try_into()
                .map_err(|_| "claim destination hybrid key length")?,
                view: CompressedRistretto(body_hex32(destination_value, "view")?)
                    .decompress()
                    .ok_or_else(|| "claim destination view key is not canonical".to_string())?,
                spend: CompressedRistretto(body_hex32(destination_value, "spend")?)
                    .decompress()
                    .ok_or_else(|| "claim destination spend key is not canonical".to_string())?,
            };
            if recipient_handle.compress() != expected_recipient.compress()
                || destination.view.compress() != expected_view.compress()
                || destination.spend.compress() != expected_spend.compress()
                || destination.opening_public != snapshot.note_opening_public
            {
                return Err("claim materialization changes the participant recipient".into());
            }
            let materialization_value = object
                .get("materialization")
                .and_then(Value::as_object)
                .ok_or_else(|| "claim response has no materialization body".to_string())?;
            let materialization = NoteClaimMaterialization {
                operation_id: body_hex32(materialization_value, "operation_id")?,
                claim_id: body_hex32(materialization_value, "claim_id")?,
                output: NoteOutput::from_body(
                    materialization_value
                        .get("output")
                        .ok_or_else(|| "claim materialization has no output".to_string())?,
                )?,
                ownership_proof_digest: body_hex32(
                    materialization_value,
                    "ownership_proof_digest",
                )?,
            };
            materialization.body()?;
            if !claims.insert(materialization.claim_id) {
                return Err("claim response repeats a materialization".into());
            }
            let proof_value = object
                .get("ownership_proof")
                .and_then(Value::as_object)
                .ok_or_else(|| "claim response has no ownership proof".to_string())?;
            let nonce = CompressedRistretto(body_hex32(proof_value, "nonce")?)
                .decompress()
                .ok_or_else(|| "claim ownership nonce is not canonical".to_string())?;
            let response = Option::<Scalar>::from(Scalar::from_canonical_bytes(body_hex32(
                proof_value,
                "response",
            )?))
            .ok_or_else(|| "claim ownership response is not canonical".to_string())?;
            evidence.push(ClaimMaterializationEvidence {
                rfq_nullifier,
                recipient_handle,
                destination,
                materialization,
                ownership_proof: ClaimOwnershipProof { nonce, response },
            });
        }
        Ok((state_root, evidence))
    }

    pub fn corporate_request_status(
        &self,
        snapshot: &ParticipantSnapshot,
        request_id: &str,
    ) -> Result<Option<CorporateRequestStatus>, String> {
        let value = self.request("GET", "/v1/snapshot", None)?;
        if fixed_hex(
            value
                .get("participant_id")
                .and_then(Value::as_str)
                .ok_or_else(|| "participant snapshot has no participant id".to_string())?,
            "participant id",
        )? != snapshot.participant_id
        {
            return Err("corporate outbox snapshot came from another participant".into());
        }
        let entries = value
            .pointer("/mpc_outbox/entries")
            .and_then(Value::as_array)
            .ok_or_else(|| "participant snapshot has no corporate outbox".to_string())?;
        let Some(entry) = entries
            .iter()
            .find(|entry| entry.get("request_id").and_then(Value::as_str) == Some(request_id))
        else {
            return Ok(None);
        };
        let state = entry
            .get("state")
            .and_then(|state| match state {
                Value::String(value) => Some(value.clone()),
                Value::Object(value) if value.len() == 1 => value.keys().next().cloned(),
                _ => None,
            })
            .ok_or_else(|| "corporate outbox entry has no canonical state".to_string())?;
        Ok(Some(CorporateRequestStatus {
            request_id: request_id.to_string(),
            request_digest: json_bytes32(
                entry
                    .get("request_digest")
                    .ok_or_else(|| "corporate outbox entry has no request digest".to_string())?,
                "corporate outbox request digest",
            )?,
            expires_at: entry
                .get("expires_at")
                .and_then(Value::as_u64)
                .ok_or_else(|| "corporate outbox entry has no expiry".to_string())?,
            state,
        }))
    }

    pub fn claim_corporate_cover_slot(
        &self,
        snapshot: &ParticipantSnapshot,
        quorum_healthy: bool,
        retry_after_seconds: u64,
        interval_seconds: u64,
    ) -> Result<CorporateOutboxAction, String> {
        let value = self.request(
            "POST",
            "/v1/outbox/claim",
            Some(&json!({
                "quorum_healthy": quorum_healthy,
                "retry_after_seconds": retry_after_seconds,
                "interval_seconds": interval_seconds,
            })),
        )?;
        let participant_id = fixed_hex(
            &required_string(&value, "participant_id")?,
            "outbox participant id",
        )?;
        if participant_id != snapshot.participant_id
            || value
                .get("local_execution_fallback")
                .and_then(Value::as_bool)
                != Some(false)
        {
            return Err("corporate outbox claim came from another participant".into());
        }
        let action = required_string(&value, "action")?;
        if action == "not_due" {
            return Ok(CorporateOutboxAction::NotDue);
        }
        let slot = value
            .get("slot")
            .and_then(Value::as_u64)
            .ok_or_else(|| "outbox cover response has no slot".to_string())?;
        let due_at = value
            .get("due_at")
            .and_then(Value::as_u64)
            .ok_or_else(|| "outbox cover response has no due time".to_string())?;
        match action.as_str() {
            "dummy" => Ok(CorporateOutboxAction::Dummy { slot, due_at }),
            "expire" => {
                let request_digest = fixed_hex(
                    &required_string(&value, "request_digest")?,
                    "expired outbox digest",
                )?;
                let mut signed_request = BASE64
                    .decode(required_string(&value, "signed_request")?)
                    .map_err(|_| "expired corporate request is not base64".to_string())?;
                if signed_request.is_empty()
                    || request_digest != <[u8; 32]>::from(Sha256::digest(&signed_request))
                {
                    signed_request.fill(0);
                    return Err("expired corporate request digest is invalid".into());
                }
                Ok(CorporateOutboxAction::Expire {
                    slot,
                    due_at,
                    request_id: required_string(&value, "request_id")?,
                    request_digest,
                    signed_request,
                })
            }
            "real" => {
                let mut signed_request = BASE64
                    .decode(required_string(&value, "signed_request")?)
                    .map_err(|_| "claimed corporate request is not base64".to_string())?;
                let request_digest = fixed_hex(
                    &required_string(&value, "request_digest")?,
                    "claimed request digest",
                )?;
                if signed_request.is_empty()
                    || request_digest != <[u8; 32]>::from(Sha256::digest(&signed_request))
                {
                    signed_request.fill(0);
                    return Err("claimed corporate request digest is invalid".into());
                }
                let attempt = u32::try_from(
                    value
                        .get("attempt")
                        .and_then(Value::as_u64)
                        .ok_or_else(|| "claimed request has no attempt".to_string())?,
                )
                .map_err(|_| "claimed request attempt exceeds u32".to_string())?;
                Ok(CorporateOutboxAction::Real(ClaimedCorporateRequest {
                    slot,
                    due_at,
                    request_id: required_string(&value, "request_id")?,
                    sequence: value
                        .get("sequence")
                        .and_then(Value::as_u64)
                        .ok_or_else(|| "claimed request has no sequence".to_string())?,
                    accepted_at: value
                        .get("accepted_at")
                        .and_then(Value::as_u64)
                        .ok_or_else(|| "claimed request has no acceptance time".to_string())?,
                    expires_at: value
                        .get("expires_at")
                        .and_then(Value::as_u64)
                        .ok_or_else(|| "claimed request has no expiry".to_string())?,
                    request_digest,
                    signed_request,
                    attempt,
                }))
            }
            _ => Err("corporate outbox returned an unknown action".into()),
        }
    }

    pub fn record_corporate_mpc_admission(
        &self,
        snapshot: &ParticipantSnapshot,
        request_id: &str,
        request_digest: [u8; 32],
        committee_id: &str,
        job_id: &str,
    ) -> Result<(), String> {
        let value = self.request(
            "POST",
            "/v1/outbox/mpc-admission",
            Some(&json!({
                "request_id": request_id,
                "request_digest": hex::encode(request_digest),
                "committee_id": committee_id,
                "job_id": job_id,
            })),
        )?;
        if fixed_hex(
            &required_string(&value, "participant_id")?,
            "outbox participant id",
        )? != snapshot.participant_id
            || required_string(&value, "request_id")? != request_id
            || fixed_hex(
                &required_string(&value, "request_digest")?,
                "outbox request digest",
            )? != request_digest
            || value.get("status").and_then(Value::as_str) != Some("mpc_admitted")
        {
            return Err("corporate outbox recorded another MPC admission".into());
        }
        Ok(())
    }

    pub fn abort_corporate_before_reserve(
        &self,
        snapshot: &ParticipantSnapshot,
        request_id: &str,
        request_digest: [u8; 32],
    ) -> Result<[u8; 32], String> {
        let value = self.request(
            "POST",
            "/v1/outbox/abort-before-reserve",
            Some(&json!({
                "request_id": request_id,
                "request_digest": hex::encode(request_digest),
            })),
        )?;
        if fixed_hex(
            &required_string(&value, "participant_id")?,
            "outbox participant id",
        )? != snapshot.participant_id
            || required_string(&value, "request_id")? != request_id
            || fixed_hex(
                &required_string(&value, "request_digest")?,
                "outbox request digest",
            )? != request_digest
            || value.get("status").and_then(Value::as_str) != Some("aborted_before_reserve")
            || value
                .get("local_execution_fallback")
                .and_then(Value::as_bool)
                != Some(false)
        {
            return Err("corporate outbox aborted another pre-reserve request".into());
        }
        fixed_hex(
            &required_string(&value, "state_root")?,
            "pre-reserve abort state root",
        )
    }

    pub fn reconcile_corporate_request(
        &self,
        snapshot: &ParticipantSnapshot,
        request_id: &str,
        request_digest: [u8; 32],
    ) -> Result<CorporateReconciliation, String> {
        let value = self.request(
            "POST",
            "/v1/outbox/reconcile",
            Some(&json!({
                "request_id": request_id,
                "request_digest": hex::encode(request_digest),
            })),
        )?;
        let participant_id = fixed_hex(
            &required_string(&value, "participant_id")?,
            "outbox participant id",
        )?;
        let returned_id = required_string(&value, "request_id")?;
        let returned_digest = fixed_hex(
            &required_string(&value, "request_digest")?,
            "outbox request digest",
        )?;
        let status = required_string(&value, "status")?;
        let queue_finalized = value
            .get("queue_finalized")
            .and_then(Value::as_bool)
            .ok_or_else(|| "outbox reconciliation has no finality flag".to_string())?;
        if participant_id != snapshot.participant_id
            || returned_id != request_id
            || returned_digest != request_digest
            || !matches!(
                status.as_str(),
                "not_reserved" | "active" | "consumed" | "released"
            )
            || queue_finalized != matches!(status.as_str(), "consumed" | "released")
            || value
                .get("local_execution_fallback")
                .and_then(Value::as_bool)
                != Some(false)
        {
            return Err("corporate outbox reconciliation is not bound to this request".into());
        }
        Ok(CorporateReconciliation {
            request_id: returned_id,
            request_digest: returned_digest,
            status,
            hold_id: fixed_hex(&required_string(&value, "hold_id")?, "DeFMI hold id")?,
            state_root: fixed_hex(&required_string(&value, "state_root")?, "DeFMI state root")?,
            ledger_height: value
                .get("ledger_height")
                .and_then(Value::as_u64)
                .ok_or_else(|| "outbox reconciliation has no ledger height".to_string())?,
            queue_finalized,
        })
    }

    pub(super) fn sign(
        &self,
        operation: &str,
        body: &[u8],
        purpose: Option<&str>,
    ) -> Result<SignedBody, String> {
        let value = self.request(
            "POST",
            &format!("/v1/sign/{operation}"),
            Some(&json!({
                "body": BASE64.encode(body),
                "purpose": purpose,
            })),
        )?;
        let participant_id = fixed_hex(
            &required_string(&value, "participant_id")?,
            "participant id",
        )?;
        let public_key = fixed_hex(&required_string(&value, "public_key")?, "public key")?;
        let signature = hex::decode(required_string(&value, "signature")?)
            .map_err(|_| "participant signature is not hex".to_string())?;
        zkpi_committee::application_crypto::Signature::try_from(signature.as_slice())
            .map_err(|error| error.to_string())?;
        Ok(SignedBody {
            participant_id,
            public_key,
            signature,
        })
    }

    pub(super) fn verify_application_signature(
        &self,
        snapshot: &ParticipantSnapshot,
        expected: &zkpi_committee::application_crypto::VerifyingKey,
        body: &[u8],
        signed: &SignedBody,
    ) -> Result<(), String> {
        if signed.participant_id != snapshot.participant_id
            || signed.public_key != expected.to_bytes()
        {
            return Err("application signature differs from the enrolled entity or purpose".into());
        }
        let signature =
            zkpi_committee::application_crypto::Signature::try_from(signed.signature.as_slice())
                .map_err(|error| error.to_string())?;
        expected
            .verify_strict(body, &signature)
            .map_err(|error| error.to_string())
    }

    pub(super) fn verify_signature(
        &self,
        snapshot: &ParticipantSnapshot,
        purpose: &str,
        body: &[u8],
        signed: &SignedBody,
    ) -> Result<(), String> {
        let expected = snapshot
            .public_keys
            .get(purpose)
            .ok_or_else(|| format!("participant has no {purpose} key"))?;
        if signed.participant_id != snapshot.participant_id || &signed.public_key != expected {
            return Err("participant signature came from another entity or purpose key".into());
        }
        VerifyingKey::from_bytes(expected)
            .map_err(|_| "participant public key is invalid".to_string())?
            .verify(
                body,
                &Signature::from_slice(&signed.signature).map_err(|error| error.to_string())?,
            )
            .map_err(|_| "participant service returned an invalid signature".to_string())
    }

    pub(super) fn request(
        &self,
        method: &str,
        path: &str,
        value: Option<&Value>,
    ) -> Result<Value, String> {
        let body = value
            .map(serde_json::to_vec)
            .transpose()
            .map_err(|error| error.to_string())?
            .unwrap_or_default();
        let address = self
            .authority
            .to_socket_addrs()
            .map_err(|error| error.to_string())?
            .next()
            .ok_or_else(|| format!("participant {} did not resolve", self.authority))?;
        let mut stream = TcpStream::connect_timeout(&address, self.timeout).map_err(|error| {
            format!(
                "participant {} did not accept a connection: {error}",
                self.authority
            )
        })?;
        stream
            .set_read_timeout(Some(self.timeout))
            .and_then(|_| stream.set_write_timeout(Some(self.timeout)))
            .map_err(|error| error.to_string())?;
        let request = format!(
            "{method} {path} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            self.authority,
            body.len()
        );
        stream
            .write_all(request.as_bytes())
            .and_then(|_| stream.write_all(&body))
            .and_then(|_| stream.flush())
            .map_err(|error| error.to_string())?;
        let _ = stream.shutdown(Shutdown::Write);
        let mut response = Vec::new();
        Read::by_ref(&mut stream)
            .take((MAX_HTTP_BYTES + 1) as u64)
            .read_to_end(&mut response)
            .map_err(|error| error.to_string())?;
        if response.len() > MAX_HTTP_BYTES {
            return Err("participant response exceeded its fixed bound".into());
        }
        let split = response
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .ok_or_else(|| "participant returned malformed HTTP".to_string())?;
        let head = std::str::from_utf8(&response[..split])
            .map_err(|_| "participant returned non-UTF8 HTTP headers")?;
        let status = head.lines().next().unwrap_or_default();
        let value: Value = serde_json::from_slice(&response[split + 4..])
            .map_err(|error| format!("participant returned malformed JSON: {error}"))?;
        let status_code = status
            .split_whitespace()
            .nth(1)
            .and_then(|value| value.parse::<u16>().ok())
            .ok_or_else(|| "participant returned an invalid HTTP status".to_string())?;
        if !(200..300).contains(&status_code) {
            return Err(value
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("participant rejected the request")
                .to_string());
        }
        Ok(value)
    }
}
