use super::*;

impl ParticipantService {
    pub(super) fn note_opening_key(
        &self,
    ) -> Result<std::sync::Arc<zkfmi_crypto::hybrid::kem::HybridKemKey>, String> {
        let key_id = self
            .state
            .lock()
            .map_err(|_| "participant state lock poisoned")?
            .key_ids
            .get(NOTE_OPENING_KEY_PURPOSE)
            .cloned()
            .ok_or("participant has no hybrid note opening key")?;
        self.store
            .private_key(&key_id, unix_seconds()?, false)?
            .hybrid_kem()
            .map(|key| key.shared_key())
            .ok_or("note opening key is not hybrid KEM".into())
    }

    pub(super) fn snapshot(&self) -> Result<Value, String> {
        let state = self
            .state
            .lock()
            .map_err(|_| "participant state lock poisoned")?;
        let keys = self.store.snapshot()?;
        let public_for = |purpose: &str| -> Result<String, String> {
            keys.keys
                .iter()
                .find(|record| record.purpose == purpose && record.state == "active")
                .map(|record| record.public.clone())
                .ok_or_else(|| format!("participant has no active {purpose} key"))
        };
        let note_view = public_for(NOTE_VIEW_KEY_PURPOSE)?;
        let note_spend = public_for(NOTE_SPEND_KEY_PURPOSE)?;
        let note_opening = public_for(NOTE_OPENING_KEY_PURPOSE)?;
        let now = unix_seconds()?;
        let outbox_entries = self.outbox.summaries()?;
        let outbox_metrics = self.outbox.metrics(now)?;
        let queued_reserves = if self.config.role == ParticipantRole::Taker {
            let settlement_public =
                self.active_application_fingerprint("settlement_application")?;
            self.queued_reserve_totals(settlement_public)?
        } else {
            QueuedReserveTotals {
                cash: state.reserved_cash,
                inventory: state.reserved_inventory,
            }
        };
        Ok(json!({
            "ok": true,
            "service": "qomm-participant-node",
            "role": state.role,
            "label": state.label,
            "participant_id": state.participant_id,
            "portfolio": {
                "cash": state.cash,
                "inventory": state.inventory,
                "reserved_cash": queued_reserves.cash,
                "reserved_inventory": queued_reserves.inventory,
            },
            "sequence": state.sequence,
            "defmi_endpoint": state.defmi_endpoint,
            "keys": {
                "version": keys.version,
                "generation": keys.generation,
                "keys": keys.keys,
            },
            "note_address": {
                "view": note_view,
                "spend": note_spend,
                "opening": note_opening,
            },
            "mpc_outbox": {
                "durable": true,
                "local_execution_fallback": false,
                "entries": outbox_entries,
                "metrics": outbox_metrics,
            },
            "post_match_signature": false,
        }))
    }

    pub(super) fn enqueue_outbox(&self, request: OutboxEnqueueRequest) -> Result<Value, String> {
        if self.config.role != ParticipantRole::Taker {
            return Err("only a Taker corporate module can enqueue an RFQ".into());
        }
        let OutboxEnqueueRequest {
            request_id,
            signed_request: encoded_request,
            expires_at,
        } = request;
        let mut signed_request = BASE64
            .decode(encoded_request)
            .map_err(|_| "outbox request is not base64".to_string())?;
        // Keep every fallible branch inside one scope, then wipe the decoded
        // request exactly once.  This covers storage, capacity and lock errors
        // as well as validation failures; none can leave the plaintext queue
        // envelope in this process after the call returns.
        let result = (|| {
            if signed_request.is_empty() || signed_request.len() > MAX_OUTBOX_REQUEST_BYTES {
                return Err("outbox request is empty or outside its fixed bound".into());
            }
            let accepted_at = unix_seconds()?;
            if expires_at <= accepted_at {
                return Err("an expired request cannot enter the MPC outbox".into());
            }
            let settlement_public =
                self.active_application_fingerprint("settlement_application")?;
            let (direction, amount, _) = Self::queued_reservation(
                &signed_request,
                &request_id,
                expires_at,
                settlement_public,
            )?;
            // Serialize the capacity check with the append. The totals are
            // derived from encrypted durable entries, so a process restart
            // cannot forget a reservation and two simultaneous RFQs cannot
            // both spend the same corporate limit.
            let state = self
                .state
                .lock()
                .map_err(|_| "participant state lock poisoned")?;
            let existing = self
                .outbox
                .summaries()?
                .into_iter()
                .any(|entry| entry.request_id == request_id);
            let mut totals = self.queued_reserve_totals(settlement_public)?;
            if !existing {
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
            if totals.cash > state.cash || totals.inventory > state.inventory {
                return Err("queued RFQs exceed the corporate cash or inventory limit".into());
            }
            let digest = Sha256::digest(&signed_request);
            let outcome = self.outbox.enqueue_first_seen(
                &request_id,
                &signed_request,
                accepted_at,
                expires_at,
            )?;
            drop(state);
            let (status, sequence) = match outcome {
                EnqueueOutcome::Enqueued { sequence } => ("enqueued", sequence),
                EnqueueOutcome::AlreadyPresent { sequence } => ("already_present", sequence),
            };
            Ok(json!({
                "version": 1,
                "participant_id": hex::encode(self.config.participant_id),
                "request_id": request_id,
                "request_digest": hex::encode(digest),
                "sequence": sequence,
                "status": status,
                "local_execution_fallback": false,
            }))
        })();
        signed_request.fill(0);
        result
    }

    pub(super) fn claim_outbox(&self, request: OutboxClaimRequest) -> Result<Value, String> {
        if self.config.role == ParticipantRole::MpcOperator {
            return Err("an MPC operator has no corporate request outbox".into());
        }
        if request.retry_after_seconds > 3_600
            || request.interval_seconds == 0
            || request.interval_seconds > 3_600
        {
            return Err("outbox retry or cover interval is outside its fixed bound".into());
        }
        let now = unix_seconds()?;
        let slot = self.outbox.claim_cover_slot(
            now,
            request.quorum_healthy,
            request.retry_after_seconds,
            request.interval_seconds,
        )?;
        let Some(slot) = slot else {
            return Ok(json!({
                "version": 1,
                "participant_id": hex::encode(self.config.participant_id),
                "action": "not_due",
                "local_execution_fallback": false,
            }));
        };
        let mut value = match slot.action {
            CoverAction::Real(mut claimed) => {
                let encoded = BASE64.encode(&claimed.signed_request);
                claimed.signed_request.fill(0);
                json!({
                    "action": "real",
                    "request_id": claimed.request_id,
                    "sequence": claimed.sequence,
                    "accepted_at": claimed.accepted_at,
                    "expires_at": claimed.expires_at,
                    "request_digest": hex::encode(claimed.request_digest),
                    "signed_request": encoded,
                    "attempt": claimed.attempt,
                })
            }
            CoverAction::Dummy => json!({"action": "dummy"}),
            CoverAction::Expire {
                request_id,
                request_digest,
            } => {
                let mut signed_request = self.outbox.signed_request(&request_id, request_digest)?;
                let encoded = BASE64.encode(&signed_request);
                signed_request.fill(0);
                json!({
                    "action": "expire",
                    "request_id": request_id,
                    "request_digest": hex::encode(request_digest),
                    "signed_request": encoded,
                })
            }
        };
        let object = value
            .as_object_mut()
            .ok_or_else(|| "outbox cover response is not an object".to_string())?;
        object.insert("version".into(), Value::from(1));
        object.insert(
            "participant_id".into(),
            Value::String(hex::encode(self.config.participant_id)),
        );
        object.insert("slot".into(), Value::from(slot.slot));
        object.insert("due_at".into(), Value::from(slot.due_at));
        object.insert("local_execution_fallback".into(), Value::Bool(false));
        Ok(value)
    }

    pub(super) fn record_outbox_admission(
        &self,
        request: OutboxAdmissionRequest,
    ) -> Result<Value, String> {
        if self.config.role == ParticipantRole::MpcOperator {
            return Err("an MPC operator has no corporate request outbox".into());
        }
        let request_digest = fixed_hex(&request.request_digest, "outbox request digest")?;
        let admitted_at = unix_seconds()?;
        self.outbox.record_mpc_admission(
            &request.request_id,
            request_digest,
            admitted_at,
            MpcAdmissionReceipt {
                committee_id: request.committee_id,
                job_id: request.job_id,
                admitted_request_digest: request_digest,
            },
        )?;
        Ok(json!({
            "version": 1,
            "participant_id": hex::encode(self.config.participant_id),
            "request_id": request.request_id,
            "request_digest": hex::encode(request_digest),
            "status": "mpc_admitted",
            "admitted_at": admitted_at,
            "local_execution_fallback": false,
        }))
    }

    /// Close a failed dispatch only after this participant module has proved
    /// from canonical DeFMI state that the signed reserve was never created.
    /// This prevents a coordinator error from pinning the corporate limit,
    /// without manufacturing a ledger receipt or releasing a real hold.
    pub(super) fn abort_outbox_before_reserve(
        &self,
        request: OutboxPreReserveAbortRequest,
    ) -> Result<Value, String> {
        if self.config.role != ParticipantRole::Taker {
            return Err("only a Taker participant can abort an unreserved RFQ".into());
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
        let settlement_public = self.active_application_fingerprint("settlement_application")?;
        let mut signed = self
            .outbox
            .signed_request(&request.request_id, request_digest)?;
        let reservation = Self::queued_reservation(
            &signed,
            &request.request_id,
            summary.expires_at,
            settlement_public,
        );
        signed.fill(0);
        let (_, _, reserve_id) = reservation?;
        let rpc = docker_rpc_client(&self.config.defmi_endpoint, Duration::from_secs(30))?;
        match rpc.note_reservation_snapshot(reserve_id) {
            Ok(_) => return Err(
                "canonical DeFMI already contains this reserve; reconcile it instead of aborting"
                    .into(),
            ),
            Err(error) if error.to_ascii_lowercase().contains("not found") => {}
            Err(error) => return Err(error),
        }
        let finalized_at = unix_seconds()?;
        self.outbox
            .record_pre_reserve_abort(&request.request_id, request_digest, finalized_at)?;
        Ok(json!({
            "version": 1,
            "participant_id": hex::encode(self.config.participant_id),
            "request_id": request.request_id,
            "request_digest": hex::encode(request_digest),
            "reserve_id": hex::encode(reserve_id),
            "state_root": hex::encode(rpc.state_root()?),
            "status": "aborted_before_reserve",
            "finalized_at": finalized_at,
            "local_execution_fallback": false,
        }))
    }

    /// Periodically close expired queue entries that never reached DeFMI.
    /// The participant reconstructs each reserve identifier from its encrypted
    /// request and checks canonical DeFMI itself; the coordinator cannot forge
    /// this terminal transition or manufacture a ledger receipt.
    pub(super) fn sweep_expired_unreserved(&self) -> Result<usize, String> {
        if self.config.role != ParticipantRole::Taker {
            return Ok(0);
        }
        let candidates = self
            .outbox
            .summaries()?
            .into_iter()
            .filter(|entry| matches!(entry.state, OutboxState::Expired { .. }))
            .map(|entry| OutboxPreReserveAbortRequest {
                request_id: entry.request_id,
                request_digest: hex::encode(entry.request_digest),
            })
            .collect::<Vec<_>>();
        let mut finalized = 0_usize;
        for request in candidates {
            let request_id = request.request_id.clone();
            let request_digest = request.request_digest.clone();
            match self.abort_outbox_before_reserve(request) {
                Ok(_) => finalized += 1,
                Err(error) if error.contains("canonical DeFMI already contains this reserve") => {
                    // A real canonical reserve must be released or settled,
                    // never relabelled as a pre-reserve abort. Reconciliation
                    // records an already terminal ledger transition and leaves
                    // an active reserve for the coordinator's release path.
                    self.reconcile_outbox(OutboxReconcileRequest {
                        request_id,
                        request_digest,
                    })?;
                }
                Err(error) => return Err(error),
            }
        }
        Ok(finalized)
    }

    /// Reconcile an uncertain coordinator response against the canonical DeFMI
    /// reservation. The caller cannot choose the hold: it is recovered from the
    /// exact participant-owned queued bytes and authenticated Taker mandate.
    pub(super) fn reconcile_outbox(
        &self,
        request: OutboxReconcileRequest,
    ) -> Result<Value, String> {
        if self.config.role != ParticipantRole::Taker {
            return Err("only a Taker participant can reconcile an RFQ outbox".into());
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
        let aborted_before_reserve =
            matches!(&summary.state, OutboxState::AbortedBeforeReserve { .. });
        let prior_terminal = match &summary.state {
            OutboxState::Settled { receipt } => Some(("consumed", receipt.clone())),
            OutboxState::Released { receipt } => Some(("released", receipt.clone())),
            _ => None,
        };
        let mut queued = self
            .outbox
            .signed_request(&request.request_id, request_digest)?;
        let envelope = serde_json::from_slice::<QueuedReservationEnvelope>(&queued)
            .map_err(|_| "queued RFQ envelope is not canonical JSON".to_string());
        queued.fill(0);
        let mut signed_mandate = envelope?.signed_taker_mandate;
        let mandate = decode_taker_mandate(&signed_mandate);
        signed_mandate.fill(0);
        let mandate = mandate?;
        if request.request_id != hex::encode(mandate.rfq_nullifier) {
            return Err("outbox request id differs from its signed RFQ nullifier".into());
        }

        let rpc = docker_rpc_client(&self.config.defmi_endpoint, Duration::from_secs(30))?;
        let reservation = match rpc.note_reservation_snapshot(mandate.reserve_id) {
            Ok(reservation) => reservation,
            Err(error) if error.contains("not found") => {
                let status = if aborted_before_reserve {
                    "aborted_before_reserve"
                } else {
                    "not_reserved"
                };
                return Ok(json!({
                    "version": 1,
                    "participant_id": hex::encode(self.config.participant_id),
                    "request_id": request.request_id,
                    "request_digest": hex::encode(request_digest),
                    "status": status,
                    "hold_id": hex::encode(mandate.reserve_id),
                    "state_root": hex::encode(rpc.state_root()?),
                    "ledger_height": 0,
                    "queue_finalized": aborted_before_reserve,
                    "local_execution_fallback": false,
                }));
            }
            Err(error) => return Err(error),
        };
        if reservation.hold_id != mandate.reserve_id
            || reservation.asset_id != mandate.reserve_asset_id
            || reservation.amount_commitment != mandate.maximum_amount_commitment
            || reservation.reserve_receipt_digest == ZERO
        {
            return Err("canonical DeFMI reservation differs from the queued mandate".into());
        }
        if reservation.status == "active" {
            return Ok(json!({
                "version": 1,
                "participant_id": hex::encode(self.config.participant_id),
                "request_id": request.request_id,
                "request_digest": hex::encode(request_digest),
                "status": "active",
                "hold_id": hex::encode(mandate.reserve_id),
                "state_root": hex::encode(reservation.state_root),
                "ledger_height": reservation.accepted_height,
                "queue_finalized": false,
                "local_execution_fallback": false,
            }));
        }
        if reservation.settlement_digest == ZERO {
            return Err("terminal DeFMI reservation has no canonical transition digest".into());
        }
        // A snapshot reports the ledger's current height, not necessarily the
        // height at which this reservation became terminal.  Preserve the first
        // participant-owned canonical receipt on retries and compare only its
        // immutable transition identity.  This makes reconciliation genuinely
        // idempotent after later unrelated DeFMI blocks are accepted.
        if let Some((expected_status, receipt)) = prior_terminal {
            if reservation.status != expected_status
                || receipt.defmi_network_id != hex::encode(mandate.defmi_id)
                || receipt.transaction_id != hex::encode(reservation.settlement_digest)
                || receipt.request_digest != request_digest
            {
                return Err("stored corporate receipt differs from canonical DeFMI".into());
            }
            return Ok(json!({
                "version": 1,
                "participant_id": hex::encode(self.config.participant_id),
                "request_id": request.request_id,
                "request_digest": hex::encode(request_digest),
                "status": reservation.status,
                "hold_id": hex::encode(mandate.reserve_id),
                "state_root": hex::encode(reservation.state_root),
                "ledger_height": receipt.ledger_height,
                "canonical_receipt": receipt,
                "queue_finalized": true,
                "local_execution_fallback": false,
            }));
        }
        let finalized_at = unix_seconds()?;
        let receipt = CanonicalReceipt {
            defmi_network_id: hex::encode(mandate.defmi_id),
            transaction_id: hex::encode(reservation.settlement_digest),
            ledger_height: reservation.accepted_height,
            request_digest,
            finalized_at,
        };
        match reservation.status.as_str() {
            "consumed" => self.outbox.record_settlement(
                &request.request_id,
                request_digest,
                receipt.clone(),
            )?,
            "released" => {
                self.outbox
                    .record_release(&request.request_id, request_digest, receipt.clone())?
            }
            _ => return Err("canonical DeFMI returned an unknown reservation state".into()),
        }
        Ok(json!({
            "version": 1,
            "participant_id": hex::encode(self.config.participant_id),
            "request_id": request.request_id,
            "request_digest": hex::encode(request_digest),
            "status": reservation.status,
            "hold_id": hex::encode(mandate.reserve_id),
            "state_root": hex::encode(reservation.state_root),
            "ledger_height": reservation.accepted_height,
            "canonical_receipt": receipt,
            "queue_finalized": true,
            "local_execution_fallback": false,
        }))
    }
}
