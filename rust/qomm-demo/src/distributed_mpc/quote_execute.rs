use super::quote_prepare::PreparedQuoteRound;
use super::*;
use crate::defmi_bootstrap::TakerNoteReservationReceipt;
use zkpi::frost;
use zkpi_committee::order::CertifiedAdmissionLane;

pub(super) struct ReservedQuoteRound {
    pub(super) admission_receipts: Vec<AdmissionAttestationWire>,
    pub(super) admission_attestations: Vec<NodeAdmissionAttestation>,
    pub(super) admission_node_keys: Vec<VerifyingKey>,
    pub(super) certified_admission: CertifiedAdmissionLane,
    pub(super) admission_wire: Vec<u8>,
    pub(super) proof_parties: Vec<HttpProofPartyClient>,
    pub(super) frost_public: frost::keys::PublicKeyPackage,
    pub(super) frost_public_sha256: String,
    pub(super) defmi_admission: Option<DefmiAdmissionReceipt>,
    pub(super) taker_note_reservation_receipt: Option<TakerNoteReservationReceipt>,
    pub(super) taker_note_reservation: Option<Value>,
}

pub(super) struct ExecutedQuoteRound {
    pub(super) execution_generation: u32,
    pub(super) receipts: Vec<ExecuteReceipt>,
    pub(super) public_results: Vec<NodePublicResultAttestation>,
    pub(super) public_result_attestations: Vec<u8>,
    pub(super) masked_key: i128,
    pub(super) persistence_sha256: BTreeMap<usize, String>,
    pub(super) references: Vec<i64>,
    pub(super) outcome: Outcome,
    pub(super) opened_cost: i128,
    pub(super) opened_winner: usize,
    pub(super) verified: bool,
    pub(super) detail: String,
    pub(super) filled: bool,
}

impl DistributedMpcEngine {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn admit_and_reserve_quote_round(
        &mut self,
        request: &Request,
        prepared: &PreparedQuoteRound,
        corporate_reserve_active: &mut bool,
        corporate_identity: &mut Option<(String, [u8; 32])>,
    ) -> Result<ReservedQuoteRound, String> {
        let prepared_requests = &prepared.prepared_requests;
        let admission = &prepared.admission;
        let wall_now = prepared.wall_now;
        let corporate_dispatch = &prepared.corporate_dispatch;
        // Phase 1: every node commits to its node-local input digest and the
        // same ordered legal-entity claim. No plaintext MPC input is sent yet.
        let admission_receipts = thread::scope(|scope| {
            let mut handles = Vec::with_capacity(self.n_parties);
            for (node, (endpoint, (_, request))) in self
                .endpoints
                .iter()
                .zip(prepared_requests.iter())
                .enumerate()
            {
                let timeout = self.timeout;
                let request = request.clone();
                handles.push(scope.spawn(move || {
                    let value = endpoint.post(
                        "/v1/admit",
                        &serde_json::to_value(request).map_err(|error| error.to_string())?,
                        timeout,
                    )?;
                    serde_json::from_value::<AdmissionAttestationWire>(value).map_err(|error| {
                        format!("MPC node {node} returned an invalid admission: {error}")
                    })
                }));
            }
            handles
                .into_iter()
                .map(|handle| {
                    handle
                        .join()
                        .map_err(|_| "distributed MPC admission client panicked".to_string())?
                })
                .collect::<Result<Vec<_>, String>>()
        })?;
        if admission_receipts.len() != self.n_parties {
            return Err("distributed MPC returned an incomplete admission set".into());
        }
        let (admission_attestations, admission_node_keys) = admission_receipts
            .iter()
            .map(decode_admission_receipt)
            .collect::<Result<Vec<_>, String>>()?
            .into_iter()
            .unzip::<_, _, Vec<_>, Vec<_>>();
        let certified_admission =
            verify_admission_lane(&admission_attestations, &admission_node_keys)?;
        if certified_admission.slot != admission.envelope.slot
            || certified_admission.sequence != admission.envelope.sequence
            || certified_admission.ticket_id
                != decode_hex32(&admission.envelope.ticket_id, "admission ticket")?
            || certified_admission.claim_digest != admission.mandate_digest
            || certified_admission.order_digest
                != decode_hex32(&admission.envelope.order_digest, "admission order")?
        {
            return Err("MPC nodes certified another admission claim or order".into());
        }
        let admission_wire = encode_admission_attestations(&admission_attestations)?;
        // Phase 2 is the DeFMI reservation boundary. The admission population
        // above is already fixed; authoritative reservation receipts are
        // attached here before phase 3 is allowed to reveal any node input.
        // Establish the one durable 3-of-7 key before reserving.  The same
        // public package must authorize each reserve zkPI and the later final
        // settlement; a coordinator cannot switch committees after matching.
        let frost_session: [u8; 32] = Sha256::new()
            .chain_update(b"QOMM:DEMO:FROST-COMMITTEE:v1")
            .chain_update(self.source_sha256.as_bytes())
            .finalize()
            .into();
        let mut proof_parties = self
            .endpoints
            .iter()
            .cloned()
            .map(|endpoint| HttpProofPartyClient::new(endpoint, self.timeout))
            .collect::<Vec<_>>();
        let frost_public = match self.frost_public.clone() {
            Some(public) => public,
            None => distributed_frost_setup(&mut proof_parties, frost_session)?,
        };
        let frost_public_sha256 = hex::encode(Sha256::digest(
            frost_public
                .serialize()
                .map_err(|_| "FROST public package serialization failed")?,
        ));
        // The admission batch is part of the durable RFQ identity.  A queued
        // request must therefore keep the deadline that the Taker signed;
        // deriving a fresh wall-clock deadline on every replay would change
        // the batch statement and turn an otherwise exact retry into a scope
        // reuse attempt.  Cover traffic has no signed mandate and is not
        // durably replayed, so it retains the bounded live-session deadline.
        let admission_expires_at = admission
            .taker_mandate
            .as_ref()
            .map(|mandate| mandate.deadline)
            .unwrap_or_else(|| wall_now.saturating_add(3_590));
        let defmi_admission: Option<DefmiAdmissionReceipt> = match self.defmi_market.as_mut() {
            Some(market) => match market.register_admission(
                &admission_attestations,
                &admission_node_keys,
                admission_expires_at,
            ) {
                Ok(receipt) => Some(receipt),
                Err(error) => {
                    // No Taker reserve has been submitted at this point. A
                    // stale admission cursor or other terminal DeFMI rejection
                    // must not leave the entity-owned outbox dispatching until
                    // its one-hour deadline. The participant module performs
                    // its own canonical non-existence read before freeing the
                    // corporate cap; if that read is uncertain, the queue stays
                    // durable for reconciliation instead.
                    if let Some((request_id, request_digest, _, _)) = corporate_dispatch.as_ref() {
                        let signer = self.pretrade_signer.as_ref().ok_or_else(|| {
                            "failed corporate admission lost its participant module".to_string()
                        })?;
                        match signer.client.abort_corporate_before_reserve(
                        &signer.snapshot,
                        request_id,
                        *request_digest,
                    ) {
                        Ok(state_root) => {
                            return Err(format!(
                                "{error}; corporate RFQ was finalized before reserve at DeFMI state {}",
                                hex::encode(state_root)
                            ))
                        }
                        Err(abort_error) => {
                            return Err(format!(
                                "{error}; pre-reserve reconciliation did not finalize the corporate RFQ: {abort_error}"
                            ))
                        }
                    }
                    }
                    return Err(error);
                }
            },
            None => None,
        };

        // A real request cannot reveal any MP-SPDZ input until the Taker's
        // exact maximum has become an active anonymous covenant on DeFMI. The
        // same fixed admission lane and signed mandate bind both operations.
        let taker_note_reservation_receipt = if request.is_real == 1 {
            let signer = self.pretrade_signer.as_ref().ok_or_else(|| {
                "real MPC execution has no entity-owned Taker participant".to_string()
            })?;
            let market = self.defmi_market.as_ref().ok_or_else(|| {
                "real MPC execution has no authoritative DeFMI market".to_string()
            })?;
            let mandate = admission
                .taker_mandate
                .as_ref()
                .ok_or_else(|| "real admission omitted its signed Taker mandate".to_string())?;
            let receipt = defmi_admission
                .as_ref()
                .ok_or_else(|| "real admission has no canonical DeFMI batch receipt".to_string())?;
            let (corporate_request_id, corporate_request_digest) = corporate_dispatch
                .as_ref()
                .map(|(request_id, request_digest, _, _)| (request_id.as_str(), *request_digest))
                .ok_or_else(|| {
                    "real MPC execution has no participant-owned corporate RFQ".to_string()
                })?;
            let reserved = match market.reserve_taker_note(
                &signer.client,
                &signer.snapshot,
                corporate_request_id,
                corporate_request_digest,
                mandate,
                admission.maximum_amount,
                admission.maximum_blinding,
                &certified_admission,
                receipt,
                &signer.presentation,
                &signer.registry,
                &signer.trusted_issuer,
                &signer.identity_scope,
                &signer.identity_context,
                &signer.required_cohort,
                &mut proof_parties,
                &frost_public,
                wall_now,
            ) {
                Ok(reserved) => reserved,
                Err(error) => {
                    // Admission is public traffic, but no MPC input has been
                    // revealed and no usable Taker reserve receipt exists.
                    // Release the entity-owned queue cap only after the
                    // participant module confirms the hold is absent.  If a
                    // concurrent/uncertain reserve exists, its reconciliation
                    // fails closed and the durable queue remains intact.
                    if let Some((request_id, request_digest, _, _)) = corporate_dispatch.as_ref() {
                        match signer.client.abort_corporate_before_reserve(
                            &signer.snapshot,
                            request_id,
                            *request_digest,
                        ) {
                            Ok(state_root) => {
                                return Err(format!(
                                "{error}; corporate RFQ was finalized before reserve at DeFMI state {}",
                                hex::encode(state_root)
                            ));
                            }
                            Err(abort_error) => {
                                return Err(format!(
                                "{error}; pre-reserve reconciliation did not finalize the corporate RFQ: {abort_error}"
                            ));
                            }
                        }
                    }
                    return Err(error);
                }
            };
            *corporate_reserve_active = corporate_dispatch.is_some();
            *corporate_identity = corporate_dispatch
                .as_ref()
                .map(|(request_id, request_digest, _, _)| (request_id.clone(), *request_digest));
            Some(reserved)
        } else {
            None
        };
        let taker_note_reservation = taker_note_reservation_receipt.as_ref().map(|reserved| {
            json!({
                "facility_id": hex::encode(reserved.facility_id),
                "reserve_id": hex::encode(reserved.reservation.hold_id),
                "escrow_note_id": hex::encode(reserved.reservation.escrow_note_id),
                "asset_id": hex::encode(reserved.reservation.asset_id),
                "status": reserved.reservation.status,
                "reserve_receipt_digest": hex::encode(reserved.reserve_receipt_digest),
                "state_root": hex::encode(reserved.reservation.state_root),
            })
        });

        Ok(ReservedQuoteRound {
            admission_receipts,
            admission_attestations,
            admission_node_keys,
            certified_admission,
            admission_wire,
            proof_parties,
            frost_public,
            frost_public_sha256,
            defmi_admission,
            taker_note_reservation_receipt,
            taker_note_reservation,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn execute_mpc_round(
        &mut self,
        policies: &[Policy],
        request: &Request,
        settlement: &MpcSettlementInputs,
        prepared_requests: Vec<(String, AdmitRequest)>,
        admission_receipts: Vec<AdmissionAttestationWire>,
        prepared: &PreparedQuoteRound,
        reserved: &ReservedQuoteRound,
    ) -> Result<ExecutedQuoteRound, String> {
        let corporate_dispatch = &prepared.corporate_dispatch;
        let round_id = &prepared.round_id;
        let now = prepared.now;
        let mask = prepared.mask;
        let fill_mask = prepared.fill_mask;
        let admission = &prepared.admission;
        let admission_attestations = &reserved.admission_attestations;
        let admission_node_keys = &reserved.admission_node_keys;
        let certified_admission = &reserved.certified_admission;
        // Phase 3: execute only against the exact durable admission receipt
        // returned by that node. A coordinator cannot swap another RFQ or
        // another node-local share after a reservation succeeds.
        let execution_generation = corporate_dispatch
            .as_ref()
            .map(|(_, _, _, attempt)| *attempt)
            .unwrap_or(1);
        self.progress.stage("mpc");
        let receipts = thread::scope(|scope| {
            let mut handles = Vec::with_capacity(self.n_parties);
            for (node, ((endpoint, (input, admitted)), certified_admission)) in self
                .endpoints
                .iter()
                .zip(prepared_requests)
                .zip(admission_receipts)
                .enumerate()
            {
                let timeout = self.timeout;
                handles.push(scope.spawn(move || {
                    let request = ExecuteRequest {
                        version: admitted.version,
                        node: admitted.node,
                        round_id: admitted.round_id,
                        source_sha256: admitted.source_sha256,
                        public_market_time: admitted.public_market_time,
                        input_sha256: admitted.input_sha256,
                        input,
                        execution_generation,
                        admission: admitted.admission,
                        certified_admission,
                    };
                    let value = endpoint.post(
                        "/v1/execute",
                        &serde_json::to_value(request).map_err(|error| error.to_string())?,
                        timeout,
                    )?;
                    serde_json::from_value::<ExecuteReceipt>(value).map_err(|error| {
                        format!("MPC node {node} returned an invalid receipt: {error}")
                    })
                }));
            }
            handles
                .into_iter()
                .map(|handle| {
                    handle
                        .join()
                        .map_err(|_| "distributed MPC node client panicked".to_string())?
                })
                .collect::<Result<Vec<_>, String>>()
        })?;
        if receipts.len() != self.n_parties {
            return Err("distributed MPC returned an incomplete receipt set".into());
        }
        for (node, receipt) in receipts.iter().enumerate() {
            if receipt.version != PROTOCOL_VERSION
                || receipt.node != node
                || receipt.round_id != *round_id
                || receipt.source_sha256 != self.source_sha256
                || receipt.public_market_time != now
                || receipt.input_sha256 != receipt.admission.batch_digest
                || decode_admission_receipt(&receipt.admission)?.0 != admission_attestations[node]
            {
                return Err(format!(
                    "MPC node {node} returned a receipt for another execution or admission"
                ));
            }
        }
        let public_results = receipts
            .iter()
            .enumerate()
            .map(|(node, receipt)| {
                let identity = decode_hex32(
                    &receipt.result_identity_public,
                    "MPC public-result identity",
                )?;
                if identity != admission_node_keys[node].to_bytes() {
                    return Err(format!(
                        "MPC node {node} changed identity between admission and result"
                    ));
                }
                let raw = hex::decode(&receipt.public_result_attestation)
                    .map_err(|_| "MPC public-result attestation is not hexadecimal".to_string())?;
                let value = decode_node_public_result_attestation(&raw)?;
                if usize::from(value.node) != node
                    || value.masked_key != receipt.masked_key
                    || value.masked_fill != receipt.masked_fill
                    || value.batch_digest
                        != decode_hex32(&receipt.input_sha256, "MPC input digest")?
                    || !value.verify(&admission_node_keys[node])
                {
                    return Err(format!(
                        "MPC node {node} signed another public result or input batch"
                    ));
                }
                Ok(value)
            })
            .collect::<Result<Vec<_>, String>>()?;
        let certified_result = verify_public_result_lane(
            &public_results,
            admission_node_keys,
            decode_hex32(&admission.envelope.order_digest, "admission order")?,
        )?;
        if certified_result.slot != certified_admission.slot
            || certified_result.sequence != certified_admission.sequence
            || certified_result.cluster_digest != certified_admission.cluster_digest
            || certified_result.round_digest != decode_hex32(round_id, "distributed MPC round")?
        {
            return Err("signed public MPC result differs from its admitted RFQ lane".into());
        }
        let public_result_attestations = encode_public_result_attestations(&public_results)?;
        let masked = receipts
            .iter()
            .map(|receipt| receipt.masked_key)
            .collect::<BTreeSet<_>>();
        if masked.len() != 1 {
            return Err(format!(
                "the distributed MPC nodes disagreed on the public masked result: {masked:?}"
            ));
        }
        let masked_key = *masked.iter().next().expect("one masked result");
        let masked_fills = receipts
            .iter()
            .map(|receipt| receipt.masked_fill)
            .collect::<BTreeSet<_>>();
        if masked_fills.len() != 1 {
            return Err(format!(
                "the distributed MPC nodes disagreed on the public masked fill: {masked_fills:?}"
            ));
        }
        let masked_fill = *masked_fills.iter().next().expect("one masked fill");
        let persistence_sha256 = receipts
            .iter()
            .map(|receipt| (receipt.node, receipt.persistence_sha256.clone()))
            .collect::<BTreeMap<_, _>>();
        let references = self
            .references
            .iter()
            .map(|value| *value as i64)
            .collect::<Vec<_>>();
        let outcome: Outcome = evaluate(policies, request, &references, now);
        let opened_key = masked_key
            .checked_sub(i128::from(mask))
            .ok_or_else(|| "masked result underflowed its Taker mask".to_string())?;
        let (opened_cost, opened_winner) = unpack_key(opened_key, self.config.n_mm);
        let (verified, detail, filled) = verify_masked_execution(
            &outcome,
            request,
            settlement.user_limit,
            MaskedExecutionOpening {
                padded_makers: self.config.n_mm,
                masked_key,
                key_mask: mask,
                masked_fill,
                fill_mask,
            },
        )?;
        Ok(ExecutedQuoteRound {
            execution_generation,
            receipts,
            public_results,
            public_result_attestations,
            masked_key,
            persistence_sha256,
            references,
            outcome,
            opened_cost,
            opened_winner,
            verified,
            detail,
            filled,
        })
    }
}
