use super::*;

pub(super) struct PreparedQuoteRound {
    pub(super) wall_now: u64,
    pub(super) signed_maker_mandates: Vec<Vec<u8>>,
    pub(super) maker_state_reconciliation: Option<Value>,
    pub(super) admission: PreparedAdmission,
    pub(super) corporate_dispatch: Option<(String, [u8; 32], u64, u32)>,
    pub(super) now: i64,
    pub(super) round_slot: u64,
    pub(super) mask: u64,
    pub(super) node_shares: BTreeMap<usize, Vec<String>>,
    pub(super) fill_mask: u64,
    pub(super) input_count: u64,
    pub(super) round_id: String,
    pub(super) started: Instant,
    pub(super) prepared_requests: Vec<(String, AdmitRequest)>,
}

impl DistributedMpcEngine {
    pub(super) fn prepare_quote_round(
        &mut self,
        policies: &[Policy],
        request: &Request,
        settlement: &MpcSettlementInputs,
        corrupt: &[usize],
    ) -> Result<PreparedQuoteRound, String> {
        let mut preclaimed_replay = self.preclaimed_replay.take();
        if !corrupt.is_empty() {
            return Err("the Docker MPC path refuses synthetic in-process corruption; stop a real node container to test failure".into());
        }
        let wall_now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| "distributed settlement time is before Unix epoch")?
            .as_secs();
        let fresh_market_time = market_time_for_execution(wall_now, None)?;
        if request.is_real == 1 && preclaimed_replay.is_none() {
            let next_sequence = {
                let signer = self.pretrade_signer.as_ref().ok_or_else(|| {
                    "a real distributed RFQ has no corporate participant module".to_string()
                })?;
                let current = signer.client.snapshot()?;
                if current.participant_id != signer.snapshot.participant_id
                    || current.role != "taker"
                {
                    return Err("Taker participant identity changed before RFQ allocation".into());
                }
                current.corporate_outbox_next_sequence
            };
            self.served = self.served.max(next_sequence);
        }
        let signed_maker_mandates = if self.pretrade_signer.is_some() {
            self.checked_maker_mandates(policies, settlement, wall_now)?
        } else {
            Vec::new()
        };
        // Before any admission or reserve, every MPC node's resident Maker
        // state must open the canonical DeFMI pool notes this RFQ can
        // allocate from.  Nothing there reveals an opening to the gateway.
        // That reconciliation needs every node, so it runs only after the
        // signed RFQ is durable in the corporate outbox (below): a request
        // signed while the committee is unavailable is accepted into the
        // queue and executed by the replay ticker once the committee is
        // back, instead of being refused before it was ever recorded.
        let mut maker_state_reconciliation: Option<Value> = None;
        let maker_authority_digest: [u8; 32] = {
            let mut digest = Sha256::new().chain_update(b"QOMM:MAKER-AUTHORITY-SET:v1");
            for mandate in &signed_maker_mandates {
                digest = digest
                    .chain_update((mandate.len() as u64).to_be_bytes())
                    .chain_update(mandate);
            }
            digest.finalize().into()
        };
        // This participant signature and admission claim are complete before
        // the first node receives an MP-SPDZ input.  No post-match consent
        // route exists in the participant service.
        let replay_envelope = preclaimed_replay
            .as_ref()
            .map(|claimed| {
                serde_json::from_slice::<QueuedRfqEnvelope>(&claimed.signed_request)
                    .map_err(|_| "claimed corporate RFQ is not canonical JSON".to_string())
            })
            .transpose()?;
        let fresh_admission_sequence = if replay_envelope.is_none() {
            match self.defmi_market.as_ref() {
                // Cover traffic is admitted through the same public DeFMI
                // path as a real RFQ so an observer cannot distinguish the
                // two from transaction shape.  It therefore needs the
                // consensus-owned venue cursor too: a process-local cover
                // slot diverges as soon as the gateway restarts.
                Some(market) => Some(market.next_admission_sequence()?),
                None if request.is_real == 1 => {
                    return Err(
                        "a real distributed RFQ has no authoritative DeFMI admission cursor"
                            .to_string(),
                    );
                }
                None => None,
            }
        } else {
            None
        };
        let mut admission = match replay_envelope.as_ref() {
            Some(queued) => queued.verify(
                &self
                    .pretrade_signer
                    .as_ref()
                    .ok_or_else(|| "queued RFQ has no corporate participant module".to_string())?
                    .snapshot,
                self.pretrade_signer
                    .as_ref()
                    .expect("checked queued participant")
                    .defmi_id,
                maker_authority_digest,
                wall_now,
            )?,
            None => {
                self.prepare_admission(request, settlement, wall_now, fresh_admission_sequence)?
            }
        };
        let mut effective_market_time = fresh_market_time;
        let mut corporate_dispatch: Option<(String, [u8; 32], u64, u32)> = None;
        if request.is_real == 1 {
            // Cloned rather than borrowed: the Maker-state reconciliation
            // below needs `&mut self` after the request is durable.
            let signer = self.pretrade_signer.clone().ok_or_else(|| {
                "a real distributed RFQ has no corporate participant module".to_string()
            })?;
            let mandate = admission
                .taker_mandate
                .as_ref()
                .ok_or_else(|| "real RFQ has no signed Taker mandate".to_string())?;
            let request_id = hex::encode(mandate.rfq_nullifier);
            let existing = signer
                .client
                .corporate_request_status(&signer.snapshot, &request_id)?;
            if existing.is_none() && preclaimed_replay.is_none() {
                let mut queued = QueuedRfqEnvelope {
                    version: 3,
                    market_time: fresh_market_time,
                    policies: policies.to_vec(),
                    request: request.clone(),
                    settlement: settlement.clone(),
                    admission: admission.envelope.clone(),
                    mandate_digest: admission.mandate_digest,
                    signed_taker_mandate: admission
                        .signed_mandate
                        .clone()
                        .ok_or_else(|| "real RFQ has no canonical mandate wire".to_string())?,
                    maximum_amount: admission.maximum_amount,
                    maximum_blinding: admission.maximum_blinding,
                    response_mask: admission.response_mask,
                    fill_mask: admission.fill_mask,
                    maker_authority_digest,
                    approval_domain: signer.defmi_id,
                    approval: EntityApproval {
                        participant_id: signer.snapshot.participant_id,
                        key_purpose: KeyPurpose::MpcInput,
                        key_epoch: 1,
                        statement: ZERO,
                        signature: Vec::new(),
                    },
                };
                let statement = queued.statement()?;
                queued.approval = signer.client.entity_approval(
                    &signer.snapshot,
                    signer.defmi_id,
                    KeyPurpose::MpcInput,
                    statement,
                )?;
                let queued_bytes =
                    serde_json::to_vec(&queued).map_err(|error| error.to_string())?;
                signer.client.enqueue_corporate_request(
                    &signer.snapshot,
                    &request_id,
                    &queued_bytes,
                    mandate.deadline,
                )?;
            } else if matches!(
                existing.as_ref().map(|item| item.state.as_str()),
                Some("mpc_admitted" | "settled" | "released")
            ) {
                return Err(
                "this corporate RFQ already reached MPC or DeFMI; reconcile its canonical result instead of executing it again"
                    .into(),
            );
            }
            let claimed = match preclaimed_replay.take() {
                Some(claimed) => {
                    // The replay ticker already found every node healthy
                    // and claimed this attempt; the nodes must still open
                    // the canonical pool notes before any input is dealt.
                    if self.defmi_market.is_some() {
                        maker_state_reconciliation = Some(self.reconcile_maker_state(policies)?);
                    }
                    claimed
                }
                None => {
                    let quorum_healthy = self.committee_healthy();
                    // Reconcile before the claim so a node that is
                    // reachable but behind or ahead of DeFMI does not
                    // consume one of the bounded automatic attempts; the
                    // signed request stays `queued` and the ticker retries.
                    if quorum_healthy && self.defmi_market.is_some() {
                        maker_state_reconciliation = Some(self.reconcile_maker_state(policies)?);
                    }
                    match signer.client.claim_corporate_cover_slot(
                        &signer.snapshot,
                        quorum_healthy,
                        2,
                        1,
                    )? {
                        CorporateOutboxAction::Real(claimed) => claimed,
                        CorporateOutboxAction::Expire {
                            request_id,
                            request_digest,
                            signed_request,
                            ..
                        } => {
                            self.release_expired_corporate(
                                &signer,
                                &request_id,
                                request_digest,
                                signed_request,
                                wall_now,
                            )?;
                            return Err(format!(
                            "corporate RFQ {request_id} expired in the durable queue; its DeFMI reserve was released"
                        ));
                        }
                        CorporateOutboxAction::Dummy { .. } if !quorum_healthy => {
                            return Err(CORPORATE_QUEUE_UNAVAILABLE.into())
                        }
                        CorporateOutboxAction::Dummy { .. } | CorporateOutboxAction::NotDue => {
                            return Err(CORPORATE_QUEUE_WAITING_SLOT.into())
                        }
                    }
                }
            };
            if claimed.request_id != request_id {
                return Err(format!(
                    "an older corporate RFQ ({}) must dispatch before this request",
                    claimed.request_id
                ));
            }
            let queued = match replay_envelope.as_ref() {
                Some(queued) => queued.clone(),
                None => serde_json::from_slice::<QueuedRfqEnvelope>(&claimed.signed_request)
                    .map_err(|_| "claimed corporate RFQ is not canonical JSON".to_string())?,
            };
            if queued.policies != policies
                || queued.request != *request
                || queued.settlement != *settlement
            {
                return Err(
                "the claimed corporate RFQ differs from the supplied policy or request snapshot"
                    .into(),
            );
            }
            admission = queued.verify(
                &signer.snapshot,
                signer.defmi_id,
                maker_authority_digest,
                wall_now,
            )?;
            effective_market_time = market_time_for_execution(wall_now, Some(queued.market_time))?;
            corporate_dispatch = Some((
                claimed.request_id,
                claimed.request_digest,
                claimed.sequence,
                claimed.attempt,
            ));
        }
        let now = effective_market_time;
        // A durable replay must reproduce the exact MPC inputs, commitments,
        // and round identifier of the signed RFQ. `self.served` points at the
        // next fresh corporate request after a restart, so it must never be
        // used as the replay's per-round entropy/blinding cursor.
        let round_slot = admission.envelope.slot;
        let (party_files, reference, mask, node_shares) = self.generate(RoundInputGeneration {
            policies,
            request,
            settlement,
            now,
            round_slot,
            response_mask: admission.response_mask,
            fill_mask: admission.fill_mask,
        })?;
        let fill_mask = json_u64(
            reference
                .get("fill_mask")
                .ok_or_else(|| "generated reference has no fill mask".to_string())?,
        )?;
        if mask != admission.response_mask || fill_mask != admission.fill_mask {
            return Err("generated MPC response masks differ from the pre-signed RFQ".into());
        }
        let input_counts = party_files
            .iter()
            .map(|input| input.split_whitespace().count())
            .collect::<BTreeSet<_>>();
        if input_counts.len() != 1 {
            return Err("distributed MPC party inputs disagree on their fixed shape".into());
        }
        let input_count = u64::try_from(*input_counts.iter().next().expect("one input shape"))
            .map_err(|_| "distributed MPC input count exceeds u64")?;
        let mut round_digest = Sha256::new()
            .chain_update(b"QOMM:DEMO:DISTRIBUTED-MPC-ROUND:v1")
            .chain_update(self.source_sha256.as_bytes())
            .chain_update(round_slot.to_be_bytes())
            .chain_update(now.to_be_bytes())
            .chain_update(admission.mandate_digest);
        for mandate in &signed_maker_mandates {
            round_digest.update(Sha256::digest(mandate));
        }
        for input in &party_files {
            round_digest.update(Sha256::digest(input.as_bytes()));
        }
        let round_id = hex::encode(round_digest.finalize());
        let started = Instant::now();
        let prepared_requests = party_files
            .into_iter()
            .enumerate()
            .map(|(node, input)| {
                let input_sha256 = hex::encode(execution_input_digest(now, input.as_bytes()));
                (
                    input,
                    AdmitRequest {
                        version: PROTOCOL_VERSION,
                        node,
                        round_id: round_id.clone(),
                        source_sha256: self.source_sha256.clone(),
                        public_market_time: now,
                        input_sha256,
                        admission: admission.envelope.clone(),
                    },
                )
            })
            .collect::<Vec<_>>();
        Ok(PreparedQuoteRound {
            wall_now,
            signed_maker_mandates,
            maker_state_reconciliation,
            admission,
            corporate_dispatch,
            now,
            round_slot,
            mask,
            node_shares,
            fill_mask,
            input_count,
            round_id,
            started,
            prepared_requests,
        })
    }
}
