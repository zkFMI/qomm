use super::*;

impl MpcQuoteEngine for DistributedMpcEngine {
    fn assurance(&self) -> serde_json::Value {
        serde_json::json!({"selection":self.assurance,"selectable":std::env::var_os("QOMM_ASSURANCE_STATE").is_some(),
            "optimistic_available":std::env::var("ZKPI_OPTIMISTIC_POLICY_ID").is_ok_and(|id| hex::decode(id).is_ok_and(|bytes| bytes.len() == 32)),
            "challenge_available":self.challenge_handler().is_some()})
    }
    fn set_assurance(&mut self, mode: &str) -> Result<(), String> {
        use zkpi_committee::optimistic::AssuranceSelection;
        if self.retained_corporate.is_some() || self.preclaimed_replay.is_some() {
            return Err(
                "finish or release the retained corporate request before changing assurance".into(),
            );
        }
        let path = std::env::var("QOMM_ASSURANCE_STATE")
            .map_err(|_| "persistent assurance selection is not configured")?;
        let selected = match mode {
            "joint_proof" => AssuranceSelection::JointProof,
            "optimistic" => {
                let policy = hex::decode(
                    std::env::var("ZKPI_OPTIMISTIC_POLICY_ID")
                        .map_err(|_| "optimistic policy is not enrolled")?,
                )
                .map_err(|e| e.to_string())?
                .try_into()
                .map_err(|_| "invalid policy ID")?;
                let proposer_party = std::env::var("ZKPI_OPTIMISTIC_PROPOSER_PARTY")
                    .unwrap_or_else(|_| "1".into())
                    .parse::<usize>()
                    .map_err(|e| e.to_string())?;
                if proposer_party == 0 || proposer_party > self.n_parties {
                    return Err("invalid proposer party".into());
                }
                self.defmi_market
                    .as_ref()
                    .ok_or("native DeFMI required")?
                    .optimistic_client()
                    .policy(policy)?;
                AssuranceSelection::Optimistic {
                    policy,
                    proposer_party,
                }
            }
            _ => return Err("unknown assurance mode".into()),
        };
        let temporary = format!("{path}.tmp");
        std::fs::write(
            &temporary,
            serde_json::to_vec(&selected).map_err(|e| e.to_string())?,
        )
        .map_err(|e| e.to_string())?;
        std::fs::File::open(&temporary)
            .and_then(|f| f.sync_all())
            .map_err(|e| e.to_string())?;
        std::fs::rename(&temporary, &path).map_err(|e| e.to_string())?;
        self.assurance = selected;
        Ok(())
    }
    fn challenge_handler(&self) -> Option<crate::mpc::ChallengeHandler> {
        if std::env::var("QOMM_PUBLIC_DEVELOPMENT_CHALLENGE").as_deref() != Ok("1") {
            return None;
        }
        let rpc = self.defmi_market.as_ref()?.shared_rpc();
        Some(std::sync::Arc::new(move |claim| {
            use zkpi_committee::optimistic::{Challenge, ClaimStatus};
            let client = zkpi_defmi_sdk::optimistic::OptimisticClient { rpc: &rpc };
            let before = client.claim(claim)?;
            if !matches!(before.status, ClaimStatus::Pending) {
                return Err("claim is not pending".into());
            }
            // Explicitly enabled public-development fixture, never an operator key.
            let key = zkpi_committee::application_crypto::SigningKey::from_bytes(&[91; 64]);
            let receipt = client.challenge(&Challenge::signed(claim, &key)?)?;
            Ok(
                serde_json::json!({"claim_id":hex::encode(claim),"tx_id":receipt.tx_id,"height":receipt.height,"after_root":hex::encode(receipt.after_root)}),
            )
        }))
    }

    fn set_progress(&mut self, progress: crate::progress::ExecutionProgress) {
        for (node, endpoint) in self.endpoints.iter_mut().enumerate() {
            endpoint.progress = Some((progress.clone(), node));
        }
        self.progress = progress;
    }
    fn name(&self) -> &'static str {
        "mpc"
    }

    fn note(&self) -> String {
        self.note.clone()
    }

    fn robust(&self) -> bool {
        false
    }

    fn robust_reason(&self) -> &str {
        "3-of-7 malicious-Shamir detects invalid execution; n=7 is below the n>=4T+1 correction shape"
    }

    fn input_check(&self) -> bool {
        self.input_check
    }

    fn preauthorize_maker_policies(
        &mut self,
        policies: &[Policy],
        settlement: &MpcSettlementInputs,
        _now: i64,
    ) -> Result<(), String> {
        if self.pretrade_signer.is_none() {
            // A distributed MPC-only laboratory can still be installed, but a
            // real RFQ will fail closed in `prepare_admission`.  No placeholder
            // Maker authority is created.
            return Ok(());
        }
        if policies.len() != self.n_makers || self.maker_pretrade_signers.len() != self.n_makers {
            return Err("Maker policy, signer, and compiled circuit populations differ".into());
        }
        settlement.validate(self.n_makers)?;
        let identity = self
            .pretrade_signer
            .as_ref()
            .expect("checked DeFMI identity context")
            .clone();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| "Maker policy authorization time is before Unix epoch")?
            .as_secs();
        let valid_until = DEMO_MAKER_VALID_UNTIL;
        let settlement_key = Pedersen::new(b"qomm:defmi:v1");
        for (maker, policy) in policies.iter().enumerate() {
            if usize::try_from(policy.asset).ok() != self.config.maker_assets.get(maker).copied() {
                return Err(format!(
                    "Maker {maker} changed the instrument bound to the registered proof circuit"
                ));
            }
            let source_policy_digest = self.source_policy_digest(maker, policy);
            let inventory_reserve = settlement.maker_securities_reserves[maker];
            let cash_reserve = settlement.maker_cash_reserves[maker];
            if !self.require_existing_maker_authority
                && self.maker_authorities[maker]
                    .as_ref()
                    .is_some_and(|cached| {
                        cached.source_policy_digest == source_policy_digest
                            && cached.inventory_reserve == inventory_reserve
                            && cached.cash_reserve == cash_reserve
                            && cached.valid_until > now.saturating_add(30)
                    })
            {
                continue;
            }
            let blinding_domain: [u8; 32] = Sha256::new()
                .chain_update(b"QOMM:MAKER:POLICY-BLINDING-DOMAIN:v1")
                .chain_update(identity.venue_id)
                .chain_update(identity.defmi_id)
                .finalize()
                .into();
            let policy_seed = self.maker_pretrade_signers[maker].client.entity_approval(
                &self.maker_pretrade_signers[maker].snapshot,
                blinding_domain,
                KeyPurpose::Quote,
                source_policy_digest,
            )?;
            let policy_version = participant_derived_u64(&policy_seed, b"policy-version")?;
            self.maker_policy_versions[maker] = policy_version;
            let mut policy_blindings = [0_u64; QUOTE_POLICY_BLINDING_FIELDS];
            for (field, blinding) in policy_blindings.iter_mut().enumerate() {
                *blinding = participant_derived_u64(
                    &policy_seed,
                    format!("policy-field-{field}").as_bytes(),
                )?;
            }
            let registered = self.registered_policy(maker, policy, &policy_blindings)?;
            let policy_digest = registered_policy_digest(maker, &registered);
            let inventory_reserve_blinding =
                participant_derived_u64(&policy_seed, b"inventory-reserve")?;
            let cash_reserve_blinding = participant_derived_u64(&policy_seed, b"cash-reserve")?;
            if policy.active == 0 {
                self.maker_authorities[maker] = Some(CachedMakerAuthority {
                    source_policy_digest,
                    registered_policy_digest: policy_digest,
                    policy_blindings,
                    inventory_reserve,
                    inventory_reserve_blinding,
                    cash_reserve,
                    cash_reserve_blinding,
                    valid_until,
                    signed_mandates: Vec::new(),
                    standing_pools: Vec::new(),
                });
                continue;
            }
            if inventory_reserve <= 0 || cash_reserve <= 0 {
                return Err(format!(
                    "active Maker {maker} policy must reserve both inventory and cash before publication"
                ));
            }
            let signer = self.maker_pretrade_signers[maker].clone();
            verify_presentation(
                &signer.presentation,
                &identity.registry,
                &identity.trusted_issuer,
                &identity.identity_scope,
                &identity.identity_context,
                now,
                &identity.required_cohort,
            )
            .map_err(|error| format!("Maker {maker} anonymous KYB proof failed: {error:?}"))?;
            let maker_public = signer.snapshot.quote_application_key.to_bytes();
            let traded_asset_id = traded_asset_id(policy.asset);
            let cash_asset_id = cash_asset_id();
            let mut signed_mandates = Vec::with_capacity(2);
            for (direction, asset_id, maximum_amount, blinding) in [
                (
                    Direction::TakerBuys,
                    traded_asset_id,
                    inventory_reserve,
                    inventory_reserve_blinding,
                ),
                (
                    Direction::TakerSells,
                    cash_asset_id,
                    cash_reserve,
                    cash_reserve_blinding,
                ),
            ] {
                let maximum_amount = u64::try_from(maximum_amount)
                    .map_err(|_| format!("Maker {maker} reserve is outside u64"))?;
                let blinding = Scalar::from(blinding);
                let reserve_id: [u8; 32] = Sha256::new()
                    .chain_update(b"QOMM:DEMO:MAKER-RESERVE:v1")
                    .chain_update(signer.snapshot.participant_id)
                    .chain_update(policy_digest)
                    .chain_update([direction as u8])
                    .finalize()
                    .into();
                let mandate = MakerPolicyMandate {
                    venue_id: identity.venue_id,
                    defmi_id: identity.defmi_id,
                    policy_digest,
                    policy_version,
                    asset_id,
                    direction,
                    reserve_id,
                    maximum_amount_commitment: settlement_key
                        .commit(&Scalar::from(maximum_amount), &blinding)
                        .compress()
                        .to_bytes(),
                    maker_handle: (settlement_key.g
                        * Scalar::from(self.maker_handle_scalars[maker]))
                    .compress()
                    .to_bytes(),
                    entity_commitment: signer.presentation.entity_commitment(),
                    kyb_presentation_digest: signer.presentation.binding_digest(),
                    valid_from: 1,
                    valid_until,
                    auto_execute: true,
                    maker_public,
                    signature: Signature::from_bytes(&[0_u8; 64]),
                };
                let signed = signer
                    .client
                    .sign_maker_mandate(&signer.snapshot, &mandate)?;
                signed.verify(
                    &signer.presentation,
                    &identity.registry,
                    &identity.trusted_issuer,
                    &identity.identity_scope,
                    &identity.identity_context,
                    &identity.required_cohort,
                    now,
                )?;
                signed_mandates.push(encode_maker_mandate(&signed)?);
            }
            self.maker_authorities[maker] = Some(CachedMakerAuthority {
                source_policy_digest,
                registered_policy_digest: policy_digest,
                policy_blindings,
                inventory_reserve,
                inventory_reserve_blinding,
                cash_reserve,
                cash_reserve_blinding,
                valid_until,
                signed_mandates,
                standing_pools: Vec::new(),
            });
        }
        let registry_digest = self.registered_policy_registry_digest(policies)?;
        if let Some(market) = self.defmi_market.as_mut() {
            let public = self
                .frost_public
                .as_ref()
                .ok_or_else(|| "DeFMI market has no resident FROST public package".to_string())?;
            let mut proof_parties = self
                .endpoints
                .iter()
                .cloned()
                .map(|endpoint| HttpProofPartyClient::new(endpoint, self.timeout))
                .collect::<Vec<_>>();
            let pq_committee =
                zkpi_committee::frost_coordinator::read_pq_committee(&mut proof_parties, public)?;
            market.register_verifier(
                registry_digest,
                public,
                &pq_committee,
                now,
                self.require_existing_maker_authority,
            )?;
        }
        let mut pool_updates = Vec::new();
        if let Some(market) = self.defmi_market.as_ref() {
            for maker in 0..self.n_makers {
                let signer = self
                    .maker_pretrade_signers
                    .get(maker)
                    .ok_or_else(|| format!("Maker {maker} has no participant service"))?
                    .clone();
                let cached = self.maker_authorities[maker]
                    .as_ref()
                    .ok_or_else(|| format!("Maker {maker} has no preauthorized policy"))?;
                let mut pools = Vec::new();
                for encoded in &cached.signed_mandates {
                    let mandate = decode_maker_mandate(encoded)?;
                    let (maximum_amount, maximum_blinding) = match mandate.direction {
                        Direction::TakerBuys => (
                            u64::try_from(cached.inventory_reserve).map_err(|_| {
                                format!("Maker {maker} inventory reserve exceeds u64")
                            })?,
                            cached.inventory_reserve_blinding,
                        ),
                        Direction::TakerSells => (
                            u64::try_from(cached.cash_reserve)
                                .map_err(|_| format!("Maker {maker} cash reserve exceeds u64"))?,
                            cached.cash_reserve_blinding,
                        ),
                    };
                    let receipt = market.ensure_maker_standing_pool(MakerStandingPoolRequest {
                        participant: &signer.client,
                        snapshot: &signer.snapshot,
                        mandate: &mandate,
                        maximum_amount,
                        maximum_blinding,
                        now,
                        existing_only: self.require_existing_maker_authority,
                    })?;
                    pools.push(CachedMakerPool {
                        mandate,
                        pool_id: receipt.pool.pool_id,
                        facility_id: receipt.facility_id,
                    });
                }
                pool_updates.push((maker, pools));
            }
        }
        for (maker, pools) in pool_updates {
            self.maker_authorities[maker]
                .as_mut()
                .ok_or_else(|| format!("Maker {maker} policy disappeared during pool setup"))?
                .standing_pools = pools;
        }
        // The standing pools now exist on canonical DeFMI.  A node set that
        // has never been seeded receives the registration openings once; any
        // later pool change or allocation is reconciled per RFQ from DeFMI and
        // from each node's own accepted executions, never re-seeded.
        //
        // Seeding needs every node.  When the committee is unreachable the
        // registered policies are still valid authority for a signed request
        // to enter the corporate queue, so seeding is deferred: the same check
        // runs again in `reconcile_maker_state` before any input is dealt, and
        // a partially seeded node set still fails closed there.
        if self.defmi_market.is_some() {
            if self.committee_healthy() {
                if self.ensure_maker_state_seeded()? {
                    println!(
                        "qomm-demo: seeded resident Maker state on all {} MPC nodes",
                        self.n_parties
                    );
                }
            } else {
                eprintln!(
                    "qomm-demo: MPC committee unreachable during Maker preauthorization; resident Maker state seeding deferred to the pre-execution reconciliation"
                );
            }
        }
        Ok(())
    }

    fn quote(
        &mut self,
        policies: &[Policy],
        request: &Request,
        settlement: &MpcSettlementInputs,
        _room_time: i64,
        corrupt: &[usize],
    ) -> Result<MpcRound, String> {
        let mut corporate_reserve_active = false;
        let mut corporate_identity: Option<(String, [u8; 32])> = None;
        let execution = (|| -> Result<MpcRound, String> {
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
                        return Err(
                            "Taker participant identity changed before RFQ allocation".into()
                        );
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
                        .ok_or_else(|| {
                            "queued RFQ has no corporate participant module".to_string()
                        })?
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
                            maker_state_reconciliation =
                                Some(self.reconcile_maker_state(policies)?);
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
                            maker_state_reconciliation =
                                Some(self.reconcile_maker_state(policies)?);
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
                effective_market_time =
                    market_time_for_execution(wall_now, Some(queued.market_time))?;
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
            let (party_files, reference, mask, node_shares) =
                self.generate(RoundInputGeneration {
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
                        if let Some((request_id, request_digest, _, _)) =
                            corporate_dispatch.as_ref()
                        {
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
                let receipt = defmi_admission.as_ref().ok_or_else(|| {
                    "real admission has no canonical DeFMI batch receipt".to_string()
                })?;
                let (corporate_request_id, corporate_request_digest) = corporate_dispatch
                    .as_ref()
                    .map(|(request_id, request_digest, _, _)| {
                        (request_id.as_str(), *request_digest)
                    })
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
                        if let Some((request_id, request_digest, _, _)) =
                            corporate_dispatch.as_ref()
                        {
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
                corporate_reserve_active = corporate_dispatch.is_some();
                corporate_identity =
                    corporate_dispatch
                        .as_ref()
                        .map(|(request_id, request_digest, _, _)| {
                            (request_id.clone(), *request_digest)
                        });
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
                    || receipt.round_id != round_id
                    || receipt.source_sha256 != self.source_sha256
                    || receipt.public_market_time != now
                    || receipt.input_sha256 != receipt.admission.batch_digest
                    || decode_admission_receipt(&receipt.admission)?.0
                        != admission_attestations[node]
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
                    let raw = hex::decode(&receipt.public_result_attestation).map_err(|_| {
                        "MPC public-result attestation is not hexadecimal".to_string()
                    })?;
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
                &admission_node_keys,
                decode_hex32(&admission.envelope.order_digest, "admission order")?,
            )?;
            if certified_result.slot != certified_admission.slot
                || certified_result.sequence != certified_admission.sequence
                || certified_result.cluster_digest != certified_admission.cluster_digest
                || certified_result.round_digest
                    != decode_hex32(&round_id, "distributed MPC round")?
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
            let mut proof_job_id = None;
            let mut quote_proof_digest = None;
            let mut settlement_record = None;
            let mut execution_attestations = None;
            let mut execution_node_keys = None;
            let mut standing_pool_allocation = None;
            let mut defmi_product_settlement = None;
            let mut maker_state_commits = None;
            let mut taker_no_fill_release = None;
            if request.is_real == 1 && filled {
                let source_digest = decode_hex32(&self.source_sha256, "MPC source digest")?;
                let execution_nodes = receipts
                    .iter()
                    .map(|receipt| {
                        Ok(ExecutionNodeDigest {
                            batch_digest: decode_hex32(&receipt.input_sha256, "MPC input digest")?,
                            source_digest,
                            stdout_digest: decode_hex32(
                                &receipt.stdout_sha256,
                                "MPC stdout digest",
                            )?,
                            stderr_digest: decode_hex32(
                                &receipt.stderr_sha256,
                                "MPC stderr digest",
                            )?,
                            persistence_digest: decode_hex32(
                                &receipt.persistence_sha256,
                                "MPC persistence digest",
                            )?,
                        })
                    })
                    .collect::<Result<Vec<_>, String>>()?;
                let application_manifest = qomm_manifest_v1();
                let execution_plan = ApplicationExecutionPlan::new(
                    &application_manifest,
                    ExecutionShape {
                        lane: execution_lane_for_admission(admission.envelope.sequence)?,
                        slot: admission.envelope.slot,
                        generation: u64::from(execution_generation),
                        frame_count: 1,
                        input_count,
                        order_digest: decode_hex32(
                            &admission.envelope.order_digest,
                            "admission order",
                        )?,
                        nodes: execution_nodes,
                    },
                )
                .map_err(|error| error.to_string())?;
                // The job identifier is the canonical digest that DeFMI will
                // independently reconstruct from all seven signed receipts.
                // It must exist before quote/ZK/zkPI transcripts are loaded.
                let job_id = execution_plan.job_id();
                let application_manifest_digest = execution_plan.manifest_digest();
                let application_binding = execution_plan.binding_digest();
                let execution = execution_plan.into_product_request();
                let load_method = match self.assurance {
                    zkpi_committee::optimistic::AssuranceSelection::Optimistic { .. } => {
                        "load_or_resume_quote"
                    }
                    zkpi_committee::optimistic::AssuranceSelection::JointProof => "load",
                };
                load_quote_parties(
                    &mut proof_parties,
                    &round_id,
                    execution_generation,
                    job_id,
                    job_id,
                    load_method,
                )?;
                let request_context = admission.mandate_digest;
                let asset = usize::try_from(request.asset)
                    .ok()
                    .filter(|asset| *asset < references.len())
                    .ok_or_else(|| "real request names an unknown asset".to_string())?;
                let biased_cost = opened_cost
                    .checked_add(
                        self.config
                            .packing_sentinel()
                            .map_err(|error| error.to_string())?,
                    )
                    .ok_or_else(|| "quote proof cost bias overflowed".to_string())?;
                let winner_value = biased_cost
                    .checked_mul(self.config.n_mm as i128)
                    .and_then(|value| value.checked_add(opened_winner as i128))
                    .and_then(|value| u64::try_from(value).ok())
                    .ok_or_else(|| "quote proof winner value exceeds u64".to_string())?;
                let policy_openings = policies
                    .iter()
                    .enumerate()
                    .map(|(maker, policy)| {
                        Ok(RegisteredPolicyOpening {
                            maker_asset: u32::try_from(policy.asset)
                                .map_err(|_| "Maker asset exceeds u32".to_string())?,
                            values: [
                                policy.ask_level,
                                policy.spread,
                                policy.slope,
                                policy.invcoef,
                                policy.inv,
                                policy.maxqty,
                                policy.expiry,
                                policy.active,
                                policy.use_ref,
                            ],
                            blindings: self.policy_blindings(maker)?,
                        })
                    })
                    .collect::<Result<Vec<_>, String>>()?;
                let market_digest: [u8; 32] = Sha256::new()
                    .chain_update(b"QOMM:DEMO:REFERENCE-MARKET:v1")
                    .chain_update(self.references[asset].to_be_bytes())
                    .chain_update(now.to_be_bytes())
                    .finalize()
                    .into();
                let quote_request = complete_quote_request(CompleteQuotePublicInput {
                    job_id,
                    request_context,
                    quantity: request.qty,
                    quantity_blinding: round_slot.saturating_add(151),
                    now,
                    sentinel: i64::try_from(
                        self.config
                            .packing_sentinel()
                            .map_err(|error| error.to_string())?,
                    )
                    .map_err(|_| "quote sentinel exceeds i64")?,
                    direction: u8::try_from(request.direction)
                        .map_err(|_| "request direction exceeds u8".to_string())?,
                    asset: u32::try_from(request.asset)
                        .map_err(|_| "request asset exceeds u32".to_string())?,
                    reference_price: references[asset],
                    policies: policy_openings,
                    market_digest,
                    // DeFMI orders and consumes admissions by their one-based
                    // sequence, not by the zero-based local slot counter.
                    slot: admission.envelope.sequence,
                    winner_index: opened_winner,
                    winner_value,
                    eligibility_bits: self.config.quote_eligibility_bits,
                    span_bits: self.config.quote_span_bits,
                })?;
                self.progress.stage("proof");
                let (quote, recovery_admission) = match &self.assurance {
                    zkpi_committee::optimistic::AssuranceSelection::JointProof => (
                        prove_complete_quote(&mut proof_parties, &quote_request)?.into(),
                        None,
                    ),
                    zkpi_committee::optimistic::AssuranceSelection::Optimistic {
                        policy,
                        proposer_party,
                    } => {
                        let market = self
                            .defmi_market
                            .as_ref()
                            .ok_or("optimistic execution requires canonical DeFMI")?;
                        let admission =
                            market.admit_optimistic_quote(*policy, &quote_request, wall_now)?;
                        let (quote, _) =
                            zkpi_committee::product_proof_coordinator::propose_optimistic_quote(
                                &mut proof_parties,
                                &quote_request,
                                &admission,
                                *proposer_party,
                            )?;
                        if let zkpi_committee::quote_authorization::QuoteAuthorization::Optimistic(
                            q,
                        ) = &quote
                        {
                            market.optimistic_client().propose(&q.proposal)?;
                            self.progress.optimistic_claim(
                                &market.optimistic_client().claim(q.proposal.id()?)?,
                            );
                            if verified && filled {
                                self.progress.provisional(json!({"asset":request.asset,"quantity":request.qty,"price":outcome.price,"settled":false}));
                            }
                        }
                        (quote, Some(admission))
                    }
                };
                let optimistic_proposal = match &quote {
                    zkpi_committee::quote_authorization::QuoteAuthorization::Optimistic(q) => {
                        Some(q.proposal.clone())
                    }
                    _ => None,
                };
                let quote_digest = quote.verify()?;
                // Service challenges before beginning the financial proofs. Their
                // duration must not consume the challenge response window.
                if let Some(proposal) = &optimistic_proposal {
                    let market = self
                        .defmi_market
                        .as_ref()
                        .ok_or("optimistic execution requires canonical DeFMI")?;
                    market.optimistic_client().await_finality(
                        proposal,
                        || {
                            load_quote_parties(
                                &mut proof_parties,
                                &round_id,
                                execution_generation,
                                job_id,
                                quote_digest,
                                "resume_quote",
                            )?;
                            let prepared =
                                zkpi_committee::product_proof_coordinator::prepare_complete_quote(
                                    &mut proof_parties,
                                    &quote_request,
                                )?;
                            zkpi_committee::product_proof_coordinator::accept_optimistic_quote(
                                &mut proof_parties,
                                job_id,
                                recovery_admission
                                    .as_ref()
                                    .ok_or("missing original optimistic admission")?,
                                &quote,
                            )?;
                            let proof =
                                zkpi_committee::product_proof_coordinator::prove_prepared_quote(
                                    &mut proof_parties,
                                    &quote_request,
                                    prepared,
                                )?;
                            zkpi_committee::proof_codec::encode_quote_verification(&proof)
                        },
                        |claim| self.progress.optimistic_claim(claim),
                    )?;
                }
                let settlement_key = Pedersen::new(b"qomm:defmi:v1");
                let limit_blinding = Scalar::from(round_slot.saturating_add(101));
                let limit_value = if settlement.user_limit < 0 {
                    -Scalar::from(settlement.user_limit.unsigned_abs())
                } else {
                    Scalar::from(settlement.user_limit as u64)
                };
                let limit_commitment = settlement_key.commit(&limit_value, &limit_blinding);
                let taker_handle = settlement_key.g * Scalar::from(self.taker_handle_scalar);
                let asset_id = traded_asset_id(request.asset);
                let admission_ticket_id =
                    decode_hex32(&admission.envelope.ticket_id, "admission ticket")?;
                let now_u64 = wall_now;
                let limit_direction = match request.direction {
                    0 => PriceLimitDirection::MaximumBuyPrice,
                    1 => PriceLimitDirection::MinimumSellPrice,
                    _ => return Err("distributed request direction is outside buy/sell".into()),
                };
                let mut proof = prove_product_settlement(
                    &mut proof_parties,
                    &frost_public,
                    ProductSettlementRequest {
                        job_id,
                        admission_sequence: admission.envelope.sequence,
                        admission_ticket_id,
                        quote_verification: quote,
                        limit_direction,
                        limit_commitment,
                        limit_context: request_context,
                        taker_handle,
                        asset_id,
                        deadline: now_u64.saturating_add(3_590),
                        now: now_u64,
                        execution,
                    },
                )?;
                if !verified || outcome.winner != Some(opened_winner) {
                    return Err(
                        "MPC outcome and complete quote proof selected different Makers".into(),
                    );
                }
                let required_direction = match request.direction {
                    0 => Direction::TakerBuys,
                    1 => Direction::TakerSells,
                    _ => {
                        return Err(
                            "standing allocation request direction is outside buy/sell".into()
                        )
                    }
                };
                let maker_pool = self
                    .maker_authorities
                    .get(opened_winner)
                    .and_then(Option::as_ref)
                    .and_then(|authority| {
                        authority
                            .standing_pools
                            .iter()
                            .find(|pool| pool.mandate.direction == required_direction)
                    })
                    .cloned()
                    .ok_or_else(|| {
                        "winning Maker has no canonical standing pool for this direction"
                            .to_string()
                    })?;
                let market = self.defmi_market.as_ref().ok_or_else(|| {
                    "real MPC execution has no authoritative DeFMI market".to_string()
                })?;
                let snapshot_root = market.state_root()?;
                let canonical_pool = market.standing_note_pool(maker_pool.pool_id)?;
                let parent_note = market.note_output(canonical_pool.current_pool_note_id)?;
                let canonical_facility = market.credit_facility(maker_pool.facility_id)?;
                if market.state_root()? != snapshot_root {
                    return Err(
                        "DeFMI standing-pool state changed while the allocation was prepared"
                            .into(),
                    );
                }
                let mandate_digest = maker_pool.mandate.digest()?;
                if canonical_pool.pool_id != maker_pool.pool_id
                    || canonical_pool.entity_commitment != maker_pool.mandate.entity_commitment
                    || canonical_pool.policy_digest != maker_pool.mandate.policy_digest
                    || canonical_pool.mandate_digest != mandate_digest
                    || canonical_pool.asset_id != maker_pool.mandate.asset_id
                    || canonical_pool.direction != maker_pool.mandate.direction as u8
                    || parent_note.note_id != canonical_pool.current_pool_note_id
                    || parent_note.asset_id != canonical_pool.asset_id
                    || parent_note.lock_id != canonical_pool.pool_id
                    || canonical_facility.facility.facility_id != maker_pool.facility_id
                    || canonical_facility.facility.beneficiary_commitment
                        != maker_pool.mandate.entity_commitment
                    || canonical_facility.facility.rail_asset_id != maker_pool.mandate.asset_id
                {
                    return Err(
                        "winning Maker pool, parent note, and aggregate facility diverged".into(),
                    );
                }
                let child = match required_direction {
                    Direction::TakerBuys => proof.handoff.securities_reserve,
                    Direction::TakerSells => proof.handoff.cash_reserve,
                };
                let parent = CompressedRistretto(parent_note.value_commitment)
                    .decompress()
                    .ok_or_else(|| "Maker parent commitment is not canonical".to_string())?;
                let before_available =
                    CompressedRistretto(canonical_facility.facility.available_commitment)
                        .decompress()
                        .ok_or_else(|| "Maker available commitment is not canonical".to_string())?;
                let before_held = CompressedRistretto(canonical_facility.facility.held_commitment)
                    .decompress()
                    .ok_or_else(|| "Maker held commitment is not canonical".to_string())?;
                let before_outstanding =
                    CompressedRistretto(canonical_facility.facility.outstanding_commitment)
                        .decompress()
                        .ok_or_else(|| {
                            "Maker outstanding commitment is not canonical".to_string()
                        })?;
                if parent - child != proof.handoff.maker_pool_remainder {
                    return Err(
                        "MPC pool remainder does not conserve the canonical parent note".into(),
                    );
                }
                let hold_id = allocation_hash(&[
                    b"QOMM:DEMO:STANDING-POOL-HOLD:v1",
                    &maker_pool.pool_id,
                    &canonical_pool.sequence.to_be_bytes(),
                    &job_id,
                ]);
                let transition = CreditFacilityTransition {
                    operation_id: allocation_hash(&[
                        b"QOMM:DEMO:STANDING-POOL-ALLOCATION-OP:v1",
                        &hold_id,
                    ]),
                    facility_id: maker_pool.facility_id,
                    hold_id,
                    kind: CreditTransitionKind::Hold,
                    query_commitment: maker_pool.mandate.policy_digest,
                    amount_commitment: child.compress().to_bytes(),
                    consumed_commitment: ZERO,
                    refund_commitment: ZERO,
                    // The standing pool is a policy-specific sub-limit, while the
                    // facility is the legal entity's larger aggregate limit. Both
                    // atomically lose the same child commitment; equating their
                    // balances would collapse the aggregate cap into one policy.
                    before_available_commitment: before_available.compress().to_bytes(),
                    after_available_commitment: (before_available - child).compress().to_bytes(),
                    before_held_commitment: before_held.compress().to_bytes(),
                    after_held_commitment: (before_held + child).compress().to_bytes(),
                    before_outstanding_commitment: before_outstanding.compress().to_bytes(),
                    after_outstanding_commitment: before_outstanding.compress().to_bytes(),
                    before_sequence: canonical_facility.facility.sequence,
                    expires_at: proof
                        .handoff
                        .instruction
                        .deadline
                        .min(maker_pool.mandate.valid_until),
                    settlement_digest: ZERO,
                    relation_proof_digest: allocation_hash(&[
                        b"QOMM:DEMO:STANDING-POOL-CREDIT-RELATION:v1",
                        &job_id,
                        &quote_digest,
                        &child.compress().to_bytes(),
                        &proof.handoff.maker_pool_remainder.compress().to_bytes(),
                    ]),
                };
                transition.body()?;
                let dvp_proof_digest = threshold_dvp_package_digest(
                    &proof.handoff.instruction,
                    &threshold_dvp_sides(&proof.handoff.instruction),
                    &proof.handoff.cash_commitment,
                    &proof.handoff.securities_remainder,
                    &proof.handoff.cash_remainder,
                    &proof.handoff.dvp_proofs,
                );
                let remainder_range_proof_digest =
                    threshold_range_proof_digest(&proof.handoff.maker_pool_remainder_proof);
                let escrow_note = allocation_note(
                    maker_pool.mandate.asset_id,
                    child.compress().to_bytes(),
                    hold_id,
                    job_id,
                    b"escrow",
                )?;
                let remainder_note = allocation_note(
                    maker_pool.mandate.asset_id,
                    proof.handoff.maker_pool_remainder.compress().to_bytes(),
                    maker_pool.pool_id,
                    job_id,
                    b"remainder",
                )?;
                let mut authorization = ReservationAuthorization {
                    role: ReservationRole::Maker,
                    entity_commitment: maker_pool.mandate.entity_commitment,
                    asset_id: maker_pool.mandate.asset_id,
                    direction: maker_pool.mandate.direction as u8,
                    authorization_digest: maker_pool.mandate.policy_digest,
                    mandate_digest,
                    typed_reserve_digest: [1; 32],
                    reserve_nullifier: [1; 32],
                    asset_link_proof_digest: [1; 32],
                    limit_price_commitment: ZERO,
                    escrow_digest: ZERO,
                    rfq_nullifier: ZERO,
                    policy_version: maker_pool.mandate.policy_version,
                    admission_ticket_id: ZERO,
                    admission_slot: 0,
                    admission_receipt_digest: ZERO,
                    admission_epoch: 0,
                    admission_sequence: 0,
                    admission_batch_id: ZERO,
                };
                let mut allocation = StandingNotePoolAllocation {
                    pool_id: maker_pool.pool_id,
                    delegation_digest: canonical_pool.delegation_digest,
                    committee_epoch: canonical_pool.committee_epoch,
                    expected_pool_sequence: canonical_pool.sequence,
                    previous_pool_note_id: canonical_pool.current_pool_note_id,
                    previous_amount_commitment: parent_note.value_commitment,
                    escrow_note,
                    remainder_note,
                    proof_job_id: job_id,
                    quote_proof_digest: quote_digest,
                    dvp_proof_digest,
                    remainder_range_proof_digest,
                    committee_signature: Vec::new(),
                    pq_authorization: None,
                };
                let metadata = standing_pool_reservation_metadata(
                    allocation.pool_id,
                    allocation.delegation_digest,
                    allocation.expected_pool_sequence,
                    allocation.previous_pool_note_id,
                    allocation.proof_job_id,
                    allocation.quote_proof_digest,
                    allocation.dvp_proof_digest,
                    transition.statement()?,
                    authorization.entity_commitment,
                    authorization.asset_id,
                    authorization.direction,
                    authorization.authorization_digest,
                    authorization.mandate_digest,
                    authorization.policy_version,
                )?;
                authorization.typed_reserve_digest = metadata.typed_reserve_digest;
                authorization.reserve_nullifier = metadata.reserve_nullifier;
                authorization.asset_link_proof_digest = metadata.asset_link_proof_digest;
                let binding = allocation.signing_binding(&transition, &authorization)?;
                let signature = authorize_standing_pool_allocation(
                    &mut proof_parties,
                    &proof.handoff,
                    &maker_pool.mandate,
                    &binding,
                )?;
                allocation.pq_authorization = Some(signature.pq);
                allocation.committee_signature = signature
                    .classical
                    .serialize()
                    .map_err(|_| "standing-pool FROST signature cannot be serialized")?;
                authorization.escrow_digest = allocation.statement(&transition, &authorization)?;

                // Preview the exact Maker split without changing canonical state.
                // The proof job must remain live until typed zkPI, DvP, and both
                // remainder proofs have been finalized below.
                let allocation_preview = market.preview_standing_note_pool_allocation(
                    &transition,
                    &authorization,
                    &allocation,
                )?;
                let maker_preview = &allocation_preview.allocation;

                let taker_reservation_receipt =
                    taker_note_reservation_receipt.as_ref().ok_or_else(|| {
                        "filled MPC execution has no canonical Taker reservation".to_string()
                    })?;
                let taker_mandate = admission.taker_mandate.as_ref().ok_or_else(|| {
                    "filled MPC execution omitted its signed Taker mandate".to_string()
                })?;
                let admission_receipt = defmi_admission.as_ref().ok_or_else(|| {
                    "filled MPC execution has no canonical admission batch".to_string()
                })?;
                let maker_reserve_receipt_digest = authorization.statement(&transition)?;
                let settlement_root = maker_preview.after_state_root;
                let taker_reservation =
                    market.note_reservation(taker_reservation_receipt.reservation.hold_id)?;
                let taker_hold = market.credit_hold(taker_reservation.hold_id)?;
                let taker_facility =
                    market.credit_facility(taker_reservation_receipt.facility_id)?;
                if [
                    taker_reservation.state_root,
                    taker_hold.state_root,
                    taker_facility.state_root,
                ]
                .iter()
                .any(|root| *root != maker_preview.before_state_root)
                    || market.state_root()? != maker_preview.before_state_root
                    || maker_preview.reservation_status != "active"
                    || taker_reservation.status != "active"
                    || maker_preview.hold_status != "active"
                    || taker_hold.status != "active"
                    || maker_preview.reserve_receipt_digest != maker_reserve_receipt_digest
                    || taker_reservation.reserve_receipt_digest
                        != taker_reservation_receipt.reserve_receipt_digest
                    || maker_preview.reservation_amount_commitment != child.compress().to_bytes()
                    || taker_reservation.amount_commitment
                        != taker_reservation_receipt.reservation.amount_commitment
                    || maker_preview.hold_amount_commitment
                        != maker_preview.reservation_amount_commitment
                    || taker_hold.amount_commitment != taker_reservation.amount_commitment
                    || maker_preview.reservation_hold_id != hold_id
                    || maker_preview.hold_facility_id != maker_pool.facility_id
                {
                    return Err(
                    "Maker preview and canonical Taker reservation do not share one DeFMI pre-state"
                        .into(),
                );
                }

                let maker_handle = CompressedRistretto(maker_pool.mandate.maker_handle)
                    .decompress()
                    .ok_or_else(|| "winning Maker handle is not canonical".to_string())?;
                let taker_handle = CompressedRistretto(taker_mandate.taker_handle)
                    .decompress()
                    .ok_or_else(|| "Taker handle is not canonical".to_string())?;
                let taker_mandate_digest = taker_mandate.digest()?;
                let authority_digest = allocation_hash(&[
                    b"QOMM:DEMO:PRETRADE-AUTHORITY:v1",
                    &job_id,
                    &mandate_digest,
                    &taker_mandate_digest,
                    &admission_receipt.admission_digest,
                    &settlement_root,
                ]);
                let receipt_key = development_receipt_signing_key();
                let acknowledgement = PretradeAcknowledgement {
                    authority_digest,
                    defmi_id: market.defmi_id(),
                    after_state_root: settlement_root,
                    bindings: vec![
                        PretradeReservationBinding {
                            party: ReservationParty::Maker,
                            owner_index: u16::try_from(opened_winner)
                                .map_err(|_| "winning Maker index exceeds u16")?,
                            direction: required_direction,
                            owner_handle: maker_pool.mandate.maker_handle,
                            facility_id: maker_pool.facility_id,
                            reserve_id: hold_id,
                            mandate_digest,
                            policy_digest: maker_pool.mandate.policy_digest,
                            amount_commitment: maker_preview.reservation_amount_commitment,
                            reserve_receipt_digest: maker_reserve_receipt_digest,
                        },
                        PretradeReservationBinding {
                            party: ReservationParty::Taker,
                            owner_index: 0,
                            direction: required_direction,
                            owner_handle: taker_mandate.taker_handle,
                            facility_id: taker_reservation_receipt.facility_id,
                            reserve_id: taker_reservation.hold_id,
                            mandate_digest: taker_mandate_digest,
                            policy_digest: ZERO,
                            amount_commitment: taker_reservation.amount_commitment,
                            reserve_receipt_digest: taker_reservation_receipt
                                .reserve_receipt_digest,
                        },
                    ],
                    signer_public: receipt_key.verifying_key().to_bytes(),
                    signature: Signature::from_bytes(&[0_u8; 64]),
                }
                .sign(&receipt_key)?;

                let joint_reserve_id = allocation_hash(&[
                    b"QOMM:DEMO:JOINT-SETTLEMENT-RESERVE:v1",
                    &maker_pool.facility_id,
                    &taker_reservation_receipt.facility_id,
                    &job_id,
                ]);
                let direction = match required_direction {
                    Direction::TakerBuys => TradeDirection::TakerBuys,
                    Direction::TakerSells => TradeDirection::TakerSells,
                };
                let context = ExecutionContext {
                    operation: OperationKind::Settle,
                    scope: AuthorizationScope::Joint,
                    direction,
                    venue_id: market.venue_id(),
                    defmi_id: market.defmi_id(),
                    maker_handle,
                    taker_handle,
                    reserve_handle: reserve_handle_for(&joint_reserve_id),
                    maker_reservation_id: hold_id,
                    maker_reservation_sequence: maker_preview.facility.sequence,
                    taker_reservation_id: taker_reservation.hold_id,
                    taker_reservation_sequence: taker_facility.facility.sequence,
                    rfq_nullifier: taker_mandate.rfq_nullifier,
                    taker_mandate_digest,
                    maker_policy_digest: maker_pool.mandate.policy_digest,
                    maker_mandate_digest: mandate_digest,
                    maker_reserve_receipt_digest,
                    taker_reserve_receipt_digest: taker_reservation_receipt.reserve_receipt_digest,
                    quote_proof_digest: quote_digest,
                    market_statement_digest: proof
                        .handoff
                        .quote_verification
                        .public()
                        .market_digest,
                    before_state_root: settlement_root,
                };
                // All one-use proof outputs now exist. Consume every signer and
                // observer transcript first so each node durably records the
                // completed MPC evidence used by `authorize_typed`.  The typed
                // settlement authorization is deliberately unavailable while the
                // proof job is merely active.
                complete_product_proof(&mut proof_parties, job_id)?;
                finalize_product_settlement(
                    &mut proof_parties,
                    &mut proof.handoff,
                    context,
                    &acknowledgement,
                    &receipt_key.verifying_key(),
                )?;

                let typed = proof.handoff.typed_instruction()?;
                let bounds = Bounds {
                    amount_bits: self.config.zkpi_amount_bits,
                    price_bits: self.config.zkpi_price_bits,
                    max_horizon: 3_600,
                };
                let settlement_venue =
                    Venue::new(settlement_key.clone(), &bounds, frost_public.clone())
                        .require_threshold_ranges()
                        .require_pq_committee(market.registered_pq_committee(&frost_public)?)
                        .map_err(|error| error.to_string())?;
                let dvp = build_threshold_package_from_proofs(
                    &settlement_key,
                    typed.payment.clone(),
                    Sides::of(&typed.payment),
                    proof.handoff.securities_reserve,
                    proof.handoff.cash_reserve,
                    proof.handoff.cash_commitment,
                    proof.handoff.dvp_proofs.clone(),
                    self.config.dvp_remainder_bits,
                )?;
                if dvp.securities_remainder != proof.handoff.securities_remainder
                    || dvp.cash_remainder != proof.handoff.cash_remainder
                {
                    return Err("final DvP package differs from the proof-party handoff".into());
                }
                let maker_leg = DelegatedNoteLegProjection {
                    asset_id: maker_preview.reservation_asset_id,
                    hold_id,
                    escrow_note_id: maker_preview.escrow_note_id,
                    delegation_digest: maker_preview.reservation_delegation_digest,
                    reserve_commitment: maker_preview.reservation_amount_commitment,
                };
                let taker_leg = DelegatedNoteLegProjection {
                    asset_id: taker_reservation.asset_id,
                    hold_id: taker_reservation.hold_id,
                    escrow_note_id: taker_reservation.escrow_note_id,
                    delegation_digest: taker_reservation.delegation_digest,
                    reserve_commitment: taker_reservation.amount_commitment,
                };
                let (securities_leg, cash_leg) = match required_direction {
                    Direction::TakerBuys => (maker_leg, taker_leg),
                    Direction::TakerSells => (taker_leg, maker_leg),
                };
                let claim_authorization =
                    |opening: &zkpi_proofs::opening_envelope::OpeningEnvelope,
                     asset: [u8; 32],
                     hold: [u8; 32],
                     kind: NoteClaimKind| {
                        NoteClaimAuthorization::generate(
                            note_claim_recipient_commitment(
                                opening.recipient_view.compress().to_bytes(),
                                typed.context.rfq_nullifier,
                                asset,
                                hold,
                                kind,
                            )?,
                            wall_now,
                            u64::MAX,
                        )?
                        .commitment()
                    };
                let openings = DelegatedClaimOpenings {
                    proof_job_id: job_id,
                    securities_delivery: proof.handoff.securities_delivery_opening.clone(),
                    securities_refund: proof.handoff.securities_refund_opening.clone(),
                    cash_delivery: proof.handoff.cash_delivery_opening.clone(),
                    cash_refund: proof.handoff.cash_refund_opening.clone(),
                    authorizations: [
                        claim_authorization(
                            &proof.handoff.securities_delivery_opening,
                            securities_leg.asset_id,
                            securities_leg.hold_id,
                            NoteClaimKind::Delivery,
                        )?,
                        claim_authorization(
                            &proof.handoff.securities_refund_opening,
                            securities_leg.asset_id,
                            securities_leg.hold_id,
                            NoteClaimKind::Refund,
                        )?,
                        claim_authorization(
                            &proof.handoff.cash_delivery_opening,
                            cash_leg.asset_id,
                            cash_leg.hold_id,
                            NoteClaimKind::Delivery,
                        )?,
                        claim_authorization(
                            &proof.handoff.cash_refund_opening,
                            cash_leg.asset_id,
                            cash_leg.hold_id,
                            NoteClaimKind::Refund,
                        )?,
                    ],
                };
                let operation_id = allocation_hash(&[
                    b"QOMM:DEMO:PRODUCT-SETTLEMENT-OP:v1",
                    &job_id,
                    &quote_digest,
                ]);
                let projection = VerifiedDelegatedNoteSettlementProjection::verify_and_project(
                    &settlement_venue,
                    &typed,
                    &dvp,
                    operation_id,
                    securities_leg,
                    cash_leg,
                    openings,
                    proof.handoff.quote_verification.public().market_digest,
                    wall_now,
                )?;
                let base_settlement_digest = projection.settlement.statement()?;
                let maker_hold_snapshot = CreditHoldSnapshot {
                    hold_id: maker_preview.reservation_hold_id,
                    facility_id: maker_preview.hold_facility_id,
                    query_commitment: maker_preview.hold_query_commitment,
                    amount_commitment: maker_preview.hold_amount_commitment,
                    expires_at: maker_preview.hold_expires_at,
                };
                let taker_hold_snapshot = CreditHoldSnapshot {
                    hold_id: taker_hold.hold_id,
                    facility_id: taker_hold.facility_id,
                    query_commitment: taker_hold.query_commitment,
                    amount_commitment: taker_hold.amount_commitment,
                    expires_at: taker_hold.expires_at,
                };
                let (maker_consumed, maker_refund, taker_consumed, taker_refund) =
                    match required_direction {
                        Direction::TakerBuys => (
                            typed.payment.amount_commitment,
                            dvp.securities_remainder,
                            dvp.cash_commitment,
                            dvp.cash_remainder,
                        ),
                        Direction::TakerSells => (
                            dvp.cash_commitment,
                            dvp.cash_remainder,
                            typed.payment.amount_commitment,
                            dvp.securities_remainder,
                        ),
                    };
                let maker_consumption = build_threshold_dvp_consumption_from_snapshot(
                    allocation_hash(&[b"QOMM:DEMO:MAKER-CONSUME-OP:v1", &job_id]),
                    &maker_hold_snapshot,
                    &maker_preview.facility,
                    ReservationRole::Maker,
                    maker_consumed,
                    maker_refund,
                    base_settlement_digest,
                    dvp.digest(),
                )?;
                let taker_consumption = build_threshold_dvp_consumption_from_snapshot(
                    allocation_hash(&[b"QOMM:DEMO:TAKER-CONSUME-OP:v1", &job_id]),
                    &taker_hold_snapshot,
                    &taker_facility.facility,
                    ReservationRole::Taker,
                    taker_consumed,
                    taker_refund,
                    base_settlement_digest,
                    dvp.digest(),
                )?;
                let price_limit = threshold_price_limit(
                    &settlement_key,
                    &typed.payment.price_commitment,
                    &proof.handoff.limit_commitment,
                    proof.handoff.limit_direction,
                    self.config.zkpi_price_bits,
                    &proof.handoff.limit_context,
                    proof.handoff.price_limit_proof.clone(),
                )?;
                let price_limit_proof_digest = price_limit.digest(
                    &typed.payment.price_commitment,
                    &proof.handoff.limit_commitment,
                    &proof.handoff.limit_context,
                );
                let asset_link = defmi::asset_link::prove(
                    &settlement_key,
                    proof.handoff.asset_id,
                    &typed.payment.asset_commitment,
                    &proof.handoff.asset_blinding,
                    &mut OsRng,
                )?;
                let asset_link_proof_digest =
                    asset_link.digest(&proof.handoff.asset_id, &typed.payment.asset_commitment);
                let order = projection.into_product(ProductNoteBindings {
                    maker_entity_commitment: maker_pool.mandate.entity_commitment,
                    taker_entity_commitment: taker_mandate.entity_commitment,
                    traded_asset_id: proof.handoff.asset_id,
                    price_limit_proof_digest,
                    asset_link_proof_digest,
                    admission_receipt_digest: admission_receipt.admission_digest,
                    admission_epoch: admission_receipt.epoch,
                    admission_sequence: admission.envelope.sequence,
                    reservations: vec![
                        ReservationConsumption {
                            role: ReservationRole::Maker,
                            reserve_receipt_digest: maker_reserve_receipt_digest,
                            transition: maker_consumption,
                        },
                        ReservationConsumption {
                            role: ReservationRole::Taker,
                            reserve_receipt_digest: taker_reservation_receipt
                                .reserve_receipt_digest,
                            transition: taker_consumption,
                        },
                    ],
                })?;
                let evidence = ProductSettlementEvidence {
                    typed_instruction: typed_wire::encode(&typed),
                    quote_verification:
                        zkpi_committee::quote_authorization::encode_quote_authorization(
                            &proof.handoff.quote_verification,
                        )?,
                    price_limit_proof: encode_threshold_range(&proof.handoff.price_limit_proof)?,
                    dvp_proofs: encode_dvp_proofs(&proof.handoff.dvp_proofs)?,
                    mpc_execution_attestations: proof.execution_attestations.clone(),
                    asset_link,
                };
                let expected_settlement_statement = standing_pool_product_settlement_statement(
                    &transition,
                    &authorization,
                    &allocation,
                    &order,
                    evidence.digest()?,
                )?;
                self.progress.stage("settlement");
                let settled = market.settle_product_with_standing_pool(
                    &transition,
                    &authorization,
                    &allocation,
                    &allocation_preview,
                    &order,
                    &evidence,
                )?;
                let sdk_finality = accept_canonical_transition(
                    application_binding,
                    &CanonicalTransition {
                        transaction_id: settled.transaction_id.clone(),
                        block_id: settled.block_id.clone(),
                        height: settled.height,
                        statement: settled.statement,
                        before_state_root: settled.before_state_root,
                        after_state_root: settled.after_state_root,
                    },
                    expected_settlement_statement,
                    allocation_preview.allocation.before_state_root,
                    &settled.canonical_readbacks,
                )
                .map_err(|error| error.to_string())?;
                self.progress.stage("reconcile");
                // DeFMI has accepted the allocation.  Each node now commits its
                // own remainder shares from this execution's persistence under a
                // compare-and-swap on the generation it executed with.  A node
                // that misses this (crash, selective abort) is caught up by the
                // next reconciliation from the same accepted execution.
                let maker_state_generations = receipts
                    .iter()
                    .map(|receipt| receipt.maker_state_generation)
                    .collect::<Vec<_>>();
                let commit_results = self.commit_maker_state_on_nodes(
                    &(0..self.n_parties).collect::<Vec<_>>(),
                    &maker_state_generations,
                    &round_id,
                    execution_generation,
                    opened_winner,
                    standing_rail(required_direction),
                    job_id,
                    allocation.remainder_note.note_id,
                    maker_pool.pool_id,
                    allocation.expected_pool_sequence.saturating_add(1),
                );
                let mut committed_nodes = Vec::new();
                let mut failed_commits = Vec::new();
                for (node, result) in commit_results.into_iter().enumerate() {
                    match result {
                        Ok(response) => committed_nodes.push(json!({
                            "node": node,
                            "generation": response.receipt.after_generation,
                            "receipt_digest": hex::encode(response.receipt.receipt_digest),
                        })),
                        Err(error) => {
                            eprintln!(
                                "qomm-demo: MPC node {node} did not commit the accepted Maker remainder (it will be caught up before the next RFQ): {error}"
                            );
                            failed_commits.push(json!({"node": node, "error": error}));
                        }
                    }
                }
                maker_state_commits = Some(json!({
                    "pool_id": hex::encode(maker_pool.pool_id),
                    "pool_sequence": allocation.expected_pool_sequence.saturating_add(1),
                    "committed": committed_nodes,
                    "failed": failed_commits,
                }));
                defmi_product_settlement = Some(json!({
                    "application_id": application_manifest.application_id.as_str(),
                    "application_manifest_digest": hex::encode(application_manifest_digest),
                    "application_execution_binding": hex::encode(application_binding),
                    "sdk_finality_receipt_digest": hex::encode(sdk_finality.receipt_digest),
                    "canonical_readback_digest": hex::encode(sdk_finality.canonical_readback_digest),
                    "canonical_readback_count": settled.canonical_readbacks.len(),
                    "transaction_id": settled.transaction_id,
                    "block_id": settled.block_id,
                    "height": settled.height,
                    "statement": hex::encode(settled.statement),
                    "before_state_root": hex::encode(settled.before_state_root),
                    "after_state_root": hex::encode(settled.after_state_root),
                    "maker_hold_id": hex::encode(settled.maker_hold_id),
                    "taker_hold_id": hex::encode(settled.taker_hold_id),
                    "claim_ids": settled.claim_ids.iter().map(hex::encode).collect::<Vec<_>>(),
                    "post_match_maker_signature": false,
                    "post_match_taker_signature": false,
                }));
                standing_pool_allocation = Some(json!({
                    "maker": opened_winner,
                    "pool_id": hex::encode(maker_preview.pool_id),
                    "facility_id": hex::encode(maker_pool.facility_id),
                    "hold_id": hex::encode(hold_id),
                    "sequence": maker_preview.pool_sequence,
                    "parent_note_id": hex::encode(allocation.previous_pool_note_id),
                    "escrow_note_id": hex::encode(allocation.escrow_note.note_id),
                    "remainder_note_id": hex::encode(maker_preview.current_pool_note_id),
                    "authorization_statement": hex::encode(authorization.statement(&transition)?),
                }));
                proof_job_id = Some(hex::encode(job_id));
                quote_proof_digest = Some(hex::encode(quote_digest));
                settlement_record = Some(encode_private_record(&proof.handoff)?);
                execution_attestations = Some(proof.execution_attestations);
                execution_node_keys = Some(proof.execution_node_keys);
            }
            if request.is_real == 1 && !filled {
                let market = self.defmi_market.as_ref().ok_or_else(|| {
                    "real no-fill execution has no authoritative DeFMI market".to_string()
                })?;
                let signer = self.pretrade_signer.as_ref().ok_or_else(|| {
                    "real no-fill execution lost its Taker participant".to_string()
                })?;
                let mandate = admission.taker_mandate.as_ref().ok_or_else(|| {
                    "real no-fill execution omitted its signed Taker mandate".to_string()
                })?;
                let signed_taker_mandate = admission.signed_mandate.clone().ok_or_else(|| {
                    "real no-fill execution omitted its canonical Taker mandate bytes".to_string()
                })?;
                let reservation = taker_note_reservation_receipt.as_ref().ok_or_else(|| {
                    "real no-fill execution has no canonical Taker reservation".to_string()
                })?;
                let admission_receipt = defmi_admission.as_ref().ok_or_else(|| {
                    "real no-fill execution has no canonical admission batch".to_string()
                })?;
                let evidence = MpcNoFillEvidence {
                    signed_taker_mandate,
                    public_result_attestations: public_result_attestations.clone(),
                    fill_mask,
                };
                let release_now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_err(|_| "system clock is before Unix epoch".to_string())?
                    .as_secs();
                let released = market.release_taker_no_fill(
                    &signer.snapshot,
                    mandate,
                    reservation,
                    &certified_admission,
                    admission_receipt,
                    admission.maximum_amount,
                    admission.maximum_blinding,
                    &evidence,
                    release_now,
                )?;
                taker_no_fill_release = Some(json!({
                    "reserve_id": hex::encode(released.hold_id),
                    "escrow_note_id": hex::encode(released.escrow_note_id),
                    "asset_id": hex::encode(released.asset_id),
                    "status": released.status,
                    "settlement_digest": hex::encode(released.settlement_digest),
                    "state_root": hex::encode(released.state_root),
                    "certified_nodes": public_results.len(),
                    "post_match_taker_signature": false,
                }));
            }
            let mut corporate_outbox_state = None;
            if let Some((request_id, request_digest, _, _)) = corporate_dispatch.as_ref() {
                let signer = self.pretrade_signer.as_ref().ok_or_else(|| {
                    "corporate dispatch lost its participant module before receipt recording"
                        .to_string()
                })?;
                signer.client.record_corporate_mpc_admission(
                    &signer.snapshot,
                    request_id,
                    *request_digest,
                    &hex::encode(certified_admission.cluster_digest),
                    &round_id,
                )?;
                let reconciliation = signer.client.reconcile_corporate_request(
                    &signer.snapshot,
                    request_id,
                    *request_digest,
                )?;
                let expected_hold = admission
                    .taker_mandate
                    .as_ref()
                    .map(|mandate| mandate.reserve_id)
                    .ok_or_else(|| {
                        "queue reconciliation lost its signed Taker mandate".to_string()
                    })?;
                let expected_status = if filled { "consumed" } else { "released" };
                if reconciliation.status != expected_status
                    || !reconciliation.queue_finalized
                    || reconciliation.hold_id != expected_hold
                {
                    return Err(format!(
                    "corporate queue did not finalize the canonical {expected_status} transition"
                ));
                }
                let state = expected_status;
                corporate_outbox_state = Some(state);
            }
            self.served = match corporate_dispatch.as_ref() {
                Some((_, _, sequence, _)) => self.served.max(sequence.saturating_add(1)),
                None => self.served.saturating_add(1),
            };
            Ok(MpcRound {
                outcome,
                filled,
                masked_key,
                mask,
                node_shares,
                named: BTreeMap::new(),
                verified,
                detail,
                stats: json!({
                    "distributed": true,
                    "wall_ms": started.elapsed().as_secs_f64() * 1_000.0,
                    "parties": self.n_parties,
                    "defmi_admission": defmi_admission.as_ref().map(|receipt| json!({
                        "epoch": receipt.epoch,
                        "batch_id": hex::encode(receipt.batch_id),
                        "admission_digest": hex::encode(receipt.admission_digest),
                        "after_state_root": hex::encode(receipt.after_state_root),
                    })),
                    "taker_note_reservation": taker_note_reservation,
                    "taker_no_fill_release": taker_no_fill_release,
                    "standing_pool_allocation": standing_pool_allocation,
                    "defmi_product_settlement": defmi_product_settlement,
                    "maker_state": maker_state_reconciliation,
                    "maker_state_commits": maker_state_commits,
                    "corporate_outbox": corporate_dispatch.as_ref().map(|(request_id, request_digest, sequence, attempt)| json!({
                        "request_id": request_id,
                        "request_digest": hex::encode(request_digest),
                        "sequence": sequence,
                        "attempt": attempt,
                        "state": corporate_outbox_state.unwrap_or("mpc_admitted"),
                        "local_execution_fallback": false,
                    })),
                    "containers": receipts.iter().map(|receipt| json!({
                        "node": receipt.node,
                        "elapsed_ms": receipt.elapsed_ms,
                        "stdout_sha256": receipt.stdout_sha256,
                        "stderr_sha256": receipt.stderr_sha256,
                    })).collect::<Vec<_>>(),
                }),
                product_handoff: Some(MpcProductHandoff {
                    round_id,
                    source_sha256: self.source_sha256.clone(),
                    persistence_sha256,
                    frost_public_sha256,
                    proof_job_id,
                    quote_proof_digest,
                    settlement_record,
                    execution_attestations,
                    execution_node_keys,
                    admission_attestations: Some(admission_wire),
                    admission_node_keys: Some(
                        admission_node_keys
                            .iter()
                            .map(VerifyingKey::to_bytes)
                            .collect(),
                    ),
                    signed_taker_mandate: admission.signed_mandate,
                    signed_maker_mandates,
                }),
            })
        })();
        match execution {
            Err(error) if corporate_reserve_active && !is_corporate_queue_pending(&error) => {
                self.retained_corporate = corporate_identity;
                self.retained_corporate_checked = None;
                Err(format!("{CORPORATE_QUEUE_RECONCILING}: {error}"))
            }
            Err(error) if corporate_reserve_active => {
                self.retained_corporate = corporate_identity;
                self.retained_corporate_checked = None;
                Err(error)
            }
            result => {
                self.retained_corporate = None;
                result
            }
        }
    }

    /// A request whose
    /// no-fill refund lost the race to the participant module's own release
    /// ends `released` on canonical state while the room still holds the
    /// reserve for a replay; the ticker never claims a finalized entry, so
    /// without this the room would refuse every later Taker request with
    /// "the previous Taker reservation is still active".
    fn retained_corporate_finalized(&mut self) -> Result<Option<String>, String> {
        let Some((request_id, request_digest)) = self.retained_corporate.clone() else {
            return Ok(None);
        };
        if self.preclaimed_replay.is_some() {
            return Ok(None);
        }
        if self
            .retained_corporate_checked
            .is_some_and(|checked| checked.elapsed() < Duration::from_secs(5))
        {
            return Ok(None);
        }
        self.retained_corporate_checked = Some(Instant::now());
        let Some(signer) = self.pretrade_signer.as_ref() else {
            return Ok(None);
        };
        let reconciliation = signer.client.reconcile_corporate_request(
            &signer.snapshot,
            &request_id,
            request_digest,
        )?;
        if !reconciliation.queue_finalized {
            return Ok(None);
        }
        self.retained_corporate = None;
        Ok(Some(reconciliation.status))
    }

    fn replay_queued(&mut self) -> Result<Option<QueuedMpcRound>, String> {
        if self.preclaimed_replay.is_some() {
            return Err("a corporate replay is already in progress".into());
        }
        let signer = match self.pretrade_signer.as_ref() {
            Some(signer) => signer.clone(),
            None => return Ok(None),
        };
        let quorum_healthy = self.committee_healthy();
        let action =
            signer
                .client
                .claim_corporate_cover_slot(&signer.snapshot, quorum_healthy, 2, 1)?;
        let claimed = match action {
            CorporateOutboxAction::Real(claimed) => claimed,
            CorporateOutboxAction::Expire {
                request_id,
                request_digest,
                signed_request,
                ..
            } => {
                let wall_now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_err(|_| "distributed settlement time is before Unix epoch")?
                    .as_secs();
                self.release_expired_corporate(
                    &signer,
                    &request_id,
                    request_digest,
                    signed_request,
                    wall_now,
                )?;
                return Ok(None);
            }
            CorporateOutboxAction::Dummy { .. } | CorporateOutboxAction::NotDue => return Ok(None),
        };
        let queued: QueuedRfqEnvelope = serde_json::from_slice(&claimed.signed_request)
            .map_err(|_| "claimed corporate RFQ is not canonical JSON".to_string())?;
        if queued.version != 3
            || queued.request.is_real != 1
            || queued.policies.len() != self.n_makers
        {
            return Err("queued RFQ has an unsupported replay schema or market shape".into());
        }
        let policies = queued.policies.clone();
        let request = queued.request.clone();
        let settlement = queued.settlement.clone();
        let market_time = queued.market_time;

        // A gateway restart reconstructs its in-memory Maker authority cache
        // from the exact policy and reserve snapshot stored with the RFQ.  The
        // resulting Ed25519 mandate bytes are deterministic and the standing
        // pools must already exist on canonical DeFMI from before the RFQ was
        // accepted; `QueuedRfqEnvelope::verify` below rejects any different
        // authority set.  Never substitute the room's current policies here.
        let reconciliation = signer.client.reconcile_corporate_request(
            &signer.snapshot,
            &claimed.request_id,
            claimed.request_digest,
        )?;
        if reconciliation.queue_finalized {
            return Ok(None);
        }
        if !matches!(reconciliation.status.as_str(), "not_reserved" | "active") {
            return Err("queued RFQ has no executable corporate or DeFMI reserve".into());
        }
        self.require_existing_maker_authority = true;
        let authority = self.preauthorize_maker_policies(&policies, &settlement, market_time);
        self.require_existing_maker_authority = false;
        authority?;
        self.preclaimed_replay = Some(claimed);
        let round = match self.quote(&policies, &request, &settlement, market_time, &[]) {
            Ok(round) => round,
            Err(error) if is_corporate_queue_pending(&error) => MpcRound {
                outcome: Outcome::default(),
                filled: false,
                masked_key: 0,
                mask: 0,
                node_shares: BTreeMap::new(),
                named: BTreeMap::new(),
                verified: false,
                detail: error.clone(),
                stats: json!({
                    "distributed": true,
                    "corporate_reconciliation": true,
                    "error": error,
                }),
                product_handoff: None,
            },
            Err(error) => return Err(error),
        };
        Ok(Some(QueuedMpcRound {
            policies,
            request,
            settlement,
            market_time,
            round,
        }))
    }
}
