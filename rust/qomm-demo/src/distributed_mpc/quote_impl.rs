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
            let mut prepared = self.prepare_quote_round(policies, request, settlement, corrupt)?;
            let mut reserved = self.admit_and_reserve_quote_round(
                request,
                &prepared,
                &mut corporate_reserve_active,
                &mut corporate_identity,
            )?;
            let prepared_requests = std::mem::take(&mut prepared.prepared_requests);
            let admission_receipts = std::mem::take(&mut reserved.admission_receipts);
            let executed = self.execute_mpc_round(
                policies,
                request,
                settlement,
                prepared_requests,
                admission_receipts,
                &prepared,
                &reserved,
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

            if request.is_real == 1 && executed.filled {
                let proved = self.prove_filled_quote(
                    policies,
                    request,
                    settlement,
                    &prepared,
                    &mut reserved,
                    &executed,
                )?;
                let settled =
                    self.settle_filled_quote(&prepared, &mut reserved, &executed, proved)?;
                proof_job_id = Some(settled.proof_job_id);
                quote_proof_digest = Some(settled.quote_proof_digest);
                settlement_record = Some(settled.settlement_record);
                execution_attestations = Some(settled.execution_attestations);
                execution_node_keys = Some(settled.execution_node_keys);
                standing_pool_allocation = Some(settled.standing_pool_allocation);
                defmi_product_settlement = Some(settled.defmi_product_settlement);
                maker_state_commits = Some(settled.maker_state_commits);
            }
            if request.is_real == 1 && !executed.filled {
                taker_no_fill_release =
                    Some(self.release_unfilled_quote(&prepared, &reserved, &executed)?);
            }

            let filled = executed.filled;
            let mut corporate_outbox_state = None;
            if let Some((request_id, request_digest, _, _)) = prepared.corporate_dispatch.as_ref() {
                let signer = self.pretrade_signer.as_ref().ok_or_else(|| {
                    "corporate dispatch lost its participant module before receipt recording"
                        .to_string()
                })?;
                signer.client.record_corporate_mpc_admission(
                    &signer.snapshot,
                    request_id,
                    *request_digest,
                    &hex::encode(reserved.certified_admission.cluster_digest),
                    &prepared.round_id,
                )?;
                let reconciliation = signer.client.reconcile_corporate_request(
                    &signer.snapshot,
                    request_id,
                    *request_digest,
                )?;
                let expected_hold = prepared
                    .admission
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
                corporate_outbox_state = Some(expected_status);
            }
            self.served = match prepared.corporate_dispatch.as_ref() {
                Some((_, _, sequence, _)) => self.served.max(sequence.saturating_add(1)),
                None => self.served.saturating_add(1),
            };
            Ok(MpcRound {
                outcome: executed.outcome,
                filled,
                masked_key: executed.masked_key,
                mask: prepared.mask,
                node_shares: prepared.node_shares,
                named: BTreeMap::new(),
                verified: executed.verified,
                detail: executed.detail,
                stats: json!({
                    "distributed": true,
                    "wall_ms": prepared.started.elapsed().as_secs_f64() * 1_000.0,
                    "parties": self.n_parties,
                    "defmi_admission": reserved.defmi_admission.as_ref().map(|receipt| json!({
                        "epoch": receipt.epoch,
                        "batch_id": hex::encode(receipt.batch_id),
                        "admission_digest": hex::encode(receipt.admission_digest),
                        "after_state_root": hex::encode(receipt.after_state_root),
                    })),
                    "taker_note_reservation": reserved.taker_note_reservation,
                    "taker_no_fill_release": taker_no_fill_release,
                    "standing_pool_allocation": standing_pool_allocation,
                    "defmi_product_settlement": defmi_product_settlement,
                    "maker_state": prepared.maker_state_reconciliation,
                    "maker_state_commits": maker_state_commits,
                    "corporate_outbox": prepared.corporate_dispatch.as_ref().map(|(request_id, request_digest, sequence, attempt)| json!({
                        "request_id": request_id,
                        "request_digest": hex::encode(request_digest),
                        "sequence": sequence,
                        "attempt": attempt,
                        "state": corporate_outbox_state.unwrap_or("mpc_admitted"),
                        "local_execution_fallback": false,
                    })),
                    "containers": executed.receipts.iter().map(|receipt| json!({
                        "node": receipt.node,
                        "elapsed_ms": receipt.elapsed_ms,
                        "stdout_sha256": receipt.stdout_sha256,
                        "stderr_sha256": receipt.stderr_sha256,
                    })).collect::<Vec<_>>(),
                }),
                product_handoff: Some(MpcProductHandoff {
                    round_id: prepared.round_id,
                    source_sha256: self.source_sha256.clone(),
                    persistence_sha256: executed.persistence_sha256,
                    frost_public_sha256: reserved.frost_public_sha256,
                    proof_job_id,
                    quote_proof_digest,
                    settlement_record,
                    execution_attestations,
                    execution_node_keys,
                    admission_attestations: Some(reserved.admission_wire),
                    admission_node_keys: Some(
                        reserved
                            .admission_node_keys
                            .iter()
                            .map(VerifyingKey::to_bytes)
                            .collect(),
                    ),
                    signed_taker_mandate: prepared.admission.signed_mandate,
                    signed_maker_mandates: prepared.signed_maker_mandates,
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
