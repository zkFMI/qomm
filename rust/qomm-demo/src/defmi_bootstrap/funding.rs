use super::*;

impl DefmiMarketEpoch {
    pub fn connect(
        rpc_endpoint: &str,
        chain_id: &str,
        venue_id: [u8; 32],
        defmi_id: [u8; 32],
    ) -> Result<Self, String> {
        if chain_id.is_empty() || venue_id == [0; 32] || defmi_id == [0; 32] {
            return Err("DeFMI market epoch lacks its chain, venue, or domain".into());
        }
        let rpc = std::sync::Arc::new(docker_rpc_client(rpc_endpoint, Duration::from_secs(30))?);
        let (authorizer, governance_keys) = development_committee(chain_id)?;
        Ok(Self {
            rpc,
            authorizer,
            governance_keys,
            venue_id,
            defmi_id,
            // The epoch is derived from the complete verifier configuration
            // during registration. Wall-clock process start must never create
            // another canonical market or invalidate existing Maker pools.
            epoch: 0,
            registry_digest: None,
            committee_keys: None,
        })
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    pub fn venue_id(&self) -> [u8; 32] {
        self.venue_id
    }

    pub fn defmi_id(&self) -> [u8; 32] {
        self.defmi_id
    }

    pub fn state_root(&self) -> Result<[u8; 32], String> {
        self.rpc.state_root()
    }

    pub fn shared_rpc(&self) -> std::sync::Arc<AvalancheRpcClient> {
        self.rpc.clone()
    }

    pub fn optimistic_client(&self) -> zkpi_defmi_sdk::optimistic::OptimisticClient<'_> {
        zkpi_defmi_sdk::optimistic::OptimisticClient {
            rpc: self.rpc.as_ref(),
        }
    }

    pub fn admit_optimistic_quote(
        &self,
        policy_id: [u8; 32],
        request: &zkpi_committee::product_proof_coordinator::CompleteQuoteRequest,
        now: u64,
    ) -> Result<zkpi_committee::optimistic::NodeExecutionAdmission, String> {
        use zkpi_committee::optimistic::{
            command_digest, quote_input_root, ExecutionContext, NodeExecutionAdmission,
            RegisteredExecution,
        };
        let client = self.optimistic_client();
        let policy = client.policy(policy_id)?;
        if policy.network != self.defmi_id || policy.application != self.venue_id {
            return Err("optimistic policy belongs to another DeFMI domain or venue".into());
        }
        let context =
            zkpi_committee::order::complete_quote_context(request.job_id, request.request_context);
        let gate_bits = request
            .eligibility_bits
            .checked_sub(2)
            .ok_or("invalid eligibility width")?;
        let input_root = quote_input_root(&request.public, context, gate_bits, request.span_bits)?;
        let state = self.rpc.call(
            "defmivm.optimisticExecution",
            json!({
                "network": hex::encode(self.defmi_id),
                "application": hex::encode(self.venue_id),
                "job": hex::encode(request.job_id),
            }),
        )?;
        let before: [u8; 32] = hex::decode(
            state["stateRoot"]
                .as_str()
                .ok_or("missing accepted state root")?,
        )
        .map_err(|_| "invalid accepted state root")?
        .try_into()
        .map_err(|_| "invalid accepted state root width")?;
        let stored: Option<RegisteredExecution> = serde_json::from_value(
            state
                .get("execution")
                .ok_or("missing execution lookup result")?
                .clone(),
        )
        .map_err(|e| e.to_string())?;
        let (execution, accepted_state, accepted_height) = if let Some(saved) = stored {
            if saved.policy != policy_id
                || saved.context.network != self.defmi_id
                || saved.context.application != self.venue_id
                || saved.context.verifier != policy.verifier
                || saved.context.job != request.job_id
                || saved.context.input_root != input_root
            {
                return Err("registered optimistic job differs from the recovered quote".into());
            }
            let height = state["acceptedHeight"]
                .as_u64()
                .ok_or("missing accepted execution height")?;
            (saved, before, height)
        } else {
            let execution = RegisteredExecution {
                policy: policy_id,
                context: ExecutionContext {
                    network: self.defmi_id,
                    application: self.venue_id,
                    verifier: policy.verifier,
                    job: request.job_id,
                    before_state: before,
                    input_root,
                },
                valid_until: now
                    .checked_add(3_590)
                    .ok_or("optimistic admission deadline overflow")?,
            };
            let approval = approve(
                &self.authorizer,
                &self.governance_keys,
                command_digest("register", &execution)?,
                before,
            )?;
            let accepted = client.register(&execution, &approval)?;
            (execution, accepted.after_root, accepted.height)
        };
        NodeExecutionAdmission {
            policy,
            execution,
            accepted_state,
            accepted_height,
            signature: Vec::new(),
        }
        .sign(&development_receipt_signing_key())
    }

    /// Read the consensus-owned admission cursor immediately before a fresh
    /// RFQ is signed. Corporate queue sequence numbers and cover slots are
    /// deliberately separate namespaces and must never be used as a DeFMI
    /// venue ordering cursor, especially after a gateway restart or dummy slot.
    pub fn next_admission_sequence(&self) -> Result<u64, String> {
        if self.epoch == 0 {
            return Err("DeFMI verifier must be registered before admission ordering".into());
        }
        Ok(self
            .rpc
            .admission_cursor(self.venue_id, self.epoch)?
            .next_sequence)
    }

    pub fn standing_note_pool(
        &self,
        pool_id: [u8; 32],
    ) -> Result<CanonicalStandingNotePool, String> {
        AvalancheNoteBridge::new(&self.authorizer, self.rpc.as_ref()).standing_note_pool(pool_id)
    }

    pub fn credit_facility(
        &self,
        facility_id: [u8; 32],
    ) -> Result<CanonicalCreditFacility, String> {
        AvalancheNoteBridge::new(&self.authorizer, self.rpc.as_ref()).credit_facility(facility_id)
    }

    pub fn credit_hold(&self, hold_id: [u8; 32]) -> Result<CanonicalCreditHold, String> {
        AvalancheNoteBridge::new(&self.authorizer, self.rpc.as_ref()).credit_hold(hold_id)
    }

    pub fn note_reservation(&self, hold_id: [u8; 32]) -> Result<CanonicalNoteReservation, String> {
        AvalancheNoteBridge::new(&self.authorizer, self.rpc.as_ref()).note_reservation(hold_id)
    }

    pub fn note_output(&self, note_id: [u8; 32]) -> Result<NoteOutput, String> {
        Ok(
            AvalancheNoteBridge::new(&self.authorizer, self.rpc.as_ref())
                .note(note_id)?
                .output,
        )
    }

    pub fn maker_facility_id(
        entity_commitment: [u8; 32],
        asset_id: [u8; 32],
    ) -> Result<[u8; 32], String> {
        if entity_commitment == ZERO || asset_id == ZERO {
            return Err("Maker facility lacks its entity or asset".into());
        }
        Ok(hash_parts(&[
            b"QOMM:DEMO:MAKER-FACILITY:v2",
            &entity_commitment,
            &asset_id,
        ]))
    }

    /// Issue the demo's opening custody balance exactly once. Subsequent RFQs
    /// consume the unspent change notes created from this source; this method
    /// never mints a fresh balance merely because an MPC retry or new RFQ
    /// occurred.
    pub fn ensure_taker_funding(
        &self,
        snapshot: &ParticipantSnapshot,
        entity_commitment: [u8; 32],
        asset_id: [u8; 32],
        kind: AssetKind,
        now: u64,
    ) -> Result<TakerFundingReceipt, String> {
        if snapshot.role != "taker"
            || snapshot.participant_id == ZERO
            || entity_commitment == ZERO
            || asset_id == ZERO
        {
            return Err("Taker funding request has another participant or empty scope".into());
        }
        let amount = match kind {
            AssetKind::Cash => snapshot.cash,
            AssetKind::Security
            | AssetKind::Fund
            | AssetKind::Commodity
            | AssetKind::Carbon
            | AssetKind::Other => snapshot.inventory,
        };
        if amount == 0 {
            return Err("Taker has no opening custody balance for this rail".into());
        }
        let asset = AssetDefinition {
            asset_id,
            code: match kind {
                AssetKind::Cash => "QOMM-DEMO-CASH".into(),
                _ => format!("QOMM-DEMO-SEC-{}", &hex::encode(asset_id)[..8]),
            },
            kind,
            decimals: 0,
            terms_digest: hash_parts(&[b"QOMM:DEMO:ASSET-TERMS:v1", &asset_id]),
        };
        self.verify_or_register_asset(&asset)?;
        let csd_key = SigningKey::from_bytes(&hash_parts(&[
            b"QOMM:DEMO:CSD-ISSUER-KEY:v1",
            &self.defmi_id,
            &asset_id,
        ]));
        let csd = CsdIssuerDefinition {
            issuer_id: hash_parts(&[b"QOMM:DEMO:CSD-ISSUER:v1", &self.defmi_id, &asset_id]),
            code: format!("DEFMI-DEMO-CSD-{}", &hex::encode(asset_id)[..8]),
            jurisdiction: "JP".into(),
            operator_entity_commitment: hash_parts(&[b"QOMM:DEMO:CSD-OPERATOR:v1", &self.defmi_id]),
            public_key: csd_key.verifying_key().to_bytes(),
            pq_public_key: zkfmi_crypto::traits::Signer::public_key(
                &zkfmi_crypto::test_support::entity_pq_signer(&csd_key.to_bytes()),
            ),
            permitted_asset_ids: vec![asset_id],
            policy_digest: hash_parts(&[b"QOMM:DEMO:CSD-POLICY:v1", &self.defmi_id, &asset_id]),
            valid_from: 1,
            valid_until: DEMO_INFRASTRUCTURE_VALID_UNTIL,
        };
        self.verify_or_register_csd(&csd)?;
        let funding_id = hash_parts(&[
            b"QOMM:DEMO:TAKER-OPENING-FUNDING:v1",
            &self.defmi_id,
            &entity_commitment,
            &asset_id,
        ]);
        let source = self.verify_or_issue_note(
            snapshot,
            asset_id,
            amount,
            deterministic_scalar(&[b"QOMM:DEMO:TAKER-OPENING-BLINDING:v1", &funding_id]),
            funding_id,
            false,
            &csd,
            &csd_key,
            now,
        )?;
        self.verify_or_issue_note(
            snapshot,
            asset_id,
            amount
                .checked_add(1)
                .ok_or_else(|| "Taker decoy amount overflowed".to_string())?,
            deterministic_scalar(&[b"QOMM:DEMO:TAKER-DECOY-BLINDING:v1", &funding_id]),
            funding_id,
            true,
            &csd,
            &csd_key,
            now,
        )?;
        Ok(TakerFundingReceipt {
            source_note_id: source.note_id,
            asset_id,
            amount,
        })
    }

    /// Atomically replace several wallet-owned anonymous notes with their
    /// commitment sum when no single note can cover the next reservation.
    /// Values and ownership openings remain inside the participant container;
    /// DeFMI receives only verified spend projections and one sum commitment.
    pub(super) fn materialize_taker_claims(
        &self,
        participant: &ParticipantClient,
        snapshot: &ParticipantSnapshot,
        corporate_request_id: &str,
        corporate_request_digest: [u8; 32],
    ) -> Result<usize, String> {
        let (proof_root, evidence) = participant.create_claim_materializations(
            snapshot,
            corporate_request_id,
            corporate_request_digest,
        )?;
        if evidence.is_empty() {
            if self.rpc.state_root()? != proof_root {
                return Err("DeFMI changed while checking Taker settlement claims".into());
            }
            return Ok(0);
        }
        let bridge = AvalancheNoteBridge::new(&self.authorizer, self.rpc.as_ref());
        let mut materialized = 0_usize;
        for (index, evidence) in evidence.into_iter().enumerate() {
            let canonical = bridge.note_claim(evidence.materialization.claim_id)?;
            if canonical.status != "active" {
                return Err("participant attempted to rematerialize a final note claim".into());
            }
            if index == 0 && canonical.state_root != proof_root {
                return Err("Taker claim proof was built over a stale DeFMI root".into());
            }
            let claim = canonical.claim()?;
            verify_claim_materialization(
                &claim,
                evidence.rfq_nullifier,
                &evidence.recipient_handle,
                &evidence.destination,
                &evidence.materialization,
                &evidence.ownership_proof,
            )?;
            let before = self.rpc.state_root()?;
            if canonical.state_root != before {
                // Earlier materializations in this same loop legitimately
                // advance the root. Re-read this independent claim before
                // approving its one-use output.
                let refreshed = bridge.note_claim(evidence.materialization.claim_id)?;
                if refreshed.status != "active" || refreshed.claim()? != claim {
                    return Err("Taker claim changed before materialization".into());
                }
            }
            let statement = evidence.materialization.statement()?;
            let approval = approve(&self.authorizer, &self.governance_keys, statement, before)?;
            let accepted = bridge.materialize_note_claim(&evidence.materialization, &approval)?;
            let output = bridge.note(evidence.materialization.output.note_id)?;
            let final_claim = bridge.note_claim(evidence.materialization.claim_id)?;
            if accepted.after_root != output.state_root
                || output.output != evidence.materialization.output
                || final_claim.state_root != accepted.after_root
                || final_claim.status != "materialized"
                || final_claim.materialization != statement
            {
                return Err("DeFMI accepted a different Taker claim materialization".into());
            }
            materialized += 1;
        }
        Ok(materialized)
    }

    pub(super) fn consolidate_notes_if_needed(
        &self,
        participant: &ParticipantClient,
        snapshot: &ParticipantSnapshot,
        asset_id: [u8; 32],
        consolidation_id: [u8; 32],
        minimum_amount: u64,
        deadline: u64,
    ) -> Result<(), String> {
        let Some(evidence) = participant.create_note_consolidation(
            snapshot,
            asset_id,
            consolidation_id,
            minimum_amount,
        )?
        else {
            return Ok(());
        };
        if evidence.participant_id != snapshot.participant_id
            || evidence.asset_id != asset_id
            || evidence.consolidation_id != consolidation_id
        {
            return Err("note consolidation returned another participant or scope".into());
        }
        let key = Pedersen::new(b"qomm:defmi:v1");
        let bridge = AvalancheNoteBridge::new(&self.authorizer, self.rpc.as_ref());
        let (proof_root, ledger, canonical) = bridge.note_ledger(asset_id, key, 64, 16_384)?;
        if evidence.state_root != proof_root || self.rpc.state_root()? != proof_root {
            return Err("note consolidation proof was built over a stale DeFMI root".into());
        }
        let mut spends = Vec::with_capacity(evidence.spends.len());
        for spend in &evidence.spends {
            let ring = spend
                .ring
                .iter()
                .map(|note_id| {
                    canonical
                        .iter()
                        .position(|output| output.note_id == *note_id)
                        .ok_or_else(|| {
                            "note-consolidation ring is absent from canonical DeFMI state"
                                .to_string()
                        })
                })
                .collect::<Result<Vec<_>, _>>()?;
            let ring_locks = ring
                .iter()
                .map(|index| canonical[*index].lock_id)
                .collect::<Vec<_>>();
            let outputs = spend
                .outputs
                .iter()
                .map(NoteOutput::to_note)
                .collect::<Result<Vec<_>, _>>()?;
            let projected = NoteSpend::from_verified(
                &ledger,
                &ring,
                &spend.proof,
                &outputs,
                asset_id,
                &ring_locks,
                ZERO,
                &[ZERO],
                &spend.context,
                &mut OsRng,
            )?;
            if projected.ring != spend.ring || projected.outputs != spend.outputs {
                return Err("note-consolidation projection differs from its complete proof".into());
            }
            spends.push(projected);
        }
        let order = NoteSettlementOrder {
            operation_id: hash_parts(&[
                b"QOMM:DEMO:NOTE-CONSOLIDATION-OP:v1",
                &self.defmi_id,
                &consolidation_id,
                &proof_root,
            ]),
            nullifier: hash_parts(&[
                b"QOMM:DEMO:NOTE-CONSOLIDATION-NULLIFIER:v1",
                &self.defmi_id,
                &consolidation_id,
            ]),
            deadline,
            payment_instruction_digest: hash_parts(&[
                b"QOMM:DEMO:NOTE-CONSOLIDATION-INSTRUCTION:v1",
                &snapshot.participant_id,
                &consolidation_id,
            ]),
            market_statement_digest: hash_parts(&[
                b"QOMM:DEMO:NOTE-CONSOLIDATION-MARKET:v1",
                &self.venue_id,
                &consolidation_id,
            ]),
            dvp_proof_digest: hash_parts(&[
                b"QOMM:DEMO:NOTE-CONSOLIDATION-PROOF:v1",
                &proof_root,
                &evidence.consolidated_output.value_commitment,
            ]),
            spends,
            consolidated_output: Some(evidence.consolidated_output.clone()),
        };
        let before = self.rpc.state_root()?;
        if before != proof_root {
            return Err("DeFMI changed before note consolidation approval".into());
        }
        let approval = approve(
            &self.authorizer,
            &self.governance_keys,
            order.statement()?,
            before,
        )?;
        let accepted = bridge.settle(&order, &approval)?;
        let canonical_output = bridge.note(evidence.consolidated_output.note_id)?;
        if accepted.after_root != canonical_output.state_root
            || canonical_output.output != evidence.consolidated_output
            || self.rpc.state_root()? != accepted.after_root
        {
            return Err("DeFMI accepted a different note-consolidation result".into());
        }
        for spend in &order.spends {
            let serial = bridge.note_serial(spend.serial_point)?;
            if !serial.spent || serial.state_root != accepted.after_root {
                return Err("DeFMI did not consume every note-consolidation input".into());
            }
        }
        Ok(())
    }

    pub(super) fn ensure_taker_facility(
        &self,
        snapshot: &ParticipantSnapshot,
        entity_commitment: [u8; 32],
        asset_id: [u8; 32],
        kind: AssetKind,
    ) -> Result<(CanonicalCreditFacility, u64, Scalar), String> {
        let cap_amount = match kind {
            AssetKind::Cash => snapshot.cash,
            AssetKind::Security
            | AssetKind::Fund
            | AssetKind::Commodity
            | AssetKind::Carbon
            | AssetKind::Other => snapshot.inventory,
        };
        if cap_amount == 0 {
            return Err("Taker aggregate facility cannot have an empty cap".into());
        }
        let facility_id = hash_parts(&[
            b"QOMM:DEMO:TAKER-FACILITY:v1",
            &self.defmi_id,
            &entity_commitment,
            &asset_id,
        ]);
        let guarantor_key = SigningKey::from_bytes(&hash_parts(&[
            b"QOMM:DEMO:TAKER-GUARANTOR-KEY:v1",
            &self.defmi_id,
            &entity_commitment,
            &asset_id,
        ]));
        let guarantor = GuarantorDefinition {
            guarantor_id: hash_parts(&[
                b"QOMM:DEMO:TAKER-GUARANTOR:v1",
                &self.defmi_id,
                &entity_commitment,
                &asset_id,
            ]),
            kind: GuarantorKind::SelfGuaranteed,
            name: format!("Taker reserve {}", &hex::encode(entity_commitment)[..12]),
            public_key: guarantor_key.verifying_key().to_bytes(),
            pq_public_key: zkfmi_crypto::traits::Signer::public_key(
                &zkfmi_crypto::test_support::entity_pq_signer(&guarantor_key.to_bytes()),
            ),
            risk_policy_digest: hash_parts(&[
                b"QOMM:DEMO:TAKER-RISK-POLICY:v1",
                &self.defmi_id,
                &asset_id,
            ]),
        };
        match self.rpc.guarantor_snapshot(guarantor.guarantor_id) {
            Ok(existing) => {
                if existing.definition != guarantor || !existing.active {
                    return Err("canonical guarantor differs from the Taker facility".into());
                }
            }
            Err(error) if not_found(&error) => {
                let bridge = AvalancheNoteBridge::new(&self.authorizer, self.rpc.as_ref());
                let before = self.rpc.state_root()?;
                let approval = approve(
                    &self.authorizer,
                    &self.governance_keys,
                    guarantor.statement()?,
                    before,
                )?;
                bridge.register_guarantor(&guarantor, &approval)?;
            }
            Err(error) => return Err(error),
        }
        let cap_blinding =
            deterministic_scalar(&[b"QOMM:DEMO:TAKER-FACILITY-CAP-BLINDING:v1", &facility_id]);
        let cap_commitment = Pedersen::new(b"qomm:defmi:v1")
            .commit_u64(cap_amount, &cap_blinding)
            .compress()
            .to_bytes();
        let bridge = AvalancheNoteBridge::new(&self.authorizer, self.rpc.as_ref());
        let facility = match bridge.credit_facility(facility_id) {
            Ok(existing) => {
                if existing.facility.guarantor_id != guarantor.guarantor_id
                    || existing.facility.beneficiary_commitment != entity_commitment
                    || existing.facility.rail_asset_id != asset_id
                    || existing.facility.cap_commitment != cap_commitment
                    || existing.facility.risk_policy_digest != guarantor.risk_policy_digest
                    || existing.facility.status != defmi::facility::CreditFacilityStatus::Active
                {
                    return Err("canonical Taker facility differs from its aggregate cap".into());
                }
                existing
            }
            Err(error) if not_found(&error) => {
                let collateral_blinding = cap_blinding + Scalar::ONE;
                let mut grant = CreditFacilityGrant {
                    operation_id: hash_parts(&[b"QOMM:DEMO:TAKER-FACILITY-OP:v1", &facility_id]),
                    facility_id,
                    guarantor_id: guarantor.guarantor_id,
                    beneficiary_commitment: entity_commitment,
                    rail_asset_id: asset_id,
                    cap_commitment,
                    available_commitment: cap_commitment,
                    held_commitment: ZERO,
                    outstanding_commitment: ZERO,
                    collateral_commitment: Pedersen::new(b"qomm:defmi:v1")
                        .commit_u64(
                            cap_amount
                                .checked_add(1)
                                .ok_or_else(|| "Taker collateral amount overflowed".to_string())?,
                            &collateral_blinding,
                        )
                        .compress()
                        .to_bytes(),
                    risk_policy_digest: guarantor.risk_policy_digest,
                    relation_proof_digest: hash_parts(&[
                        b"QOMM:DEMO:TAKER-FACILITY-GRANT-PROOF:v1",
                        &facility_id,
                    ]),
                    valid_from: 1,
                    valid_until: DEMO_INFRASTRUCTURE_VALID_UNTIL,
                    nonce: hash_parts(&[b"QOMM:DEMO:TAKER-FACILITY-NONCE:v1", &facility_id]),
                    guarantor_signature: Vec::new(),
                };
                grant.guarantor_signature = defmi::facility::sign_guarantor_message(
                    &guarantor_key,
                    &zkfmi_crypto::test_support::entity_pq_signer(&guarantor_key.to_bytes()),
                    &grant.guarantor_message()?,
                )?;
                let before = self.rpc.state_root()?;
                let approval = approve(
                    &self.authorizer,
                    &self.governance_keys,
                    grant.statement()?,
                    before,
                )?;
                bridge.grant_credit_facility(&grant, &approval)?;
                bridge.credit_facility(facility_id)?
            }
            Err(error) => return Err(error),
        };
        Ok((facility, cap_amount, cap_blinding))
    }
}
