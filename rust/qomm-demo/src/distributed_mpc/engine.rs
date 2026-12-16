use super::*;

pub struct DistributedMpcEngine {
    pub(super) assurance: zkpi_committee::optimistic::AssuranceSelection,
    pub(super) progress: crate::progress::ExecutionProgress,
    pub(super) endpoints: Vec<Endpoint>,
    pub(super) n_parties: usize,
    pub(super) threshold: usize,
    pub(super) n_makers: usize,
    pub(super) bit_length: u32,
    pub(super) references: Vec<i128>,
    pub(super) input_check: bool,
    pub(super) config: ProgramConfig,
    pub(super) source_sha256: String,
    pub(super) served: u64,
    pub(super) timeout: Duration,
    pub(super) note: String,
    pub(super) maker_handle_scalars: Vec<u64>,
    pub(super) taker_handle_scalar: u64,
    pub(super) pretrade_signer: Option<PretradeSigner>,
    pub(super) maker_pretrade_signers: Vec<MakerPretradeSigner>,
    pub(super) maker_authorities: Vec<Option<CachedMakerAuthority>>,
    pub(super) maker_policy_versions: Vec<u64>,
    pub(super) frost_public: Option<zkpi::frost::keys::PublicKeyPackage>,
    pub(super) defmi_market: Option<DefmiMarketEpoch>,
    /// Set only by `replay_queued` after the participant module atomically
    /// claims the oldest request. `quote` consumes it exactly once.
    pub(super) preclaimed_replay: Option<ClaimedCorporateRequest>,
    /// The corporate request of the last round that ended awaiting canonical
    /// reconciliation, whose Taker reserve the room keeps for the replay.
    /// Cleared when a later round completes or when canonical state shows the
    /// request finalized without a replay (see `retained_corporate_finalized`).
    pub(super) retained_corporate: Option<(String, [u8; 32])>,
    /// When the retained request was last reconciled, so the 500 ms replay
    /// ticker asks the participant module about it at most every few seconds.
    pub(super) retained_corporate_checked: Option<Instant>,
    /// Queue replay may reconstruct volatile openings and deterministic
    /// signatures, but it must never create a new verifier, facility, or
    /// standing pool after the Taker request was accepted.
    pub(super) require_existing_maker_authority: bool,
    /// Whitespace-separated value count of one party input.  It is fixed by
    /// the compiled circuit and is part of every canonical proof-job identity.
    pub(super) input_count_cache: Option<u64>,
}

pub struct TakerPretradeSignerConfig {
    pub endpoint: String,
    pub taker_participant_id: [u8; 32],
    pub venue_id: [u8; 32],
    pub defmi_id: [u8; 32],
    pub presentation: KybPresentation,
    pub registry: SignedCohortRegistry,
    pub trusted_issuer: zkpi_proofs::kyb::KybIssuerKey,
    pub identity_scope: Vec<u8>,
    pub identity_context: Vec<u8>,
    pub required_cohort: String,
}

pub(super) struct RoundInputGeneration<'a> {
    pub(super) policies: &'a [Policy],
    pub(super) request: &'a Request,
    pub(super) settlement: &'a MpcSettlementInputs,
    pub(super) now: i64,
    pub(super) round_slot: u64,
    pub(super) response_mask: u64,
    pub(super) fill_mask: u64,
}

impl DistributedMpcEngine {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        endpoints: &[String],
        threshold: usize,
        n_makers: usize,
        references: &[i64],
        bit_length: u32,
        input_check: bool,
        timeout: Duration,
    ) -> Result<Self, String> {
        if endpoints.len() < 2 * threshold + 1 || endpoints.len() != 7 || threshold != 2 {
            return Err("the distributed demo requires the approved 3-of-7 MPC shape".into());
        }
        if timeout.is_zero() || timeout > Duration::from_secs(600) {
            return Err("distributed MPC timeout must be between zero and ten minutes".into());
        }
        let n_parties = endpoints.len();
        let endpoints = endpoints
            .iter()
            .map(|value| Endpoint::parse(value))
            .collect::<Result<Vec<_>, _>>()?;
        let padded = pow2_ceil(n_makers).map_err(|error| error.to_string())?;
        let config = ProgramConfig {
            n_mm: padded,
            n_parties,
            n_assets: references.len(),
            ref_table: references.iter().copied().map(i128::from).collect(),
            maker_assets: (0..padded)
                .map(|maker| maker % references.len().max(1))
                .collect(),
            bit_length,
            input_check,
            check_mode: CheckMode::PerParty,
            public_maker_assets: true,
            binding_limit: true,
            stop_after: StopAfter::Tournament,
            persist_wires: true,
            persist_zkpi_wires: true,
            persist_quote_proof_wires: true,
            persist_dvp_wires: true,
            zkpi_amount_bits: PRODUCT_ZKPI_AMOUNT_BITS,
            zkpi_price_bits: PRODUCT_ZKPI_PRICE_BITS,
            dvp_remainder_bits: PRODUCT_DVP_REMAINDER_BITS,
            quote_eligibility_bits: PRODUCT_QUOTE_ELIGIBILITY_BITS,
            quote_span_bits: PRODUCT_QUOTE_SPAN_BITS,
            reference: Reference::Anchored,
            ..ProgramConfig::default()
        };
        let source = build_program(&config).map_err(|error| error.to_string())?;
        let source_sha256 = hex::encode(Sha256::digest(source.as_bytes()));
        Ok(Self {
            endpoints,
            assurance: match std::env::var("QOMM_ASSURANCE_STATE") {
                Ok(path) if std::path::Path::new(&path).exists() => {
                    serde_json::from_slice(&std::fs::read(path).map_err(|e| e.to_string())?)
                        .map_err(|e| e.to_string())?
                }
                _ => zkpi_committee::optimistic::AssuranceSelection::from_environment()?,
            },
            progress: crate::progress::ExecutionProgress::default(),
            n_parties,
            threshold,
            n_makers,
            bit_length,
            references: references.iter().copied().map(i128::from).collect(),
            input_check,
            config,
            source_sha256,
            served: 0,
            timeout,
            note: "stock MP-SPDZ malicious-Shamir, seven independent Docker services".into(),
            maker_handle_scalars: (0..n_makers)
                .map(|maker| 701_u64.saturating_add(maker as u64))
                .collect(),
            taker_handle_scalar: 799,
            pretrade_signer: None,
            maker_pretrade_signers: Vec::new(),
            maker_authorities: vec![None; n_makers],
            maker_policy_versions: vec![0; n_makers],
            frost_public: None,
            defmi_market: None,
            preclaimed_replay: None,
            retained_corporate: None,
            retained_corporate_checked: None,
            require_existing_maker_authority: false,
            input_count_cache: None,
        })
    }

    pub fn source_sha256(&self) -> &str {
        &self.source_sha256
    }

    /// Pin the authoritative DeFMI market epoch and complete the resident
    /// FROST DKG before any Maker policy is published.  The resulting public
    /// package is reused for reserve and final-settlement zkPI signatures.
    pub fn bind_defmi_market(
        &mut self,
        rpc_endpoint: &str,
        chain_id: &str,
        venue_id: [u8; 32],
        defmi_id: [u8; 32],
    ) -> Result<(), String> {
        let frost_session: [u8; 32] = Sha256::new()
            .chain_update(b"QOMM:DEMO:FROST-COMMITTEE:v1")
            .chain_update(self.source_sha256.as_bytes())
            .finalize()
            .into();
        // The committee's durable FROST group is retrieved, not created, at
        // every boot, and the retrieval is a status read: it runs with a short
        // timeout so an unreachable committee is known in seconds rather than
        // after seven full MPC timeouts.  A gateway restarted while the
        // committee is unreachable then recalls the public package it recorded
        // at its last successful retrieval: the package is public, every later
        // use compares it with the verifier DeFMI holds, and signing and
        // execution still need every node, so nothing runs on a stale group.
        // Without a recorded package the boot fails as before; a committee
        // that answers but holds no group yet runs the DKG with the full
        // timeout.
        let quick_timeout = self.timeout.min(Duration::from_secs(10));
        let mut quick_parties = self
            .endpoints
            .iter()
            .cloned()
            .map(|endpoint| HttpProofPartyClient::new(endpoint, quick_timeout))
            .collect::<Vec<_>>();
        let public = match recall_frost_group(&mut quick_parties, frost_session) {
            Ok(Some(public)) => {
                if let Err(error) = record_frost_public(&frost_session, &public) {
                    eprintln!(
                        "qomm-demo: could not record the FROST public package for recall: {error}"
                    );
                }
                public
            }
            Ok(None) => {
                let mut proof_parties = self
                    .endpoints
                    .iter()
                    .cloned()
                    .map(|endpoint| HttpProofPartyClient::new(endpoint, self.timeout))
                    .collect::<Vec<_>>();
                let public = distributed_frost_setup(&mut proof_parties, frost_session)?;
                if let Err(error) = record_frost_public(&frost_session, &public) {
                    eprintln!(
                        "qomm-demo: could not record the FROST public package for recall: {error}"
                    );
                }
                public
            }
            Err(error) => match recall_frost_public(&frost_session)? {
                Some(public) => {
                    eprintln!(
                        "qomm-demo: MPC committee unreachable during FROST group retrieval ({error}); using the public package recorded at the last successful retrieval; no request executes until every node answers"
                    );
                    public
                }
                None => return Err(error),
            },
        };
        self.defmi_market = Some(DefmiMarketEpoch::connect(
            rpc_endpoint,
            chain_id,
            venue_id,
            defmi_id,
        )?);
        self.frost_public = Some(public);
        Ok(())
    }

    /// Bind the MPC Maker handles and the public Taker handle to the legal
    /// entities registered by DeFMI. Participant identifiers themselves never
    /// enter the MPC persistence files.
    pub fn bind_participants(
        &mut self,
        maker_participant_ids: &[[u8; 32]],
        taker_participant_id: [u8; 32],
    ) -> Result<(), String> {
        if maker_participant_ids.len() != self.n_makers
            || taker_participant_id == [0_u8; 32]
            || maker_participant_ids.contains(&[0_u8; 32])
        {
            return Err("DeFMI participant handles differ from the Maker/Taker shape".into());
        }
        self.maker_handle_scalars = maker_participant_ids
            .iter()
            .map(|participant| participant_handle_scalar(b"maker", participant))
            .collect();
        self.taker_handle_scalar = participant_handle_scalar(b"taker", &taker_participant_id);
        Ok(())
    }

    /// Install the entity-owned Taker signer used once, before the RFQ reaches
    /// any MPC service.  The participant module has no post-match settlement
    /// route, so the returned mandate is the complete consent boundary.
    pub fn bind_taker_pretrade_signer(
        &mut self,
        config: TakerPretradeSignerConfig,
    ) -> Result<(), String> {
        let TakerPretradeSignerConfig {
            endpoint,
            taker_participant_id,
            venue_id,
            defmi_id,
            presentation,
            registry,
            trusted_issuer,
            identity_scope,
            identity_context,
            required_cohort,
        } = config;
        if venue_id == [0_u8; 32] || defmi_id == [0_u8; 32] {
            return Err("Taker pre-trade signer needs non-zero venue and DeFMI ids".into());
        }
        let client = ParticipantClient::new(&endpoint, Duration::from_secs(15))?;
        let snapshot = client.snapshot()?;
        if snapshot.role != "taker" || snapshot.participant_id != taker_participant_id {
            return Err("Taker pre-trade signer belongs to another participant".into());
        }
        self.served = self.served.max(snapshot.corporate_outbox_next_sequence);
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| "Taker identity verification time is before Unix epoch")?
            .as_secs();
        verify_presentation(
            &presentation,
            &registry,
            &trusted_issuer,
            &identity_scope,
            &identity_context,
            now,
            &required_cohort,
        )
        .map_err(|error| format!("Taker anonymous KYB proof was rejected: {error:?}"))?;
        self.pretrade_signer = Some(PretradeSigner {
            client,
            snapshot,
            venue_id,
            defmi_id,
            presentation,
            registry,
            trusted_issuer,
            identity_scope,
            identity_context,
            required_cohort,
        });
        Ok(())
    }

    /// Bind every standing Maker policy to an entity-owned quote key and an
    /// anonymous cohort proof.  The actual policy authorization is produced by
    /// `preauthorize_maker_policies`, which the room calls on installation and
    /// on every policy edit, never as a response to an RFQ.
    pub fn bind_maker_pretrade_signers(
        &mut self,
        endpoints: &[String],
        participant_ids: &[[u8; 32]],
        presentations: &[KybPresentation],
    ) -> Result<(), String> {
        if endpoints.len() != self.n_makers
            || participant_ids.len() != self.n_makers
            || presentations.len() != self.n_makers
        {
            return Err("Maker signer population differs from the compiled policy shape".into());
        }
        let identity = self.pretrade_signer.as_ref().ok_or_else(|| {
            "bind the Taker DeFMI identity context before Maker signers".to_string()
        })?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| "Maker identity verification time is before Unix epoch")?
            .as_secs();
        let mut signers = Vec::with_capacity(self.n_makers);
        for (maker, ((endpoint, participant_id), presentation)) in endpoints
            .iter()
            .zip(participant_ids)
            .zip(presentations)
            .enumerate()
        {
            let client = ParticipantClient::new(endpoint, Duration::from_secs(15))?;
            let snapshot = client.snapshot()?;
            if snapshot.role != "maker" || snapshot.participant_id != *participant_id {
                return Err(format!(
                    "Maker {maker} signer belongs to another participant"
                ));
            }
            verify_presentation(
                presentation,
                &identity.registry,
                &identity.trusted_issuer,
                &identity.identity_scope,
                &identity.identity_context,
                now,
                &identity.required_cohort,
            )
            .map_err(|error| format!("Maker {maker} anonymous KYB proof failed: {error:?}"))?;
            signers.push(MakerPretradeSigner {
                client,
                snapshot,
                presentation: presentation.clone(),
            });
        }
        self.maker_pretrade_signers = signers;
        self.maker_authorities.fill(None);
        Ok(())
    }

    pub(super) fn source_policy_digest(&self, maker: usize, policy: &Policy) -> [u8; 32] {
        let mut digest = Sha256::new()
            .chain_update(b"QOMM:DEMO:REGISTERED-MAKER-POLICY:v1")
            .chain_update(self.source_sha256.as_bytes())
            .chain_update((maker as u64).to_be_bytes());
        for field in policy.fields() {
            digest.update(field.to_be_bytes());
        }
        digest.finalize().into()
    }

    pub(super) fn registered_policy(
        &self,
        maker: usize,
        policy: &Policy,
        blindings: &[u64; QUOTE_POLICY_BLINDING_FIELDS],
    ) -> Result<RegisteredPolicy, String> {
        let key = Pedersen::new(b"qomm:policy:v1");
        let values = [
            policy.ask_level,
            policy.spread,
            policy.slope,
            policy.invcoef,
            policy.inv,
            policy.maxqty,
            policy.expiry,
            policy.active,
            policy.use_ref,
        ];
        let commit = |field: usize| {
            key.commit(
                &signed_scalar(values[field]),
                &Scalar::from(blindings[field]),
            )
        };
        Ok(RegisteredPolicy {
            maker_asset: u32::try_from(policy.asset)
                .map_err(|_| format!("Maker {maker} asset exceeds u32"))?,
            ask_level: commit(0),
            spread: commit(1),
            slope: commit(2),
            invcoef: commit(3),
            inv: commit(4),
            maxqty: commit(5),
            expiry: commit(6),
            active: commit(7),
            use_ref: commit(8),
        })
    }

    pub(super) fn policy_blindings(
        &self,
        maker: usize,
    ) -> Result<[u64; QUOTE_POLICY_BLINDING_FIELDS], String> {
        if let Some(cached) = self.maker_authorities.get(maker).and_then(Option::as_ref) {
            return Ok(cached.policy_blindings);
        }
        if self.pretrade_signer.is_some() {
            return Err(format!(
                "Maker {maker} has no registered policy commitment openings"
            ));
        }
        Ok(std::array::from_fn(|field| {
            1_001_u64.saturating_add((maker * QUOTE_POLICY_BLINDING_FIELDS + field) as u64)
        }))
    }

    pub(super) fn registered_policy_registry_digest(
        &self,
        policies: &[Policy],
    ) -> Result<[u8; 32], String> {
        let registered = policies
            .iter()
            .enumerate()
            .map(|(maker, policy)| {
                self.registered_policy(maker, policy, &self.policy_blindings(maker)?)
            })
            .collect::<Result<Vec<_>, String>>()?;
        Ok(registry_digest(&registered))
    }

    pub(super) fn checked_maker_mandates(
        &self,
        policies: &[Policy],
        settlement: &MpcSettlementInputs,
        now: u64,
    ) -> Result<Vec<Vec<u8>>, String> {
        if self.maker_pretrade_signers.len() != self.n_makers {
            return Err("distributed execution has no complete Maker signer population".into());
        }
        let mut wires = Vec::new();
        for (maker, policy) in policies.iter().enumerate() {
            let cached = self.maker_authorities[maker]
                .as_ref()
                .ok_or_else(|| format!("Maker {maker} policy has no pre-RFQ authority"))?;
            let registered = self.registered_policy(maker, policy, &cached.policy_blindings)?;
            if cached.source_policy_digest != self.source_policy_digest(maker, policy)
                || cached.registered_policy_digest != registered_policy_digest(maker, &registered)
                || cached.inventory_reserve != settlement.maker_securities_reserves[maker]
                || cached.cash_reserve != settlement.maker_cash_reserves[maker]
                || cached.valid_until <= now
            {
                return Err(format!(
                    "Maker {maker} policy or reserve changed without a fresh standing mandate"
                ));
            }
            if policy.active != 0 && cached.signed_mandates.len() != 2 {
                return Err(format!(
                    "active Maker {maker} policy lacks both cash and inventory authority"
                ));
            }
            wires.extend(cached.signed_mandates.clone());
        }
        Ok(wires)
    }

    pub(super) fn prepare_admission(
        &self,
        request: &Request,
        settlement: &MpcSettlementInputs,
        now: u64,
        canonical_sequence: Option<u64>,
    ) -> Result<PreparedAdmission, String> {
        let slot = self.served;
        let mask_width = self
            .bit_length
            .checked_add(1)
            .filter(|bits| *bits <= 64)
            .ok_or_else(|| "resident response mask width is outside u64".to_string())?;
        let draw_mask = || loop {
            // A 63-bit signed circuit value needs a full 64-bit response
            // mask.  `1_u64 << 64` is undefined, so the full-width case must
            // use the raw draw instead of constructing a 2^64 modulus.
            let raw = OsRng.next_u64();
            let value = if mask_width == 64 {
                raw
            } else {
                raw & ((1_u64 << mask_width) - 1)
            };
            if value != 0 {
                break value;
            }
        };
        let response_mask = draw_mask();
        let fill_mask = draw_mask();
        let slot_u32 = u32::try_from(slot)
            .map_err(|_| "distributed admission slot exceeds the node protocol".to_string())?;
        let sequence = match canonical_sequence {
            Some(sequence) if sequence != 0 => sequence,
            Some(_) => {
                return Err("a canonical admission sequence must be non-zero".into());
            }
            None => slot
                .checked_add(1)
                .ok_or_else(|| "distributed admission sequence overflowed".to_string())?,
        };
        let principal = self
            .pretrade_signer
            .as_ref()
            .map(|signer| hex::encode(signer.snapshot.participant_id))
            .unwrap_or_else(|| "qomm-cover-principal".into());
        let ticket_id = principal_ticket_id(slot_u32, &principal)?;
        let settlement_key = Pedersen::new(b"qomm:defmi:v1");
        let asset_id = traded_asset_id(request.asset);

        let (mandate_digest, signed_mandate, taker_mandate, maximum_amount, maximum_blinding) =
            if request.is_real == 1 {
                let signer = self.pretrade_signer.as_ref().ok_or_else(|| {
                    "a real distributed RFQ requires the entity-owned Taker pre-trade signer"
                        .to_string()
                })?;
                let direction = match request.direction {
                    0 => Direction::TakerBuys,
                    1 => Direction::TakerSells,
                    _ => return Err("distributed request direction is outside buy/sell".into()),
                };
                let quantity = u64::try_from(request.qty)
                    .map_err(|_| "Taker quantity is outside its commitment range".to_string())?;
                let limit = u64::try_from(settlement.user_limit)
                    .map_err(|_| "Taker limit is outside its commitment range".to_string())?;
                let (reserve_asset_id, maximum_amount, maximum_blinding) = match direction {
                    Direction::TakerBuys => (
                        cash_asset_id(),
                        u64::try_from(settlement.taker_cash_reserve)
                            .map_err(|_| "Taker cash reserve is outside u64".to_string())?,
                        self.served.saturating_add(251),
                    ),
                    Direction::TakerSells => (
                        asset_id,
                        u64::try_from(settlement.taker_securities_reserve)
                            .map_err(|_| "Taker inventory reserve is outside u64".to_string())?,
                        self.served.saturating_add(201),
                    ),
                };
                if maximum_amount == 0 {
                    return Err("Taker signed mandate cannot carry an empty reserve".into());
                }
                verify_presentation(
                    &signer.presentation,
                    &signer.registry,
                    &signer.trusted_issuer,
                    &signer.identity_scope,
                    &signer.identity_context,
                    now,
                    &signer.required_cohort,
                )
                .map_err(|error| format!("Taker anonymous KYB proof expired: {error:?}"))?;
                let entity_commitment = signer.presentation.entity_commitment();
                let kyb_presentation_digest = signer.presentation.binding_digest();
                let taker_public = signer.snapshot.settlement_application_key.to_bytes();
                let mandate = TakerExecutionMandate {
                    venue_id: signer.venue_id,
                    defmi_id: signer.defmi_id,
                    rfq_nullifier: Sha256::new()
                        .chain_update(b"QOMM:DEMO:RFQ-NULLIFIER:v1")
                        .chain_update(signer.snapshot.participant_id)
                        .chain_update(slot.to_be_bytes())
                        .finalize()
                        .into(),
                    asset_id,
                    reserve_asset_id,
                    direction,
                    quantity_commitment: settlement_key
                        .commit(
                            &Scalar::from(quantity),
                            &Scalar::from(self.served.saturating_add(151)),
                        )
                        .compress()
                        .to_bytes(),
                    limit_price_commitment: settlement_key
                        .commit(
                            &Scalar::from(limit),
                            &Scalar::from(self.served.saturating_add(101)),
                        )
                        .compress()
                        .to_bytes(),
                    maximum_fee_commitment: settlement_key
                        .commit(
                            &Scalar::from(0_u64),
                            &Scalar::from(self.served.saturating_add(181)),
                        )
                        .compress()
                        .to_bytes(),
                    maximum_amount_commitment: settlement_key
                        .commit(
                            &Scalar::from(maximum_amount),
                            &Scalar::from(maximum_blinding),
                        )
                        .compress()
                        .to_bytes(),
                    reserve_id: Sha256::new()
                        .chain_update(b"QOMM:DEMO:TAKER-RESERVE:v1")
                        .chain_update(signer.snapshot.participant_id)
                        .chain_update(slot.to_be_bytes())
                        .finalize()
                        .into(),
                    taker_handle: (settlement_key.g * Scalar::from(self.taker_handle_scalar))
                        .compress()
                        .to_bytes(),
                    entity_commitment,
                    kyb_presentation_digest,
                    admission_ticket_id: ticket_id,
                    admission_slot: slot,
                    fill_mask_commitment: fill_mask_commitment(fill_mask),
                    deadline: now.saturating_add(3_590),
                    allow_partial: false,
                    auto_settle: true,
                    taker_public,
                    signature: Signature::from_bytes(&[0_u8; 64]),
                };
                let mandate = signer
                    .client
                    .sign_taker_mandate(&signer.snapshot, &mandate)?;
                mandate.verify(
                    &signer.presentation,
                    &signer.registry,
                    &signer.trusted_issuer,
                    &signer.identity_scope,
                    &signer.identity_context,
                    &signer.required_cohort,
                    now,
                )?;
                let digest = mandate.digest()?;
                let encoded = encode_taker_mandate(&mandate)?;
                (
                    digest,
                    Some(encoded),
                    Some(mandate),
                    maximum_amount,
                    maximum_blinding,
                )
            } else {
                let digest = Sha256::new()
                    .chain_update(b"QOMM:DEMO:COVER-ADMISSION-CLAIM:v1")
                    .chain_update(slot.to_be_bytes())
                    .chain_update(ticket_id)
                    .finalize()
                    .into();
                (digest, None, None, 0, 0)
            };
        let order_digest: [u8; 32] = Sha256::new()
            .chain_update(b"QOMM:DEMO:FIXED-SLOT-ORDER:v1")
            .chain_update(slot.to_be_bytes())
            .chain_update(sequence.to_be_bytes())
            .chain_update(ticket_id)
            .finalize()
            .into();
        Ok(PreparedAdmission {
            envelope: ExecuteAdmission {
                slot,
                sequence,
                principal,
                ticket_id: hex::encode(ticket_id),
                claim_digest: hex::encode(mandate_digest),
                order_digest: hex::encode(order_digest),
            },
            mandate_digest,
            signed_mandate,
            taker_mandate,
            maximum_amount,
            maximum_blinding,
            response_mask,
            fill_mask,
        })
    }

    pub(super) fn generate(
        &self,
        generation: RoundInputGeneration<'_>,
    ) -> Result<GeneratedRoundInputs, String> {
        let RoundInputGeneration {
            policies,
            request,
            settlement,
            now,
            round_slot,
            response_mask,
            fill_mask,
        } = generation;
        if policies.len() != self.n_makers {
            return Err("the live policy count differs from the compiled distributed shape".into());
        }
        settlement.validate(self.n_makers)?;
        for (maker, policy) in policies.iter().enumerate() {
            if usize::try_from(policy.asset).ok() != self.config.maker_assets.get(maker).copied() {
                return Err(format!(
                    "Maker {maker} changed the instrument bound to the registered proof circuit"
                ));
            }
        }
        let policy_json = serde_json::to_string(policies).map_err(|error| error.to_string())?;
        let mpc_policies = parse_policies(&policy_json).map_err(|error| error.to_string())?;
        let maker_policy_blindings = (0..self.config.n_mm)
            .map(|maker| {
                let values = if maker < self.n_makers {
                    self.policy_blindings(maker)?
                } else {
                    std::array::from_fn(|field| {
                        9_001_u64
                            .saturating_add((maker * QUOTE_POLICY_BLINDING_FIELDS + field) as u64)
                            .max(1)
                    })
                };
                Ok(values.map(i128::from))
            })
            .collect::<Result<Vec<_>, String>>()?;
        let config = InputConfig {
            n_mm: self.config.n_mm,
            n_real_mm: self.n_makers,
            n_parties: self.n_parties,
            is_real: i128::from(request.is_real),
            n_requests: 1,
            n_assets: self.references.len(),
            ref_table: &self.references,
            user_asset: usize::try_from(request.asset)
                .map_err(|_| "request asset is negative".to_string())?,
            user_qty: i128::from(request.qty),
            user_dir: i128::from(request.direction),
            user_entity: i128::from(request.entity),
            now_t: i128::from(now),
            seed: i128::from(round_slot.saturating_add(7)),
            audit_gates: self.config.audit_gates,
            value_bits: self.bit_length + 1,
            field_bits: 253,
            use_ref: 1,
            reference: self.config.reference,
            input_check: self.input_check,
            check_mode: self.config.check_mode,
            binding_limit: true,
            user_limit: i128::from(settlement.user_limit),
            user_limit_blinding: i128::from(round_slot.saturating_add(101)),
            user_qty_blinding: i128::from(round_slot.saturating_add(151)),
            response_mask: Some(i128::from(response_mask)),
            fill_mask: Some(i128::from(fill_mask)),
            check_coefficients: &self.config.check_coefficients,
            check_repeats: self.config.check_repeats,
            policies: Some(&mpc_policies),
            shamir_inputs: false,
            shamir_threshold: self.threshold,
            // The standing Maker segment is node-resident: every MPC node
            // splices its own encrypted shares of the current pool remainder
            // over these placeholders before it starts MP-SPDZ.  The
            // coordinator therefore never carries a Maker reserve opening, and
            // a restarted coordinator cannot re-inject an initial balance.
            dvp: Some(DvpInputs {
                taker_securities_reserve: i128::from(settlement.taker_securities_reserve),
                taker_securities_blinding: i128::from(round_slot.saturating_add(201)),
                taker_cash_reserve: i128::from(settlement.taker_cash_reserve),
                taker_cash_blinding: i128::from(round_slot.saturating_add(251)),
                maker_securities_reserves: vec![0; self.config.n_mm],
                maker_securities_blindings: vec![0; self.config.n_mm],
                maker_cash_reserves: vec![0; self.config.n_mm],
                maker_cash_blindings: vec![0; self.config.n_mm],
                maker_handle_scalars: vec![0; self.config.n_mm],
            }),
            quote_proof: Some(QuoteProofInputs {
                maker_policy_blindings,
            }),
        };
        let mut generated = build_inputs(&config).map_err(|error| error.to_string())?;
        let sentinel = self
            .config
            .packing_sentinel()
            .map_err(|error| error.to_string())?;
        finish_reference(&mut generated, &config, sentinel, Mode::Rfq)
            .map_err(|error| error.to_string())?;
        let reference: Value =
            serde_json::from_str(&generated.reference_json()).map_err(|error| error.to_string())?;
        let mask = json_u64(
            reference
                .get("mask")
                .ok_or_else(|| "generated reference has no mask".to_string())?,
        )?;
        let party_files = generated.party_files();
        let node_shares = party_files
            .iter()
            .enumerate()
            .map(|(party, contents)| {
                Ok((
                    party,
                    contents
                        .split_whitespace()
                        .take(6)
                        .map(low_72_hex)
                        .collect::<Result<Vec<_>, String>>()?,
                ))
            })
            .collect::<Result<BTreeMap<_, _>, String>>()?;
        Ok((party_files, reference, mask, node_shares))
    }

    pub(super) fn release_expired_corporate(
        &self,
        signer: &PretradeSigner,
        request_id: &str,
        request_digest: [u8; 32],
        mut signed_request: Vec<u8>,
        wall_now: u64,
    ) -> Result<(), String> {
        if signed_request.is_empty()
            || request_digest != <[u8; 32]>::from(Sha256::digest(&signed_request))
        {
            signed_request.fill(0);
            return Err("expired corporate RFQ differs from its durable digest".into());
        }
        let queued = serde_json::from_slice::<QueuedRfqEnvelope>(&signed_request)
            .map_err(|_| "expired corporate RFQ is not canonical JSON".to_string());
        signed_request.fill(0);
        let queued = queued?;
        let mandate = queued.verify_expired(&signer.snapshot, signer.defmi_id, wall_now)?;
        if request_id != hex::encode(mandate.rfq_nullifier) {
            return Err(
                "expired corporate request id differs from its signed RFQ nullifier".into(),
            );
        }

        let before = signer.client.reconcile_corporate_request(
            &signer.snapshot,
            request_id,
            request_digest,
        )?;
        if before.hold_id != mandate.reserve_id {
            return Err("expired corporate request resolves to another DeFMI hold".into());
        }
        if before.queue_finalized {
            if !matches!(
                before.status.as_str(),
                "released" | "aborted_before_reserve"
            ) {
                return Err(
                    "expired corporate RFQ was finalized by a non-release transition".into(),
                );
            }
            return Ok(());
        }
        // The queue marks an unreserved request expired locally. There is no
        // DeFMI value to recover and claim_cover_slot will not dispatch it
        // again, so no synthetic ledger receipt is manufactured here.
        if before.status == "not_reserved" {
            signer.client.abort_corporate_before_reserve(
                &signer.snapshot,
                request_id,
                request_digest,
            )?;
            return Ok(());
        }
        if before.status != "active" {
            return Err("expired corporate RFQ has no releasable DeFMI reservation".into());
        }

        let market = self
            .defmi_market
            .as_ref()
            .ok_or_else(|| "expired corporate RFQ has no authoritative DeFMI market".to_string())?;
        let released = market.release_expired_taker(
            &signer.snapshot,
            &mandate,
            queued.maximum_amount,
            queued.maximum_blinding,
            wall_now,
        )?;
        if released.hold_id != mandate.reserve_id || released.status != "released" {
            return Err("DeFMI returned another reservation after expiry release".into());
        }
        let after = signer.client.reconcile_corporate_request(
            &signer.snapshot,
            request_id,
            request_digest,
        )?;
        if after.status != "released"
            || !after.queue_finalized
            || after.hold_id != mandate.reserve_id
            || after.state_root != released.state_root
        {
            return Err("corporate outbox did not record the canonical expiry release".into());
        }
        Ok(())
    }
}
