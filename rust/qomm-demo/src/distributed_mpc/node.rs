use super::*;

#[derive(Clone, Debug)]
pub struct MpcNodeConfig {
    /// Operator-selected corporate services, never supplied by a claim request.
    pub recipient_participants: Vec<String>,
    pub node: usize,
    pub n_parties: usize,
    pub threshold: usize,
    pub n_makers: usize,
    pub references: Vec<i64>,
    pub bit_length: u32,
    pub input_check: bool,
    pub listen_host: String,
    pub api_port: u16,
    pub mp_spdz_root: PathBuf,
    pub state_root: PathBuf,
    pub party_hosts: Vec<String>,
    pub timeout: Duration,
}

pub(super) struct PreparedNode {
    pub(super) config: MpcNodeConfig,
    pub(super) source_sha256: String,
    pub(super) program: String,
    pub(super) party_binary: PathBuf,
    pub(super) host_file: PathBuf,
    pub(super) proof_party: Mutex<ProofParty>,
    /// Encrypted, node-local shares of every Maker's standing reserve
    /// openings.  It is seeded once per circuit, advanced only by
    /// compare-and-swap commits proved from this node's own MP-SPDZ
    /// persistence, and never read back by the coordinator.
    pub(super) maker_state: EncryptedMpcStateStore,
    pub(super) padded_makers: usize,
}

pub(super) fn enroll_recipient_opening_keys(
    config: &MpcNodeConfig,
) -> Result<Vec<zkpi_committee::proof_party::RecipientOpeningKey>, String> {
    if config.recipient_participants.len() != config.n_makers + 1 {
        return Err("recipient enrollment requires every Maker and one Taker".into());
    }
    let mut identities = BTreeSet::new();
    let mut views = BTreeSet::new();
    let mut makers = 0;
    let mut takers = 0;
    let mut recipients = Vec::new();
    for endpoint in &config.recipient_participants {
        let snapshot = ParticipantClient::new(endpoint, Duration::from_secs(15))?.snapshot()?;
        match snapshot.role.as_str() {
            "maker" => makers += 1,
            "taker" => takers += 1,
            _ => return Err("recipient enrollment contains a non-trading participant".into()),
        }
        // Claims address the pre-trade participant handle, not the wallet's
        // unrelated note-view point. The corporate service decrypts these
        // handle-addressed envelopes with its enrolled hybrid note key.
        let recipient_view = (G * Scalar::from(participant_handle_scalar(
            snapshot.role.as_bytes(),
            &snapshot.participant_id,
        )))
        .compress()
        .to_bytes();
        if !identities.insert(snapshot.participant_id) || !views.insert(recipient_view) {
            return Err("recipient enrollment repeats a participant or note view".into());
        }
        recipients.push(zkpi_committee::proof_party::RecipientOpeningKey {
            view: recipient_view,
            public: snapshot.note_opening_public.to_vec(),
        });
    }
    if makers != config.n_makers || takers != 1 {
        return Err("recipient enrollment does not match the configured trading population".into());
    }
    recipients.sort_by_key(|recipient| recipient.view);
    let encoded = serde_json::to_vec(&recipients).map_err(|error| error.to_string())?;
    let path = config.state_root.join("recipient-opening-directory.json");
    pin_recipient_opening_directory(&path, &encoded)?;
    Ok(recipients)
}

pub(super) fn pin_recipient_opening_directory(path: &Path, encoded: &[u8]) -> Result<(), String> {
    // This development network's operator selects the services in Compose.
    // Pin their independently fetched keys before admitting any proof jobs;
    // silently changing a recipient after a restart is never permitted.
    match fs::read(path) {
        Ok(prior) if prior == encoded => {}
        Ok(_) => {
            return Err(
                "enrolled recipient opening directory changed; operator migration required".into(),
            )
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            atomic_private_write(path, encoded)?;
        }
        Err(error) => {
            return Err(format!(
                "recipient opening directory is unavailable: {error}"
            ))
        }
    }
    Ok(())
}

pub(super) fn read_certified_admission(
    path: &Path,
    expected: &AdmissionAttestationWire,
) -> Result<AdmissionAttestationWire, String> {
    let stored: AdmissionAttestationWire = serde_json::from_slice(
        &fs::read(path)
            .map_err(|_| "MPC input was sent before this node durably admitted the slot")?,
    )
    .map_err(|_| "stored MPC admission receipt is malformed".to_string())?;
    if &stored != expected {
        return Err("MPC execution carries another admission receipt".into());
    }
    Ok(stored)
}

impl PreparedNode {
    pub(super) fn prepare(config: MpcNodeConfig) -> Result<Self, String> {
        if config.n_parties != 7
            || config.threshold != 2
            || config.node >= config.n_parties
            || config.party_hosts.len() != config.n_parties
            || config.references.is_empty()
            || config.api_port == 0
            || config.timeout.is_zero()
        {
            return Err("MPC node configuration is outside the approved demo shape".into());
        }
        for host in &config.party_hosts {
            if host.trim().is_empty() || !host.contains(':') || host.contains('/') {
                return Err("each MP-SPDZ party host must be host:port".into());
            }
        }
        fs::create_dir_all(&config.state_root).map_err(|error| error.to_string())?;
        fs::set_permissions(&config.state_root, fs::Permissions::from_mode(0o700))
            .map_err(|error| error.to_string())?;
        let padded = pow2_ceil(config.n_makers).map_err(|error| error.to_string())?;
        let program_config = ProgramConfig {
            n_mm: padded,
            n_parties: config.n_parties,
            n_assets: config.references.len(),
            ref_table: config.references.iter().copied().map(i128::from).collect(),
            maker_assets: (0..padded)
                .map(|maker| maker % config.references.len())
                .collect(),
            bit_length: config.bit_length,
            input_check: config.input_check,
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
        let source = build_program(&program_config).map_err(|error| error.to_string())?;
        let source_sha256 = hex::encode(Sha256::digest(source.as_bytes()));
        let program = format!("qomm_demo_network_{}", &source_sha256[..16]);
        let source_path = config
            .mp_spdz_root
            .join("Programs/Source")
            .join(format!("{program}.mpc"));
        if let Some(parent) = source_path.parent() {
            fs::create_dir_all(parent).map_err(|error| error.to_string())?;
        }
        fs::write(&source_path, source).map_err(|error| error.to_string())?;
        let schedule = config
            .mp_spdz_root
            .join("Programs/Schedules")
            .join(format!("{program}.sch"));
        if !schedule.is_file() {
            let compiler = OfficialCompiler::from_checkout(&config.mp_spdz_root)
                .map_err(|error| error.to_string())?;
            let output = compiler
                .compile_field(253, &program)
                .map_err(|error| error.to_string())?;
            if !output.status.success() {
                return Err(format!(
                    "official MP-SPDZ compiler rejected the demo circuit: {}{}",
                    String::from_utf8_lossy(&output.stdout),
                    String::from_utf8_lossy(&output.stderr)
                ));
            }
        }
        let party_binary = config.mp_spdz_root.join("malicious-shamir-party.x");
        if !party_binary.is_file() {
            return Err(format!(
                "stock MP-SPDZ party binary is absent: {}",
                party_binary.display()
            ));
        }
        let host_file = config.state_root.join("mp-spdz-hosts");
        let contents = config
            .party_hosts
            .iter()
            .map(|host| format!("{host}\n"))
            .collect::<String>();
        atomic_private_write(&host_file, contents.as_bytes())?;
        let proof_passphrase_path = config.state_root.join("proof-party.passphrase");
        if !proof_passphrase_path.exists() {
            let mut entropy = [0_u8; 32];
            OsRng.fill_bytes(&mut entropy);
            atomic_private_write(&proof_passphrase_path, hex::encode(entropy).as_bytes())?;
            entropy.fill(0);
        }
        let mut proof_passphrase = fs::read(&proof_passphrase_path)
            .map_err(|error| format!("proof-party passphrase is unavailable: {error}"))?;
        let proof_party = ProofParty::new(ProofPartyConfig {
            recipient_opening_keys: enroll_recipient_opening_keys(&config)?,
            node: u16::try_from(config.node)
                .map_err(|_| "MPC node index exceeds proof-party bounds")?,
            allowed_root: config.state_root.clone(),
            // Proof security parameters are part of the durable state
            // identity. Keep the previous transcript available for audit when
            // a circuit-width migration starts a fresh market epoch.
            state_file: config.state_root.join(format!(
                "proof-party-state-a{}-r{}.qps",
                PRODUCT_ZKPI_AMOUNT_BITS, PRODUCT_DVP_REMAINDER_BITS
            )),
            state_passphrase: proof_passphrase.clone(),
            n_mm: padded,
            n_parties: config.n_parties,
            threshold: config.threshold,
            amount_bits: PRODUCT_ZKPI_AMOUNT_BITS,
            price_bits: PRODUCT_ZKPI_PRICE_BITS,
            remainder_bits: PRODUCT_DVP_REMAINDER_BITS,
            complete_quote_proof: true,
            quote_eligibility_bits: PRODUCT_QUOTE_ELIGIBILITY_BITS,
            quote_span_bits: PRODUCT_QUOTE_SPAN_BITS,
            // The public Docker network uses one explicitly non-production
            // receipt authority. Production nodes load the governance-pinned
            // key from their own deployment configuration/HSM policy.
            trusted_defmi_receipt_public: Some(crate::defmi_bootstrap::development_receipt_public()),
            allow_health_signing: false,
        })?;
        proof_passphrase.fill(0);
        let maker_passphrase_path = config.state_root.join("maker-state.passphrase");
        if !maker_passphrase_path.exists() {
            let mut entropy = [0_u8; 32];
            OsRng.fill_bytes(&mut entropy);
            atomic_private_write(&maker_passphrase_path, hex::encode(entropy).as_bytes())?;
            entropy.fill(0);
        }
        let mut maker_passphrase = fs::read(&maker_passphrase_path)
            .map_err(|error| format!("Maker-state passphrase is unavailable: {error}"))?;
        // The state file is keyed by circuit: a circuit-width migration starts
        // a fresh Maker epoch and keeps the previous encrypted state for audit.
        let maker_state = EncryptedMpcStateStore::new(
            config
                .state_root
                .join(format!("maker-state-{}.qms", &source_sha256[..16])),
            &maker_passphrase,
        )?;
        maker_passphrase.fill(0);
        Ok(Self {
            config,
            source_sha256,
            program,
            party_binary,
            host_file,
            proof_party: Mutex::new(proof_party),
            maker_state,
            padded_makers: padded,
        })
    }

    pub(super) fn node_u16(&self) -> Result<u16, String> {
        u16::try_from(self.config.node).map_err(|_| "MPC node index exceeds u16".to_string())
    }

    pub(super) fn loaded_maker_state(&self) -> Result<MpcSecretState, String> {
        if !self.maker_state.exists() {
            return Err(
                "MPC node has no resident Maker state; the coordinator must seed the standing pools before the first execution"
                    .into(),
            );
        }
        let state = self.maker_state.load()?;
        state.verify(self.node_u16()?, &self.source_sha256, self.padded_makers)?;
        Ok(state)
    }

    pub(super) fn maker_state_view(&self) -> Result<MakerStateView, String> {
        if !self.maker_state.exists() {
            return Ok(MakerStateView {
                node: self.config.node,
                initialized: false,
                generation: 0,
                source_sha256: self.source_sha256.clone(),
                sharing: MAKER_STATE_SHARING,
                n_mm: self.padded_makers,
                bindings: Vec::new(),
            });
        }
        let state = self.loaded_maker_state()?;
        let bindings = state
            .standing_pool_bindings
            .iter()
            .map(|binding| {
                Ok(MakerStateBindingView {
                    maker: binding.maker,
                    direction: binding.direction,
                    pool_id: hex::encode(binding.pool_id),
                    pool_sequence: binding.pool_sequence,
                    partial_commitment: hex::encode(
                        state.standing_pool_partial_commitment(binding.maker, binding.direction)?,
                    ),
                })
            })
            .collect::<Result<Vec<_>, String>>()?;
        Ok(MakerStateView {
            node: self.config.node,
            initialized: true,
            generation: state.generation,
            source_sha256: self.source_sha256.clone(),
            sharing: MAKER_STATE_SHARING,
            n_mm: self.padded_makers,
            bindings,
        })
    }

    pub(super) fn validate_maker_state_scope(
        &self,
        version: u8,
        node: usize,
        source_sha256: &str,
    ) -> Result<(), String> {
        if version != PROTOCOL_VERSION
            || node != self.config.node
            || source_sha256 != self.source_sha256
        {
            return Err("Maker-state request names another node, circuit, or protocol".into());
        }
        Ok(())
    }

    /// Install the initial additive shares of every standing pool opening.
    /// Refused once a state exists: a restarted coordinator must reconcile
    /// against the node's state, not overwrite it with an initial balance.
    pub(super) fn seed_maker_state(
        &self,
        request: MakerStateSeedRequest,
    ) -> Result<MakerStateView, String> {
        self.validate_maker_state_scope(request.version, request.node, &request.source_sha256)?;
        if self.maker_state.exists() {
            return Err(
                "MPC node already holds resident Maker state; reconcile it instead of re-seeding"
                    .into(),
            );
        }
        if request
            .bindings
            .iter()
            .any(|binding| binding.pool_sequence != 0)
        {
            return Err(
                "a seed may only describe pools that have never been allocated from".into(),
            );
        }
        let state = MpcSecretState {
            version: 1,
            node: self.node_u16()?,
            generation: 1,
            source_sha256: self.source_sha256.clone(),
            dvp_input_shares: request.dvp_input_shares,
            policy_input_shares: Vec::new(),
            quote_policy_blinding_input_shares: Vec::new(),
            standing_pool_bindings: request.bindings,
        };
        state.verify(self.node_u16()?, &self.source_sha256, self.padded_makers)?;
        self.maker_state.initialize(&state)?;
        self.maker_state_view()
    }

    pub(super) fn maker_state_receipt_path(
        &self,
        round_id: &str,
        generation: u32,
    ) -> Result<PathBuf, String> {
        Ok(
            execution_directory(&self.round_directory(round_id), generation)?
                .join(format!("maker-state-receipt-P{}.json", self.config.node)),
        )
    }

    /// Advance one Maker rail to the remainder this node itself computed in an
    /// execution that canonical DeFMI accepted.  Idempotent for the same
    /// accepted allocation so a coordinator retry after a lost response does
    /// not double-apply.
    pub(super) fn commit_maker_state(
        &self,
        request: MakerStateCommitRequest,
    ) -> Result<MakerStateCommitResponse, String> {
        self.validate_maker_state_scope(request.version, request.node, &request.source_sha256)?;
        if request.round_id.len() != 64
            || !request
                .round_id
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit())
        {
            return Err("Maker-state commit names an invalid round".into());
        }
        let proof_job_id = decode_hex32(&request.proof_job_id, "proof job")?;
        let remainder_note_id = decode_hex32(&request.remainder_note_id, "remainder note")?;
        let pool_id = decode_hex32(&request.pool_id, "standing pool")?;
        if request.pool_sequence == 0 {
            return Err("an allocated pool cannot be at sequence zero".into());
        }
        let round = self.round_directory(&request.round_id);
        let receipt_path = execution_receipt_path(&round, request.execution_generation)?;
        let execution_receipt: ExecuteReceipt = serde_json::from_slice(
            &fs::read(&receipt_path)
                .map_err(|_| "this node has no receipt for the named execution".to_string())?,
        )
        .map_err(|_| "stored MPC execution receipt is malformed".to_string())?;
        let persistence = execution_directory(&round, request.execution_generation)?
            .join("Persistence")
            .join(format!("Transactions-P{}.data", self.config.node));
        let persistence_digest =
            hex::encode(Sha256::digest(fs::read(&persistence).map_err(|_| {
                "this node no longer holds the persistence of the named execution".to_string()
            })?));
        if persistence_digest != execution_receipt.persistence_sha256 {
            return Err("node-local persistence differs from its signed execution receipt".into());
        }
        let binding = StandingPoolBinding {
            maker: request.maker,
            direction: request.direction,
            pool_id,
            pool_sequence: request.pool_sequence,
        };
        let stored_receipt_path =
            self.maker_state_receipt_path(&request.round_id, request.execution_generation)?;
        let current = self.loaded_maker_state()?;
        if stored_receipt_path.is_file() {
            let stored: StandingPoolStateReceipt = serde_json::from_slice(
                &fs::read(&stored_receipt_path).map_err(|error| error.to_string())?,
            )
            .map_err(|_| "stored Maker-state receipt is malformed".to_string())?;
            stored.verify()?;
            if stored.proof_job_id == proof_job_id
                && stored.allocation_statement == remainder_note_id
                && stored.maker == request.maker
                && stored.direction == request.direction
                && current.standing_pool_binding(request.maker, request.direction) == Some(&binding)
            {
                return Ok(MakerStateCommitResponse {
                    receipt: stored,
                    state: self.maker_state_view()?,
                });
            }
        }
        let receipt = commit_standing_pool_remainder_with_store(StandingPoolCommitRequest {
            store: &self.maker_state,
            node: self.node_u16()?,
            n_parties: u16::try_from(self.config.n_parties)
                .map_err(|_| "MPC party count exceeds u16".to_string())?,
            n_mm: self.padded_makers,
            source_sha256: &self.source_sha256,
            sharing: MAKER_STATE_SHARING,
            persistence_path: &persistence,
            maker: request.maker,
            direction: request.direction,
            expected_generation: request.expected_generation,
            proof_job_id,
            allocation_statement: remainder_note_id,
            binding: Some(binding),
            amount_bits: PRODUCT_ZKPI_AMOUNT_BITS,
            price_bits: PRODUCT_ZKPI_PRICE_BITS,
            remainder_bits: PRODUCT_DVP_REMAINDER_BITS,
            eligibility_bits: PRODUCT_QUOTE_ELIGIBILITY_BITS,
            span_bits: PRODUCT_QUOTE_SPAN_BITS,
        })?;
        atomic_private_write(
            &stored_receipt_path,
            &serde_json::to_vec_pretty(&receipt).map_err(|error| error.to_string())?,
        )?;
        Ok(MakerStateCommitResponse {
            receipt,
            state: self.maker_state_view()?,
        })
    }

    /// Point one Maker rail at a freshly registered pool.  Only pools that have
    /// never been allocated from may be installed this way.
    pub(super) fn rebind_maker_state(
        &self,
        request: MakerStateRebindRequest,
    ) -> Result<MakerStateView, String> {
        self.validate_maker_state_scope(request.version, request.node, &request.source_sha256)?;
        let pool_id = decode_hex32(&request.pool_id, "standing pool")?;
        rebind_standing_pool(
            &self.maker_state,
            self.node_u16()?,
            self.padded_makers,
            &self.source_sha256,
            request.expected_generation,
            StandingPoolBinding {
                maker: request.maker,
                direction: request.direction,
                pool_id,
                pool_sequence: 0,
            },
            &request.amount_share,
            &request.blinding_share,
        )?;
        self.maker_state_view()
    }

    /// Public digests of every execution this node still holds, oldest first.
    pub(super) fn round_receipts(&self) -> Result<Vec<NodeRoundReceiptView>, String> {
        let rounds = self.config.state_root.join("rounds");
        let mut views = Vec::new();
        let Ok(entries) = fs::read_dir(&rounds) else {
            return Ok(views);
        };
        let read_receipt = |path: PathBuf| -> Option<NodeRoundReceiptView> {
            let raw = fs::read(&path).ok()?;
            let receipt = serde_json::from_slice::<ExecuteReceipt>(&raw).ok()?;
            Some(NodeRoundReceiptView::from_receipt(&receipt))
        };
        for entry in entries.flatten() {
            let round = entry.path();
            if !round.is_dir() {
                continue;
            }
            views.extend(read_receipt(round.join("receipt.json")));
            if let Ok(attempts) = fs::read_dir(round.join("recovery")) {
                for attempt in attempts.flatten() {
                    views.extend(read_receipt(attempt.path().join("receipt.json")));
                }
            }
            if views.len() > 4_096 {
                return Err("MPC node holds more execution receipts than the listing bound".into());
            }
        }
        views.sort_by_key(|view| {
            (
                view.public_market_time,
                view.round_id.clone(),
                view.execution_generation,
            )
        });
        Ok(views)
    }

    pub(super) fn admission_attestation(
        &self,
        request: &AdmitRequest,
    ) -> Result<AdmissionAttestationWire, String> {
        let ticket_id = decode_hex32(&request.admission.ticket_id, "admission ticket")?;
        let claim_digest = decode_hex32(&request.admission.claim_digest, "admission claim")?;
        let batch_digest = decode_hex32(&request.input_sha256, "MPC input digest")?;
        let order_digest = decode_hex32(&request.admission.order_digest, "admission order")?;
        let (attestation, identity_public) = self
            .proof_party
            .lock()
            .map_err(|_| "proof-party state lock is poisoned".to_string())?
            .sign_admission_attestation(
                request.admission.slot,
                request.admission.sequence,
                &request.admission.principal,
                ticket_id,
                claim_digest,
                batch_digest,
                order_digest,
            )?;
        Ok(AdmissionAttestationWire {
            node: attestation.node,
            slot: attestation.slot,
            sequence: attestation.sequence,
            principal_digest: hex::encode(attestation.principal_digest),
            ticket_id: hex::encode(attestation.ticket_id),
            claim_digest: hex::encode(attestation.claim_digest),
            batch_digest: hex::encode(attestation.batch_digest),
            order_digest: hex::encode(attestation.order_digest),
            identity_public: hex::encode(identity_public),
            signature: hex::encode(attestation.signature.to_bytes()),
        })
    }

    pub(super) fn validate_admit_request(&self, request: &AdmitRequest) -> Result<(), String> {
        if request.version != PROTOCOL_VERSION
            || request.node != self.config.node
            || request.source_sha256 != self.source_sha256
            || request.round_id.len() != 64
            || !request
                .round_id
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit())
            || request.public_market_time < 0
            || decode_hex32(&request.input_sha256, "MPC input digest").is_err()
            || request.admission.principal.is_empty()
            || request.admission.principal.len() > 256
        {
            return Err(
                "MPC admission request failed its circuit, node, digest, or identity bounds".into(),
            );
        }
        Ok(())
    }

    pub(super) fn round_directory(&self, round_id: &str) -> PathBuf {
        self.config.state_root.join("rounds").join(round_id)
    }

    pub(super) fn admit(&self, request: AdmitRequest) -> Result<AdmissionAttestationWire, String> {
        self.validate_admit_request(&request)?;
        let round = self.round_directory(&request.round_id);
        fs::create_dir_all(&round).map_err(|error| error.to_string())?;
        fs::set_permissions(&round, fs::Permissions::from_mode(0o700))
            .map_err(|error| error.to_string())?;
        let path = round.join("admission.json");
        if path.is_file() {
            let stored: AdmissionAttestationWire =
                serde_json::from_slice(&fs::read(&path).map_err(|error| error.to_string())?)
                    .map_err(|_| "stored MPC admission receipt is malformed".to_string())?;
            // ML-DSA signing is randomized. Verify the durable receipt against
            // this node's enrolled key and compare its statement, without re-signing.
            let trusted = self
                .proof_party
                .lock()
                .map_err(|_| "proof-party state lock is poisoned".to_string())?
                .application_verifying_key();
            let (attestation, identity) = decode_admission_receipt(&stored)?;
            let slot = u32::try_from(request.admission.slot)
                .map_err(|_| "admission slot is outside the resident-node range".to_string())?;
            let expected = NodeAdmissionAttestation {
                node: self.node_u16()?,
                slot: request.admission.slot,
                sequence: request.admission.sequence,
                principal_digest: zkpi_committee::order::admission_principal_digest(
                    &request.admission.principal,
                )?,
                ticket_id: principal_ticket_id(slot, &request.admission.principal)?,
                claim_digest: decode_hex32(&request.admission.claim_digest, "admission claim")?,
                batch_digest: decode_hex32(&request.input_sha256, "MPC input digest")?,
                order_digest: decode_hex32(&request.admission.order_digest, "admission order")?,
                signature: Signature::from_bytes(&[]),
            };
            if identity != trusted
                || !attestation.verify(&trusted)
                || decode_hex32(&request.admission.ticket_id, "admission ticket")?
                    != expected.ticket_id
                || attestation.unsigned()? != expected.unsigned()?
            {
                return Err("round id was already admitted with another claim, input digest, or node identity".into());
            }
            return Ok(stored);
        }
        let attestation = self.admission_attestation(&request)?;
        atomic_private_write(
            &path,
            &serde_json::to_vec_pretty(&attestation).map_err(|error| error.to_string())?,
        )?;
        Ok(attestation)
    }

    pub(super) fn load_admission(
        &self,
        request: &ExecuteRequest,
    ) -> Result<AdmissionAttestationWire, String> {
        let admitted = AdmitRequest {
            version: request.version,
            node: request.node,
            round_id: request.round_id.clone(),
            source_sha256: request.source_sha256.clone(),
            public_market_time: request.public_market_time,
            input_sha256: request.input_sha256.clone(),
            admission: request.admission.clone(),
        };
        self.validate_admit_request(&admitted)?;
        let path = self
            .round_directory(&request.round_id)
            .join("admission.json");
        read_certified_admission(&path, &request.certified_admission)
    }

    pub(super) fn execute(&self, mut request: ExecuteRequest) -> Result<ExecuteReceipt, String> {
        if request.version != PROTOCOL_VERSION
            || request.node != self.config.node
            || request.source_sha256 != self.source_sha256
            || request.round_id.len() != 64
            || !request
                .round_id
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit())
            || request.input.len() > MAX_INPUT_BYTES
            || request.input.is_empty()
            || !(1..=64).contains(&request.execution_generation)
            || request.public_market_time < 0
            || request.input_sha256
                != hex::encode(execution_input_digest(
                    request.public_market_time,
                    request.input.as_bytes(),
                ))
            || !request.input.bytes().all(|byte| {
                byte.is_ascii_digit() || matches!(byte, b'-' | b' ' | b'\n' | b'\r' | b'\t')
            })
        {
            return Err(
                "MPC execution request failed its circuit, node, digest, or input bounds".into(),
            );
        }
        let admission_attestation = self.load_admission(&request)?;
        let round = self.round_directory(&request.round_id);
        fs::create_dir_all(&round).map_err(|error| error.to_string())?;
        fs::set_permissions(&round, fs::Permissions::from_mode(0o700))
            .map_err(|error| error.to_string())?;
        let execution = execution_directory(&round, request.execution_generation)?;
        let receipt_path = execution_receipt_path(&round, request.execution_generation)?;
        let canonical_receipt_path = round.join("canonical-receipt.json");
        let legacy_receipt_path = round.join("receipt.json");
        let read_receipt = |path: &Path| -> Result<ExecuteReceipt, String> {
            serde_json::from_slice(&fs::read(path).map_err(|error| error.to_string())?)
                .map_err(|error| format!("stored MPC execution receipt is malformed: {error}"))
        };
        let matches_request = |receipt: &ExecuteReceipt, generation: Option<u32>| {
            receipt.input_sha256 == request.input_sha256
                && receipt.source_sha256 == request.source_sha256
                && receipt.public_market_time == request.public_market_time
                && receipt.admission == admission_attestation
                && generation.is_none_or(|expected| receipt.execution_generation == expected)
        };
        let canonical_receipt = if canonical_receipt_path.is_file() {
            Some(read_receipt(&canonical_receipt_path)?)
        } else if legacy_receipt_path.is_file() {
            Some(read_receipt(&legacy_receipt_path)?)
        } else {
            None
        };
        if canonical_receipt
            .as_ref()
            .is_some_and(|receipt| !matches_request(receipt, None))
        {
            return Err("round id was already used with a different party input".into());
        }
        if receipt_path.is_file() {
            let receipt = read_receipt(&receipt_path)?;
            if matches_request(&receipt, Some(request.execution_generation)) {
                return Ok(receipt);
            }
            return Err("execution generation was already used with another party input".into());
        }
        fs::create_dir_all(execution.join("Persistence")).map_err(|error| error.to_string())?;
        fs::set_permissions(&execution, fs::Permissions::from_mode(0o700))
            .map_err(|error| error.to_string())?;
        ensure_round_programs(
            &execution,
            &self.config.mp_spdz_root,
            &self.program,
            request.public_market_time,
        )?;
        ensure_round_directory_link(
            &execution.join("Player-Data"),
            &self.config.mp_spdz_root.join("Player-Data"),
        )?;
        let prefix = execution.join("Input");
        let input_path = execution.join(format!("Input-P{}-0", self.config.node));
        if input_path.exists() {
            return Err("a plaintext party input survived an interrupted execution".into());
        }
        // The coordinator's party input carries placeholders where the standing
        // Maker reserves belong.  Only this node's encrypted resident shares
        // enter MP-SPDZ there; the admission digest still binds the
        // coordinator-visible part of the input.
        let maker_state = self.loaded_maker_state()?;
        let mut tokens = request
            .input
            .split_whitespace()
            .map(str::to_string)
            .collect::<Vec<_>>();
        request.input.clear();
        let input_count =
            u64::try_from(tokens.len()).map_err(|_| "party input count exceeds u64".to_string())?;
        splice_standing_maker_shares(&mut tokens, &maker_state, self.padded_makers)?;
        let mut input = tokens.join(" ").into_bytes();
        for token in tokens.iter_mut() {
            token.clear();
        }
        input.push(b'\n');
        atomic_private_write(&input_path, &input)?;
        input.fill(0);
        let started = Instant::now();
        let mut child = Command::new(&self.party_binary)
            .current_dir(&execution)
            .arg(self.config.node.to_string())
            .arg(&self.program)
            .args(["-N", &self.config.n_parties.to_string()])
            .args(["-T", &self.config.threshold.to_string()])
            .arg("-ip")
            .arg(&self.host_file)
            .arg("-IF")
            .arg(&prefix)
            .arg("-P")
            .arg(ED25519_ORDER)
            .args(["-OF", "."])
            .env(
                if cfg!(target_os = "macos") {
                    "DYLD_LIBRARY_PATH"
                } else {
                    "LD_LIBRARY_PATH"
                },
                &self.config.mp_spdz_root,
            )
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|error| format!("stock MP-SPDZ party did not start: {error}"))?;
        let status = loop {
            if let Some(status) = child.try_wait().map_err(|error| error.to_string())? {
                break status;
            }
            if started.elapsed() >= self.config.timeout {
                let _ = child.kill();
                let _ = child.wait();
                let _ = fs::remove_file(&input_path);
                return Err("stock MP-SPDZ party exceeded its execution timeout".into());
            }
            thread::sleep(Duration::from_millis(10));
        };
        let output = child
            .wait_with_output()
            .map_err(|error| error.to_string())?;
        let _ = fs::remove_file(&input_path);
        if !status.success() || !output.status.success() {
            // Keep the engine's diagnostic local to the MPC operator.  The
            // coordinator receives only digests, while the node retains a
            // private, bounded stderr file that makes production incidents
            // diagnosable without logging the participant input or sending
            // the engine output over HTTP.
            let diagnostic_path = execution.join(format!("engine-error-P{}.log", self.config.node));
            let diagnostic = if output.stderr.len() > 16 * 1_024 {
                &output.stderr[..16 * 1_024]
            } else {
                &output.stderr
            };
            atomic_private_write(&diagnostic_path, diagnostic)?;
            return Err(format!(
                "stock MP-SPDZ party failed (exit={:?}, stdout={}, stderr={})",
                output.status.code(),
                hex::encode(Sha256::digest(&output.stdout)),
                hex::encode(Sha256::digest(&output.stderr))
            ));
        }
        let _ = fs::remove_file(execution.join(format!("engine-error-P{}.log", self.config.node)));
        let stdout = String::from_utf8_lossy(&output.stdout);
        let masked_key = opened_key(&stdout)
            .ok_or_else(|| "stock MP-SPDZ party emitted no QOMM_MASKED_KEY".to_string())?;
        let masked_fill = opened_fill(&stdout)
            .ok_or_else(|| "stock MP-SPDZ party emitted no QOMM_MASKED_FILL".to_string())?;
        let persistence = execution
            .join("Persistence")
            .join(format!("Transactions-P{}.data", self.config.node));
        let metadata = persistence.metadata().map_err(|error| {
            format!("stock MP-SPDZ did not persist its product proof handoff: {error}")
        })?;
        if !metadata.is_file() || metadata.len() == 0 {
            return Err("stock MP-SPDZ wrote an empty product proof handoff".into());
        }
        fs::set_permissions(&persistence, fs::Permissions::from_mode(0o600))
            .map_err(|error| error.to_string())?;
        let stdout_sha256: [u8; 32] = Sha256::digest(&output.stdout).into();
        let stderr_sha256: [u8; 32] = Sha256::digest(&output.stderr).into();
        let persistence_sha256: [u8; 32] =
            Sha256::digest(fs::read(&persistence).map_err(|error| error.to_string())?).into();
        if let Some(receipt) = canonical_receipt.as_ref() {
            if receipt.masked_key != masked_key || receipt.masked_fill != masked_fill {
                return Err(
                    "partial-round recovery disagreed with the cached public MPC result".into(),
                );
            }
        }
        let unsigned_result = NodePublicResultAttestation {
            node: u16::try_from(self.config.node)
                .map_err(|_| "MPC node index exceeds public-result bounds")?,
            slot: request.admission.slot,
            sequence: request.admission.sequence,
            batch_digest: decode_hex32(&request.input_sha256, "MPC input digest")?,
            source_digest: decode_hex32(&self.source_sha256, "MPC source digest")?,
            round_digest: decode_hex32(&request.round_id, "MPC round digest")?,
            masked_key,
            masked_fill,
            stdout_digest: stdout_sha256,
            persistence_digest: persistence_sha256,
            signature: Signature::from_bytes(&[0; 64]),
        };
        let (public_result, result_identity_public) = self
            .proof_party
            .lock()
            .map_err(|_| "proof-party state lock is poisoned".to_string())?
            .sign_public_result_attestation(unsigned_result)?;
        let receipt = ExecuteReceipt {
            version: PROTOCOL_VERSION,
            node: self.config.node,
            round_id: request.round_id,
            source_sha256: self.source_sha256.clone(),
            public_market_time: request.public_market_time,
            input_sha256: request.input_sha256,
            execution_generation: request.execution_generation,
            masked_key,
            masked_fill,
            elapsed_ms: started.elapsed().as_secs_f64() * 1_000.0,
            stdout_sha256: hex::encode(stdout_sha256),
            stderr_sha256: hex::encode(stderr_sha256),
            persistence_sha256: hex::encode(persistence_sha256),
            result_identity_public: hex::encode(result_identity_public),
            public_result_attestation: hex::encode(encode_node_public_result_attestation(
                &public_result,
            )?),
            admission: admission_attestation,
            maker_state_generation: maker_state.generation,
            input_count,
        };
        let encoded_receipt =
            serde_json::to_vec_pretty(&receipt).map_err(|error| error.to_string())?;
        atomic_private_write(&receipt_path, &encoded_receipt)?;
        if !canonical_receipt_path.is_file() {
            let canonical = canonical_receipt.as_ref().unwrap_or(&receipt);
            atomic_private_write(
                &canonical_receipt_path,
                &serde_json::to_vec_pretty(canonical).map_err(|error| error.to_string())?,
            )?;
        }
        Ok(receipt)
    }
}
