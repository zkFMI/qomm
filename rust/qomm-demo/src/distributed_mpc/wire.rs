use super::*;

#[derive(Clone, Debug)]
pub(super) struct Endpoint {
    pub(super) authority: String,
    pub(super) progress: Option<(crate::progress::ExecutionProgress, usize)>,
}

impl Endpoint {
    pub(super) fn parse(value: &str) -> Result<Self, String> {
        let authority = value
            .strip_prefix("http://")
            .ok_or_else(|| {
                "MPC node endpoint must use http:// inside the Docker network".to_string()
            })?
            .trim_end_matches('/');
        if authority.is_empty()
            || authority.contains('/')
            || authority.contains('@')
            || !authority.contains(':')
        {
            return Err("MPC node endpoint must be http://host:port".into());
        }
        Ok(Self {
            authority: authority.to_string(),
            progress: None,
        })
    }

    pub(super) fn post(
        &self,
        path: &str,
        value: &Value,
        timeout: Duration,
    ) -> Result<Value, String> {
        let revision = self.progress.as_ref().and_then(|(progress, node)| {
            progress.node_started(*node, crate::progress::node_step(path, value))
        });
        let mut response_received = false;
        let result = self.request("POST", path, Some(value), timeout, &mut response_received);
        if let Some((progress, node)) = &self.progress {
            let status = match &result {
                Ok(value) if value.get("ok").and_then(Value::as_bool) != Some(false) => "done",
                _ if response_received => "rejected",
                _ => "failed",
            };
            progress.node_finished(*node, revision, status);
        }
        result
    }

    pub(super) fn get(&self, path: &str, timeout: Duration) -> Result<Value, String> {
        self.request("GET", path, None, timeout, &mut false)
    }

    pub(super) fn request(
        &self,
        method: &str,
        path: &str,
        value: Option<&Value>,
        timeout: Duration,
        response_received: &mut bool,
    ) -> Result<Value, String> {
        let body = match value {
            Some(value) => serde_json::to_vec(value).map_err(|error| error.to_string())?,
            None => Vec::new(),
        };
        let address = self
            .authority
            .to_socket_addrs()
            .map_err(|error| error.to_string())?
            .next()
            .ok_or_else(|| format!("MPC node {} did not resolve", self.authority))?;
        let mut stream = TcpStream::connect_timeout(&address, timeout).map_err(|error| {
            format!(
                "MPC node {} did not accept a connection: {error}",
                self.authority
            )
        })?;
        stream
            .set_read_timeout(Some(timeout))
            .and_then(|_| stream.set_write_timeout(Some(timeout)))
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
            return Err("MPC node response exceeded its fixed bound".into());
        }
        let split = response
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .ok_or_else(|| "MPC node returned malformed HTTP".to_string())?;
        let head = std::str::from_utf8(&response[..split])
            .map_err(|_| "MPC node returned non-UTF8 HTTP headers")?;
        let status = head.lines().next().unwrap_or_default();
        let body = &response[split + 4..];
        let value: Value = serde_json::from_slice(body)
            .map_err(|error| format!("MPC node returned malformed JSON: {error}"))?;
        *response_received = true;
        if !status.contains(" 200 ") {
            return Err(value
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("MPC node rejected the request")
                .to_string());
        }
        Ok(value)
    }

    pub(super) fn healthy(&self, expected_source: &str, timeout: Duration) -> bool {
        let Ok(address) = self
            .authority
            .to_socket_addrs()
            .ok()
            .and_then(|mut values| values.next())
            .ok_or(())
        else {
            return false;
        };
        let Ok(mut stream) = TcpStream::connect_timeout(&address, timeout) else {
            return false;
        };
        if stream
            .set_read_timeout(Some(timeout))
            .and_then(|_| stream.set_write_timeout(Some(timeout)))
            .is_err()
        {
            return false;
        }
        let request = format!(
            "GET /health HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
            self.authority
        );
        if stream
            .write_all(request.as_bytes())
            .and_then(|_| stream.flush())
            .is_err()
        {
            return false;
        }
        let _ = stream.shutdown(Shutdown::Write);
        let mut response = Vec::new();
        if Read::by_ref(&mut stream)
            .take((MAX_HTTP_BYTES + 1) as u64)
            .read_to_end(&mut response)
            .is_err()
            || response.len() > MAX_HTTP_BYTES
        {
            return false;
        }
        let Some(split) = response.windows(4).position(|window| window == b"\r\n\r\n") else {
            return false;
        };
        let Ok(head) = std::str::from_utf8(&response[..split]) else {
            return false;
        };
        if !head.lines().next().unwrap_or_default().contains(" 200 ") {
            return false;
        }
        let Ok(value) = serde_json::from_slice::<Value>(&response[split + 4..]) else {
            return false;
        };
        value.get("ok").and_then(Value::as_bool) == Some(true)
            && value.get("source_sha256").and_then(Value::as_str) == Some(expected_source)
    }
}

pub(super) struct HttpProofPartyClient {
    pub(super) endpoint: Endpoint,
    pub(super) timeout: Duration,
    pub(super) next_id: u64,
}

impl HttpProofPartyClient {
    pub(super) fn new(endpoint: Endpoint, timeout: Duration) -> Self {
        Self {
            endpoint,
            timeout,
            next_id: 1,
        }
    }
}

impl ProofPartyRpc for HttpProofPartyClient {
    fn call(&mut self, method: &str, params: Value) -> Result<Value, String> {
        if method.is_empty() || method.len() > 128 {
            return Err("proof-party method is outside its fixed bound".into());
        }
        let id = self.next_id;
        self.next_id = self
            .next_id
            .checked_add(1)
            .ok_or_else(|| "proof-party request identifier is exhausted".to_string())?;
        let request = ProofRequest {
            id,
            method: method.to_string(),
            params,
        };
        let response: ProofResponse = serde_json::from_value(self.endpoint.post(
            "/v1/proof",
            &serde_json::to_value(request).map_err(|error| error.to_string())?,
            self.timeout,
        )?)
        .map_err(|_| "MPC node returned a malformed proof response".to_string())?;
        if response.id != id {
            return Err("proof-party response identifier does not match".into());
        }
        if !response.ok {
            return Err(response
                .error
                .unwrap_or_else(|| "proof-party rejected the request".into()));
        }
        response
            .result
            .ok_or_else(|| "proof-party success response has no result".into())
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(super) struct AdmitRequest {
    pub(super) version: u8,
    pub(super) node: usize,
    pub(super) round_id: String,
    pub(super) source_sha256: String,
    pub(super) public_market_time: i64,
    pub(super) input_sha256: String,
    pub(super) admission: ExecuteAdmission,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(super) struct ExecuteRequest {
    pub(super) version: u8,
    pub(super) node: usize,
    pub(super) round_id: String,
    pub(super) source_sha256: String,
    pub(super) public_market_time: i64,
    pub(super) input_sha256: String,
    pub(super) input: String,
    /// Monotonic corporate-outbox delivery attempt. Attempt one uses the
    /// canonical round directory. A later attempt runs every party again in
    /// one isolated recovery generation so a node with a cached receipt still
    /// participates for peers that crashed before persisting theirs.
    pub(super) execution_generation: u32,
    pub(super) admission: ExecuteAdmission,
    pub(super) certified_admission: AdmissionAttestationWire,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(super) struct ExecuteAdmission {
    pub(super) slot: u64,
    pub(super) sequence: u64,
    pub(super) principal: String,
    pub(super) ticket_id: String,
    pub(super) claim_digest: String,
    pub(super) order_digest: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(super) struct AdmissionAttestationWire {
    pub(super) node: u16,
    pub(super) slot: u64,
    pub(super) sequence: u64,
    pub(super) principal_digest: String,
    pub(super) ticket_id: String,
    pub(super) claim_digest: String,
    pub(super) batch_digest: String,
    pub(super) order_digest: String,
    pub(super) identity_public: String,
    pub(super) signature: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(super) struct ExecuteReceipt {
    pub(super) version: u8,
    pub(super) node: usize,
    pub(super) round_id: String,
    pub(super) source_sha256: String,
    pub(super) public_market_time: i64,
    pub(super) input_sha256: String,
    #[serde(default = "initial_execution_generation")]
    pub(super) execution_generation: u32,
    pub(super) masked_key: i128,
    pub(super) masked_fill: i128,
    pub(super) elapsed_ms: f64,
    pub(super) stdout_sha256: String,
    pub(super) stderr_sha256: String,
    pub(super) persistence_sha256: String,
    pub(super) result_identity_public: String,
    pub(super) public_result_attestation: String,
    pub(super) admission: AdmissionAttestationWire,
    /// Generation of the node's encrypted resident Maker state whose shares
    /// were spliced into this execution.  Zero only for receipts written before
    /// Maker reserves became node-resident.
    #[serde(default)]
    pub(super) maker_state_generation: u64,
    /// Number of whitespace-separated party input values, which is part of the
    /// canonical proof-job identity.  Zero for legacy receipts.
    #[serde(default)]
    pub(super) input_count: u64,
}

pub(super) const fn initial_execution_generation() -> u32 {
    1
}

/// Party inputs of the Docker circuit are summed by `secret_input()`, so each
/// node stores its Shamir evaluation pre-multiplied by its Lagrange weight.
pub(super) const MAKER_STATE_SHARING: InputSharing = InputSharing::Additive;

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(super) struct MakerStateSeedRequest {
    pub(super) version: u8,
    pub(super) node: usize,
    pub(super) source_sha256: String,
    /// This node's additive shares, in circuit order, of every padded Maker's
    /// securities reserve, its blinding, cash reserve, its blinding, and
    /// settlement handle scalar.
    pub(super) dvp_input_shares: Vec<String>,
    pub(super) bindings: Vec<StandingPoolBinding>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(super) struct MakerStateCommitRequest {
    pub(super) version: u8,
    pub(super) node: usize,
    pub(super) source_sha256: String,
    pub(super) round_id: String,
    pub(super) execution_generation: u32,
    pub(super) maker: usize,
    pub(super) direction: u8,
    pub(super) expected_generation: u64,
    pub(super) proof_job_id: String,
    /// Canonical DeFMI remainder note created by the accepted allocation.
    pub(super) remainder_note_id: String,
    pub(super) pool_id: String,
    pub(super) pool_sequence: u64,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(super) struct MakerStateRebindRequest {
    pub(super) version: u8,
    pub(super) node: usize,
    pub(super) source_sha256: String,
    pub(super) maker: usize,
    pub(super) direction: u8,
    pub(super) expected_generation: u64,
    pub(super) pool_id: String,
    pub(super) amount_share: String,
    pub(super) blinding_share: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(super) struct MakerStateBindingView {
    pub(super) maker: usize,
    pub(super) direction: u8,
    pub(super) pool_id: String,
    pub(super) pool_sequence: u64,
    /// Pedersen commitment to this node's share pair. Summed over the seven
    /// nodes it equals the commitment of the reconstructed opening; alone it
    /// reveals nothing about the opening.
    pub(super) partial_commitment: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(super) struct MakerStateView {
    pub(super) node: usize,
    pub(super) initialized: bool,
    pub(super) generation: u64,
    pub(super) source_sha256: String,
    pub(super) sharing: InputSharing,
    pub(super) n_mm: usize,
    pub(super) bindings: Vec<MakerStateBindingView>,
}

impl MakerStateView {
    pub(super) fn binding(&self, maker: usize, direction: u8) -> Option<&MakerStateBindingView> {
        self.bindings
            .iter()
            .find(|binding| binding.maker == maker && binding.direction == direction)
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(super) struct MakerStateCommitResponse {
    pub(super) receipt: StandingPoolStateReceipt,
    pub(super) state: MakerStateView,
}

/// Public digests of one node-local execution.  The coordinator recomputes the
/// canonical proof-job identifier from all seven and matches it against the
/// DeFMI remainder note when it has to find which execution a pool sequence
/// was allocated from after an outage.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub(super) struct NodeRoundReceiptView {
    pub(super) round_id: String,
    pub(super) execution_generation: u32,
    pub(super) public_market_time: i64,
    pub(super) slot: u64,
    pub(super) sequence: u64,
    pub(super) order_digest: String,
    pub(super) input_sha256: String,
    pub(super) stdout_sha256: String,
    pub(super) stderr_sha256: String,
    pub(super) persistence_sha256: String,
    pub(super) input_count: u64,
    pub(super) maker_state_generation: u64,
}

impl NodeRoundReceiptView {
    pub(super) fn from_receipt(receipt: &ExecuteReceipt) -> Self {
        Self {
            round_id: receipt.round_id.clone(),
            execution_generation: receipt.execution_generation,
            public_market_time: receipt.public_market_time,
            slot: receipt.admission.slot,
            sequence: receipt.admission.sequence,
            order_digest: receipt.admission.order_digest.clone(),
            input_sha256: receipt.input_sha256.clone(),
            stdout_sha256: receipt.stdout_sha256.clone(),
            stderr_sha256: receipt.stderr_sha256.clone(),
            persistence_sha256: receipt.persistence_sha256.clone(),
            input_count: receipt.input_count,
            maker_state_generation: receipt.maker_state_generation,
        }
    }
}

/// Circuit rail of a Maker mandate direction: the securities pool (rail 0)
/// pays when the Taker buys, the cash pool (rail 1) when the Taker sells.  The
/// mandate enum itself is numbered 1 and 2 for the DeFMI wire and must not be
/// used as a rail index.
pub(super) fn standing_rail(direction: Direction) -> u8 {
    match direction {
        Direction::TakerBuys => 0,
        Direction::TakerSells => 1,
    }
}

/// Deal one value into seven uniformly random additive shares over the MPC
/// prime.  Every share alone is independent of the value.
pub(super) fn deal_additive_shares(value: &Scalar, n_parties: usize) -> Vec<String> {
    let mut shares = Vec::with_capacity(n_parties);
    let mut total = Scalar::ZERO;
    for _ in 1..n_parties {
        let share = Scalar::random(&mut OsRng);
        total += share;
        shares.push(scalar_to_decimal(&share));
    }
    shares.push(scalar_to_decimal(&(value - total)));
    shares
}

#[derive(Clone, Debug)]
pub(super) struct PretradeSigner {
    pub(super) client: ParticipantClient,
    pub(super) snapshot: ParticipantSnapshot,
    pub(super) venue_id: [u8; 32],
    pub(super) defmi_id: [u8; 32],
    pub(super) presentation: KybPresentation,
    pub(super) registry: SignedCohortRegistry,
    pub(super) trusted_issuer: zkpi_proofs::kyb::KybIssuerKey,
    pub(super) identity_scope: Vec<u8>,
    pub(super) identity_context: Vec<u8>,
    pub(super) required_cohort: String,
}

#[derive(Clone, Debug)]
pub(super) struct MakerPretradeSigner {
    pub(super) client: ParticipantClient,
    pub(super) snapshot: ParticipantSnapshot,
    pub(super) presentation: KybPresentation,
}

#[derive(Clone, Debug)]
pub(super) struct CachedMakerAuthority {
    pub(super) source_policy_digest: [u8; 32],
    pub(super) registered_policy_digest: [u8; 32],
    pub(super) policy_blindings: [u64; QUOTE_POLICY_BLINDING_FIELDS],
    pub(super) inventory_reserve: i64,
    pub(super) inventory_reserve_blinding: u64,
    pub(super) cash_reserve: i64,
    pub(super) cash_reserve_blinding: u64,
    pub(super) valid_until: u64,
    pub(super) signed_mandates: Vec<Vec<u8>>,
    pub(super) standing_pools: Vec<CachedMakerPool>,
}

#[derive(Clone, Debug)]
pub(super) struct CachedMakerPool {
    pub(super) mandate: MakerPolicyMandate,
    pub(super) pool_id: [u8; 32],
    pub(super) facility_id: [u8; 32],
}

pub(super) fn allocation_hash(parts: &[&[u8]]) -> [u8; 32] {
    let mut hash = Sha256::new();
    for part in parts {
        hash.update((part.len() as u64).to_be_bytes());
        hash.update(part);
    }
    hash.finalize().into()
}

pub(super) fn allocation_scalar(parts: &[&[u8]]) -> Scalar {
    let mut scalar = Scalar::from_bytes_mod_order(allocation_hash(parts));
    if scalar == Scalar::ZERO {
        scalar = Scalar::ONE;
    }
    scalar
}

pub(super) fn participant_derived_u64(
    approval: &EntityApproval,
    label: &[u8],
) -> Result<u64, String> {
    let digest = Sha256::new()
        .chain_update(b"QOMM:MAKER:PARTICIPANT-DERIVED-VALUE:v1")
        .chain_update(approval.participant_id)
        .chain_update(approval.statement)
        .chain_update(approval_derivation_signature(approval)?)
        .chain_update(label)
        .finalize();
    Ok(u64::from_be_bytes(digest[..8].try_into().expect("SHA-256 prefix")).max(1))
}

/// Create a public covenant note. It deliberately has no wallet recipient:
/// the hold/pool lock controls it and the later DvP produces recipient-bound
/// encrypted claim openings. The deterministic public fields make a lost RPC
/// response safely retryable without exposing any amount opening.
pub(super) fn allocation_note(
    asset_id: [u8; 32],
    value_commitment: [u8; 32],
    lock_id: [u8; 32],
    job_id: [u8; 32],
    label: &[u8],
) -> Result<NoteOutput, String> {
    if asset_id == ZERO
        || lock_id == ZERO
        || CompressedRistretto(value_commitment).decompress().is_none()
    {
        return Err("standing allocation note has invalid asset, lock, or commitment".into());
    }
    let one_time =
        G * allocation_scalar(&[b"QOMM:DEMO:ALLOCATION-NOTE:ONE-TIME:v1", &job_id, label]);
    let ephemeral =
        G * allocation_scalar(&[b"QOMM:DEMO:ALLOCATION-NOTE:EPHEMERAL:v1", &job_id, label]);
    let mut output = NoteOutput {
        note_id: ZERO,
        asset_id,
        one_time: one_time.compress().to_bytes(),
        value_commitment,
        ephemeral: ephemeral.compress().to_bytes(),
        encrypted_opening: zkpi_committee::standing_pool::NoteOpening::Covenant,
        lock_id,
    };
    output.note_id = output.derived_id()?;
    output.validate()?;
    Ok(output)
}

#[derive(Clone, Debug)]
pub(super) struct PreparedAdmission {
    pub(super) envelope: ExecuteAdmission,
    pub(super) mandate_digest: [u8; 32],
    /// Canonical Taker mandate body followed by its Ed25519 signature.  This is
    /// public authorization evidence, not a private key or an opening.
    pub(super) signed_mandate: Option<Vec<u8>>,
    pub(super) taker_mandate: Option<TakerExecutionMandate>,
    pub(super) maximum_amount: u64,
    pub(super) maximum_blinding: u64,
    pub(super) response_mask: u64,
    pub(super) fill_mask: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct QueuedRfqEnvelope {
    pub(super) version: u8,
    pub(super) market_time: i64,
    /// Encrypted at rest inside the corporate module. These are the exact
    /// registered policy inputs needed to replay without substituting whatever
    /// happens to be visible in the browser after an outage.
    pub(super) policies: Vec<Policy>,
    pub(super) request: Request,
    pub(super) settlement: MpcSettlementInputs,
    pub(super) admission: ExecuteAdmission,
    pub(super) mandate_digest: [u8; 32],
    pub(super) signed_taker_mandate: Vec<u8>,
    pub(super) maximum_amount: u64,
    pub(super) maximum_blinding: u64,
    pub(super) response_mask: u64,
    pub(super) fill_mask: u64,
    pub(super) maker_authority_digest: [u8; 32],
    pub(super) approval_domain: [u8; 32],
    pub(super) approval: EntityApproval,
}

impl QueuedRfqEnvelope {
    pub(super) fn statement(&self) -> Result<[u8; 32], String> {
        let body = serde_json::to_vec(&(
            self.version,
            self.market_time,
            &self.policies,
            &self.request,
            &self.settlement,
            &self.admission,
            self.mandate_digest,
            &self.signed_taker_mandate,
            self.maximum_amount,
            self.maximum_blinding,
            self.response_mask,
            self.fill_mask,
            self.maker_authority_digest,
            self.approval_domain,
        ))
        .map_err(|error| error.to_string())?;
        Ok(Sha256::new()
            .chain_update(b"QOMM:CORPORATE-QUEUED-RFQ:v1")
            .chain_update(body)
            .finalize()
            .into())
    }

    pub(super) fn verify(
        &self,
        snapshot: &ParticipantSnapshot,
        expected_domain: [u8; 32],
        expected_maker_authority: [u8; 32],
        now: u64,
    ) -> Result<PreparedAdmission, String> {
        let mandate = self.verify_participant_authority(snapshot, expected_domain)?;
        if self.maker_authority_digest != expected_maker_authority || mandate.deadline <= now {
            return Err("queued RFQ mandate, authority, or deadline is inconsistent".into());
        }
        Ok(PreparedAdmission {
            envelope: self.admission.clone(),
            mandate_digest: self.mandate_digest,
            signed_mandate: Some(self.signed_taker_mandate.clone()),
            taker_mandate: Some(mandate),
            maximum_amount: self.maximum_amount,
            maximum_blinding: self.maximum_blinding,
            response_mask: self.response_mask,
            fill_mask: self.fill_mask,
        })
    }

    pub(super) fn verify_expired(
        &self,
        snapshot: &ParticipantSnapshot,
        expected_domain: [u8; 32],
        now: u64,
    ) -> Result<TakerExecutionMandate, String> {
        let mandate = self.verify_participant_authority(snapshot, expected_domain)?;
        if now <= mandate.deadline {
            return Err("corporate RFQ is not yet eligible for expiry release".into());
        }
        Ok(mandate)
    }

    pub(super) fn verify_participant_authority(
        &self,
        snapshot: &ParticipantSnapshot,
        expected_domain: [u8; 32],
    ) -> Result<TakerExecutionMandate, String> {
        if self.version != 3
            || self.request.is_real != 1
            || self.policies.is_empty()
            || self.approval_domain != expected_domain
            || self.approval.participant_id != snapshot.participant_id
            || self.approval.key_purpose != KeyPurpose::MpcInput
            || self.approval.key_epoch != 1
            || self.approval.statement != self.statement()?
            || self.signed_taker_mandate.is_empty()
        {
            return Err("queued corporate RFQ differs from its participant authority".into());
        }
        let public = snapshot
            .public_keys
            .get("mpc_input")
            .ok_or_else(|| "Taker participant has no MPC-input key".to_string())?;
        self.approval
            .verify_signature(
                &self.approval_domain,
                &defmi::participant::PurposeKey {
                    public_key: *public,
                    pq_public_key: snapshot
                        .pq_public_keys
                        .get("mpc_input")
                        .ok_or("missing enrolled PQ MPC input key")?
                        .clone(),
                    epoch: 1,
                },
            )
            .map_err(|error| error.to_string())?;
        let mandate = decode_taker_mandate(&self.signed_taker_mandate)?;
        if mandate.digest()? != self.mandate_digest
            || mandate.admission_slot != self.admission.slot
            || mandate.admission_ticket_id
                != decode_hex32(&self.admission.ticket_id, "queued admission ticket")?
            || self.admission.claim_digest != hex::encode(self.mandate_digest)
            || self.maximum_amount == 0
            || self.response_mask == 0
            || self.fill_mask == 0
            || mandate.fill_mask_commitment != fill_mask_commitment(self.fill_mask)
        {
            return Err("queued RFQ mandate or admission is inconsistent".into());
        }
        Ok(mandate)
    }
}
