use super::*;

pub fn serve_participant_node(config: ParticipantNodeConfig) -> Result<(), String> {
    let service = Arc::new(ParticipantService::initialize(config)?);
    if service.config.role == ParticipantRole::Taker {
        let reconciliation_service = Arc::clone(&service);
        thread::spawn(move || loop {
            match reconciliation_service.sweep_expired_unreserved() {
                Ok(finalized) if finalized > 0 => eprintln!(
                    "participant finalized {finalized} expired RFQ(s) that never reached DeFMI"
                ),
                Ok(_) => {}
                Err(error) => eprintln!("participant expiry reconciliation failed: {error}"),
            }
            thread::sleep(Duration::from_secs(30));
        });
    }
    let listener = TcpListener::bind((service.config.listen_host.as_str(), service.config.port))
        .map_err(|error| error.to_string())?;
    println!(
        "QOMM {} participant {} listening at {}",
        service.config.role.as_str(),
        service.config.label,
        listener.local_addr().map_err(|error| error.to_string())?
    );
    for stream in listener.incoming() {
        match stream {
            Ok(stream) => {
                let service = Arc::clone(&service);
                thread::spawn(move || {
                    if let Err(error) = handle(stream, &service) {
                        eprintln!("participant request failed: {error}");
                    }
                });
            }
            Err(error) => eprintln!("participant accept failed: {error}"),
        }
    }
    Ok(())
}

pub(super) fn handle(mut stream: TcpStream, service: &ParticipantService) -> Result<(), String> {
    stream
        .set_read_timeout(Some(Duration::from_secs(15)))
        .and_then(|_| stream.set_write_timeout(Some(Duration::from_secs(15))))
        .map_err(|error| error.to_string())?;
    let (method, path, mut body) = read_request(&mut stream)?;
    let response = match (method.as_str(), path.as_str()) {
        ("GET", "/health") | ("GET", "/v1/snapshot") => {
            json_response("200 OK", &service.snapshot()?)
        }
        ("POST", path) if path.starts_with("/v1/sign/") => {
            let operation = path.trim_start_matches("/v1/sign/");
            let request = serde_json::from_slice::<SignRequest>(&body)
                .map_err(|_| "participant sign request is not canonical JSON".to_string());
            body.fill(0);
            match request.and_then(|request| service.sign(operation, request)) {
                Ok(value) => json_response("200 OK", &value),
                Err(error) => json_response("409 Conflict", &json!({"error": error})),
            }
        }
        ("POST", "/v1/kyb/present") => {
            let request = serde_json::from_slice::<KybPresentRequest>(&body)
                .map_err(|_| "participant KYB request is not canonical JSON".to_string());
            body.fill(0);
            match request.and_then(|request| service.present_kyb(request)) {
                Ok(value) => json_response("200 OK", &value),
                Err(error) => json_response("409 Conflict", &json!({"error": error})),
            }
        }
        ("POST", "/v1/notes/standing-pool-spend") => {
            let request = serde_json::from_slice::<StandingPoolSpendRequest>(&body)
                .map_err(|_| "standing-pool spend request is not canonical JSON".to_string());
            body.fill(0);
            match request.and_then(|request| service.standing_pool_spend(request)) {
                Ok(value) => json_response("200 OK", &value),
                Err(error) => json_response("409 Conflict", &json!({"error": error})),
            }
        }
        ("POST", "/v1/notes/consolidation") => {
            let request = serde_json::from_slice::<NoteConsolidationRequest>(&body)
                .map_err(|_| "note-consolidation request is not canonical JSON".to_string());
            body.fill(0);
            match request.and_then(|request| service.note_consolidation(request)) {
                Ok(value) => json_response("200 OK", &value),
                Err(error) => json_response("409 Conflict", &json!({"error": error})),
            }
        }
        ("POST", "/v1/notes/reservation-spend") => {
            let request = serde_json::from_slice::<NoteReservationSpendRequest>(&body)
                .map_err(|_| "note-reservation spend request is not canonical JSON".to_string());
            body.fill(0);
            match request.and_then(|request| service.note_reservation_spend(request)) {
                Ok(value) => json_response("200 OK", &value),
                Err(error) => json_response("409 Conflict", &json!({"error": error})),
            }
        }
        ("POST", "/v1/facility/hold-evidence") => {
            let request = serde_json::from_slice::<FacilityHoldEvidenceRequest>(&body)
                .map_err(|_| "facility-hold request is not canonical JSON".to_string());
            body.fill(0);
            match request.and_then(|request| service.facility_hold_evidence(request)) {
                Ok(value) => json_response("200 OK", &value),
                Err(error) => json_response("409 Conflict", &json!({"error": error})),
            }
        }
        ("POST", "/v1/claims/materializations") => {
            let request = serde_json::from_slice::<ClaimMaterializationRequest>(&body)
                .map_err(|_| "claim-materialization request is not canonical JSON".to_string());
            body.fill(0);
            match request.and_then(|request| service.claim_materializations(request)) {
                Ok(value) => json_response("200 OK", &value),
                Err(error) => json_response("409 Conflict", &json!({"error": error})),
            }
        }
        ("POST", "/v1/portfolio/canonical") => {
            let request = serde_json::from_slice::<CanonicalPortfolioRequest>(&body)
                .map_err(|_| "canonical-portfolio request is not canonical JSON".to_string());
            body.fill(0);
            match request.and_then(|request| service.canonical_taker_portfolio(request)) {
                Ok(value) => json_response("200 OK", &value),
                Err(error) => json_response("409 Conflict", &json!({"error": error})),
            }
        }
        ("POST", "/v1/outbox/requests") => {
            let request = serde_json::from_slice::<OutboxEnqueueRequest>(&body)
                .map_err(|_| "outbox request is not canonical JSON".to_string());
            body.fill(0);
            match request.and_then(|request| service.enqueue_outbox(request)) {
                Ok(value) => json_response("202 Accepted", &value),
                Err(error) => json_response("409 Conflict", &json!({"error": error})),
            }
        }
        ("POST", "/v1/outbox/claim") => {
            let request = serde_json::from_slice::<OutboxClaimRequest>(&body)
                .map_err(|_| "outbox claim request is not canonical JSON".to_string());
            body.fill(0);
            match request.and_then(|request| service.claim_outbox(request)) {
                Ok(value) => json_response("200 OK", &value),
                Err(error) => json_response("409 Conflict", &json!({"error": error})),
            }
        }
        ("POST", "/v1/outbox/mpc-admission") => {
            let request = serde_json::from_slice::<OutboxAdmissionRequest>(&body)
                .map_err(|_| "outbox admission request is not canonical JSON".to_string());
            body.fill(0);
            match request.and_then(|request| service.record_outbox_admission(request)) {
                Ok(value) => json_response("200 OK", &value),
                Err(error) => json_response("409 Conflict", &json!({"error": error})),
            }
        }
        ("POST", "/v1/outbox/abort-before-reserve") => {
            let request = serde_json::from_slice::<OutboxPreReserveAbortRequest>(&body)
                .map_err(|_| "outbox abort request is not canonical JSON".to_string());
            body.fill(0);
            match request.and_then(|request| service.abort_outbox_before_reserve(request)) {
                Ok(value) => json_response("200 OK", &value),
                Err(error) => json_response("409 Conflict", &json!({"error": error})),
            }
        }
        ("POST", "/v1/outbox/reconcile") => {
            let request = serde_json::from_slice::<OutboxReconcileRequest>(&body)
                .map_err(|_| "outbox reconciliation request is not canonical JSON".to_string());
            body.fill(0);
            match request.and_then(|request| service.reconcile_outbox(request)) {
                Ok(value) => json_response("200 OK", &value),
                Err(error) => json_response("409 Conflict", &json!({"error": error})),
            }
        }
        _ => json_response(
            "404 Not Found",
            &json!({"error":"no such participant operation"}),
        ),
    };
    stream
        .write_all(&response)
        .map_err(|error| error.to_string())?;
    stream.flush().map_err(|error| error.to_string())
}

pub(super) fn read_request(stream: &mut TcpStream) -> Result<(String, String, Vec<u8>), String> {
    let mut raw = Vec::new();
    let header_end = loop {
        let mut chunk = [0_u8; 4096];
        let count = stream.read(&mut chunk).map_err(|error| error.to_string())?;
        if count == 0 {
            return Err("HTTP request ended before its headers".into());
        }
        raw.extend_from_slice(&chunk[..count]);
        if raw.len() > MAX_HTTP_BYTES {
            return Err("HTTP request exceeded its fixed bound".into());
        }
        if let Some(index) = raw.windows(4).position(|window| window == b"\r\n\r\n") {
            break index + 4;
        }
    };
    let head = std::str::from_utf8(&raw[..header_end]).map_err(|_| "HTTP headers are not UTF-8")?;
    let mut lines = head.split("\r\n");
    let request = lines
        .next()
        .ok_or_else(|| "HTTP request line is absent".to_string())?;
    let mut fields = request.split_whitespace();
    let method = fields.next().unwrap_or_default().to_string();
    let path = fields.next().unwrap_or_default().to_string();
    if fields.next().is_none() || path.contains('?') {
        return Err("HTTP request line is malformed".into());
    }
    let mut length = 0_usize;
    for line in lines.filter(|line| !line.is_empty()) {
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| "HTTP header is malformed".to_string())?;
        if name.eq_ignore_ascii_case("transfer-encoding") {
            return Err("chunked HTTP requests are not accepted".into());
        }
        if name.eq_ignore_ascii_case("content-length") {
            length = value
                .trim()
                .parse()
                .map_err(|_| "Content-Length is invalid".to_string())?;
        }
    }
    if length > MAX_HTTP_BYTES || raw.len().saturating_sub(header_end) > length {
        return Err("HTTP body length is outside its fixed bound".into());
    }
    while raw.len().saturating_sub(header_end) < length {
        let remaining = length - raw.len().saturating_sub(header_end);
        let mut chunk = vec![0_u8; remaining.min(4096)];
        stream
            .read_exact(&mut chunk)
            .map_err(|error| error.to_string())?;
        raw.extend_from_slice(&chunk);
    }
    Ok((method, path, raw[header_end..].to_vec()))
}

pub(super) fn json_response(status: &str, value: &Value) -> Vec<u8> {
    let body =
        serde_json::to_vec(value).unwrap_or_else(|_| b"{\"error\":\"serialization\"}".to_vec());
    let mut response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    response.extend(body);
    response
}

pub(super) fn atomic_private_write(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|error| error.to_string())?;
    let temporary = parent.join(format!(
        ".{}.{}.tmp",
        path.file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("participant"),
        rand::random::<u64>()
    ));
    let result = (|| {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)
            .map_err(|error| error.to_string())?;
        file.write_all(bytes).map_err(|error| error.to_string())?;
        file.sync_all().map_err(|error| error.to_string())?;
        fs::rename(&temporary, path).map_err(|error| error.to_string())?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .map_err(|error| error.to_string())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

pub(super) fn unix_seconds() -> Result<u64, String> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(|_| "system clock is before Unix epoch".to_string())
}

pub(super) fn hash_parts(parts: &[&[u8]]) -> [u8; 32] {
    let mut hash = Sha256::new();
    for part in parts {
        hash.update((part.len() as u64).to_be_bytes());
        hash.update(part);
    }
    hash.finalize().into()
}

pub(super) fn deterministic_scalar(parts: &[&[u8]]) -> Scalar {
    let mut value = Scalar::from_bytes_mod_order(hash_parts(parts));
    if value == Scalar::ZERO {
        value = Scalar::ONE;
    }
    value
}

pub(super) fn participant_handle_scalar(role: &[u8], participant_id: &[u8; 32]) -> u64 {
    let digest = Sha256::new()
        .chain_update(b"QOMM:DEMO:PARTICIPANT-HANDLE:v1")
        .chain_update(role)
        .chain_update(participant_id)
        .finalize();
    u64::from_be_bytes(digest[..8].try_into().expect("SHA-256 prefix")).max(1)
}

pub(super) fn scalar_to_u64(value: Scalar) -> Result<u64, String> {
    let bytes = value.to_bytes();
    if bytes[8..].iter().any(|byte| *byte != 0) {
        return Err("decrypted claim opening is outside the u64 amount range".into());
    }
    Ok(u64::from_le_bytes(
        bytes[..8]
            .try_into()
            .expect("checked eight-byte scalar prefix"),
    ))
}

pub(super) fn canonical_claim_amount(
    claim: &CanonicalNoteClaim,
    recipient_secret: &Scalar,
    recipient_key: &zkfmi_crypto::hybrid::kem::HybridKemKey,
    key: &Pedersen,
) -> Result<u64, String> {
    claim.claim()?;
    if claim.opening_envelope.recipient_view != G * recipient_secret {
        return Err("canonical claim opening belongs to another recipient".into());
    }
    let quorum = claim
        .opening_envelope
        .shares
        .iter()
        .take(claim.opening_envelope.threshold)
        .map(|share| share.party)
        .collect::<Vec<_>>();
    let (amount, blinding) = claim.opening_envelope.decrypt_u64(
        recipient_secret,
        recipient_key,
        &quorum,
        PRODUCT_DVP_REMAINDER_BITS,
    )?;
    if key.commit_u64(amount, &blinding).compress().to_bytes() != claim.value_commitment {
        return Err("canonical claim opening differs from its commitment".into());
    }
    Ok(amount)
}

pub(super) fn claim_materialization_json(
    materialization: &NoteClaimMaterialization,
    proof: &ClaimOwnershipProof,
    rfq_nullifier: [u8; 32],
    recipient_handle: [u8; 32],
    destination: &Address,
) -> Result<Value, String> {
    Ok(json!({
        "rfq_nullifier": hex::encode(rfq_nullifier),
        "recipient_handle": hex::encode(recipient_handle),
        "destination": {
            "view": hex::encode(destination.view.compress().to_bytes()),
            "spend": hex::encode(destination.spend.compress().to_bytes()),
            "opening": hex::encode(destination.opening_public),
        },
        "materialization": materialization.body()?,
        "ownership_proof": {
            "nonce": hex::encode(proof.nonce.compress().to_bytes()),
            "response": hex::encode(proof.response.to_bytes()),
        },
    }))
}

pub(super) fn fixed_hex<const N: usize>(value: &str, name: &str) -> Result<[u8; N], String> {
    hex::decode(value)
        .map_err(|_| format!("{name} must be {N}-byte hexadecimal"))?
        .try_into()
        .map_err(|_| format!("{name} must be {N}-byte hexadecimal"))
}

pub(super) fn bounded_hex(value: &str, name: &str, maximum: usize) -> Result<Vec<u8>, String> {
    let decoded = hex::decode(value).map_err(|_| format!("{name} is not hexadecimal"))?;
    if decoded.is_empty() || decoded.len() > maximum {
        return Err(format!("{name} is empty or exceeds {maximum} bytes"));
    }
    Ok(decoded)
}
