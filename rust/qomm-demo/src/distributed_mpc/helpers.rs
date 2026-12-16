use super::*;

/// Start one independently addressable MPC service.  Only the API port is an
/// HTTP listener; the stock MP-SPDZ process opens its own party port for each
/// round using the pinned host file.
pub fn serve_mpc_node(config: MpcNodeConfig) -> Result<(), String> {
    let prepared = Arc::new(PreparedNode::prepare(config)?);
    let execution = Arc::new(Mutex::new(()));
    let listener = TcpListener::bind((
        prepared.config.listen_host.as_str(),
        prepared.config.api_port,
    ))
    .map_err(|error| error.to_string())?;
    println!(
        "QOMM MPC node {} listening at {} with circuit {}",
        prepared.config.node,
        listener.local_addr().map_err(|error| error.to_string())?,
        prepared.source_sha256
    );
    for stream in listener.incoming() {
        match stream {
            Ok(stream) => {
                let prepared = Arc::clone(&prepared);
                let execution = Arc::clone(&execution);
                thread::spawn(move || {
                    let _ = handle_node(stream, &prepared, &execution);
                });
            }
            Err(error) => eprintln!("MPC node accept failed: {error}"),
        }
    }
    Ok(())
}

pub(super) fn handle_node(
    mut stream: TcpStream,
    prepared: &PreparedNode,
    execution: &Mutex<()>,
) -> Result<(), String> {
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .and_then(|_| stream.set_write_timeout(Some(Duration::from_secs(30))))
        .map_err(|error| error.to_string())?;
    let (method, path, mut body) = read_http_request(&mut stream)?;
    let response = match (method.as_str(), path.as_str()) {
        ("GET", "/health") => http_json(
            "200 OK",
            &json!({
                "ok": true,
                "service": "qomm-mpc-node",
                "node": prepared.config.node,
                "n_parties": prepared.config.n_parties,
                "threshold": prepared.config.threshold,
                "source_sha256": prepared.source_sha256,
                "proof_instance_id": hex::encode(
                    prepared
                        .proof_party
                        .lock()
                        .map_err(|_| "proof-party state lock is poisoned".to_string())?
                        .instance_id()
                ),
            }),
        ),
        ("POST", "/v1/admit") => {
            let parsed = serde_json::from_slice::<AdmitRequest>(&body)
                .map_err(|_| "MPC admission body is not canonical JSON".to_string());
            body.fill(0);
            match parsed {
                Ok(request) => {
                    let _guard = execution
                        .lock()
                        .map_err(|_| "MPC execution lock poisoned")?;
                    match prepared.admit(request) {
                        Ok(receipt) => http_json(
                            "200 OK",
                            &serde_json::to_value(receipt).map_err(|error| error.to_string())?,
                        ),
                        Err(error) => http_json("409 Conflict", &json!({"error": error})),
                    }
                }
                Err(error) => http_json("400 Bad Request", &json!({"error": error})),
            }
        }
        ("POST", "/v1/execute") => {
            let parsed = serde_json::from_slice::<ExecuteRequest>(&body)
                .map_err(|_| "MPC node request body is not canonical JSON".to_string());
            body.fill(0);
            match parsed {
                Ok(request) => {
                    let _guard = execution
                        .lock()
                        .map_err(|_| "MPC execution lock poisoned")?;
                    match prepared.execute(request) {
                        Ok(receipt) => http_json(
                            "200 OK",
                            &serde_json::to_value(receipt).map_err(|error| error.to_string())?,
                        ),
                        Err(error) => http_json("409 Conflict", &json!({"error": error})),
                    }
                }
                Err(error) => http_json("400 Bad Request", &json!({"error": error})),
            }
        }
        ("GET", "/v1/maker-state") => match prepared.maker_state_view() {
            Ok(view) => http_json(
                "200 OK",
                &serde_json::to_value(view).map_err(|error| error.to_string())?,
            ),
            Err(error) => http_json("409 Conflict", &json!({"error": error})),
        },
        ("GET", "/v1/rounds") => match prepared.round_receipts() {
            Ok(receipts) => http_json(
                "200 OK",
                &json!({"node": prepared.config.node, "receipts": receipts}),
            ),
            Err(error) => http_json("409 Conflict", &json!({"error": error})),
        },
        ("POST", "/v1/maker-state/seed") => {
            let parsed = serde_json::from_slice::<MakerStateSeedRequest>(&body)
                .map_err(|_| "Maker-state seed body is not canonical JSON".to_string());
            body.fill(0);
            match parsed {
                Ok(request) => {
                    let _guard = execution
                        .lock()
                        .map_err(|_| "MPC execution lock poisoned")?;
                    match prepared.seed_maker_state(request) {
                        Ok(view) => http_json(
                            "200 OK",
                            &serde_json::to_value(view).map_err(|error| error.to_string())?,
                        ),
                        Err(error) => http_json("409 Conflict", &json!({"error": error})),
                    }
                }
                Err(error) => http_json("400 Bad Request", &json!({"error": error})),
            }
        }
        ("POST", "/v1/maker-state/commit") => {
            let parsed = serde_json::from_slice::<MakerStateCommitRequest>(&body)
                .map_err(|_| "Maker-state commit body is not canonical JSON".to_string());
            body.fill(0);
            match parsed {
                Ok(request) => {
                    let _guard = execution
                        .lock()
                        .map_err(|_| "MPC execution lock poisoned")?;
                    match prepared.commit_maker_state(request) {
                        Ok(response) => http_json(
                            "200 OK",
                            &serde_json::to_value(response).map_err(|error| error.to_string())?,
                        ),
                        Err(error) => http_json("409 Conflict", &json!({"error": error})),
                    }
                }
                Err(error) => http_json("400 Bad Request", &json!({"error": error})),
            }
        }
        ("POST", "/v1/maker-state/rebind") => {
            let parsed = serde_json::from_slice::<MakerStateRebindRequest>(&body)
                .map_err(|_| "Maker-state rebind body is not canonical JSON".to_string());
            body.fill(0);
            match parsed {
                Ok(request) => {
                    let _guard = execution
                        .lock()
                        .map_err(|_| "MPC execution lock poisoned")?;
                    match prepared.rebind_maker_state(request) {
                        Ok(view) => http_json(
                            "200 OK",
                            &serde_json::to_value(view).map_err(|error| error.to_string())?,
                        ),
                        Err(error) => http_json("409 Conflict", &json!({"error": error})),
                    }
                }
                Err(error) => http_json("400 Bad Request", &json!({"error": error})),
            }
        }
        ("POST", "/v1/proof") => {
            let parsed = serde_json::from_slice::<ProofRequest>(&body)
                .map_err(|_| "proof request body is not canonical JSON".to_string());
            body.fill(0);
            match parsed {
                Ok(request) => {
                    let response = prepared
                        .proof_party
                        .lock()
                        .map_err(|_| "proof-party state lock is poisoned".to_string())?
                        .handle(request);
                    http_json(
                        "200 OK",
                        &serde_json::to_value(response).map_err(|error| error.to_string())?,
                    )
                }
                Err(error) => http_json("400 Bad Request", &json!({"error": error})),
            }
        }
        _ => http_json(
            "404 Not Found",
            &json!({"error":"no such MPC node operation"}),
        ),
    };
    stream
        .write_all(&response)
        .map_err(|error| error.to_string())?;
    stream.flush().map_err(|error| error.to_string())
}

pub(super) fn read_http_request(
    stream: &mut TcpStream,
) -> Result<(String, String, Vec<u8>), String> {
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
    let first = lines
        .next()
        .ok_or_else(|| "HTTP request line is absent".to_string())?;
    let mut fields = first.split_whitespace();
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

pub(super) fn http_json(status: &str, value: &Value) -> Vec<u8> {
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
            .unwrap_or("qomm"),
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

pub(super) fn opened_key(log: &str) -> Option<i128> {
    log.lines()
        .find_map(|line| line.trim().strip_prefix("QOMM_MASKED_KEY="))?
        .trim()
        .parse()
        .ok()
}

pub(super) fn opened_fill(log: &str) -> Option<i128> {
    log.lines()
        .find_map(|line| line.trim().strip_prefix("QOMM_MASKED_FILL="))?
        .trim()
        .parse()
        .ok()
}

pub(super) fn signed_scalar(value: i64) -> Scalar {
    if value < 0 {
        -Scalar::from(value.unsigned_abs())
    } else {
        Scalar::from(value as u64)
    }
}

pub(super) fn participant_handle_scalar(role: &[u8], participant_id: &[u8; 32]) -> u64 {
    let digest = Sha256::new()
        .chain_update(b"QOMM:DEMO:PARTICIPANT-HANDLE:v1")
        .chain_update(role)
        .chain_update(participant_id)
        .finalize();
    u64::from_be_bytes(digest[..8].try_into().expect("SHA-256 prefix")).max(1)
}

/// Where the gateway keeps the committee's public FROST package between
/// boots: beside its round persistence, one file per DKG session.
pub(super) fn frost_public_recall_path(session: &[u8; 32]) -> PathBuf {
    PathBuf::from(format!("frost-public-{}.b64", &hex::encode(session)[..16]))
}

pub(super) fn record_frost_public(
    session: &[u8; 32],
    public: &zkpi::frost::keys::PublicKeyPackage,
) -> Result<(), String> {
    let bytes = public
        .serialize()
        .map_err(|_| "FROST public package serialization failed".to_string())?;
    let path = frost_public_recall_path(session);
    let temporary = path.with_extension("b64.tmp");
    fs::write(&temporary, BASE64.encode(bytes)).map_err(|error| error.to_string())?;
    fs::rename(&temporary, &path).map_err(|error| error.to_string())
}

pub(super) fn recall_frost_public(
    session: &[u8; 32],
) -> Result<Option<zkpi::frost::keys::PublicKeyPackage>, String> {
    let path = frost_public_recall_path(session);
    let encoded = match fs::read_to_string(&path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(format!("{}: {error}", path.display())),
    };
    let bytes = BASE64
        .decode(encoded.trim())
        .map_err(|_| "recorded FROST public package is not base64".to_string())?;
    zkpi::frost::keys::PublicKeyPackage::deserialize(&bytes)
        .map(Some)
        .map_err(|_| "recorded FROST public package cannot be decoded".into())
}

pub(super) fn decode_hex32(value: &str, name: &str) -> Result<[u8; 32], String> {
    hex::decode(value)
        .map_err(|_| format!("{name} is not hexadecimal"))?
        .try_into()
        .map_err(|_| format!("{name} is not 32 bytes"))
}

/// The remainder note one accepted execution produced for a standing pool,
/// recomputed from the seven nodes' public receipt digests exactly as
/// `locate_accepted_execution` does.  `receipts` holds one `/v1/rounds`
/// receipt per node for the same round and execution generation; the
/// result is the note id canonical DeFMI shows as the pool's current note
/// if that execution's allocation was accepted.  The live-acceptance judge
/// uses it to tie a fill to the pool it allocated from through the accepted
/// execution and the canonical note, instead of trusting pool ids to stay
/// bound on the nodes between two snapshots.
pub fn remainder_note_id_of_execution(
    source_sha256: &str,
    receipts: &[Value],
    asset_id: &str,
    pool_id: &str,
    remainder_commitment: &str,
) -> Result<String, String> {
    let source_digest = decode_hex32(source_sha256, "MPC source digest")?;
    let views = receipts
        .iter()
        .map(|receipt| {
            serde_json::from_value::<NodeRoundReceiptView>(receipt.clone())
                .map_err(|error| format!("node receipt is malformed: {error}"))
        })
        .collect::<Result<Vec<_>, String>>()?;
    let Some(first) = views.first() else {
        return Err("no node receipts".into());
    };
    if first.sequence == 0 {
        return Err("admission sequence zero has no execution lane".into());
    }
    let mut nodes = Vec::with_capacity(views.len());
    for receipt in &views {
        if receipt.round_id != first.round_id
            || receipt.execution_generation != first.execution_generation
        {
            return Err("node receipts name different executions".into());
        }
        nodes.push(ExecutionNodeDigest {
            batch_digest: decode_hex32(&receipt.input_sha256, "MPC input digest")?,
            source_digest,
            stdout_digest: decode_hex32(&receipt.stdout_sha256, "MPC stdout digest")?,
            stderr_digest: decode_hex32(&receipt.stderr_sha256, "MPC stderr digest")?,
            persistence_digest: decode_hex32(
                &receipt.persistence_sha256,
                "MPC persistence digest",
            )?,
        });
    }
    let plan = ApplicationExecutionPlan::new(
        &qomm_manifest_v1(),
        ExecutionShape {
            lane: execution_lane_for_admission(first.sequence)?,
            slot: first.slot,
            generation: u64::from(first.execution_generation),
            frame_count: 1,
            input_count: first.input_count,
            order_digest: decode_hex32(&first.order_digest, "admission order")?,
            nodes,
        },
    )
    .map_err(|error| error.to_string())?;
    let note = allocation_note(
        decode_hex32(asset_id, "pool asset")?,
        decode_hex32(remainder_commitment, "remainder commitment")?,
        decode_hex32(pool_id, "pool id")?,
        plan.job_id(),
        b"remainder",
    )?;
    Ok(hex::encode(note.note_id))
}

pub(super) fn decode_admission_receipt(
    value: &AdmissionAttestationWire,
) -> Result<(NodeAdmissionAttestation, VerifyingKey), String> {
    let signature = hex::decode(&value.signature)
        .map_err(|_| "admission signature is not hexadecimal".to_string())?;
    Signature::try_from(signature.as_slice()).map_err(|error| error.to_string())?;
    let identity =
        VerifyingKey::from_bytes(&decode_hex32(&value.identity_public, "admission identity")?)
            .map_err(|_| "admission identity is not a valid hybrid key fingerprint".to_string())?;
    let attestation = NodeAdmissionAttestation {
        node: value.node,
        slot: value.slot,
        sequence: value.sequence,
        principal_digest: decode_hex32(&value.principal_digest, "admission principal")?,
        ticket_id: decode_hex32(&value.ticket_id, "admission ticket")?,
        claim_digest: decode_hex32(&value.claim_digest, "admission claim")?,
        batch_digest: decode_hex32(&value.batch_digest, "admission batch")?,
        order_digest: decode_hex32(&value.order_digest, "admission order")?,
        signature: Signature::from_bytes(&signature),
    };
    if !attestation.verify(&identity) {
        return Err("MPC node admission signature is invalid".into());
    }
    Ok((attestation, identity))
}

pub(super) fn unpack_key(key: i128, padded: usize) -> (i128, usize) {
    let width = padded as i128;
    let maker = key.rem_euclid(width) as usize;
    ((key - maker as i128) / width, maker)
}

pub(super) fn json_u64(value: &Value) -> Result<u64, String> {
    value
        .as_u64()
        .or_else(|| value.to_string().parse().ok())
        .ok_or_else(|| "generated mask is outside the unsigned 64-bit range".to_string())
}

pub(super) fn low_72_hex(decimal: &str) -> Result<String, String> {
    const MASK: u128 = (1_u128 << 72) - 1;
    let (negative, digits) = decimal
        .strip_prefix('-')
        .map_or((false, decimal), |digits| (true, digits));
    if digits.is_empty() || !digits.bytes().all(|digit| digit.is_ascii_digit()) {
        return Err("MP-SPDZ input is not a decimal integer".into());
    }
    let mut value = 0_u128;
    for digit in digits.bytes() {
        value = (value * 10 + u128::from(digit - b'0')) & MASK;
    }
    if negative {
        value = value.wrapping_neg() & MASK;
    }
    Ok(format!("{value:018x}"))
}

pub(super) fn execution_input_digest(public_market_time: i64, private_input: &[u8]) -> [u8; 32] {
    Sha256::new()
        .chain_update(b"QOMM:MPC:EXECUTION-INPUT:v1")
        .chain_update(public_market_time.to_be_bytes())
        .chain_update((private_input.len() as u64).to_be_bytes())
        .chain_update(private_input)
        .finalize()
        .into()
}

pub(super) fn execution_directory(round: &Path, generation: u32) -> Result<PathBuf, String> {
    match generation {
        1 => Ok(round.to_path_buf()),
        2..=64 => Ok(round
            .join("recovery")
            .join(format!("attempt-{generation:08}"))),
        _ => Err("MPC execution generation is outside its bounded retry range".into()),
    }
}

pub(super) fn execution_receipt_path(round: &Path, generation: u32) -> Result<PathBuf, String> {
    Ok(execution_directory(round, generation)?.join("receipt.json"))
}

pub(super) fn load_quote_parties(
    parties: &mut [impl ProofPartyRpc],
    round_id: &str,
    generation: u32,
    job_id: [u8; 32],
    quote_digest: [u8; 32],
    method: &str,
) -> Result<(), String> {
    for (node, party) in parties.iter_mut().enumerate() {
        let persistence = execution_persistence_path(round_id, generation, node)?;
        let loaded = party.call(
            method,
            json!({
                "job_id": hex::encode(job_id),
                "persistence": persistence,
                "quote_digest": hex::encode(quote_digest),
            }),
        )?;
        if loaded.get("party").and_then(Value::as_u64) != Some(node as u64 + 1) {
            return Err(format!(
                "proof node {node} loaded another node's MPC persistence"
            ));
        }
    }
    Ok(())
}

pub(super) fn execution_persistence_path(
    round_id: &str,
    generation: u32,
    node: usize,
) -> Result<String, String> {
    if round_id.len() != 64
        || !round_id.bytes().all(|byte| byte.is_ascii_hexdigit())
        || node >= COMMITTEE_NODES
    {
        return Err("MPC persistence path is outside its round or node bound".into());
    }
    execution_directory(&Path::new("rounds").join(round_id), generation)?
        .join("Persistence")
        .join(format!("Transactions-P{node}.data"))
        .to_str()
        .map(str::to_string)
        .ok_or_else(|| "MPC persistence path is not UTF-8".to_string())
}

pub(super) fn ensure_round_programs(
    round: &Path,
    mp_spdz_root: &Path,
    program: &str,
    public_market_time: i64,
) -> Result<(), String> {
    if public_market_time < 0
        || program.is_empty()
        || !program
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        return Err("MPC round public input or program name is invalid".into());
    }
    let programs = round.join("Programs");
    let pinned_programs = mp_spdz_root.join("Programs");
    match fs::symlink_metadata(&programs) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            if fs::read_link(&programs).map_err(|error| error.to_string())? != pinned_programs {
                return Err("MPC round Programs link points outside the pinned tree".into());
            }
            fs::remove_file(&programs).map_err(|error| error.to_string())?;
        }
        Ok(metadata) if metadata.is_dir() => {}
        Ok(_) => return Err("MPC round Programs path is not a directory".into()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.to_string()),
    }
    fs::create_dir_all(&programs).map_err(|error| error.to_string())?;
    fs::set_permissions(&programs, fs::Permissions::from_mode(0o700))
        .map_err(|error| error.to_string())?;
    for name in ["Bytecode", "Schedules"] {
        ensure_round_directory_link(&programs.join(name), &pinned_programs.join(name))?;
    }
    let public_inputs = programs.join("Public-Input");
    match fs::symlink_metadata(&public_inputs) {
        Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => {}
        Ok(_) => return Err("MPC round Public-Input path is not a private directory".into()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir(&public_inputs).map_err(|error| error.to_string())?;
        }
        Err(error) => return Err(error.to_string()),
    }
    fs::set_permissions(&public_inputs, fs::Permissions::from_mode(0o700))
        .map_err(|error| error.to_string())?;
    let public_input = public_inputs.join(program);
    let expected = format!("{public_market_time}\n");
    match fs::read(&public_input) {
        Ok(existing) if existing == expected.as_bytes() => Ok(()),
        Ok(_) => Err("MPC round public market time changed after admission".into()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            atomic_private_write(&public_input, expected.as_bytes())
        }
        Err(error) => Err(error.to_string()),
    }
}

pub(super) fn ensure_round_directory_link(link: &Path, target: &Path) -> Result<(), String> {
    if !target.is_dir() {
        return Err(format!(
            "required MP-SPDZ directory is unavailable: {}",
            target.display()
        ));
    }
    match fs::symlink_metadata(link) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            let actual = fs::read_link(link).map_err(|error| error.to_string())?;
            if actual == target {
                Ok(())
            } else {
                Err(format!(
                    "MPC round link {} points outside the pinned MP-SPDZ tree",
                    link.display()
                ))
            }
        }
        Ok(metadata) if metadata.is_dir() => {
            let mut entries = fs::read_dir(link).map_err(|error| error.to_string())?;
            if entries.next().is_some() {
                return Err(format!(
                    "MPC round directory {} contains unexpected retained state",
                    link.display()
                ));
            }
            fs::remove_dir(link).map_err(|error| error.to_string())?;
            symlink(target, link).map_err(|error| error.to_string())
        }
        Ok(_) => Err(format!(
            "MPC round path {} is not a directory link",
            link.display()
        )),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            symlink(target, link).map_err(|error| error.to_string())
        }
        Err(error) => Err(error.to_string()),
    }
}
