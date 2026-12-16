use super::*;

pub fn apply_node_response(
    spec: &WanDeploymentSpec,
    node: u16,
    private_root: &Path,
    request_directory: &Path,
    response_directory: &Path,
) -> Result<(), String> {
    let at = now()?;
    spec.validate(at)?;
    let node_spec = spec.node(node)?;
    let (request_document, _, _) = verify_request(spec, node, request_directory)?;
    let local_request: NodeEnrollmentRequest = serde_json::from_slice(&read_private_bounded(
        &private_root.join("private/enrollment-request.json"),
        MAX_FILE_BYTES,
    )?)
    .map_err(|_| "node-local enrollment request is malformed".to_string())?;
    if local_request != request_document {
        return Err("public enrollment request changed after node-local creation".into());
    }
    let trusted_ca_bytes = read_private_bounded(
        &private_root.join("private/trusted-ca.cert.pem"),
        MAX_FILE_BYTES,
    )?;
    if digest(&trusted_ca_bytes) != local_request.trusted_ca_certificate_sha256 {
        return Err("node-local trusted CA certificate changed after enrollment".into());
    }
    let response: NodeAuthorityResponse =
        read_json(&response_directory.join("authority-response.json"))?;
    if response.version != SPEC_VERSION
        || response.deployment_id != spec.deployment_id
        || response.node != node
        || response.csr_sha256 != request_document.csr_sha256
        || response.mpc_csr_sha256 != request_document.mpc_csr_sha256
        || response.ca_certificate_sha256 != local_request.trusted_ca_certificate_sha256
    {
        return Err("authority response belongs to another deployment or request".into());
    }
    verify_response_file(
        response_directory,
        "node.cert.pem",
        &response.node_certificate_sha256,
    )?;
    verify_response_file(
        response_directory,
        "ca.cert.pem",
        &response.ca_certificate_sha256,
    )?;
    verify_response_file(
        response_directory,
        "coordinator.cert.pem",
        &response.coordinator_certificate_sha256,
    )?;
    verify_response_file(
        response_directory,
        "client.cert.pem",
        &response.client_certificate_sha256,
    )?;
    verify_response_file(
        response_directory,
        "client-frame.key",
        &response.client_frame_key_sha256,
    )?;
    verify_response_file(
        response_directory,
        "kyb.json",
        &response.kyb_document_sha256,
    )?;
    let expected_peer_names = (0_u16..NODE_COUNT as u16)
        .map(|peer| format!("P{peer}.pem"))
        .collect::<BTreeSet<_>>();
    if response
        .mpc_peer_certificate_sha256
        .keys()
        .cloned()
        .collect::<BTreeSet<_>>()
        != expected_peer_names
    {
        return Err(
            "authority response does not contain exactly seven MPC peer certificates".into(),
        );
    }
    for (name, digest) in &response.mpc_peer_certificate_sha256 {
        verify_response_file(
            response_directory,
            &format!("mpc-player-data/{name}"),
            digest,
        )?;
    }
    let ca = certificate(&response_directory.join("ca.cert.pem"))?;
    current_certificate(&ca, at, "offline CA certificate")?;
    verify_response_signature(&ca, &response)?;
    let ca_public = ca.public_key().map_err(|error| error.to_string())?;
    let node_certificate = certificate(&response_directory.join("node.cert.pem"))?;
    current_certificate(&node_certificate, at, "node certificate")?;
    let local_private = private_key(&private_root.join("private/node.key.pem"))?;
    if !node_certificate
        .public_key()
        .map_err(|error| error.to_string())?
        .public_eq(&local_private)
        || !node_certificate
            .verify(&ca_public)
            .map_err(|error| error.to_string())?
    {
        return Err("issued node certificate does not match the node-local key or CA".into());
    }
    let mpc_private = private_key(&private_root.join("private/mpc.key.pem"))?;
    let mut mpc_public_keys = BTreeSet::new();
    for peer in 0_u16..NODE_COUNT as u16 {
        let certificate = certificate(
            &response_directory
                .join("mpc-player-data")
                .join(format!("P{peer}.pem")),
        )?;
        current_certificate(&certificate, at, &format!("MPC peer {peer} certificate"))?;
        if !certificate
            .verify(&ca_public)
            .map_err(|error| error.to_string())?
        {
            return Err(format!(
                "MPC peer {peer} certificate is outside the pinned CA"
            ));
        }
        let public = certificate
            .public_key()
            .map_err(|error| error.to_string())?;
        let public_digest = digest(
            &public
                .public_key_to_der()
                .map_err(|error| error.to_string())?,
        );
        if !mpc_public_keys.insert(public_digest) {
            return Err("MPC peer certificates reuse a public key".into());
        }
        if peer == node && !public.public_eq(&mpc_private) {
            return Err("issued MPC certificate does not match the node-local MPC key".into());
        }
    }
    let coordinator_certificate = certificate(&response_directory.join("coordinator.cert.pem"))?;
    let client_certificate = certificate(&response_directory.join("client.cert.pem"))?;
    current_certificate(&coordinator_certificate, at, "coordinator certificate")?;
    current_certificate(&client_certificate, at, "client certificate")?;
    if !coordinator_certificate
        .verify(&ca_public)
        .map_err(|error| error.to_string())?
        || !client_certificate
            .verify(&ca_public)
            .map_err(|error| error.to_string())?
    {
        return Err("authority response contains a certificate outside the pinned CA".into());
    }
    let client_der = client_certificate
        .to_der()
        .map_err(|error| error.to_string())?;
    let kyb: KybDeploymentDocument = read_json(&response_directory.join("kyb.json"))?;
    if kyb.venue_scope != spec.venue_scope
        || kyb.client_certificate_fingerprint != certificate_fingerprint(&client_der)
    {
        return Err("KYB presentation is not bound to the approved client certificate".into());
    }
    let (registry, presentation, issuer) = decode_kyb(&kyb)?;
    verify_presentation(
        &presentation,
        &registry,
        &issuer,
        spec.venue_scope.as_bytes(),
        kyb.client_certificate_fingerprint.as_bytes(),
        at,
        &kyb.required_cohort,
    )
    .map_err(|error| format!("authority KYB presentation is invalid: {error:?}"))?;
    if presentation.proof.nullifier.compress().to_bytes()
        != fixed_hex(&kyb.scope_nullifier, "scope nullifier")?
    {
        return Err("KYB scope nullifier does not match its proof".into());
    }

    let pki = private_root.join("pki");
    create_directory(&pki)?;
    for name in [
        "node.cert.pem",
        "ca.cert.pem",
        "coordinator.cert.pem",
        "client.cert.pem",
    ] {
        copy_file(&response_directory.join(name), &pki.join(name), 0o644)?;
    }
    let player_data = private_root.join("mpc-player-data");
    create_directory(&player_data)?;
    copy_file(
        &private_root.join("private/mpc.key.pem"),
        &player_data.join(format!("P{node}.key")),
        0o600,
    )?;
    let mut subject_hashes = BTreeSet::new();
    for peer in 0_u16..NODE_COUNT as u16 {
        let name = format!("P{peer}.pem");
        let source = response_directory.join("mpc-player-data").join(&name);
        let target = player_data.join(&name);
        copy_file(&source, &target, 0o644)?;
        let peer_certificate = certificate(&source)?;
        let hash_name = format!("{:08x}.0", peer_certificate.subject_name_hash());
        if !subject_hashes.insert(hash_name.clone()) {
            return Err("MPC peer certificate subject hashes collide".into());
        }
        copy_file(&source, &player_data.join(hash_name), 0o644)?;
    }
    copy_file(
        &response_directory.join("client-frame.key"),
        &private_root.join("private/client-frame.key"),
        0o600,
    )?;
    copy_file(
        &response_directory.join("kyb.json"),
        &private_root.join("kyb.json"),
        0o644,
    )?;

    let node_config = json!({
        "node": node,
        "host": node_spec.bind_host,
        "port": node_spec.resident_port,
        "certificate": "pki/node.cert.pem",
        "private_key": "private/node.key.pem",
        "ca_certificate": "pki/ca.cert.pem",
        "database": node_spec.state_root.join("resident.sqlite3"),
        "program_registry": node_spec.program_registry,
        "idle_timeout_seconds": 30.0,
        "response_delay_ms": 0,
        "rate_limit": {
            "max_requests": 60,
            "max_probe_lots": 2_000,
            "max_epsilon": 1.0,
            "slots_per_epoch": 60
        },
        "sealing_keys": {
            "encrypted_store": "private/sealing-keys.qks",
            "passphrase_file": "private/sealing-store.passphrase",
            "admission_authority_key_id": request_document.admission_authority_key_id,
            "ordering_beacon_key_id": request_document.ordering_beacon_key_id,
            "node_receipt_key_id": request_document.node_receipt_key_id
        },
        "kyb": {
            "venue_scope": kyb.venue_scope,
            "required_cohort": kyb.required_cohort,
            "trusted_issuer": kyb.trusted_issuer,
            "registry": kyb.registry
        },
        "principals": [
            {"certificate_der":"pki/coordinator.cert.pem", "role":"coordinator"},
            {
                "certificate_der":"pki/client.cert.pem",
                "role":"client",
                "frame_key_file":"private/client-frame.key",
                "scope_nullifier":kyb.scope_nullifier,
                "kyb_presentation":kyb.presentation
            }
        ]
    });
    write_json(&private_root.join("node.json"), &node_config, 0o600)?;
    let proof_config = json!({
        "deployment_id": spec.deployment_id,
        "node": node,
        "host": node_spec.bind_host,
        "port": node_spec.proof_port,
        "certificate": "pki/node.cert.pem",
        "private_key": "private/node.key.pem",
        "ca_certificate": "pki/ca.cert.pem",
        "coordinator_certificate": "pki/coordinator.cert.pem",
        "allowed_root": node_spec.state_root,
        "state_file": node_spec.state_root.join("proof-state.qps"),
        "state_passphrase_file": "private/proof-state.passphrase",
        "n_mm": spec.n_mm,
        "n_parties": spec.n_parties,
        "threshold": spec.threshold,
        "amount_bits": spec.amount_bits,
        "price_bits": spec.price_bits,
        "remainder_bits": spec.remainder_bits,
        "complete_quote_proof": true,
        "quote_eligibility_bits": spec.quote_eligibility_bits,
        "quote_span_bits": spec.quote_span_bits,
        "trusted_defmi_receipt_public": spec.trusted_defmi_receipt_public,
        "recipient_opening_keys": spec.recipient_opening_keys,
        "allow_health_signing": false,
        "idle_timeout_seconds": 30
    });
    write_json(&private_root.join("proof-party.json"), &proof_config, 0o600)?;
    let deployment_manifest = json!({
        "version": SPEC_VERSION,
        "deployment_id": spec.deployment_id,
        "node": node,
        "organization_id": node_spec.organization_id,
        "host": node_spec.host,
        "node_tls_private_key_generated_locally": true,
        "mp_spdz_tls_private_key_generated_locally": true,
        "mp_spdz_foreign_private_keys_present": false,
        "mp_spdz_peer_certificates": NODE_COUNT,
        "authority_received_node_private_key": false,
        "frost_secret_share_created": false,
        "mp_spdz_secret_state_created": false,
        "complete_quote_proof_required": true,
        "approved_program_registry": node_spec.program_registry,
        "default_rule_documentation": DEFAULT_RULE,
        "authority_response_sha256": digest_file(&response_directory.join("authority-response.json"))?
    });
    write_json(
        &private_root.join("deployment-manifest.json"),
        &deployment_manifest,
        0o644,
    )?;
    Ok(())
}

pub(super) fn verify_node_private_root(
    spec: &WanDeploymentSpec,
    node: u16,
    private_root: &Path,
) -> Result<PathBuf, String> {
    let root = fs::canonicalize(private_root).map_err(|error| error.to_string())?;
    let manifest: Value = read_json(&root.join("deployment-manifest.json"))?;
    if manifest.get("deployment_id").and_then(Value::as_str) != Some(spec.deployment_id.as_str())
        || manifest.get("node").and_then(Value::as_u64) != Some(u64::from(node))
        || manifest
            .get("mp_spdz_tls_private_key_generated_locally")
            .and_then(Value::as_bool)
            != Some(true)
        || manifest
            .get("mp_spdz_foreign_private_keys_present")
            .and_then(Value::as_bool)
            != Some(false)
    {
        return Err("node-private root is not the split-knowledge deployment for this node".into());
    }
    Ok(root)
}

/// Seal one organisation's already-distributed MP-SPDZ input shares. The
/// authority and coordinator never call this function and never receive the
/// clear bundle. Re-running is refused rather than rotating or replacing a
/// live policy state implicitly.
pub fn initialize_node_mpc_state(
    spec: &WanDeploymentSpec,
    node: u16,
    private_root: &Path,
    shares_file: &Path,
) -> Result<NodeMpcStateReceipt, String> {
    spec.validate(now()?)?;
    let node_spec = spec.node(node)?;
    let private_root = verify_node_private_root(spec, node, private_root)?;
    let source = build_program(&spec.mpc_program).map_err(|error| error.to_string())?;
    let source_sha256 = digest(source.as_bytes());
    let mut clear = read_private_bounded(shares_file, MAX_FILE_BYTES)?;
    let bundle: NodeMpcShareBundle = serde_json::from_slice(&clear)
        .map_err(|_| "node-local MPC share bundle is malformed".to_string())?;
    clear.fill(0);
    let state = MpcSecretState {
        version: bundle.version,
        node: bundle.node,
        generation: bundle.generation,
        source_sha256: bundle.source_sha256,
        dvp_input_shares: bundle.dvp_input_shares,
        policy_input_shares: bundle.policy_input_shares,
        quote_policy_blinding_input_shares: bundle.quote_policy_blinding_input_shares,
        standing_pool_bindings: Vec::new(),
    };
    state.verify(node, &source_sha256, spec.n_mm)?;
    if state.generation == 0 {
        return Err("node-local MPC share generation must be positive".into());
    }
    create_directory(&node_spec.state_root)?;
    let passphrase_file = private_root.join("private/mpc-state.passphrase");
    let mut passphrase = read_private_secret(&passphrase_file)?;
    let encrypted_state = node_spec.state_root.join("mpc-state.qms");
    let store = EncryptedMpcStateStore::new(&encrypted_state, &passphrase)?;
    let initialized = store.initialize(&state);
    passphrase.fill(0);
    initialized?;
    let loaded = read_private_secret(&passphrase_file).and_then(|mut secret| {
        let result = EncryptedMpcStateStore::new(&encrypted_state, &secret)?.load();
        secret.fill(0);
        result
    })?;
    if loaded != state {
        return Err("encrypted MPC state failed its immediate read-back check".into());
    }
    let receipt = NodeMpcStateReceipt {
        version: SPEC_VERSION,
        deployment_id: spec.deployment_id.clone(),
        node,
        generation: state.generation,
        source_sha256,
        encrypted_state: encrypted_state.clone(),
        encrypted_state_sha256: digest_runtime_file(&encrypted_state, false)?,
    };
    write_json(
        &private_root.join("mpc-state-manifest.json"),
        &receipt,
        0o600,
    )?;
    Ok(receipt)
}

pub(super) fn compiled_program_artifacts(
    root: &Path,
    program: &str,
) -> Result<BTreeMap<String, String>, String> {
    let mut files = vec![
        format!("Programs/Source/{program}.mpc"),
        format!("Programs/Schedules/{program}.sch"),
    ];
    let bytecode = root.join("Programs/Bytecode");
    for entry in fs::read_dir(&bytecode).map_err(|error| error.to_string())? {
        let entry = entry.map_err(|error| error.to_string())?;
        let name = entry.file_name().to_string_lossy().to_string();
        if name.starts_with(&format!("{program}-")) && name.ends_with(".bc") {
            files.push(format!("Programs/Bytecode/{name}"));
        }
    }
    files.sort();
    if files.len() < 3 {
        return Err("official MP-SPDZ compilation emitted no bytecode tape".into());
    }
    files
        .into_iter()
        .map(|relative| {
            digest_runtime_file(&root.join(&relative), false).map(|sha256| (relative, sha256))
        })
        .collect()
}

pub(super) fn node_player_data_artifacts(
    directory: &Path,
    node: u16,
) -> Result<BTreeMap<String, String>, String> {
    let expected_certificates = (0_u16..NODE_COUNT as u16)
        .map(|peer| format!("P{peer}.pem"))
        .collect::<BTreeSet<_>>();
    let own_key = format!("P{node}.key");
    let mut certificates = BTreeSet::new();
    let mut private_keys = BTreeSet::new();
    let mut subject_links = BTreeSet::new();
    let mut artifacts = BTreeMap::new();
    for entry in fs::read_dir(directory).map_err(|error| error.to_string())? {
        let entry = entry.map_err(|error| error.to_string())?;
        let name = entry.file_name().to_string_lossy().to_string();
        if name.starts_with('P') && name.ends_with(".pem") {
            certificates.insert(name.clone());
        } else if name.starts_with('P') && name.ends_with(".key") {
            private_keys.insert(name.clone());
        } else if name.len() == 10
            && name.ends_with(".0")
            && name[..8].bytes().all(|byte| byte.is_ascii_hexdigit())
        {
            subject_links.insert(name.clone());
        } else {
            return Err(format!(
                "MP-SPDZ Player-Data contains an unapproved entry {name}"
            ));
        }
        artifacts.insert(
            name.clone(),
            digest_runtime_file(&directory.join(&name), false)?,
        );
    }
    if certificates != expected_certificates
        || private_keys != BTreeSet::from([own_key.clone()])
        || subject_links.len() != NODE_COUNT
    {
        return Err(format!(
            "MP-SPDZ Player-Data must contain seven peer certificates, seven subject links and only {own_key}"
        ));
    }
    let key_mode = fs::metadata(directory.join(&own_key))
        .map_err(|error| error.to_string())?
        .permissions()
        .mode()
        & 0o777;
    if key_mode != 0o600 {
        return Err("node-local MP-SPDZ private key must use mode 600".into());
    }
    Ok(artifacts)
}

pub(super) fn reject_checkout_transport_keys(root: &Path) -> Result<(), String> {
    let player_data = root.join("Player-Data");
    if !player_data.exists() {
        return Ok(());
    }
    for entry in fs::read_dir(&player_data).map_err(|error| error.to_string())? {
        let entry = entry.map_err(|error| error.to_string())?;
        let name = entry.file_name().to_string_lossy().to_string();
        if name.ends_with(".key") {
            return Err(format!(
                "MP-SPDZ checkout contains transport private key {name}; WAN keys must exist only in the node-local Player-Data directory"
            ));
        }
    }
    Ok(())
}

/// Compile and bind the exact Rust-generated circuit to one node-local stock
/// MP-SPDZ runtime. Only the upstream compiler is invoked; orchestration,
/// manifests and launchers remain Rust-owned. Every executable, library,
/// certificate, circuit artifact and configuration byte is hashed before the
/// approved registry is accepted.
pub fn prepare_node_mpc_runtime(
    spec: &WanDeploymentSpec,
    node: u16,
    private_root: &Path,
    mp_spdz_root: &Path,
    qomm_node_party: &Path,
) -> Result<NodeMpcRuntimeReceipt, String> {
    spec.validate(now()?)?;
    let node_spec = spec.node(node)?;
    let private_root = verify_node_private_root(spec, node, private_root)?;
    let source = build_program(&spec.mpc_program).map_err(|error| error.to_string())?;
    let source_sha256 = digest(source.as_bytes());
    let program = format!("qomm_resident_{}", &source_sha256[..16]);
    let shape = vec![
        spec.mpc_program.n_mm as u64,
        spec.mpc_program.n_parties as u64,
        u64::from(spec.mpc_program.bit_length),
    ];

    create_directory(&node_spec.state_root)?;
    let runtime_root = node_spec.state_root.join("mpc-runtime");
    if runtime_root.exists() || fs::symlink_metadata(&runtime_root).is_ok() {
        return Err(format!("refusing to overwrite {}", runtime_root.display()));
    }
    let registry_parent = node_spec
        .program_registry
        .parent()
        .ok_or_else(|| "approved program registry has no parent".to_string())?;
    create_directory(registry_parent)?;
    let rule_name = format!("approved-policy-{}.dsl", &source_sha256[..16]);
    let source_name = format!("approved-program-{}.mpc", &source_sha256[..16]);
    for target in [
        node_spec.program_registry.as_path(),
        &registry_parent.join(&rule_name),
        &registry_parent.join(&source_name),
        &private_root.join("mpc-runtime-manifest.json"),
    ] {
        if target.exists() || fs::symlink_metadata(target).is_ok() {
            return Err(format!("refusing to overwrite {}", target.display()));
        }
    }

    let passphrase_file = fs::canonicalize(private_root.join("private/mpc-state.passphrase"))
        .map_err(|error| error.to_string())?;
    let state_store = fs::canonicalize(node_spec.state_root.join("mpc-state.qms"))
        .map_err(|error| error.to_string())?;
    let mut passphrase = read_private_secret(&passphrase_file)?;
    let state = EncryptedMpcStateStore::new(&state_store, &passphrase)?.load()?;
    passphrase.fill(0);
    state.verify(node, &source_sha256, spec.n_mm)?;

    let mp_spdz_root = fs::canonicalize(mp_spdz_root).map_err(|error| error.to_string())?;
    reject_checkout_transport_keys(&mp_spdz_root)?;
    let compiler =
        OfficialCompiler::from_checkout(&mp_spdz_root).map_err(|error| error.to_string())?;
    let source_path = mp_spdz_root
        .join("Programs/Source")
        .join(format!("{program}.mpc"));
    write_or_verify_file(&source_path, source.as_bytes(), 0o644)?;
    let compiled = compiler
        .compile_field(253, &program)
        .map_err(|error| error.to_string())?;
    if !compiled.status.success() {
        return Err(format!(
            "official MP-SPDZ compiler failed (exit_code={}, stdout_sha256={}, stderr_sha256={})",
            compiled.status.code().unwrap_or(-1),
            digest(&compiled.stdout),
            digest(&compiled.stderr)
        ));
    }
    let program_artifacts = compiled_program_artifacts(&mp_spdz_root, &program)?;
    let party_binary = fs::canonicalize(mp_spdz_root.join("malicious-shamir-party.x"))
        .map_err(|error| error.to_string())?;
    let library =
        fs::canonicalize(mp_spdz_root.join("libSPDZ.so")).map_err(|error| error.to_string())?;
    let qomm_node_party = fs::canonicalize(qomm_node_party).map_err(|error| error.to_string())?;
    let party_binary_sha256 = digest_runtime_file(&party_binary, true)?;
    let library_sha256 = digest_runtime_file(&library, false)?;
    let qomm_node_party_sha256 = digest_runtime_file(&qomm_node_party, true)?;
    let player_data_root = fs::canonicalize(private_root.join("mpc-player-data"))
        .map_err(|error| error.to_string())?;
    let player_data_artifacts = node_player_data_artifacts(&player_data_root, node)?;

    prepare_new_directory(&runtime_root)?;
    let runtime_root = fs::canonicalize(runtime_root).map_err(|error| error.to_string())?;
    let run_root = node_spec.state_root.join("mpc-runs");
    create_directory(&run_root)?;
    let run_root = fs::canonicalize(run_root).map_err(|error| error.to_string())?;
    let host_file = runtime_root.join("qomm-mpc-hosts");
    let hosts = spec
        .nodes
        .iter()
        .map(|peer| format!("{}:{}\n", peer.host, peer.mpc_port))
        .collect::<String>();
    write_file(&host_file, hosts.as_bytes(), 0o600)?;
    let host_file_sha256 = digest_file(&host_file)?;

    let runtime_config_path = runtime_root.join("resident-mpc.json");
    let runtime_config = ResidentMpcConfig {
        version: 1,
        node,
        n_parties: spec.n_parties as u16,
        threshold: spec.threshold as u16,
        n_mm: spec.n_mm,
        mp_spdz_root: mp_spdz_root.clone(),
        player_data_root,
        run_root,
        program: program.clone(),
        source_sha256: source_sha256.clone(),
        host_file: host_file.clone(),
        host_file_sha256,
        party_binary,
        party_binary_sha256,
        library,
        library_sha256,
        player_data_artifacts,
        program_artifacts,
        state_store,
        passphrase_file,
        prime: ED25519_ORDER.into(),
        timeout_seconds: 120.0,
    };
    write_json(&runtime_config_path, &runtime_config, 0o600)?;
    runtime_config.verify(&source_sha256)?;
    let runtime_config_sha256 = digest_file(&runtime_config_path)?;
    let runtime = RuntimeBinding {
        executable: qomm_node_party,
        executable_sha256: qomm_node_party_sha256,
        config: runtime_config_path.clone(),
        config_sha256: runtime_config_sha256.clone(),
    };
    let launcher = runtime_root.join("approved-compute");
    write_source_bound_runtime_executable(&launcher, &source, &runtime)?;
    let launcher = fs::canonicalize(launcher).map_err(|error| error.to_string())?;
    let launcher_sha256 = digest_file(&launcher)?;

    let rule_path = registry_parent.join(&rule_name);
    let approved_source_path = registry_parent.join(&source_name);
    write_file(
        &rule_path,
        policy_rule_source(&spec.mpc_program).as_bytes(),
        0o600,
    )?;
    write_file(&approved_source_path, source.as_bytes(), 0o600)?;
    let registry = json!({
        "programs": [{
            "shape_digest": circuit_shape_digest(&shape),
            "argv": [
                launcher.display().to_string(),
                "{node}",
                "{slot}",
                "{batch_digest}",
                "{lane}"
            ],
            "cwd": runtime_root,
            "executable_sha256": launcher_sha256,
            "runtime": {
                "executable": runtime.executable,
                "executable_sha256": runtime.executable_sha256,
                "config": runtime.config,
                "config_sha256": runtime.config_sha256
            },
            "timeout_seconds": 180.0
        }],
        "approval": {
            "name": POLICY_RULE_NAME,
            "rule_source_file": rule_name,
            "program_source_file": source_name,
            "shape": shape,
            "program_config": spec.mpc_program
        }
    });
    write_json(&node_spec.program_registry, &registry, 0o600)?;
    ProgramRegistry::from_json(node, &node_spec.program_registry)?;
    let receipt = NodeMpcRuntimeReceipt {
        version: SPEC_VERSION,
        deployment_id: spec.deployment_id.clone(),
        node,
        program,
        source_sha256,
        runtime_config: runtime_config_path,
        runtime_config_sha256,
        launcher,
        launcher_sha256,
        program_registry: node_spec.program_registry.clone(),
        program_registry_sha256: digest_file(&node_spec.program_registry)?,
        public_peer_certificates: NODE_COUNT,
        local_private_keys: 1,
    };
    write_json(
        &private_root.join("mpc-runtime-manifest.json"),
        &receipt,
        0o600,
    )?;
    sync_directory(&runtime_root)?;
    sync_directory(registry_parent)?;
    Ok(receipt)
}

pub fn write_example_spec(path: &Path, receipt_public: &VerifyingKey) -> Result<(), String> {
    let expires = now()?.saturating_add(365 * 24 * 3600);
    let spec = WanDeploymentSpec {
        version: SPEC_VERSION,
        deployment_id: "qomm-pilot-2026-01".into(),
        venue_scope: "QOMM/venue-A/KYB".into(),
        jurisdiction: "JP".into(),
        entity_type: "regulated-dealer".into(),
        minimum_collateral_tier: 2,
        maximum_collateral_tier: 5,
        registry_epoch: 1,
        registry_expires_at: expires,
        ca_lifetime_days: 3650,
        certificate_lifetime_days: 30,
        coordinator_common_name: "qomm-coordinator".into(),
        client_common_name: "qomm-operator-client".into(),
        client_control_group_id: "replace-with-governance-pseudonym".into(),
        trusted_defmi_receipt_public: hex::encode(receipt_public.as_bytes()),
        recipient_opening_keys: Vec::new(),
        n_mm: 4,
        n_parties: NODE_COUNT,
        threshold: 2,
        amount_bits: 16,
        price_bits: 32,
        remainder_bits: 32,
        quote_eligibility_bits: 34,
        quote_span_bits: 32,
        mpc_program: ProgramConfig {
            n_mm: 4,
            n_parties: NODE_COUNT,
            n_requests: 1,
            n_assets: 1,
            ref_table: vec![100_000],
            maker_assets: vec![0; 4],
            public_maker_assets: true,
            bit_length: 31,
            binding_limit: true,
            stop_after: StopAfter::Tournament,
            persist_wires: true,
            persist_zkpi_wires: true,
            persist_quote_proof_wires: true,
            persist_dvp_wires: true,
            zkpi_amount_bits: 16,
            zkpi_price_bits: 32,
            dvp_remainder_bits: 32,
            quote_eligibility_bits: 34,
            quote_span_bits: 32,
            reference: Reference::Anchored,
            ..ProgramConfig::default()
        },
        nodes: (0_u16..NODE_COUNT as u16)
            .map(|node| WanNodeSpec {
                node,
                organization_id: format!("org-{node}"),
                host: format!("qomm-node-{node}.example.net"),
                bind_host: "0.0.0.0".into(),
                resident_port: 9443,
                proof_port: 9543,
                mpc_port: 9643,
                state_root: PathBuf::from(format!("/var/lib/qomm/node-{node}")),
                program_registry: PathBuf::from(format!(
                    "/etc/qomm/node-{node}/approved-programs.json"
                )),
                restart_argv: vec![
                    "/usr/bin/systemctl".into(),
                    "restart".into(),
                    format!("qomm-node@{node}"),
                ],
                restart_proof_argv: vec![
                    "/usr/bin/systemctl".into(),
                    "restart".into(),
                    format!("qomm-proof-party@{node}"),
                ],
            })
            .collect(),
    };
    write_json(path, &spec, 0o644)
}

/// fsync a provisioning root after a caller has transferred or archived it.
pub fn sync_directory(path: &Path) -> Result<(), String> {
    let directory = File::open(path).map_err(|error| error.to_string())?;
    if directory
        .metadata()
        .map_err(|error| error.to_string())?
        .is_dir()
    {
        // SAFETY: fsync receives a live descriptor for this directory.
        if unsafe { libc::fsync(directory.as_raw_fd()) } != 0 {
            return Err(std::io::Error::last_os_error().to_string());
        }
        Ok(())
    } else {
        Err("provisioning root is not a directory".into())
    }
}
