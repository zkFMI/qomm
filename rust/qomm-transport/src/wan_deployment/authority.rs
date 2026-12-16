use super::*;

pub fn initialize_authority(spec: &WanDeploymentSpec, output: &Path) -> Result<(), String> {
    let at = now()?;
    spec.validate(at)?;
    prepare_new_directory(output)?;
    let private = output.join("private");
    let public = output.join("public");
    let coordinator = output.join("coordinator");
    let client = output.join("client");
    for directory in [&private, &public, &coordinator, &client] {
        create_directory(directory)?;
    }

    let (ca_key, ca_certificate) = create_ca(
        &format!("QOMM {} offline CA", spec.deployment_id),
        spec.ca_lifetime_days,
    )?;
    let (coordinator_key, coordinator_certificate) = issue_mutual_tls_certificate(
        &ca_key,
        &ca_certificate,
        &spec.coordinator_common_name,
        &[],
        &[],
        spec.certificate_lifetime_days,
    )?;
    let (client_key, client_certificate) = issue_mutual_tls_certificate(
        &ca_key,
        &ca_certificate,
        &spec.client_common_name,
        &[],
        &[],
        spec.certificate_lifetime_days,
    )?;

    write_file(
        &private.join("ca.key.pem"),
        &ca_key
            .private_key_to_pem_pkcs8()
            .map_err(|error| error.to_string())?,
        0o600,
    )?;
    write_file(
        &public.join("ca.cert.pem"),
        &ca_certificate.to_pem().map_err(|error| error.to_string())?,
        0o644,
    )?;
    write_file(
        &coordinator.join("coordinator.key.pem"),
        &coordinator_key
            .private_key_to_pem_pkcs8()
            .map_err(|error| error.to_string())?,
        0o600,
    )?;
    write_file(
        &coordinator.join("coordinator.cert.pem"),
        &coordinator_certificate
            .to_pem()
            .map_err(|error| error.to_string())?,
        0o644,
    )?;
    write_file(
        &coordinator.join("ca.cert.pem"),
        &ca_certificate.to_pem().map_err(|error| error.to_string())?,
        0o644,
    )?;
    write_file(
        &client.join("client.key.pem"),
        &client_key
            .private_key_to_pem_pkcs8()
            .map_err(|error| error.to_string())?,
        0o600,
    )?;
    write_file(
        &client.join("client.cert.pem"),
        &client_certificate
            .to_pem()
            .map_err(|error| error.to_string())?,
        0o644,
    )?;
    write_file(
        &client.join("ca.cert.pem"),
        &ca_certificate.to_pem().map_err(|error| error.to_string())?,
        0o644,
    )?;
    let client_frame_key = random_secret();
    // The frame key is 32 raw bytes on the wire, not its printable transport.
    let client_frame_key_raw = hex::decode(&client_frame_key).map_err(|error| error.to_string())?;
    write_file(
        &client.join("client-frame.key"),
        &client_frame_key_raw,
        0o600,
    )?;

    let authority_passphrase = random_secret();
    write_file(
        &private.join("authority-store.passphrase"),
        &authority_passphrase,
        0o600,
    )?;
    let authority_store =
        EncryptedKeyStore::new(private.join("authority-keys.qks"), &authority_passphrase)?;
    authority_store.initialize()?;
    let issuer_id = authority_store.generate(
        "kyb-registry-signing",
        KeyKind::Ed25519,
        at,
        spec.registry_expires_at.saturating_sub(at),
        BTreeMap::from([
            (
                "deployment_id".into(),
                Value::String(spec.deployment_id.clone()),
            ),
            ("offline_authority".into(), Value::Bool(true)),
        ]),
    )?;
    let issuer_private = authority_store.private_key(&issuer_id, at, false)?;
    let issuer_signing = issuer_private
        .ed25519()
        .ok_or_else(|| "KYB issuer store returned a non-signing key".to_string())?;
    let pq_id = authority_store.generate(
        "kyb-registry-signing-pq",
        KeyKind::MlDsa65,
        at,
        spec.registry_expires_at.saturating_sub(at),
        BTreeMap::new(),
    )?;
    let pq_private = authority_store.private_key(&pq_id, at, false)?;
    let pq_signing = pq_private
        .ml_dsa65()
        .ok_or_else(|| "KYB PQ authority key missing".to_string())?;
    let mut issuer = KybIssuer::with_signing_key(
        spec.maximum_collateral_tier,
        std::sync::Arc::new(zkfmi_crypto::hybrid::signature::HybridSigner::new(
            zkfmi_crypto::backend::Ed25519Signer::from_seed(&issuer_signing.to_bytes()),
            zkfmi_crypto::backend::MlDsa65Signer::from_seed(
                pq_signing
                    .custody_seed()
                    .as_slice()
                    .try_into()
                    .map_err(|_| "invalid stored PQ issuer seed".to_string())?,
            ),
        )),
    )
    .map_err(str::to_string)?;
    let credential = issuer
        .enroll(
            &spec.client_control_group_id,
            BusinessAttributes {
                jurisdiction: spec.jurisdiction.clone(),
                entity_type: spec.entity_type.clone(),
                collateral_tier: spec.maximum_collateral_tier,
            },
            &mut OsRng,
        )
        .map_err(str::to_string)?;
    let cohort = cohort_id(
        &spec.jurisdiction,
        &spec.entity_type,
        spec.minimum_collateral_tier,
    );
    let registry = issuer
        .publish(&cohort, spec.registry_epoch, spec.registry_expires_at)
        .map_err(str::to_string)?;
    let client_der = client_certificate
        .to_der()
        .map_err(|error| error.to_string())?;
    let client_fingerprint = certificate_fingerprint(&client_der);
    let presentation = present(
        &credential,
        &registry,
        spec.venue_scope.as_bytes(),
        client_fingerprint.as_bytes(),
        &mut OsRng,
    )
    .map_err(str::to_string)?;
    let kyb = KybDeploymentDocument {
        venue_scope: spec.venue_scope.clone(),
        required_cohort: cohort,
        trusted_issuer: hex::encode(issuer.public_key().as_bytes()),
        client_certificate_fingerprint: client_fingerprint,
        scope_nullifier: hex::encode(
            credential
                .scope_nullifier(spec.venue_scope.as_bytes())
                .compress()
                .as_bytes(),
        ),
        registry: encode_registry(&registry),
        presentation: encode_presentation(&presentation),
    };
    write_json(&public.join("kyb.json"), &kyb, 0o644)?;
    write_file(
        &public.join("coordinator.cert.pem"),
        &coordinator_certificate
            .to_pem()
            .map_err(|error| error.to_string())?,
        0o644,
    )?;
    write_file(
        &public.join("client.cert.pem"),
        &client_certificate
            .to_pem()
            .map_err(|error| error.to_string())?,
        0o644,
    )?;
    let manifest = AuthorityManifest {
        version: SPEC_VERSION,
        deployment_id: spec.deployment_id.clone(),
        ca_certificate_sha256: digest_file(&public.join("ca.cert.pem"))?,
        coordinator_certificate_sha256: digest_file(&public.join("coordinator.cert.pem"))?,
        client_certificate_sha256: digest_file(&public.join("client.cert.pem"))?,
        kyb_document_sha256: digest_file(&public.join("kyb.json"))?,
        node_private_keys_received: false,
        frost_secret_shares_created: false,
        hardware_hsm_verified: false,
    };
    write_json(&output.join("authority-manifest.json"), &manifest, 0o644)?;
    Ok(())
}

pub fn initialize_node(
    spec: &WanDeploymentSpec,
    node: u16,
    private_output: &Path,
    request_output: &Path,
    trusted_ca_certificate: &Path,
) -> Result<(), String> {
    let at = now()?;
    spec.validate(at)?;
    let node_spec = spec.node(node)?;
    let trusted_ca_bytes = read_bounded(trusted_ca_certificate, MAX_FILE_BYTES)?;
    let trusted_ca = X509::from_pem(&trusted_ca_bytes).map_err(|error| error.to_string())?;
    current_certificate(&trusted_ca, at, "trusted offline CA certificate")?;
    let trusted_ca_public = trusted_ca.public_key().map_err(|error| error.to_string())?;
    if !trusted_ca
        .verify(&trusted_ca_public)
        .map_err(|error| error.to_string())?
    {
        return Err("trusted offline CA certificate is not self-signed".into());
    }
    let trusted_ca_certificate_sha256 = digest(&trusted_ca_bytes);
    prepare_new_directory(private_output)?;
    prepare_new_directory(request_output)?;
    let private = private_output.join("private");
    create_directory(&private)?;
    let common_name = node_common_name(spec, node);
    let (tls_key, csr) = create_mutual_tls_request(&common_name)?;
    write_file(
        &private.join("node.key.pem"),
        &tls_key
            .private_key_to_pem_pkcs8()
            .map_err(|error| error.to_string())?,
        0o600,
    )?;
    let csr_bytes = csr.to_pem().map_err(|error| error.to_string())?;
    write_file(&request_output.join("node.csr.pem"), &csr_bytes, 0o644)?;
    let mpc_name = mpc_common_name(spec, node);
    let (mpc_key, mpc_csr) = create_mutual_tls_request(&mpc_name)?;
    write_file(
        &private.join("mpc.key.pem"),
        &mpc_key
            .private_key_to_pem_pkcs8()
            .map_err(|error| error.to_string())?,
        0o600,
    )?;
    let mpc_csr_bytes = mpc_csr.to_pem().map_err(|error| error.to_string())?;
    write_file(&request_output.join("mpc.csr.pem"), &mpc_csr_bytes, 0o644)?;

    let sealing_passphrase = random_secret();
    write_file(
        &private.join("sealing-store.passphrase"),
        &sealing_passphrase,
        0o600,
    )?;
    let store = EncryptedKeyStore::new(private.join("sealing-keys.qks"), &sealing_passphrase)?;
    store.initialize()?;
    let lifetime = u64::from(spec.ca_lifetime_days).saturating_mul(86_400);
    let metadata = BTreeMap::from([
        (
            "deployment_id".into(),
            Value::String(spec.deployment_id.clone()),
        ),
        ("node".into(), Value::from(node)),
        (
            "organization_id".into(),
            Value::String(node_spec.organization_id.clone()),
        ),
    ]);
    let admission_authority_key_id = store.generate(
        "admission-authority",
        KeyKind::HybridSignature,
        at,
        lifetime,
        metadata.clone(),
    )?;
    let ordering_beacon_key_id = store.generate(
        "ordering-beacon",
        KeyKind::HybridSignature,
        at,
        lifetime,
        metadata.clone(),
    )?;
    let node_receipt_key_id = store.generate(
        "node-receipt",
        KeyKind::HybridSignature,
        at,
        lifetime,
        metadata,
    )?;
    write_file(
        &private.join("proof-state.passphrase"),
        &random_secret(),
        0o600,
    )?;
    write_file(
        &private.join("mpc-state.passphrase"),
        &random_secret(),
        0o600,
    )?;
    write_file(
        &private.join("trusted-ca.cert.pem"),
        &trusted_ca_bytes,
        0o600,
    )?;
    let request = NodeEnrollmentRequest {
        version: SPEC_VERSION,
        deployment_id: spec.deployment_id.clone(),
        node,
        organization_id: node_spec.organization_id.clone(),
        host: node_spec.host.clone(),
        common_name,
        csr_sha256: digest(&csr_bytes),
        mpc_common_name: mpc_name,
        mpc_csr_sha256: digest(&mpc_csr_bytes),
        trusted_ca_certificate_sha256,
        admission_authority_key_id,
        ordering_beacon_key_id,
        node_receipt_key_id,
    };
    write_json(&request_output.join("node-request.json"), &request, 0o644)?;
    write_json(&private.join("enrollment-request.json"), &request, 0o600)?;
    Ok(())
}

pub(super) fn verify_request(
    spec: &WanDeploymentSpec,
    node: u16,
    directory: &Path,
) -> Result<(NodeEnrollmentRequest, X509Req, X509Req), String> {
    let request_document: NodeEnrollmentRequest = read_json(&directory.join("node-request.json"))?;
    let node_spec = spec.node(node)?;
    if request_document.version != SPEC_VERSION
        || request_document.deployment_id != spec.deployment_id
        || request_document.node != node
        || request_document.organization_id != node_spec.organization_id
        || request_document.host != node_spec.host
        || request_document.common_name != node_common_name(spec, node)
        || request_document.mpc_common_name != mpc_common_name(spec, node)
        || !is_hex_bytes(&request_document.csr_sha256, 32)
        || !is_hex_bytes(&request_document.mpc_csr_sha256, 32)
        || !is_hex_bytes(&request_document.trusted_ca_certificate_sha256, 32)
        || !is_hex_bytes(&request_document.admission_authority_key_id, 32)
        || !is_hex_bytes(&request_document.ordering_beacon_key_id, 32)
        || !is_hex_bytes(&request_document.node_receipt_key_id, 32)
    {
        return Err(format!(
            "node {node} enrollment request does not match the deployment"
        ));
    }
    let csr_path = directory.join("node.csr.pem");
    if digest_file(&csr_path)? != request_document.csr_sha256 {
        return Err(format!("node {node} enrollment request changed its CSR"));
    }
    let mpc_csr_path = directory.join("mpc.csr.pem");
    if digest_file(&mpc_csr_path)? != request_document.mpc_csr_sha256 {
        return Err(format!(
            "node {node} enrollment request changed its MPC CSR"
        ));
    }
    Ok((
        request_document,
        request(&csr_path)?,
        request(&mpc_csr_path)?,
    ))
}

pub(super) fn sign_response(
    ca_key: &PKey<Private>,
    response: &mut NodeAuthorityResponse,
) -> Result<(), String> {
    let mut signer = Signer::new_without_digest(ca_key).map_err(|error| error.to_string())?;
    response.authority_signature = hex::encode(
        signer
            .sign_oneshot_to_vec(&response.unsigned()?)
            .map_err(|error| error.to_string())?,
    );
    Ok(())
}

pub fn sign_node_requests(
    spec: &WanDeploymentSpec,
    authority: &Path,
    requests_root: &Path,
    output: &Path,
) -> Result<(), String> {
    spec.validate(now()?)?;
    let manifest: AuthorityManifest = read_json(&authority.join("authority-manifest.json"))?;
    if manifest.version != SPEC_VERSION
        || manifest.deployment_id != spec.deployment_id
        || manifest.node_private_keys_received
        || manifest.frost_secret_shares_created
    {
        return Err(
            "authority manifest is not the split-knowledge authority for this deployment".into(),
        );
    }
    let ca_key = private_key(&authority.join("private/ca.key.pem"))?;
    let ca_certificate = certificate(&authority.join("public/ca.cert.pem"))?;
    let kyb_path = authority.join("public/kyb.json");
    let coordinator_path = authority.join("public/coordinator.cert.pem");
    let client_path = authority.join("public/client.cert.pem");
    let frame_path = authority.join("client/client-frame.key");
    if digest_file(&authority.join("public/ca.cert.pem"))? != manifest.ca_certificate_sha256
        || digest_file(&coordinator_path)? != manifest.coordinator_certificate_sha256
        || digest_file(&client_path)? != manifest.client_certificate_sha256
        || digest_file(&kyb_path)? != manifest.kyb_document_sha256
    {
        return Err("authority public material no longer matches its manifest".into());
    }
    prepare_new_directory(output)?;
    let mut issued = Vec::with_capacity(NODE_COUNT);
    for node in 0_u16..NODE_COUNT as u16 {
        let request_directory = requests_root.join(format!("node-{node}"));
        let (request_document, csr, mpc_csr) = verify_request(spec, node, &request_directory)?;
        if request_document.trusted_ca_certificate_sha256 != manifest.ca_certificate_sha256 {
            return Err(format!(
                "node {node} pinned a different offline CA certificate"
            ));
        }
        let node_spec = spec.node(node)?;
        let host = node_spec.host.as_str();
        let ip = host.parse::<IpAddr>().ok().map(|value| value.to_string());
        let dns = ip.is_none().then_some(host);
        let node_certificate = issue_mutual_tls_certificate_from_csr(
            &ca_key,
            &ca_certificate,
            &csr,
            &request_document.common_name,
            &dns.into_iter().collect::<Vec<_>>(),
            &ip.as_deref().into_iter().collect::<Vec<_>>(),
            spec.certificate_lifetime_days,
        )?;
        let mpc_certificate = issue_mutual_tls_certificate_from_csr(
            &ca_key,
            &ca_certificate,
            &mpc_csr,
            &request_document.mpc_common_name,
            &dns.into_iter().collect::<Vec<_>>(),
            &ip.as_deref().into_iter().collect::<Vec<_>>(),
            spec.certificate_lifetime_days,
        )?;
        let directory = output.join(format!("node-{node}"));
        create_directory(&directory)?;
        write_file(
            &directory.join("node.cert.pem"),
            &node_certificate
                .to_pem()
                .map_err(|error| error.to_string())?,
            0o644,
        )?;
        issued.push((request_document, node_certificate, mpc_certificate));
    }

    for node in 0_u16..NODE_COUNT as u16 {
        let directory = output.join(format!("node-{node}"));
        let (request_document, _, _) = &issued[usize::from(node)];
        copy_file(
            &authority.join("public/ca.cert.pem"),
            &directory.join("ca.cert.pem"),
            0o644,
        )?;
        copy_file(
            &coordinator_path,
            &directory.join("coordinator.cert.pem"),
            0o644,
        )?;
        copy_file(&client_path, &directory.join("client.cert.pem"), 0o644)?;
        copy_file(&frame_path, &directory.join("client-frame.key"), 0o600)?;
        copy_file(&kyb_path, &directory.join("kyb.json"), 0o644)?;
        let peer_directory = directory.join("mpc-player-data");
        create_directory(&peer_directory)?;
        let mut peer_digests = BTreeMap::new();
        for peer in 0_u16..NODE_COUNT as u16 {
            let name = format!("P{peer}.pem");
            write_file(
                &peer_directory.join(&name),
                &issued[usize::from(peer)]
                    .2
                    .to_pem()
                    .map_err(|error| error.to_string())?,
                0o644,
            )?;
            peer_digests.insert(name.clone(), digest_file(&peer_directory.join(name))?);
        }
        let mut response = NodeAuthorityResponse {
            version: SPEC_VERSION,
            deployment_id: spec.deployment_id.clone(),
            node,
            csr_sha256: request_document.csr_sha256.clone(),
            mpc_csr_sha256: request_document.mpc_csr_sha256.clone(),
            node_certificate_sha256: digest_file(&directory.join("node.cert.pem"))?,
            mpc_peer_certificate_sha256: peer_digests,
            ca_certificate_sha256: digest_file(&directory.join("ca.cert.pem"))?,
            coordinator_certificate_sha256: digest_file(&directory.join("coordinator.cert.pem"))?,
            client_certificate_sha256: digest_file(&directory.join("client.cert.pem"))?,
            client_frame_key_sha256: digest_file(&directory.join("client-frame.key"))?,
            kyb_document_sha256: digest_file(&directory.join("kyb.json"))?,
            authority_signature: String::new(),
        };
        sign_response(&ca_key, &mut response)?;
        write_json(&directory.join("authority-response.json"), &response, 0o644)?;
    }
    Ok(())
}

pub(super) fn verify_response_signature(
    ca: &X509,
    response: &NodeAuthorityResponse,
) -> Result<(), String> {
    let public = ca.public_key().map_err(|error| error.to_string())?;
    let signature = hex::decode(&response.authority_signature)
        .map_err(|_| "authority response signature is not hexadecimal".to_string())?;
    let mut verifier = Verifier::new_without_digest(&public).map_err(|error| error.to_string())?;
    if !verifier
        .verify_oneshot(&signature, &response.unsigned()?)
        .map_err(|error| error.to_string())?
    {
        return Err("authority response signature is invalid".into());
    }
    Ok(())
}

pub(super) fn verify_response_file(
    response_directory: &Path,
    name: &str,
    expected: &str,
) -> Result<(), String> {
    if !is_hex_bytes(expected, 32) || digest_file(&response_directory.join(name))? != expected {
        return Err(format!("authority response changed {name}"));
    }
    Ok(())
}
