use super::*;

#[derive(Clone)]
pub(super) struct Entity {
    client: ParticipantClient,
    snapshot: ParticipantSnapshot,
    role: ParticipantRole,
}

pub fn bootstrap(config: DefmiBootstrapConfig) -> Result<DefmiBootstrapReport, String> {
    if config.maker_endpoints.len() != 4 || config.mpc_operator_endpoints.len() != 7 {
        return Err("DeFMI demo bootstrap requires four Makers and seven MPC operators".into());
    }
    let rpc = docker_rpc_client(&config.rpc_endpoint, Duration::from_secs(30))?;
    let network = rpc.call("defmivm.network", json!({}))?;
    let chain_id = network
        .get("chainID")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| "DeFMI network did not expose its chain ID".to_string())?
        .to_string();
    let (authorizer, governance_keys) = development_committee(&chain_id)?;
    let domain_id = digest(&format!("QOMM:DEMO:DEFMI-DOMAIN:{chain_id}"));
    let defmi_id = digest(&format!("QOMM:DEMO:DEFMI:{chain_id}"));
    let now = unix_seconds()?;
    // Checked-in demo participants and their signed KYB registry represent
    // infrastructure configuration, not one process lifetime. Stable bounds
    // make the registry id and scope binding restart-idempotent; real
    // deployments replace these with governance-issued lifecycle epochs.
    let valid_from = 1;
    let valid_until = DEMO_INFRASTRUCTURE_VALID_UNTIL;
    let mut transactions = Vec::new();

    let mut entities = Vec::new();
    for endpoint in &config.maker_endpoints {
        entities.push(load_entity(endpoint, "maker", ParticipantRole::Maker)?);
    }
    entities.push(load_entity(
        &config.taker_endpoint,
        "taker",
        ParticipantRole::Taker,
    )?);
    // A deployed MPC program is immutable. Circuit upgrades register a new
    // service and new participant bindings rather than mutating the service
    // that authenticated earlier admissions.
    let service_id: [u8; 32] = Sha256::new()
        .chain_update(b"QOMM:DEMO:MPC-SERVICE:v2")
        .chain_update(config.program_digest)
        .finalize()
        .into();
    // Public deterministic lab fixture; production KYB keys come from encrypted custody.
    let kyb_signing = zkfmi_crypto::test_support::hybrid_signer(&digest(&format!(
        "QOMM:DEMO:KYB-ISSUER:{chain_id}:v2"
    )));
    let trusted_issuer = zkpi_proofs::kyb::KybIssuerKey::from_bytes(
        &zkfmi_crypto::traits::Signer::public_key(kyb_signing.as_ref()),
    )?;
    let required_cohort = cohort_id("JP", "regulated-dealer", 2);
    let registry = SignedCohortRegistry::issue(
        &required_cohort,
        1,
        valid_until,
        entities
            .iter()
            .map(|entity| {
                curve25519_dalek::ristretto::CompressedRistretto(entity.snapshot.kyb_public_point)
                    .decompress()
                    .ok_or_else(|| "participant KYB public point is not canonical".to_string())
            })
            .collect::<Result<Vec<_>, _>>()?,
        &kyb_signing,
    )
    .map_err(str::to_string)?;
    let scope = [b"QOMM:DEMO:KYB-SCOPE:v1".as_slice(), &service_id].concat();
    let context = [
        b"QOMM:DEMO:KYB-CONTEXT:v1".as_slice(),
        &defmi_id,
        &service_id,
    ]
    .concat();
    let mut presentations = BTreeMap::new();
    for entity in &entities {
        let presentation = entity.client.kyb_presentation(KybPresentationRequest {
            snapshot: &entity.snapshot,
            registry: &registry,
            trusted_issuer: &trusted_issuer,
            scope: &scope,
            context: &context,
            required_cohort: &required_cohort,
            now,
        })?;
        presentations.insert(entity.snapshot.participant_id, presentation);
    }
    let mut operators = Vec::new();
    for endpoint in &config.mpc_operator_endpoints {
        operators.push(load_entity(
            endpoint,
            "mpc_operator",
            ParticipantRole::MpcOperator,
        )?);
    }

    let configuration = RegistryConfiguration {
        operation_id: digest("QOMM:DEMO:REGISTRY:OPERATION:v1"),
        domain_id,
        template_digest: digest("QOMM:DEMO:PARTICIPANT-TEMPLATE:v1"),
        schema_digest: digest("QOMM:DEMO:PARTICIPANT-SCHEMA:v1"),
        template_version: 1,
    };
    let participant_registry = rpc.participant_registry_snapshot()?;
    match participant_registry.get("configuration") {
        Some(Value::Null) | None => {
            let statement = configuration
                .statement()
                .map_err(|error| error.to_string())?;
            let before = rpc.state_root()?;
            let approval = approve(&authorizer, &governance_keys, statement, before)?;
            let tx = rpc.issue_participant_registry(&configuration, &approval, before)?;
            wait(&rpc, &tx)?;
            transactions.push(tx);
        }
        Some(existing) => verify_configuration(existing, &configuration)?,
    }

    for entity in entities.iter().chain(&operators) {
        let registration = registration(entity, valid_from, valid_until)?;
        match rpc.participant_snapshot(entity.snapshot.participant_id) {
            Ok(existing) => verify_participant(&existing, entity)?,
            Err(error) if error.contains("not found") => {
                let statement = registration
                    .statement()
                    .map_err(|error| error.to_string())?;
                let before = rpc.state_root()?;
                let approval = approve(&authorizer, &governance_keys, statement, before)?;
                let tx = rpc.issue_participant(&registration, &approval, before)?;
                wait(&rpc, &tx)?;
                transactions.push(tx);
            }
            Err(error) => return Err(error),
        }
    }

    let mut members = operators
        .iter()
        .enumerate()
        .map(|(index, entity)| {
            Ok(MpcServiceMember {
                node_id: digest(&format!("QOMM:DEMO:MPC-NODE:{index}")),
                operator_participant_id: entity.snapshot.participant_id,
                public_key: *entity
                    .snapshot
                    .public_keys
                    .get("mpc_input")
                    .ok_or_else(|| "MPC operator has no input key".to_string())?,
            })
        })
        .collect::<Result<Vec<_>, String>>()?;
    members.sort_by_key(|member| member.node_id);
    let service = MpcService {
        operation_id: Sha256::new()
            .chain_update(b"QOMM:DEMO:MPC-SERVICE:OPERATION:v2")
            .chain_update(service_id)
            .finalize()
            .into(),
        service_id,
        kind: MpcServiceKind::QommMatching,
        program_digest: config.program_digest,
        schema_digest: digest("QOMM:DEMO:MPC-INPUT-SCHEMA:v1"),
        committee_epoch: 1,
        threshold: 3,
        members,
        valid_from,
        valid_until,
        sequence: 0,
        status: ServiceStatus::Active,
    };
    match rpc.mpc_service_snapshot(service_id) {
        Ok(existing) => verify_service(&existing, &service)?,
        Err(error) if error.contains("not found") => {
            let statement = service.statement().map_err(|error| error.to_string())?;
            let before = rpc.state_root()?;
            let approval = approve(&authorizer, &governance_keys, statement, before)?;
            let tx = rpc.issue_mpc_service(&service, &approval, before)?;
            wait(&rpc, &tx)?;
            transactions.push(tx);
        }
        Err(error) => return Err(error),
    }

    for entity in &entities {
        // Binding a participant to a new immutable MPC program is a real
        // participant state transition.  The participant may already have
        // bindings for older program versions, so zero is only correct for
        // the first ever binding.  Read the consensus-owned compare-and-swap
        // cursor immediately before constructing and signing this binding.
        let participant = rpc.participant_snapshot(entity.snapshot.participant_id)?;
        let expected_participant_sequence = participant
            .get("sequence")
            .and_then(Value::as_u64)
            .ok_or_else(|| "DeFMI participant snapshot has no sequence".to_string())?;
        let binding = ParticipantServiceBinding {
            operation_id: digest(&format!(
                "QOMM:DEMO:SERVICE-BINDING:OPERATION:{}:{}",
                hex::encode(service_id),
                hex::encode(entity.snapshot.participant_id)
            )),
            binding_id: service_binding_id(service_id, entity.snapshot.participant_id),
            participant_id: entity.snapshot.participant_id,
            service_id,
            service_epoch: 1,
            input_public_key: *entity
                .snapshot
                .public_keys
                .get("mpc_input")
                .ok_or_else(|| "participant has no MPC input key".to_string())?,
            capability_digest: digest("QOMM:DEMO:QOMM-MATCHING-CAPABILITY:v1"),
            valid_from,
            valid_until,
            expected_participant_sequence,
            sequence: 0,
            active: true,
        };
        match rpc.participant_service_binding_snapshot(binding.binding_id) {
            Ok(existing) => verify_binding(&existing, &binding)?,
            Err(error) if error.contains("not found") => {
                let statement = binding.statement().map_err(|error| error.to_string())?;
                let entity_approval = entity.client.entity_approval(
                    &entity.snapshot,
                    domain_id,
                    KeyPurpose::MpcInput,
                    statement,
                )?;
                let before = rpc.state_root()?;
                let approval = approve(&authorizer, &governance_keys, statement, before)?;
                let tx = rpc.issue_participant_service_binding(
                    &binding,
                    &entity_approval,
                    &approval,
                    before,
                )?;
                wait(&rpc, &tx)?;
                transactions.push(tx);
            }
            Err(error) => return Err(error),
        }
    }

    Ok(DefmiBootstrapReport {
        chain_id,
        defmi_id: hex::encode(defmi_id),
        domain_id: hex::encode(domain_id),
        service_id: hex::encode(service_id),
        participant_count: entities.len() + operators.len(),
        operator_count: operators.len(),
        maker_participant_ids: entities[..config.maker_endpoints.len()]
            .iter()
            .map(|entity| hex::encode(entity.snapshot.participant_id))
            .collect(),
        taker_participant_id: hex::encode(
            entities
                .last()
                .ok_or_else(|| "DeFMI bootstrap has no Taker entity".to_string())?
                .snapshot
                .participant_id,
        ),
        registered_transactions: transactions,
        state_root: hex::encode(rpc.state_root()?),
        governance: "public local-development 3-of-7 genesis committee",
        maker_capacities: entities[..config.maker_endpoints.len()]
            .iter()
            .map(|entity| (entity.snapshot.cash, entity.snapshot.inventory))
            .collect(),
        taker_capacity: entities
            .last()
            .map(|entity| (entity.snapshot.cash, entity.snapshot.inventory))
            .ok_or_else(|| "DeFMI bootstrap has no Taker capacity".to_string())?,
        kyb: DefmiKybBundle {
            registry,
            trusted_issuer,
            scope,
            context,
            required_cohort,
            presentations,
        },
    })
}

pub fn service_binding_id(service_id: [u8; 32], participant_id: [u8; 32]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"QOMM:DEMO:SERVICE-BINDING:v2");
    hash.update(service_id);
    hash.update(participant_id);
    hash.finalize().into()
}

pub(super) fn load_entity(
    endpoint: &str,
    expected_role: &str,
    role: ParticipantRole,
) -> Result<Entity, String> {
    let client = ParticipantClient::new(endpoint, Duration::from_secs(15))?;
    let snapshot = client.snapshot()?;
    if snapshot.role != expected_role {
        return Err(format!(
            "participant {} reports role {}, expected {expected_role}",
            snapshot.label, snapshot.role
        ));
    }
    Ok(Entity {
        client,
        snapshot,
        role,
    })
}

pub(super) fn registration(
    entity: &Entity,
    valid_from: u64,
    valid_until: u64,
) -> Result<RegisterParticipant, String> {
    let key = |purpose: &str| -> Result<PurposeKey, String> {
        Ok(PurposeKey {
            pq_public_key: entity
                .snapshot
                .pq_public_keys
                .get(purpose)
                .ok_or_else(|| format!("participant has no enrolled {purpose} PQ key"))?
                .clone(),
            public_key: *entity
                .snapshot
                .public_keys
                .get(purpose)
                .ok_or_else(|| format!("participant has no {purpose} key"))?,
            epoch: 1,
        })
    };
    let roles = match entity.role {
        ParticipantRole::Maker => {
            BTreeSet::from([ParticipantRole::Maker, ParticipantRole::BrokerDealer])
        }
        role => BTreeSet::from([role]),
    };
    let participant_id = entity.snapshot.participant_id;
    Ok(RegisterParticipant {
        operation_id: digest(&format!(
            "QOMM:DEMO:REGISTER:{}",
            hex::encode(participant_id)
        )),
        participant: ParticipantRecord {
            participant_id,
            legal_entity_credential_commitment: digest(&format!(
                "QOMM:DEMO:KYB:{}",
                hex::encode(participant_id)
            )),
            credential_issuer_id: digest("QOMM:DEMO:KYB-ISSUER:v1"),
            credential_scheme_digest: digest("QOMM:DEMO:KYB-SCHEME:v1"),
            jurisdiction: "JP".into(),
            roles,
            keys: ParticipantKeys {
                admin: key("admin")?,
                settlement: key("settlement")?,
                quote: key("quote")?,
                mpc_input: key("mpc_input")?,
                emergency: key("emergency")?,
            },
            policy_digest: digest(&format!(
                "QOMM:DEMO:PARTICIPANT-POLICY:{}",
                hex::encode(participant_id)
            )),
            valid_from,
            valid_until,
            sequence: 0,
            status: ParticipantStatus::Active,
        },
    })
}

pub(super) fn verify_configuration(
    existing: &Value,
    expected: &RegistryConfiguration,
) -> Result<(), String> {
    require_hex(existing, "domainID", expected.domain_id)?;
    require_hex(existing, "templateDigest", expected.template_digest)?;
    require_hex(existing, "schemaDigest", expected.schema_digest)?;
    if existing.get("templateVersion").and_then(Value::as_u64)
        != Some(u64::from(expected.template_version))
    {
        return Err("existing DeFMI participant template version differs from the demo".into());
    }
    Ok(())
}

pub(super) fn verify_participant(existing: &Value, entity: &Entity) -> Result<(), String> {
    require_hex(existing, "participantID", entity.snapshot.participant_id)?;
    let expected_role = match entity.role {
        ParticipantRole::Maker => "maker",
        ParticipantRole::Taker => "taker",
        ParticipantRole::MpcOperator => "mpc_operator",
        _ => return Err("unexpected demo participant role".into()),
    };
    if !existing
        .get("roles")
        .and_then(Value::as_array)
        .is_some_and(|roles| {
            roles
                .iter()
                .any(|role| role.as_str() == Some(expected_role))
        })
    {
        return Err("existing DeFMI participant has another role".into());
    }
    for (json_name, purpose) in [
        ("admin", "admin"),
        ("settlement", "settlement"),
        ("quote", "quote"),
        ("mpcInput", "mpc_input"),
        ("emergency", "emergency"),
    ] {
        let expected = *entity
            .snapshot
            .public_keys
            .get(purpose)
            .ok_or_else(|| format!("participant has no {purpose} key"))?;
        let key = existing
            .pointer(&format!("/keys/{json_name}"))
            .ok_or_else(|| format!("existing participant has no {json_name} key"))?;
        require_hex(key, "publicKey", expected)?;
        let pq = entity
            .snapshot
            .pq_public_keys
            .get(purpose)
            .ok_or("participant has no independently enrolled PQ purpose key")?;
        if key.get("pqPublicKey").and_then(Value::as_str) != Some(hex::encode(pq).as_str()) {
            return Err("registered participant PQ purpose key differs from enrolled key".into());
        }
    }
    Ok(())
}

pub(super) fn verify_service(existing: &Value, expected: &MpcService) -> Result<(), String> {
    require_hex(existing, "serviceID", expected.service_id)?;
    require_hex(existing, "programDigest", expected.program_digest)?;
    require_hex(existing, "schemaDigest", expected.schema_digest)?;
    if existing.get("threshold").and_then(Value::as_u64) != Some(u64::from(expected.threshold))
        || existing
            .get("members")
            .and_then(Value::as_array)
            .map(Vec::len)
            != Some(expected.members.len())
    {
        return Err("existing DeFMI MPC committee differs from the running service".into());
    }
    Ok(())
}

pub(super) fn verify_binding(
    existing: &Value,
    expected: &ParticipantServiceBinding,
) -> Result<(), String> {
    require_hex(existing, "bindingID", expected.binding_id)?;
    require_hex(existing, "participantID", expected.participant_id)?;
    require_hex(existing, "serviceID", expected.service_id)?;
    require_hex(existing, "inputPublicKey", expected.input_public_key)
}

pub(super) fn require_hex(value: &Value, name: &str, expected: [u8; 32]) -> Result<(), String> {
    if value.get(name).and_then(Value::as_str) == Some(hex::encode(expected).as_str()) {
        Ok(())
    } else {
        Err(format!(
            "existing DeFMI {name} differs from the running demo"
        ))
    }
}

pub(super) fn development_committee(
    domain: &str,
) -> Result<
    (
        QuorumAuthorizer,
        BTreeMap<String, defmi::governance::GovernanceSigner>,
    ),
    String,
> {
    let keys = defmi::governance::public_development_keys().map_err(|error| error.to_string())?;
    let nodes = keys
        .iter()
        .map(|(name, key)| (name.clone(), key.verifying_key()))
        .collect::<BTreeMap<String, zkfmi_crypto::key::KeyRecord>>();
    Ok((QuorumAuthorizer::new(nodes, 3, 1, domain)?, keys))
}

pub(super) fn approve(
    authorizer: &QuorumAuthorizer,
    keys: &BTreeMap<String, defmi::governance::GovernanceSigner>,
    statement: [u8; 32],
    before_root: [u8; 32],
) -> Result<QuorumApproval, String> {
    let signers = keys
        .iter()
        .take(3)
        .map(|(name, key)| (name.clone(), key.clone()))
        .collect::<BTreeMap<_, _>>();
    authorizer.approve(statement, before_root, &signers)
}

pub(super) fn wait(client: &AvalancheRpcClient, transaction: &str) -> Result<(), String> {
    let accepted = client.wait_accepted(transaction, Duration::MAX, ACCEPTANCE_POLL)?;
    let actual = client.state_root()?;
    if accepted.after_root != actual {
        return Err("accepted DeFMI root differs from the canonical state root".into());
    }
    Ok(())
}

pub(super) fn digest(value: &str) -> [u8; 32] {
    Sha256::digest(value.as_bytes()).into()
}

/// `base + delta` (or `base - delta`) on compressed Pedersen commitments, for
/// facility transitions expressed against canonical before-values.
pub(super) fn shifted_commitment(
    base: [u8; 32],
    delta: [u8; 32],
    add: bool,
) -> Result<[u8; 32], String> {
    let base = CompressedRistretto(base)
        .decompress()
        .ok_or_else(|| "facility commitment is not canonical".to_string())?;
    let delta = CompressedRistretto(delta)
        .decompress()
        .ok_or_else(|| "hold amount commitment is not canonical".to_string())?;
    Ok(if add { base + delta } else { base - delta }
        .compress()
        .to_bytes())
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

pub(super) fn not_found(error: &str) -> bool {
    error.to_ascii_lowercase().contains("not found")
}

pub(super) fn verify_existing_pool(
    pool: &CanonicalStandingNotePool,
    mandate: &MakerPolicyMandate,
    mandate_digest: [u8; 32],
    maximum_amount_commitment: [u8; 32],
    committee_epoch: u64,
) -> Result<(), String> {
    if pool.venue_id != mandate.venue_id
        || pool.defmi_id != mandate.defmi_id
        || pool.entity_commitment != mandate.entity_commitment
        || pool.policy_digest != mandate.policy_digest
        || pool.mandate_digest != mandate_digest
        || pool.asset_id != mandate.asset_id
        || pool.direction != mandate.direction as u8
        || pool.maximum_amount_commitment != maximum_amount_commitment
        || pool.committee_epoch != committee_epoch
        || pool.valid_until != mandate.valid_until
    {
        return Err("canonical standing pool differs from its signed Maker mandate".into());
    }
    Ok(())
}

pub(super) fn unix_seconds() -> Result<u64, String> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(|_| "system clock is before Unix epoch".to_string())
}

pub(crate) fn docker_rpc_client(
    endpoint: &str,
    timeout: Duration,
) -> Result<AvalancheRpcClient, String> {
    let authority = endpoint
        .strip_prefix("http://")
        .and_then(|value| value.strip_suffix("/rpc"))
        .filter(|value| !value.is_empty() && value.contains(':') && !value.contains('/'))
        .ok_or_else(|| "Docker DeFMI endpoint must be http://host:port/rpc".to_string())?
        .to_string();
    AvalancheRpcClient::with_transport(
        "http://localhost:9650/rpc",
        timeout,
        true,
        move |body, timeout| rpc_post(&authority, body, timeout),
    )
}

pub(super) fn rpc_post(authority: &str, body: &[u8], timeout: Duration) -> Result<Vec<u8>, String> {
    let address = authority
        .to_socket_addrs()
        .map_err(|error| error.to_string())?
        .next()
        .ok_or_else(|| "Docker DeFMI endpoint did not resolve".to_string())?;
    let mut stream = TcpStream::connect_timeout(&address, timeout)
        .map_err(|error| format!("Docker DeFMI endpoint did not accept a connection: {error}"))?;
    stream
        .set_read_timeout(Some(timeout))
        .and_then(|_| stream.set_write_timeout(Some(timeout)))
        .map_err(|error| error.to_string())?;
    let request = format!(
        "POST /rpc HTTP/1.1\r\nHost: {authority}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream
        .write_all(request.as_bytes())
        .and_then(|_| stream.write_all(body))
        .and_then(|_| stream.flush())
        .map_err(|error| error.to_string())?;
    let _ = stream.shutdown(Shutdown::Write);
    let mut response = Vec::new();
    Read::by_ref(&mut stream)
        .take((MAX_RPC_BYTES + 1) as u64)
        .read_to_end(&mut response)
        .map_err(|error| error.to_string())?;
    if response.len() > MAX_RPC_BYTES {
        return Err("Docker DeFMI RPC response exceeded one MiB".into());
    }
    let split = response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .ok_or_else(|| "Docker DeFMI RPC returned malformed HTTP".to_string())?;
    let head = std::str::from_utf8(&response[..split])
        .map_err(|_| "Docker DeFMI RPC returned malformed headers")?;
    if !head.lines().next().unwrap_or_default().contains(" 200 ") {
        return Err("Docker DeFMI RPC returned a non-success status".into());
    }
    Ok(response[split + 4..].to_vec())
}
