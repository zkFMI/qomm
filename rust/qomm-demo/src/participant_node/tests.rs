
use super::*;
use tempfile::tempdir;
use zkpi_committee::mandate::{encode_taker_mandate, TakerExecutionMandate};

fn config(role: ParticipantRole, root: &Path) -> ParticipantNodeConfig {
    ParticipantNodeConfig {
        role,
        label: role.as_str().into(),
        participant_id: Sha256::digest(role.as_str().as_bytes()).into(),
        listen_host: "127.0.0.1".into(),
        port: 9000,
        state_root: root.to_path_buf(),
        initial_cash: 1_000_000,
        initial_inventory: 1_000,
        defmi_endpoint: "http://defmi-network:9650/rpc".into(),
    }
}

fn queued_request(
    service: &ParticipantService,
    amount: u64,
    nonce: u8,
    expires_at: u64,
) -> (String, String) {
    let now = unix_seconds().unwrap();
    let key_id = service.state.lock().unwrap().key_ids["settlement_application"].clone();
    let stored = service.store.private_key(&key_id, now, false).unwrap();
    let signing = stored.hybrid_signature().unwrap();
    let maximum_blinding = u64::from(nonce) + 70;
    let nonzero = |label: u8| {
        Sha256::new()
            .chain_update(b"QOMM:TEST:QUEUED-RFQ:v1")
            .chain_update([nonce, label])
            .finalize()
            .into()
    };
    let rfq_nullifier = nonzero(1);
    let mandate = TakerExecutionMandate {
        venue_id: nonzero(2),
        defmi_id: nonzero(3),
        rfq_nullifier,
        asset_id: nonzero(4),
        reserve_asset_id: nonzero(5),
        direction: Direction::TakerBuys,
        quantity_commitment: nonzero(6),
        limit_price_commitment: nonzero(7),
        maximum_fee_commitment: nonzero(8),
        maximum_amount_commitment: Pedersen::new(b"qomm:defmi:v1")
            .commit_u64(amount, &Scalar::from(maximum_blinding))
            .compress()
            .to_bytes(),
        reserve_id: nonzero(9),
        taker_handle: (G * Scalar::from(77_u64)).compress().to_bytes(),
        entity_commitment: nonzero(10),
        kyb_presentation_digest: nonzero(11),
        admission_ticket_id: nonzero(12),
        admission_slot: u64::from(nonce),
        fill_mask_commitment: nonzero(13),
        deadline: expires_at,
        allow_partial: false,
        auto_settle: true,
        taker_public: signing.verifying_key().to_bytes(),
        signature: zkpi_committee::application_crypto::Signature::from_bytes(&[]),
    }
    .sign(signing)
    .unwrap();
    let envelope = serde_json::to_vec(&json!({
        "maximum_amount": amount,
        "maximum_blinding": maximum_blinding,
        "signed_taker_mandate": encode_taker_mandate(&mandate).unwrap(),
    }))
    .unwrap();
    (hex::encode(rfq_nullifier), BASE64.encode(envelope))
}

#[test]
fn mpc_operator_role_uses_the_network_contract_and_reads_legacy_state() {
    assert_eq!(
        serde_json::to_string(&ParticipantRole::MpcOperator).unwrap(),
        "\"mpc_operator\""
    );
    assert_eq!(
        serde_json::from_str::<ParticipantRole>("\"mpcoperator\"").unwrap(),
        ParticipantRole::MpcOperator
    );
}

#[test]
fn reservation_and_facility_finality_uses_status_specific_statements() {
    let order_statement = [31_u8; 32];
    let settlement_statement = [32_u8; 32];

    assert!(reservation_and_facility_finality_agree(
        "active", ZERO, "active", ZERO,
    ));
    assert!(reservation_and_facility_finality_agree(
        "released",
        order_statement,
        "released",
        ZERO,
    ));
    assert!(reservation_and_facility_finality_agree(
        "consumed",
        order_statement,
        "consumed",
        settlement_statement,
    ));

    assert!(!reservation_and_facility_finality_agree(
        "released",
        order_statement,
        "released",
        settlement_statement,
    ));
    assert!(!reservation_and_facility_finality_agree(
        "consumed",
        order_statement,
        "released",
        ZERO,
    ));
    assert!(!reservation_and_facility_finality_agree(
        "active",
        order_statement,
        "active",
        ZERO,
    ));
}

#[test]
fn maker_policy_signature_is_identical_after_retry_and_participant_restart() {
    let root = tempdir().unwrap();
    let service =
        ParticipantService::initialize(config(ParticipantRole::Maker, root.path())).unwrap();
    let body = [MAKER_DOMAIN, b":idempotent-policy-test"].concat();
    let request = || SignRequest {
        body: BASE64.encode(&body),
        purpose: None,
    };
    let first = service.sign("policy-mandate", request()).unwrap();
    let second = service.sign("policy-mandate", request()).unwrap();
    assert_eq!(first["signature"], second["signature"]);
    drop(service);
    let reopened =
        ParticipantService::initialize(config(ParticipantRole::Maker, root.path())).unwrap();
    let after_restart = reopened.sign("policy-mandate", request()).unwrap();
    assert_eq!(first["signature"], after_restart["signature"]);
    let cache = fs::read_dir(root.path())
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| {
            path.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("policy-signature-")
        })
        .unwrap();
    let mut corrupted = fs::read(&cache).unwrap();
    *corrupted.last_mut().unwrap() ^= 1;
    fs::write(&cache, corrupted).unwrap();
    assert!(reopened
        .sign("policy-mandate", request())
        .unwrap_err()
        .contains("does not verify"));
    let changed = reopened
        .sign(
            "policy-mandate",
            SignRequest {
                body: BASE64.encode([body.as_slice(), b":changed"].concat()),
                purpose: None,
            },
        )
        .unwrap();
    assert_ne!(first["signature"], changed["signature"]);
}

#[test]
fn role_keys_persist_and_post_match_signing_is_absent() {
    let root = tempdir().unwrap();
    let service =
        ParticipantService::initialize(config(ParticipantRole::Maker, root.path())).unwrap();
    let snapshot = service.snapshot().unwrap();
    let keys = service.store.snapshot().unwrap().keys;
    let actual = keys
        .iter()
        .map(|record| (record.purpose.as_str(), record.kind))
        .collect::<BTreeMap<_, _>>();
    let required = BTreeMap::from([
        ("admin", KeyKind::Ed25519),
        ("admin_pq", KeyKind::MlDsa65),
        ("settlement", KeyKind::Ed25519),
        ("settlement_pq", KeyKind::MlDsa65),
        ("quote", KeyKind::Ed25519),
        ("quote_pq", KeyKind::MlDsa65),
        ("mpc_input", KeyKind::Ed25519),
        ("mpc_input_pq", KeyKind::MlDsa65),
        ("emergency", KeyKind::Ed25519),
        ("emergency_pq", KeyKind::MlDsa65),
        ("quote_application", KeyKind::HybridSignature),
        ("settlement_application", KeyKind::HybridSignature),
        (KYB_KEY_PURPOSE, KeyKind::Ristretto),
        (NOTE_VIEW_KEY_PURPOSE, KeyKind::Ristretto),
        (NOTE_SPEND_KEY_PURPOSE, KeyKind::Ristretto),
        (NOTE_OPENING_KEY_PURPOSE, KeyKind::HybridKem),
    ]);
    assert_eq!(actual, required);
    let application_key = |purpose: &str| {
        keys.iter()
            .find(|record| record.purpose == purpose)
            .unwrap()
    };
    assert_ne!(
        application_key("quote_application").key_id.as_str(),
        application_key("settlement_application").key_id.as_str()
    );
    assert_ne!(
        application_key("quote_application").public.as_str(),
        application_key("settlement_application").public.as_str()
    );
    assert!(snapshot["note_address"]["view"].as_str().is_some());
    assert!(snapshot["note_address"]["spend"].as_str().is_some());
    assert!(service
        .sign(
            "settlement",
            SignRequest {
                body: BASE64.encode(b"anything"),
                purpose: None,
            },
        )
        .unwrap_err()
        .contains("post-match"));
    let persisted_keys = snapshot["keys"]["keys"].clone();
    drop(service);
    let reopened =
        ParticipantService::initialize(config(ParticipantRole::Maker, root.path())).unwrap();
    assert_eq!(reopened.snapshot().unwrap()["keys"]["keys"], persisted_keys);
}

#[test]
fn corporate_outbox_survives_participant_restart_and_rejects_operator_origin() {
    let root = tempdir().unwrap();
    let service =
        ParticipantService::initialize(config(ParticipantRole::Taker, root.path())).unwrap();
    let now = unix_seconds().unwrap();
    let expires_at = now + 300;
    let (request_id, signed_request) = queued_request(&service, 600_000, 1, expires_at);
    assert!(service
        .enqueue_outbox(OutboxEnqueueRequest {
            request_id: "00".repeat(32),
            signed_request: signed_request.clone(),
            expires_at,
        })
        .unwrap_err()
        .contains("differs from its signed Taker mandate"));
    let response = service
        .enqueue_outbox(OutboxEnqueueRequest {
            request_id: request_id.clone(),
            signed_request: signed_request.clone(),
            expires_at,
        })
        .unwrap();
    assert_eq!(response["status"], "enqueued");
    assert_eq!(response["local_execution_fallback"], false);
    drop(service);

    let reopened =
        ParticipantService::initialize(config(ParticipantRole::Taker, root.path())).unwrap();
    let snapshot = reopened.snapshot().unwrap();
    assert_eq!(snapshot["mpc_outbox"]["metrics"]["queued"], 1);
    assert_eq!(snapshot["mpc_outbox"]["durable"], true);
    assert_eq!(snapshot["portfolio"]["reserved_cash"], 600_000);
    let repeated = reopened
        .enqueue_outbox(OutboxEnqueueRequest {
            request_id: request_id.clone(),
            signed_request: signed_request.clone(),
            expires_at,
        })
        .unwrap();
    assert_eq!(repeated["status"], "already_present");
    let (excess_id, excess_request) = queued_request(&reopened, 500_000, 2, expires_at);
    assert!(reopened
        .enqueue_outbox(OutboxEnqueueRequest {
            request_id: excess_id,
            signed_request: excess_request,
            expires_at,
        })
        .unwrap_err()
        .contains("exceed"));
    let claimed = reopened
        .claim_outbox(OutboxClaimRequest {
            quorum_healthy: true,
            retry_after_seconds: 2,
            interval_seconds: 1,
        })
        .unwrap();
    assert_eq!(claimed["action"], "real");
    assert_eq!(claimed["signed_request"], signed_request);
    reopened
        .record_outbox_admission(OutboxAdmissionRequest {
            request_id,
            request_digest: claimed["request_digest"].as_str().unwrap().into(),
            committee_id: "committee-1".into(),
            job_id: "job-1".into(),
        })
        .unwrap();
    assert_eq!(
        reopened.snapshot().unwrap()["mpc_outbox"]["metrics"]["mpc_admitted"],
        1
    );

    let operator_root = tempdir().unwrap();
    let operator =
        ParticipantService::initialize(config(ParticipantRole::MpcOperator, operator_root.path()))
            .unwrap();
    assert!(operator
        .enqueue_outbox(OutboxEnqueueRequest {
            request_id: "not-a-corporate-request".into(),
            signed_request: BASE64.encode(b"signed-rfq-envelope"),
            expires_at: now + 300,
        })
        .is_err());
}
