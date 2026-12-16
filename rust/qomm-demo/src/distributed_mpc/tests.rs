
use super::*;
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use tempfile::tempdir;

fn admission_wire(node: u16, claim: &str) -> AdmissionAttestationWire {
    AdmissionAttestationWire {
        node,
        slot: 7,
        sequence: 8,
        principal_digest: "11".repeat(32),
        ticket_id: "22".repeat(32),
        claim_digest: claim.repeat(32),
        batch_digest: "44".repeat(32),
        order_digest: "55".repeat(32),
        identity_public: "66".repeat(32),
        signature: "77".repeat(64),
    }
}

#[test]
fn recipient_opening_directory_is_pinned_across_restart_and_refuses_replacement() {
    let directory = tempdir().unwrap();
    let path = directory.path().join("recipients.json");
    let enrolled = b"operator-enrolled-public-directory";
    pin_recipient_opening_directory(&path, enrolled).unwrap();
    pin_recipient_opening_directory(&path, enrolled).unwrap();
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(pin_recipient_opening_directory(&path, b"replacement").is_err());
    assert_eq!(fs::read(&path).unwrap(), enrolled);
    fs::write(&path, b"corrupt").unwrap();
    assert!(pin_recipient_opening_directory(&path, enrolled).is_err());
    assert_eq!(fs::read(&path).unwrap(), b"corrupt");
    assert!(pin_recipient_opening_directory(directory.path(), enrolled).is_err());
}

#[test]
fn prepared_node_admission_retry_restores_exact_hybrid_receipt() {
    let directory = tempdir().unwrap();
    fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
    // Exercise the real admission path and encrypted ProofParty state without
    // launching an MPC program; admission precedes execution by construction.
    let open = || {
        let root = directory.path().to_path_buf();
        let proof_party = ProofParty::new(ProofPartyConfig {
            recipient_opening_keys: Vec::new(),
            node: 0,
            allowed_root: root.clone(),
            state_file: root.join("proof-state.qps"),
            state_passphrase: vec![31; 32],
            n_mm: 2,
            n_parties: 7,
            threshold: 4,
            amount_bits: 16,
            price_bits: 16,
            remainder_bits: 16,
            complete_quote_proof: true,
            quote_eligibility_bits: 16,
            quote_span_bits: 16,
            trusted_defmi_receipt_public: None,
            allow_health_signing: false,
        })
        .unwrap();
        PreparedNode {
            config: MpcNodeConfig {
                recipient_participants: Vec::new(),
                node: 0,
                n_parties: 7,
                threshold: 4,
                n_makers: 2,
                references: vec![100],
                bit_length: 16,
                input_check: true,
                listen_host: "127.0.0.1".into(),
                api_port: 0,
                mp_spdz_root: root.join("unused-mpc"),
                state_root: root.clone(),
                party_hosts: Vec::new(),
                timeout: Duration::from_secs(5),
            },
            source_sha256: "11".repeat(32),
            program: String::new(),
            party_binary: root.join("unused-party"),
            host_file: root.join("unused-hosts"),
            proof_party: Mutex::new(proof_party),
            maker_state: EncryptedMpcStateStore::new(root.join("maker.qms"), &[32; 32]).unwrap(),
            padded_makers: 2,
        }
    };
    let node = open();
    let request = AdmitRequest {
        version: PROTOCOL_VERSION,
        node: 0,
        round_id: "22".repeat(32),
        source_sha256: node.source_sha256.clone(),
        public_market_time: 100,
        input_sha256: "33".repeat(32),
        admission: ExecuteAdmission {
            slot: 7,
            sequence: 1,
            principal: "test-participant".into(),
            ticket_id: hex::encode(principal_ticket_id(7, "test-participant").unwrap()),
            claim_digest: "44".repeat(32),
            order_digest: "55".repeat(32),
        },
    };
    let first = node.admit(request.clone()).unwrap();
    let path = node
        .round_directory(&request.round_id)
        .join("admission.json");
    let persisted = fs::read(&path).unwrap();
    assert_eq!(node.admit(request.clone()).unwrap(), first);
    drop(node);
    let node = open();
    assert_eq!(node.admit(request.clone()).unwrap(), first);
    assert_eq!(fs::read(&path).unwrap(), persisted);
    let mut changed = request.clone();
    changed.admission.claim_digest = "66".repeat(32);
    assert!(node.admit(changed).is_err());
    assert_eq!(fs::read(&path).unwrap(), persisted);
    // A valid receipt under another node key is not an enrolled receipt.
    let (mut attestation, _) = decode_admission_receipt(&first).unwrap();
    let other = zkpi_committee::application_crypto::SigningKey::generate(&mut OsRng);
    attestation = attestation.sign(&other).unwrap();
    let mut forged = first.clone();
    forged.identity_public = hex::encode(other.verifying_key().to_bytes());
    forged.signature = hex::encode(attestation.signature.to_bytes());
    atomic_private_write(&path, &serde_json::to_vec(&forged).unwrap()).unwrap();
    assert!(node.admit(request.clone()).is_err());
    for offset in [14 + 1984, 14 + 1984 + 64] {
        let mut corrupted = first.clone();
        let mut bytes = hex::decode(&corrupted.signature).unwrap();
        bytes[offset] ^= 1;
        corrupted.signature = hex::encode(bytes);
        let encoded = serde_json::to_vec(&corrupted).unwrap();
        atomic_private_write(&path, &encoded).unwrap();
        assert!(node.admit(request.clone()).is_err());
        assert_eq!(fs::read(&path).unwrap(), encoded);
    }
}

#[test]
fn endpoint_and_execution_identity_are_bounded() {
    assert_eq!(
        Endpoint::parse("http://mpc-0:9100/").unwrap().authority,
        "mpc-0:9100"
    );
    assert!(Endpoint::parse("https://mpc-0:9100").is_err());
    assert!(Endpoint::parse("http://user@mpc-0:9100").is_err());
    assert!(Endpoint::parse("http://mpc-0:9100/path").is_err());
    assert_eq!(unpack_key(-17, 8), (-3, 7));
    assert_eq!(low_72_hex("-1").unwrap(), "ffffffffffffffffff");
}

#[test]
fn fresh_market_time_uses_wall_clock_and_replay_keeps_the_signed_time() {
    assert_eq!(market_time_for_execution(1_000, None).unwrap(), 1_000);
    assert_eq!(market_time_for_execution(1_000, Some(997)).unwrap(), 997);
    assert!(market_time_for_execution(1_000, Some(-1)).is_err());
    assert!(market_time_for_execution(1_000, Some(1_001)).is_err());
}

#[test]
fn execution_lane_is_the_zero_based_admission_sequence() {
    assert_eq!(execution_lane_for_admission(1).unwrap(), 0);
    assert_eq!(execution_lane_for_admission(8).unwrap(), 7);
    assert_eq!(execution_lane_for_admission(4096).unwrap(), 4095);
    assert!(execution_lane_for_admission(0).is_err());
    assert!(execution_lane_for_admission(4097).is_err());
}

#[test]
fn partial_round_recovery_uses_one_isolated_directory_per_attempt() {
    let round = Path::new("/state/rounds/abc");
    assert_eq!(execution_directory(round, 1).unwrap(), round);
    assert_eq!(
        execution_directory(round, 12).unwrap(),
        round.join("recovery/attempt-00000012")
    );
    assert_eq!(
        execution_receipt_path(round, 1).unwrap(),
        round.join("receipt.json")
    );
    assert_eq!(
        execution_receipt_path(round, 12).unwrap(),
        round.join("recovery/attempt-00000012/receipt.json")
    );
    let round_id = "ab".repeat(32);
    assert_eq!(
        execution_persistence_path(&round_id, 1, 0).unwrap(),
        format!("rounds/{round_id}/Persistence/Transactions-P0.data")
    );
    assert_eq!(
        execution_persistence_path(&round_id, 12, 6).unwrap(),
        format!("rounds/{round_id}/recovery/attempt-00000012/Persistence/Transactions-P6.data")
    );
    assert!(execution_directory(round, 0).is_err());
    assert!(execution_directory(round, 65).is_err());
    assert!(execution_persistence_path(&round_id, 12, 7).is_err());
}

#[test]
fn standing_rails_follow_the_circuit_order_not_the_mandate_wire_numbers() {
    assert_eq!(standing_rail(Direction::TakerBuys), 0);
    assert_eq!(standing_rail(Direction::TakerSells), 1);
    assert_eq!(
        MpcSecretState::standing_share_offset(2, standing_rail(Direction::TakerSells)).unwrap(),
        12
    );
    let shares = deal_additive_shares(&Scalar::from(4_900_u64), 7);
    assert_eq!(shares.len(), 7);
    let total = shares
        .iter()
        .map(|share| zkpi_committee::resident_mpc::decimal_to_scalar(share).unwrap())
        .sum::<Scalar>();
    assert_eq!(total, Scalar::from(4_900_u64));
}

#[test]
fn legacy_execution_receipt_defaults_to_the_initial_generation() {
    let receipt = ExecuteReceipt {
        version: PROTOCOL_VERSION,
        node: 0,
        round_id: "11".repeat(32),
        source_sha256: "22".repeat(32),
        public_market_time: 1,
        input_sha256: "33".repeat(32),
        execution_generation: 7,
        masked_key: 4,
        masked_fill: 5,
        elapsed_ms: 6.0,
        stdout_sha256: "44".repeat(32),
        stderr_sha256: "55".repeat(32),
        persistence_sha256: "66".repeat(32),
        result_identity_public: "77".repeat(32),
        public_result_attestation: "88".repeat(32),
        admission: admission_wire(0, "9"),
        maker_state_generation: 3,
        input_count: 42,
    };
    let mut value = serde_json::to_value(receipt).unwrap();
    value
        .as_object_mut()
        .unwrap()
        .remove("execution_generation");
    let decoded: ExecuteReceipt = serde_json::from_value(value).unwrap();
    assert_eq!(decoded.execution_generation, 1);
}

#[test]
fn maker_blindings_are_restart_stable_and_domain_separated() {
    let mut approval = EntityApproval {
        participant_id: [1; 32],
        key_purpose: KeyPurpose::Quote,
        key_epoch: 1,
        statement: [2; 32],
        signature: vec![3; 64 + zkfmi_crypto::suite::ML_DSA_65_SIG_BYTES],
    };
    let first = participant_derived_u64(&approval, b"inventory-reserve").unwrap();
    assert_eq!(
        first,
        participant_derived_u64(&approval, b"inventory-reserve").unwrap()
    );
    assert_ne!(
        first,
        participant_derived_u64(&approval, b"cash-reserve").unwrap()
    );
    approval.signature[64..].fill(4);
    assert_eq!(
        first,
        participant_derived_u64(&approval, b"inventory-reserve").unwrap()
    );
    approval.signature[0] ^= 1;
    assert_ne!(
        first,
        participant_derived_u64(&approval, b"inventory-reserve").unwrap()
    );
    approval.signature.truncate(64);
    assert!(participant_derived_u64(&approval, b"inventory-reserve").is_err());
}

#[test]
fn distributed_shape_matches_the_node_circuit_digest() {
    let endpoints = (0..7)
        .map(|node| format!("http://mpc-{node}:9100"))
        .collect::<Vec<_>>();
    let engine = DistributedMpcEngine::new(
        &endpoints,
        2,
        8,
        &[15_750, 10_850, 6_420_000],
        63,
        true,
        Duration::from_secs(30),
    )
    .unwrap();
    assert_eq!(engine.source_sha256.len(), 64);
}

#[test]
fn sixty_three_bit_circuit_accepts_full_width_response_masks() {
    let endpoints = (0..7)
        .map(|node| format!("http://mpc-{node}:9100"))
        .collect::<Vec<_>>();
    let engine = DistributedMpcEngine::new(
        &endpoints,
        2,
        4,
        &[15_750, 10_850, 6_420_000],
        63,
        true,
        Duration::from_secs(30),
    )
    .unwrap();
    let request = Request {
        is_real: 0,
        ..Request::default()
    };
    let settlement = MpcSettlementInputs {
        user_limit: 15_907,
        taker_securities_reserve: 0,
        taker_cash_reserve: 0,
        maker_securities_reserves: vec![500; 4],
        maker_cash_reserves: vec![10_000_000; 4],
    };

    let admission = engine
        .prepare_admission(&request, &settlement, 1, None)
        .unwrap();
    assert_ne!(admission.response_mask, 0);
    assert_ne!(admission.fill_mask, 0);
}

#[test]
fn cover_admission_uses_the_consensus_cursor_after_a_gateway_restart() {
    let endpoints = (0..7)
        .map(|node| format!("http://mpc-{node}:9100"))
        .collect::<Vec<_>>();
    let mut engine = DistributedMpcEngine::new(
        &endpoints,
        2,
        4,
        &[15_750, 10_850, 6_420_000],
        63,
        true,
        Duration::from_secs(30),
    )
    .unwrap();
    // A restarted gateway may recover a larger process-local outbox
    // cursor than the DeFMI venue cursor.  Cover traffic must not use it.
    engine.served = 41;
    let request = Request {
        is_real: 0,
        ..Request::default()
    };
    let settlement = MpcSettlementInputs {
        user_limit: 15_907,
        taker_securities_reserve: 0,
        taker_cash_reserve: 0,
        maker_securities_reserves: vec![500; 4],
        maker_cash_reserves: vec![10_000_000; 4],
    };

    let admission = engine
        .prepare_admission(&request, &settlement, 1, Some(7))
        .unwrap();
    assert_eq!(admission.envelope.slot, 41);
    assert_eq!(admission.envelope.sequence, 7);
}

#[test]
fn execution_requires_the_exact_durable_pre_admission() {
    let directory = tempdir().unwrap();
    let path = directory.path().join("admission.json");
    let admitted = admission_wire(0, "33");

    let before = read_certified_admission(&path, &admitted).unwrap_err();
    assert!(before.contains("before this node durably admitted"));

    atomic_private_write(&path, &serde_json::to_vec(&admitted).unwrap()).unwrap();
    assert_eq!(
        read_certified_admission(&path, &admitted).unwrap(),
        admitted
    );

    let substituted = admission_wire(0, "88");
    let mismatch = read_certified_admission(&path, &substituted).unwrap_err();
    assert!(mismatch.contains("another admission receipt"));
}

#[test]
fn round_directory_link_recovers_only_an_empty_legacy_directory() {
    let directory = tempdir().unwrap();
    let target = directory.path().join("official-player-data");
    fs::create_dir(&target).unwrap();
    let link = directory.path().join("Player-Data");

    fs::create_dir(&link).unwrap();
    ensure_round_directory_link(&link, &target).unwrap();
    assert_eq!(fs::read_link(&link).unwrap(), target);

    fs::remove_file(&link).unwrap();
    fs::create_dir(&link).unwrap();
    fs::write(link.join("retained-secret"), b"do-not-delete").unwrap();
    let error = ensure_round_directory_link(&link, &target).unwrap_err();
    assert!(error.contains("unexpected retained state"));
    assert_eq!(
        fs::read(link.join("retained-secret")).unwrap(),
        b"do-not-delete"
    );
}

#[test]
fn round_programs_bind_a_runtime_public_market_time() {
    let directory = tempdir().unwrap();
    let root = directory.path().join("mp-spdz");
    fs::create_dir_all(root.join("Programs/Bytecode")).unwrap();
    fs::create_dir_all(root.join("Programs/Schedules")).unwrap();
    let round = directory.path().join("round");
    fs::create_dir(&round).unwrap();

    ensure_round_programs(&round, &root, "qomm_test", 37).unwrap();
    assert_eq!(
        fs::read(round.join("Programs/Public-Input/qomm_test")).unwrap(),
        b"37\n"
    );
    assert_eq!(
        fs::read_link(round.join("Programs/Bytecode")).unwrap(),
        root.join("Programs/Bytecode")
    );
    ensure_round_programs(&round, &root, "qomm_test", 37).unwrap();
    assert!(ensure_round_programs(&round, &root, "qomm_test", 38).is_err());

    assert_ne!(
        execution_input_digest(37, b"same private share"),
        execution_input_digest(38, b"same private share")
    );
}

#[test]
fn maker_mandates_and_quote_proof_share_one_policy_registry() {
    let endpoints = (0..7)
        .map(|node| format!("http://mpc-{node}:9100"))
        .collect::<Vec<_>>();
    let engine = DistributedMpcEngine::new(
        &endpoints,
        2,
        4,
        &[15_750, 10_850, 6_420_000],
        63,
        true,
        Duration::from_secs(30),
    )
    .unwrap();
    let policies = (0..4)
        .map(|maker| Policy {
            asset: (maker % 3) as i64,
            ask_level: maker as i64 * 5,
            inv: maker as i64 * -3,
            ..Policy::default()
        })
        .collect::<Vec<_>>();
    let openings = policies
        .iter()
        .enumerate()
        .map(|(maker, policy)| RegisteredPolicyOpening {
            maker_asset: policy.asset as u32,
            values: [
                policy.ask_level,
                policy.spread,
                policy.slope,
                policy.invcoef,
                policy.inv,
                policy.maxqty,
                policy.expiry,
                policy.active,
                policy.use_ref,
            ],
            blindings: engine.policy_blindings(maker).unwrap(),
        })
        .collect::<Vec<_>>();
    let quote = complete_quote_request(CompleteQuotePublicInput {
        job_id: [1; 32],
        request_context: [2; 32],
        quantity: 10,
        quantity_blinding: 3,
        now: 100,
        sentinel: 1_000_000,
        direction: 0,
        asset: 0,
        reference_price: 15_750,
        policies: openings,
        market_digest: [4; 32],
        slot: 1,
        winner_index: 0,
        winner_value: 7,
        eligibility_bits: 48,
        span_bits: 48,
    })
    .unwrap();
    assert_eq!(
        engine.registered_policy_registry_digest(&policies).unwrap(),
        quote.public.registry_digest
    );
    for (maker, policy) in policies.iter().enumerate() {
        let registered = engine
            .registered_policy(maker, policy, &engine.policy_blindings(maker).unwrap())
            .unwrap();
        assert_eq!(
            registered_policy_digest(maker, &registered),
            registered_policy_digest(maker, &quote.public.registry[maker])
        );
    }
}

#[test]
fn generated_reference_matches_the_clear_model_at_runtime_market_time() {
    let endpoints = (0..7)
        .map(|node| format!("http://mpc-{node}:9100"))
        .collect::<Vec<_>>();
    let mut engine = DistributedMpcEngine::new(
        &endpoints,
        2,
        4,
        &[15_750, 10_850, 6_420_000],
        63,
        true,
        Duration::from_secs(30),
    )
    .unwrap();
    let mut rng = StdRng::seed_from_u64(1);
    let policies = (0..4)
        .map(|index| Policy {
            asset: (index % 3) as i64,
            ask_level: rng.gen_range(-15..=15),
            spread: rng.gen_range(10..=80),
            slope: rng.gen_range(0..=3),
            invcoef: 1,
            inv: rng.gen_range(-50..=50),
            maxqty: [50, 100, 200, 500][rng.gen_range(0..4)],
            expiry: 1_000_000_000,
            active: 1,
            use_ref: 1,
        })
        .collect::<Vec<_>>();
    let request = Request::default();
    let settlement = MpcSettlementInputs {
        user_limit: 15_907,
        taker_securities_reserve: 0,
        taker_cash_reserve: 1_590_700,
        maker_securities_reserves: vec![500; 4],
        maker_cash_reserves: vec![10_000_000; 4],
    };
    let (party_files, reference, mask, node_shares) = engine
        .generate(RoundInputGeneration {
            policies: &policies,
            request: &request,
            settlement: &settlement,
            now: 1,
            round_slot: 2,
            response_mask: 17,
            fill_mask: 29,
        })
        .unwrap();
    // A gateway restart advances the fresh-request cursor, but an already
    // signed RFQ must still reproduce byte-identical MPC inputs from its
    // durable slot.
    engine.served = 99;
    let (replayed_files, replayed_reference, replayed_mask, replayed_shares) = engine
        .generate(RoundInputGeneration {
            policies: &policies,
            request: &request,
            settlement: &settlement,
            now: 1,
            round_slot: 2,
            response_mask: 17,
            fill_mask: 29,
        })
        .unwrap();
    assert_eq!(replayed_files, party_files);
    assert_eq!(replayed_reference, reference);
    assert_eq!(replayed_mask, mask);
    assert_eq!(replayed_shares, node_shares);
    let expected = evaluate(&policies, &request, &[15_750, 10_850, 6_420_000], 1);
    let best_key = reference["best_key"].as_i64().unwrap() as i128;
    assert_eq!(
        best_key,
        i128::from(expected.cost.unwrap()) * 4 + expected.winner.unwrap() as i128
    );
    assert_eq!(json_u64(&reference["mask"]).unwrap(), mask);
    assert!(json_u64(&reference["fill_mask"]).unwrap() > 0);
    assert!(expected.price.unwrap() > settlement.user_limit);
}
