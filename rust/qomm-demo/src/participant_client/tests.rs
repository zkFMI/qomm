
use super::*;

#[test]
fn approval_derivation_is_stable_across_real_randomized_pq_signatures() {
    use ed25519_dalek::Signer as _;
    use zkfmi_crypto::traits::{Signer, Verifier};

    let classical = ed25519_dalek::SigningKey::from_bytes(&[41; 32]);
    let pq = zkfmi_crypto::backend::MlDsa65Signer::from_seed(&[42; 32]);
    let body = EntityApproval::signing_body(&[43; 32], KeyPurpose::Quote, 1, &[44; 32]);
    let make_approval = || {
        let mut signature = classical.sign(&body).to_bytes().to_vec();
        signature.extend(
            pq.sign(zkfmi_crypto::key::KeyPurpose::Attestation, &body)
                .unwrap(),
        );
        classical
            .verifying_key()
            .verify_strict(&body, &Signature::from_slice(&signature[..64]).unwrap())
            .unwrap();
        zkfmi_crypto::backend::MlDsa65Verifier
            .verify(
                zkfmi_crypto::key::KeyPurpose::Attestation,
                &pq.public_key(),
                &body,
                &signature[64..],
            )
            .unwrap();
        EntityApproval {
            participant_id: [43; 32],
            key_purpose: KeyPurpose::Quote,
            key_epoch: 1,
            statement: [44; 32],
            signature,
        }
    };
    let first = make_approval();
    let second = make_approval();
    // Reproduce the migrated bug using the actual randomized signer.
    assert_ne!(
        Sha256::digest(&first.signature),
        Sha256::digest(&second.signature)
    );
    assert_eq!(
        approval_derivation_signature(&first).unwrap(),
        approval_derivation_signature(&second).unwrap()
    );
    let mut truncated = first;
    truncated.signature.truncate(64);
    assert!(approval_derivation_signature(&truncated).is_err());
}

#[test]
fn endpoints_and_fixed_encodings_fail_closed() {
    assert!(ParticipantClient::new("https://entity:9200", Duration::from_secs(1)).is_err());
    assert!(ParticipantClient::new("http://entity:9200/path", Duration::from_secs(1)).is_err());
    assert!(ParticipantClient::new("http://entity:9200", Duration::ZERO).is_err());
    assert!(fixed_hex("00", "id").is_err());
    assert_eq!(purpose_name(KeyPurpose::MpcInput), "mpc_input");
}
