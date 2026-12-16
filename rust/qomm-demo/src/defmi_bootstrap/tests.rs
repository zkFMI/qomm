
use super::*;

#[test]
fn development_committee_matches_the_checked_in_genesis() {
    let (authorizer, keys) = development_committee("chain").unwrap();
    let statement = digest("statement");
    let before = digest("before");
    let approval = approve(&authorizer, &keys, statement, before).unwrap();
    assert!(authorizer.at(100).verify(&statement, &before, &approval));
    assert_eq!(approval.approvals.len(), 3);
}

#[test]
fn service_binding_ids_are_stable_and_entity_specific() {
    assert_eq!(
        service_binding_id([1; 32], [7; 32]),
        service_binding_id([1; 32], [7; 32])
    );
    assert_ne!(
        service_binding_id([1; 32], [7; 32]),
        service_binding_id([1; 32], [8; 32])
    );
    assert_ne!(
        service_binding_id([1; 32], [7; 32]),
        service_binding_id([2; 32], [7; 32])
    );
}
