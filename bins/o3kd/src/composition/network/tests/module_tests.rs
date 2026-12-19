use super::select_active_external_realm;
use o3k_store::CanonicalAddressRealmRecord;
use uuid::Uuid;

fn realm(id: u128, state: &str) -> CanonicalAddressRealmRecord {
    CanonicalAddressRealmRecord {
        id: Uuid::from_u128(id),
        network_id: Uuid::from_u128(100),
        project_id: "project".to_owned(),
        prefix: "198.51.100.0/24".to_owned(),
        overlapping_prefixes: false,
        generation: 1,
        state: state.to_owned(),
    }
}

#[test]
fn external_realm_selection_requires_exactly_one_active_realm() {
    let records = [realm(1, "active"), realm(2, "retired")];
    assert_eq!(
        select_active_external_realm(&records),
        Ok(Uuid::from_u128(1))
    );
}

#[test]
fn external_realm_selection_fails_closed_without_active_realm() {
    assert_eq!(
        select_active_external_realm(&[realm(1, "retired")]),
        Err("configured external network has no active canonical AddressRealm")
    );
}

#[test]
fn external_realm_selection_fails_closed_on_ambiguity() {
    assert_eq!(
        select_active_external_realm(&[realm(1, "active"), realm(2, "active")]),
        Err("configured external network has multiple active canonical AddressRealms")
    );
}
