//! Focused tests for contract event version compatibility (#1250).
use payroll::event_version_compatibility::{
    check_and_emit_event_version, validate_event_version_compatibility,
    EventVersionCompatibilityError, CURRENT_EVENT_SCHEMA_VERSION,
    MIN_SUPPORTED_EVENT_SCHEMA_VERSION,
};
use soroban_sdk::testutils::{Events as _, Ledger as _};
use soroban_sdk::{contract, contractimpl, Address, Env, Symbol, TryFromVal, Val, Vec};

#[contract]
struct EventVersionHost;

#[contractimpl]
impl EventVersionHost {}

fn with_contract_env() -> (Env, Address) {
    let env = Env::default();
    env.ledger().with_mut(|l| l.timestamp = 1_700_000_123);
    let contract_id = env.register(EventVersionHost, ());
    (env, contract_id)
}

#[test]
fn compatible_versions_at_boundaries_pass() {
    assert_eq!(
        validate_event_version_compatibility(
            MIN_SUPPORTED_EVENT_SCHEMA_VERSION,
            CURRENT_EVENT_SCHEMA_VERSION,
            CURRENT_EVENT_SCHEMA_VERSION
        ),
        Ok(())
    );
    assert_eq!(validate_event_version_compatibility(1, 3, 1), Ok(()));
    assert_eq!(validate_event_version_compatibility(1, 3, 2), Ok(()));
    assert_eq!(validate_event_version_compatibility(1, 3, 3), Ok(()));
}

#[test]
fn unsupported_versions_below_min_or_above_max_fail() {
    assert_eq!(
        validate_event_version_compatibility(2, 4, 1),
        Err(EventVersionCompatibilityError::UnsupportedVersion)
    );
    assert_eq!(
        validate_event_version_compatibility(2, 4, 5),
        Err(EventVersionCompatibilityError::UnsupportedVersion)
    );
}

#[test]
fn zero_versions_and_inverted_ranges_fail_closed() {
    assert_eq!(
        validate_event_version_compatibility(0, 2, 1),
        Err(EventVersionCompatibilityError::ZeroVersion)
    );
    assert_eq!(
        validate_event_version_compatibility(1, 0, 1),
        Err(EventVersionCompatibilityError::ZeroVersion)
    );
    assert_eq!(
        validate_event_version_compatibility(1, 2, 0),
        Err(EventVersionCompatibilityError::ZeroVersion)
    );
    assert_eq!(
        validate_event_version_compatibility(3, 2, 2),
        Err(EventVersionCompatibilityError::InvalidRange)
    );
}

#[test]
fn compatible_check_emits_evt_ver_ok_event() {
    let (env, contract_id) = with_contract_env();

    let res = env.as_contract(&contract_id, || check_and_emit_event_version(&env, 1, 3, 2));
    assert_eq!(res, Ok(()));

    let events = env.events().all();
    let event_list = events.events();
    assert_eq!(event_list.len(), 1);
    let soroban_sdk::xdr::ContractEventBody::V0(body) = &event_list[0].body;

    let topic_sym = Symbol::try_from_val(&env, body.topics.get(1).unwrap()).unwrap();
    assert_eq!(topic_sym, Symbol::new(&env, "evt_ver_ok"));

    let data_vec: Vec<Val> = Vec::try_from_val(&env, &body.data).unwrap();
    // Payload is (requested_version, contract_version, timestamp)
    assert_eq!(data_vec.len(), 3);
    assert_eq!(
        u32::try_from_val(&env, &data_vec.get(0).unwrap()).unwrap(),
        2
    );
    assert_eq!(
        u32::try_from_val(&env, &data_vec.get(1).unwrap()).unwrap(),
        3
    );
    assert_eq!(
        u64::try_from_val(&env, &data_vec.get(2).unwrap()).unwrap(),
        1_700_000_123
    );
}

#[test]
fn incompatible_check_emits_evt_ver_rej_event() {
    let (env, contract_id) = with_contract_env();

    let res = env.as_contract(&contract_id, || check_and_emit_event_version(&env, 1, 2, 3));
    assert_eq!(res, Err(EventVersionCompatibilityError::UnsupportedVersion));

    let events = env.events().all();
    let event_list = events.events();
    assert_eq!(event_list.len(), 1);
    let soroban_sdk::xdr::ContractEventBody::V0(body) = &event_list[0].body;

    let topic_sym = Symbol::try_from_val(&env, body.topics.get(1).unwrap()).unwrap();
    assert_eq!(topic_sym, Symbol::new(&env, "evt_ver_rej"));

    let data_vec: Vec<Val> = Vec::try_from_val(&env, &body.data).unwrap();
    // Payload is (requested_version, contract_version, error_code, timestamp)
    assert_eq!(data_vec.len(), 4);
    assert_eq!(
        u32::try_from_val(&env, &data_vec.get(0).unwrap()).unwrap(),
        3
    );
    assert_eq!(
        u32::try_from_val(&env, &data_vec.get(1).unwrap()).unwrap(),
        2
    );
    assert_eq!(
        u32::try_from_val(&env, &data_vec.get(2).unwrap()).unwrap(),
        EventVersionCompatibilityError::UnsupportedVersion as u32
    );
    assert_eq!(
        u64::try_from_val(&env, &data_vec.get(3).unwrap()).unwrap(),
        1_700_000_123
    );
}
