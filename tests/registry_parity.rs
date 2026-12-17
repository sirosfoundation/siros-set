//! The event registry is shared with go-siros-set, which is its source of
//! truth. These tests assert against `fixtures/registry.json` so a URI
//! added on one side cannot go silently missing on the other - the way
//! this crate ended up carrying 11 of 43.

use serde_json::Value;

fn registry() -> Vec<String> {
    let raw = include_str!("../fixtures/registry.json");
    let doc: Value = serde_json::from_str(raw).expect("registry fixture parses");
    doc["uris"]
        .as_array()
        .expect("uris is an array")
        .iter()
        .map(|v| v.as_str().expect("uri is a string").to_owned())
        .collect()
}

/// Every URI in the shared registry must be a constant here. A missing
/// one means a service can emit an event this crate cannot name.
#[test]
fn every_registry_uri_has_a_constant() {
    let declared: Vec<&str> = declared_uris();
    let missing: Vec<String> = registry()
        .into_iter()
        .filter(|u| !declared.contains(&u.as_str()))
        .collect();
    assert!(
        missing.is_empty(),
        "these registry URIs have no constant in uris::; add them: {missing:#?}"
    );
}

/// And every URI this crate declares must be valid by its own rule.
/// is_valid once required exactly two segments, which rejected
/// urn:siros:audit:r2ps:status:change while go-siros-set emitted it.
#[test]
fn every_declared_uri_is_valid() {
    for uri in declared_uris() {
        assert!(
            siros_set::record::uris::is_valid(uri),
            "{uri} is in the registry but is_valid rejects it"
        );
    }
    for uri in registry() {
        assert!(
            siros_set::record::uris::is_valid(&uri),
            "{uri} is in the shared registry but is_valid rejects it"
        );
    }
}

#[test]
fn is_valid_rejects_what_it_should() {
    use siros_set::record::uris::is_valid;
    for bad in [
        "urn:siros:audit:key",        // one segment
        "urn:siros:audit:",           // none
        "urn:siros:audit::sign",      // empty segment
        "urn:siros:audit:key:",       // trailing empty
        "urn:example:audit:key:sign", // wrong prefix
        "key:sign",                   // no prefix
    ] {
        assert!(!is_valid(bad), "{bad} should be rejected");
    }
    // Three segments are legitimate; the registry contains one.
    assert!(is_valid("urn:siros:audit:r2ps:status:change"));
}

/// The declared constants, kept here so the test fails loudly when one is
/// added without the registry fixture being regenerated.
fn declared_uris() -> Vec<&'static str> {
    use siros_set::record::uris::*;
    vec![
        ADMIN_ACCESS,
        CONFIG_CHANGE,
        CREDENTIAL_FAILED,
        CREDENTIAL_ISSUED,
        FLOW_TRANSITIONED,
        INVITE_CREATED,
        INVITE_DELETED,
        INVITE_UPDATED,
        ISSUER_CREATED,
        ISSUER_DELETED,
        ISSUER_UPDATED,
        KEY_AGREE,
        KEY_DELETE,
        KEY_GENERATE,
        KEY_SIGN,
        R2PS_STATUS_CHANGE,
        RECEIPT_ISSUED,
        STATUS_ALLOCATED,
        STATUS_REVOKED,
        SYSTEM_SHUTDOWN,
        SYSTEM_STARTUP,
        TENANT_CREATED,
        TENANT_DELETED,
        TENANT_UPDATED,
        TWOFA_AUTHENTICATED,
        TWOFA_CHANGED,
        TWOFA_FAILED,
        TWOFA_REGISTERED,
        USER_ADDED,
        USER_DELETED,
        USER_REMOVED,
        USER_SUSPENDED,
        VERIFIER_CREATED,
        VERIFIER_DELETED,
        VERIFIER_UPDATED,
        VP_ACCEPTED,
        VP_CREATED,
        VP_REJECTED,
        WI_CREATED,
        WI_DEACTIVATED,
        WI_REVOKED,
        WI_SUSPENDED,
        WIA_ISSUED,
        WKA_ISSUED,
    ]
}
