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
    // Generated alongside the constants themselves, not written out
    // again here: a second hand-kept list is one more thing that can
    // disagree, and it did - KEY_RELOADED and KEY_RELOAD_FAILED were
    // declared in the crate and missing from the list, so these tests
    // could not see them.
    siros_set::record::uris::ALL.to_vec()
}

/// URIs this crate declares that the shared registry does not hold.
///
/// Parity is not symmetric: go-siros-set is the source of truth, so an
/// extra here is not automatically wrong. But it does mean a Rust
/// service can emit an event go-siros-set cannot name, which is the
/// same defect as the missing-constant case pointing the other way.
///
/// So extras are allowed, one at a time and on purpose. Adding to this
/// list is the moment to ask whether the URI belongs in go-siros-set's
/// registry instead.
const RUST_ONLY: &[&str] = &[
    // Added by "serialize audit delivery and isolate JSON features"
    // (#2); go-siros-set has key:generate, key:sign, key:agree and
    // key:delete, but no reload events.
    "urn:siros:audit:key:reloaded",
    "urn:siros:audit:key:reload_failed",
    // Predates the parity fixture.
    "urn:siros:audit:vp:created",
];

/// The other direction: an extra must be a declared one, not a drift.
#[test]
fn extras_over_the_shared_registry_are_declared() {
    let shared = registry();
    let extra: Vec<&str> = declared_uris()
        .into_iter()
        .filter(|u| !shared.iter().any(|s| s == u) && !RUST_ONLY.contains(u))
        .collect();
    assert!(
        extra.is_empty(),
        "these URIs are declared here but are not in go-siros-set's registry.\n\
         Add them there, or add them to RUST_ONLY with a note saying why: {extra:#?}"
    );

    // And the list cannot outlive its entries: once go-siros-set adopts
    // one, it stops being Rust-only and the note here becomes a lie.
    let adopted: Vec<&&str> = RUST_ONLY
        .iter()
        .filter(|u| shared.iter().any(|s| s == *u))
        .collect();
    assert!(
        adopted.is_empty(),
        "go-siros-set's registry now holds these; drop them from RUST_ONLY: {adopted:#?}"
    );
}
