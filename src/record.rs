//! The SET record: RFC 8417 payload with go-siros-set's hash-chain claims.
//!
//! Wire-compatible with `github.com/sirosfoundation/go-siros-set/set`: the
//! claim names and JSON semantics interoperate — a record emitted here
//! verifies with go-siros-set's `set.Parse`, and vice versa. The claim set:
//!
//! | claim | meaning |
//! |---|---|
//! | `iss`  | the emitting service's identifier (an HTTPS URL) |
//! | `iat`  | issuance time, unix seconds |
//! | `jti`  | unique record id (128-bit random, hex) |
//! | `sub`  | subject identifier — identifiers only, never claim values |
//! | `txn`  | transaction id tying related records together |
//! | `toe`  | time of event, unix seconds |
//! | `prev` | SHA-256 (hex) of the previous record's compact JWS; `""` at chain start |
//! | `bseq` | 0-based position within the current block (omitted when 0, as Go's `omitempty`) |
//! | `events` | map: event URI → event data |
//!
//! The `events` keys are `urn:siros:audit:*` URIs from the shared registry.

use serde::Serialize;
use serde_json::{json, Map, Value};

/// The shared registry's URIs, mirroring go-siros-set's `set` package.
///
/// Kept in step with that package by hand; `tests/registry_parity.rs`
/// pins the list so a URI added on one side is not silently missing on
/// the other.
/// Declares the registry's URI constants and, from the same list, the
/// `ALL` slice the parity tests walk.
///
/// Those tests used to walk a `vec![...]` written out by hand in the
/// test file, which is not a list of the constants - it is a second
/// list that has to be kept equal to them. It was not: `KEY_RELOADED`
/// and `KEY_RELOAD_FAILED` were declared and absent there, so both
/// parity tests were blind to them. One list, generated, cannot drift
/// from itself.
macro_rules! audit_uris {
    ($($name:ident => $value:literal,)*) => {
        $(pub const $name: &str = $value;)*

        /// Every URI this module declares, in declaration order.
        pub const ALL: &[&str] = &[$($name,)*];
    };
}

pub mod uris {
    audit_uris! {
        VP_CREATED => "urn:siros:audit:vp:created",
        VP_ACCEPTED => "urn:siros:audit:vp:accepted",
        VP_REJECTED => "urn:siros:audit:vp:rejected",
        RECEIPT_ISSUED => "urn:siros:audit:receipt:issued",
        CREDENTIAL_ISSUED => "urn:siros:audit:credential:issued",
        CREDENTIAL_FAILED => "urn:siros:audit:credential:failed",
        STATUS_ALLOCATED => "urn:siros:audit:status:allocated",
        STATUS_REVOKED => "urn:siros:audit:status:revoked",
        KEY_RELOADED => "urn:siros:audit:key:reloaded",
        KEY_RELOAD_FAILED => "urn:siros:audit:key:reload_failed",
        FLOW_TRANSITIONED => "urn:siros:audit:flow:transitioned",
        SYSTEM_STARTUP => "urn:siros:audit:system:startup",
        SYSTEM_SHUTDOWN => "urn:siros:audit:system:shutdown",
        TWOFA_AUTHENTICATED => "urn:siros:audit:2fa:authenticated",
        TWOFA_CHANGED => "urn:siros:audit:2fa:changed",
        TWOFA_FAILED => "urn:siros:audit:2fa:failed",
        TWOFA_REGISTERED => "urn:siros:audit:2fa:registered",
        ADMIN_ACCESS => "urn:siros:audit:admin:access",
        CONFIG_CHANGE => "urn:siros:audit:config:change",
        INVITE_CREATED => "urn:siros:audit:invite:created",
        INVITE_DELETED => "urn:siros:audit:invite:deleted",
        INVITE_UPDATED => "urn:siros:audit:invite:updated",
        ISSUER_CREATED => "urn:siros:audit:issuer:created",
        ISSUER_DELETED => "urn:siros:audit:issuer:deleted",
        ISSUER_UPDATED => "urn:siros:audit:issuer:updated",
        KEY_AGREE => "urn:siros:audit:key:agree",
        KEY_DELETE => "urn:siros:audit:key:delete",
        KEY_GENERATE => "urn:siros:audit:key:generate",
        KEY_SIGN => "urn:siros:audit:key:sign",
        R2PS_STATUS_CHANGE => "urn:siros:audit:r2ps:status:change",
        TENANT_CREATED => "urn:siros:audit:tenant:created",
        TENANT_DELETED => "urn:siros:audit:tenant:deleted",
        TENANT_UPDATED => "urn:siros:audit:tenant:updated",
        USER_ADDED => "urn:siros:audit:user:added",
        USER_DELETED => "urn:siros:audit:user:deleted",
        USER_REMOVED => "urn:siros:audit:user:removed",
        USER_SUSPENDED => "urn:siros:audit:user:suspended",
        VERIFIER_CREATED => "urn:siros:audit:verifier:created",
        VERIFIER_DELETED => "urn:siros:audit:verifier:deleted",
        VERIFIER_UPDATED => "urn:siros:audit:verifier:updated",
        WI_CREATED => "urn:siros:audit:wi:created",
        WI_DEACTIVATED => "urn:siros:audit:wi:deactivated",
        WI_REVOKED => "urn:siros:audit:wi:revoked",
        WI_SUSPENDED => "urn:siros:audit:wi:suspended",
        WIA_ISSUED => "urn:siros:audit:wia:issued",
        WKA_ISSUED => "urn:siros:audit:wka:issued",
    }

    /// A URI is valid iff it starts with the registry prefix and has at
    /// least two non-empty `:`-separated segments after it. Three are
    /// allowed: `urn:siros:audit:r2ps:status:change` is in the registry.
    pub fn is_valid(uri: &str) -> bool {
        let rest = match uri.strip_prefix("urn:siros:audit:") {
            Some(r) => r,
            None => return false,
        };
        // At least two non-empty segments, and no cap on how many: the
        // registry already carries urn:siros:audit:r2ps:status:change,
        // which an exact two-segment rule reported as invalid while
        // go-siros-set emitted it happily.
        let mut count = 0;
        for part in rest.split(':') {
            if part.is_empty() {
                return false;
            }
            count += 1;
        }
        count >= 2
    }
}

/// One SET record. The chain fields (`prev`, `bseq`) are stamped by the
/// [`crate::Emitter`] — callers build records without them.
#[derive(Clone, Debug)]
pub struct Record {
    pub issuer: String,
    pub iat: i64,
    pub jti: String,
    pub subject: Option<String>,
    pub txn: Option<String>,
    pub toe: i64,
    /// Chain fields — set by the emitter, not by callers.
    pub prev: String,
    pub bseq: u64,
    pub event: (String, Value),
}

impl Record {
    /// A new record for `event_uri`; `data` carries identifiers only.
    pub fn new(issuer: &str, event_uri: &str, data: Value) -> Self {
        let now = crate::now();
        Self {
            issuer: issuer.to_owned(),
            iat: now,
            jti: crate::random_jti(),
            subject: None,
            txn: None,
            toe: now,
            prev: String::new(),
            bseq: 0,
            event: (event_uri.to_owned(), data),
        }
    }

    pub fn with_subject(mut self, subject: &str) -> Self {
        self.subject = Some(subject.to_owned());
        self
    }

    pub fn with_transaction(mut self, txn: &str) -> Self {
        self.txn = Some(txn.to_owned());
        self
    }

    /// The SET payload as a JSON object. `sub`/`txn`/`prev` are omitted
    /// when unset and `bseq` when zero, mirroring Go's `omitempty`.
    /// Use [`Record::payload_bytes`] for signing: its ordered struct keeps
    /// the house wire order without requiring serde_json's preserve_order
    /// feature (which would otherwise leak into every downstream crate).
    pub fn payload(&self) -> Value {
        let mut m = Map::new();
        m.insert("iss".into(), json!(self.issuer));
        m.insert("iat".into(), json!(self.iat));
        m.insert("jti".into(), json!(self.jti));
        if let Some(s) = &self.subject {
            m.insert("sub".into(), json!(s));
        }
        if let Some(t) = &self.txn {
            m.insert("txn".into(), json!(t));
        }
        if self.toe != 0 {
            m.insert("toe".into(), json!(self.toe));
        }
        if !self.prev.is_empty() {
            m.insert("prev".into(), json!(self.prev));
        }
        if self.bseq != 0 {
            m.insert("bseq".into(), json!(self.bseq));
        }
        let mut ev = Map::new();
        ev.insert(self.event.0.clone(), self.event.1.clone());
        m.insert("events".into(), Value::Object(ev));
        Value::Object(m)
    }

    /// The exact signing bytes: go-siros-set's struct field order,
    /// independent of the JSON map implementation.
    pub fn payload_bytes(&self) -> std::result::Result<Vec<u8>, serde_json::Error> {
        #[derive(Serialize)]
        struct OrderedPayload<'a> {
            iss: &'a str,
            iat: i64,
            jti: &'a str,
            #[serde(skip_serializing_if = "Option::is_none")]
            sub: Option<&'a str>,
            #[serde(skip_serializing_if = "Option::is_none")]
            txn: Option<&'a str>,
            #[serde(skip_serializing_if = "Option::is_none")]
            toe: Option<i64>,
            #[serde(skip_serializing_if = "Option::is_none")]
            prev: Option<&'a str>,
            #[serde(skip_serializing_if = "Option::is_none")]
            bseq: Option<u64>,
            events: std::collections::BTreeMap<&'a str, &'a Value>,
        }

        let payload = OrderedPayload {
            iss: &self.issuer,
            iat: self.iat,
            jti: &self.jti,
            sub: self.subject.as_deref(),
            txn: self.txn.as_deref(),
            toe: (self.toe != 0).then_some(self.toe),
            prev: (!self.prev.is_empty()).then_some(self.prev.as_str()),
            bseq: (self.bseq != 0).then_some(self.bseq),
            events: std::collections::BTreeMap::from([(self.event.0.as_str(), &self.event.1)]),
        };
        serde_json::to_vec(&payload)
    }
}
