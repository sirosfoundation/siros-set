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
pub mod uris {
    pub const VP_CREATED: &str = "urn:siros:audit:vp:created";
    pub const VP_ACCEPTED: &str = "urn:siros:audit:vp:accepted";
    pub const VP_REJECTED: &str = "urn:siros:audit:vp:rejected";
    pub const RECEIPT_ISSUED: &str = "urn:siros:audit:receipt:issued";
    pub const CREDENTIAL_ISSUED: &str = "urn:siros:audit:credential:issued";
    pub const CREDENTIAL_FAILED: &str = "urn:siros:audit:credential:failed";
    pub const STATUS_ALLOCATED: &str = "urn:siros:audit:status:allocated";
    pub const STATUS_REVOKED: &str = "urn:siros:audit:status:revoked";
    pub const KEY_RELOADED: &str = "urn:siros:audit:key:reloaded";
    pub const KEY_RELOAD_FAILED: &str = "urn:siros:audit:key:reload_failed";
    pub const FLOW_TRANSITIONED: &str = "urn:siros:audit:flow:transitioned";
    pub const SYSTEM_STARTUP: &str = "urn:siros:audit:system:startup";
    pub const SYSTEM_SHUTDOWN: &str = "urn:siros:audit:system:shutdown";
    pub const TWOFA_AUTHENTICATED: &str = "urn:siros:audit:2fa:authenticated";
    pub const TWOFA_CHANGED: &str = "urn:siros:audit:2fa:changed";
    pub const TWOFA_FAILED: &str = "urn:siros:audit:2fa:failed";
    pub const TWOFA_REGISTERED: &str = "urn:siros:audit:2fa:registered";
    pub const ADMIN_ACCESS: &str = "urn:siros:audit:admin:access";
    pub const CONFIG_CHANGE: &str = "urn:siros:audit:config:change";
    pub const INVITE_CREATED: &str = "urn:siros:audit:invite:created";
    pub const INVITE_DELETED: &str = "urn:siros:audit:invite:deleted";
    pub const INVITE_UPDATED: &str = "urn:siros:audit:invite:updated";
    pub const ISSUER_CREATED: &str = "urn:siros:audit:issuer:created";
    pub const ISSUER_DELETED: &str = "urn:siros:audit:issuer:deleted";
    pub const ISSUER_UPDATED: &str = "urn:siros:audit:issuer:updated";
    pub const KEY_AGREE: &str = "urn:siros:audit:key:agree";
    pub const KEY_DELETE: &str = "urn:siros:audit:key:delete";
    pub const KEY_GENERATE: &str = "urn:siros:audit:key:generate";
    pub const KEY_SIGN: &str = "urn:siros:audit:key:sign";
    pub const R2PS_STATUS_CHANGE: &str = "urn:siros:audit:r2ps:status:change";
    pub const TENANT_CREATED: &str = "urn:siros:audit:tenant:created";
    pub const TENANT_DELETED: &str = "urn:siros:audit:tenant:deleted";
    pub const TENANT_UPDATED: &str = "urn:siros:audit:tenant:updated";
    pub const USER_ADDED: &str = "urn:siros:audit:user:added";
    pub const USER_DELETED: &str = "urn:siros:audit:user:deleted";
    pub const USER_REMOVED: &str = "urn:siros:audit:user:removed";
    pub const USER_SUSPENDED: &str = "urn:siros:audit:user:suspended";
    pub const VERIFIER_CREATED: &str = "urn:siros:audit:verifier:created";
    pub const VERIFIER_DELETED: &str = "urn:siros:audit:verifier:deleted";
    pub const VERIFIER_UPDATED: &str = "urn:siros:audit:verifier:updated";
    pub const WI_CREATED: &str = "urn:siros:audit:wi:created";
    pub const WI_DEACTIVATED: &str = "urn:siros:audit:wi:deactivated";
    pub const WI_REVOKED: &str = "urn:siros:audit:wi:revoked";
    pub const WI_SUSPENDED: &str = "urn:siros:audit:wi:suspended";
    pub const WIA_ISSUED: &str = "urn:siros:audit:wia:issued";
    pub const WKA_ISSUED: &str = "urn:siros:audit:wka:issued";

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
