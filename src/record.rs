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

use serde_json::{json, Map, Value};

/// The shared registry's URIs — go-siros-set's set plus the credential domains.
pub mod uris {
    pub const VP_CREATED: &str = "urn:siros:audit:vp:created";
    pub const VP_ACCEPTED: &str = "urn:siros:audit:vp:accepted";
    pub const VP_REJECTED: &str = "urn:siros:audit:vp:rejected";
    pub const RECEIPT_ISSUED: &str = "urn:siros:audit:receipt:issued";
    pub const CREDENTIAL_ISSUED: &str = "urn:siros:audit:credential:issued";
    pub const CREDENTIAL_FAILED: &str = "urn:siros:audit:credential:failed";
    pub const STATUS_ALLOCATED: &str = "urn:siros:audit:status:allocated";
    pub const STATUS_REVOKED: &str = "urn:siros:audit:status:revoked";
    pub const FLOW_TRANSITIONED: &str = "urn:siros:audit:flow:transitioned";
    pub const SYSTEM_STARTUP: &str = "urn:siros:audit:system:startup";
    pub const SYSTEM_SHUTDOWN: &str = "urn:siros:audit:system:shutdown";
    /// A URI is valid iff it starts with the registry prefix and has shape
    /// `urn:siros:audit:<domain>:<event>` with non-empty parts.
    pub fn is_valid(uri: &str) -> bool {
        let rest = match uri.strip_prefix("urn:siros:audit:") {
            Some(r) => r,
            None => return false,
        };
        let mut parts = rest.split(':');
        match (parts.next(), parts.next(), parts.next()) {
            (Some(a), Some(b), None) => !a.is_empty() && !b.is_empty(),
            _ => false,
        }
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

    /// The SET payload as a JSON object. Key insertion order matches
    /// go-siros-set's `Record` struct order; `sub`/`txn`/`prev` are omitted
    /// when unset and `bseq` when zero, mirroring Go's `omitempty`.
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
}
