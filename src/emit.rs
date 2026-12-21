//! The emission side: signer, chain state, destination writers.
//!
//! Sans the log framework — the emitter *returns* delivery errors and the
//! caller decides (fail-closed refuses the operation being audited).

use std::io::Write;
use std::sync::{Arc, Mutex};

use serde_json::Value;

use crate::record::Record;

/// Default block size, matching go-siros-set's `DefaultBlockSize`.
pub const DEFAULT_BLOCK_SIZE: u64 = 100;

/// Errors from emission: signing or delivery. Both are surfaced — a lost
/// audit record must never be silent (go-siros-set#8's finding).
#[derive(Debug)]
pub enum Error {
    Signing(String),
    /// The destination write failed. `operation` names what was being
    /// audited so a fail-closed caller can refuse exactly that.
    Delivery {
        destination: String,
        source: std::io::Error,
    },
    /// The event URI is not a valid `urn:siros:audit:*` URI.
    InvalidEventUri(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Signing(m) => write!(f, "set signing failed: {m}"),
            Error::Delivery {
                destination,
                source,
            } => {
                write!(f, "audit delivery to {destination} failed: {source}")
            }
            Error::InvalidEventUri(u) => write!(f, "not a urn:siros:audit:* URI: {u}"),
        }
    }
}

impl std::error::Error for Error {}

pub type Result<T> = std::result::Result<T, Error>;

/// Per-node hash-chain state: `prev` = SHA-256 hex of the previous compact
/// JWS, `bseq` = position within the current block.
#[derive(Clone)]
struct ChainState {
    prev_hash: String,
    block_seq: u64,
    /// The signed but not yet confirmed line. A later emission retries it
    /// BEFORE creating another record, so a recovered destination never
    /// receives a child of an undelivered JWS.
    pending: Option<String>,
}

/// The compact-JWS line format emitted by go-siros-set: a JSON log line
/// with `type: "secevent"`, filterable by `emit.ExtractJWS`. The `jws` field
/// is self-contained; the outer fields are routing hints only.
pub fn secevent_line(jws: &str, event: &str, issuer: &str, bseq: u64, prev: &str) -> String {
    let prev_field = if prev.is_empty() {
        String::new()
    } else {
        format!(",\"prev\":\"{prev}\"")
    };
    format!(
        "{{\"time\":\"{}\",\"level\":\"INFO\",\"msg\":\"secevent\",\"type\":\"secevent\",\"jws\":\"{jws}\",\"event\":\"{event}\",\"iss\":\"{issuer}\",\"bseq\":{bseq}{}}}",
        crate::now_rfc3339(),
        prev_field
    )
}

/// Emits signed SET records to a destination, maintaining the hash chain.
/// Cloneable so one instance can be shared between emission sites.
#[derive(Clone)]
pub struct Emitter {
    signer: Arc<dyn kryptering::Signer>,
    issuer: String,
    kid: String,
    state: Arc<Mutex<ChainState>>,
    destination: crate::destination::Destination,
    block_size: u64,
    /// When true, a destination write error returns from [`Emitter::emit`]
    /// AND the caller is expected to refuse the audited operation. The
    /// flag is read by the caller's policy, not enforced here.
    pub fail_closed: bool,
}

impl Emitter {
    pub fn new(
        signer: Arc<dyn kryptering::Signer>,
        issuer: &str,
        kid: &str,
        destination: crate::destination::Destination,
    ) -> Self {
        Self {
            signer,
            issuer: issuer.to_owned(),
            kid: kid.to_owned(),
            // Clones share ONE chain state: two divergent chains would
            // break the per-node tamper-evidence story.
            state: Arc::new(Mutex::new(ChainState {
                prev_hash: String::new(),
                block_seq: 0,
                pending: None,
            })),
            destination,
            block_size: DEFAULT_BLOCK_SIZE,
            fail_closed: false,
        }
    }

    /// Signs and delivers a record for `event_uri` with `data` (identifiers
    /// only). Returns the delivery error rather than swallowing it.
    pub fn emit(&self, event_uri: &str, data: Value) -> Result<()> {
        if !crate::record::uris::is_valid(event_uri) {
            return Err(Error::InvalidEventUri(event_uri.to_owned()));
        }
        let record = Record::new(&self.issuer, event_uri, data);
        self.emit_record(record)
    }

    pub fn emit_with_subject(&self, event_uri: &str, subject: &str, data: Value) -> Result<()> {
        let record = Record::new(&self.issuer, event_uri, data).with_subject(subject);
        self.emit_record(record)
    }

    /// Signs and delivers a pre-built record. The chain fields are stamped
    /// here; callers must not set them.
    pub fn emit_record(&self, mut rec: Record) -> Result<()> {
        let mut st = self.state.lock().expect("set chain lock");

        // Recover a previous delivery before creating a new record. If the
        // retry fails, the pending line stays queued and this operation
        // returns the delivery error without signing anything new.
        self.recover_locked(&mut st)?;

        rec.prev = st.prev_hash.clone();
        rec.bseq = st.block_seq;

        let jws = self.sign(&rec)?;
        let event_uri = rec.event.0.clone();
        let bseq = rec.bseq;
        let prev = rec.prev.clone();

        // Advance the chain over the exact signed bytes.
        let digest = crate::sha256_hex(jws.as_bytes());
        st.prev_hash = digest;
        st.block_seq += 1;
        if self.block_size > 0 && st.block_seq >= self.block_size {
            st.block_seq = 0;
        }
        // Keep the chain lock through delivery (go-siros-set's mutex
        // scope): concurrent clones must not write in a different order
        // from the prev/bseq order they signed. The line stays pending
        // until flush succeeds, so a later call retries it first. An
        // ambiguous partial write may repeat the identical JWS (at-least-
        // once delivery); consumers deduplicate by jti, never by position.
        let line = secevent_line(&jws, &event_uri, &self.issuer, bseq, &prev);
        st.pending = Some(line.clone());
        self.deliver(&line)?;
        st.pending = None;
        Ok(())
    }

    /// Retry the pending line WITHOUT admitting a new record, so a
    /// recovery worker can keep a failed delivery active on its own
    /// schedule (flow-core's outbox case: a quiet service must not let
    /// an undelivered audit line wait for the next emission to retry).
    ///
    /// - `Ok(true)`  — a pending line existed and was delivered; the
    ///   pending slot is now clear.
    /// - `Ok(false)` — nothing pending.
    /// - `Err(e)`    — the retry failed; the pending line stays queued
    ///   and the error is the caller's fail-closed input.
    pub fn retry_pending(&self) -> Result<bool> {
        let mut st = self.state.lock().expect("set chain lock");
        match st.pending.is_some() {
            true => {
                self.recover_locked(&mut st)?;
                Ok(true)
            }
            false => Ok(false),
        }
    }

    /// The shared recovery path, always called under the chain lock:
    /// delivers the pending line and clears it, or returns the delivery
    /// error with the line still queued.
    fn recover_locked(&self, st: &mut std::sync::MutexGuard<'_, ChainState>) -> Result<()> {
        if let Some(pending) = st.pending.clone() {
            self.deliver(&pending)?;
            st.pending = None;
        }
        Ok(())
    }

    fn deliver(&self, line: &str) -> Result<()> {
        let mut w = self
            .destination
            .writer()
            .map_err(|source| Error::Delivery {
                destination: self.destination.to_string(),
                source,
            })?;
        writeln!(w, "{line}").map_err(|source| Error::Delivery {
            destination: self.destination.to_string(),
            source,
        })?;
        w.flush().map_err(|source| Error::Delivery {
            destination: self.destination.to_string(),
            source,
        })
    }

    /// One record's compact JWS: header {alg, typ: secevent+jwt, kid} over
    /// the record payload, signed via kryptering. Mirrors the house receipt
    /// signing: the alg follows the signer's key (ES256/P-256, ES384/P-384).
    fn sign(&self, rec: &Record) -> Result<String> {
        let alg = match self.signer.algorithm() {
            kryptering::SignatureAlgorithm::Ecdsa(_, kryptering::HashAlgorithm::Sha256) => "ES256",
            kryptering::SignatureAlgorithm::Ecdsa(_, kryptering::HashAlgorithm::Sha384) => "ES384",
            other => {
                return Err(Error::Signing(format!(
                    "the SET signer must be ECDSA (ES256/ES384): {other:?}"
                )))
            }
        };
        let header = serde_json::json!({
            "alg": alg,
            "typ": "secevent+jwt",
            "kid": self.kid,
        });
        let header_b = crate::canonical_json(&header).map_err(Error::Signing)?;
        let payload_b = rec
            .payload_bytes()
            .map_err(|e| Error::Signing(e.to_string()))?;
        let signing_input = format!("{}.{}", crate::b64u(&header_b), crate::b64u(&payload_b));
        let sig = self
            .signer
            .sign(signing_input.as_bytes())
            .map_err(|e| Error::Signing(format!("the SET signing failed: {e}")))?;
        Ok(format!("{signing_input}.{}", crate::b64u(&sig)))
    }
}
