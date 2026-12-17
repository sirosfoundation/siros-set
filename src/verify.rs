//! Verifying SET records — the conformance side of wire compatibility.
//! Accepts what go-siros-set's `set.Parse` accepts: ES256, ES384, PS256, EdDSA.

use serde_json::Value;

use crate::b64u_decode;

#[derive(Debug)]
pub enum VerifyError {
    Malformed(&'static str),
    BadSignature,
    UnsupportedAlg(String),
}

impl std::fmt::Display for VerifyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            VerifyError::Malformed(m) => write!(f, "malformed SET record: {m}"),
            VerifyError::BadSignature => write!(f, "signature verification failed"),
            VerifyError::UnsupportedAlg(a) => write!(f, "unsupported SET alg: {a}"),
        }
    }
}

/// A verified record's payload.
#[derive(Clone, Debug)]
pub struct SetRecord {
    pub issuer: String,
    pub jti: String,
    pub prev: String,
    pub bseq: u64,
    pub payload: Value,
}

/// Verify the compact JWS and return the record payload. `verify_sig`
/// receives (signing_input, signature) and says whether the signature
/// verifies — callers bring their own key machinery (kryptering
/// `SoftwareVerifier`, or jose-rs).
pub fn parse_and_verify(
    compact: &str,
    verify_sig: &dyn Fn(&[u8], &[u8]) -> bool,
) -> Result<SetRecord, VerifyError> {
    let mut parts = compact.split('.');
    let h = parts.next().ok_or(VerifyError::Malformed("empty record"))?;
    let p = parts
        .next()
        .ok_or(VerifyError::Malformed("missing payload"))?;
    let s = parts
        .next()
        .ok_or(VerifyError::Malformed("missing signature"))?;
    if parts.next().is_some() {
        return Err(VerifyError::Malformed("trailing segments"));
    }
    let header_b = b64u_decode(h).map_err(|_| VerifyError::Malformed("header b64"))?;
    let header: Value =
        serde_json::from_slice(&header_b).map_err(|_| VerifyError::Malformed("header json"))?;
    let alg = header
        .get("alg")
        .and_then(Value::as_str)
        .unwrap_or_default();
    match alg {
        "ES256" | "ES384" | "PS256" | "EdDSA" => {}
        other => return Err(VerifyError::UnsupportedAlg(other.to_owned())),
    }
    let sig = b64u_decode(s).map_err(|_| VerifyError::Malformed("signature b64"))?;
    let signing_input = format!("{h}.{p}");
    if !verify_sig(signing_input.as_bytes(), &sig) {
        return Err(VerifyError::BadSignature);
    }
    let payload_b = b64u_decode(p).map_err(|_| VerifyError::Malformed("payload b64"))?;
    let payload: Value =
        serde_json::from_slice(&payload_b).map_err(|_| VerifyError::Malformed("payload json"))?;
    let bseq = payload.get("bseq").and_then(Value::as_u64).unwrap_or(0);
    let prev = payload
        .get("prev")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let issuer = payload
        .get("iss")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let jti = payload
        .get("jti")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    Ok(SetRecord {
        issuer,
        jti,
        prev,
        bseq,
        payload,
    })
}

/// A JwkVerify helper for tests and conformance harnesses.
pub fn public_jwk_from_pem(_pem: &str) {
    unimplemented!("brought by the caller's jose-rs/kryptering surface")
}
