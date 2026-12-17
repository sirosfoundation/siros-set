//! siros-set: Security Event Token (RFC 8417) audit emission for the SIROS
//! core services. A wire-compatible Rust port of go-siros-set's `set` and
//! `emit` packages — the wire format (claims, chain, secevent log line) is
//! identical so `cmd/set-checkpoint` ingests Rust services' logs unchanged.
//!
//! Design invariants:
//! - **Sans log framework**: emit *returns* delivery errors; `fail_closed`
//!   lets the caller refuse the operation being audited. No silent loss.
//! - **Destination is configuration** (one grammar shared with Go).
//! - **Signing via kryptering** — ES256/ES384 today, HSM-ready.

pub mod destination;
pub mod emit;
pub mod record;
pub mod verify;

pub use destination::Destination;
pub use emit::{Emitter, Error, Result};
pub use record::{uris, Record};
pub use verify::parse_and_verify;

// ---- shared helpers -------------------------------------------------------------------------

use sha2::{Digest, Sha256};

/// Hex SHA-256, as used for `prev`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex::encode(h.finalize())
}

/// base64url without padding (JWS).
pub fn b64u(bytes: &[u8]) -> String {
    const TAB: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        let chars = [
            TAB[(n >> 18) as usize & 63] as char,
            TAB[(n >> 12) as usize & 63] as char,
            TAB[(n >> 6) as usize & 63] as char,
            TAB[n as usize & 63] as char,
        ];
        // 1 byte → 2 chars, 2 bytes → 3 chars, 3 bytes → 4: no padding.
        let take = match chunk.len() {
            1 => 2,
            2 => 3,
            _ => 4,
        };
        for c in &chars[..take] {
            out.push(*c);
        }
    }
    out
}

/// Decode base64url (padding tolerated). String errors: only used at parse
/// boundaries where the message, not a typed error, is what matters.
pub fn b64u_decode(s: &str) -> std::result::Result<Vec<u8>, String> {
    let s = s.trim_end_matches('=');
    let mut out = Vec::with_capacity(s.len() * 3 / 4 + 3);
    let val = |c: u8| -> Option<u8> {
        Some(match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return None,
        })
    };
    for chunk in s.as_bytes().chunks(4) {
        let cell = |i: usize, chunk: &[u8]| chunk.get(i).copied().and_then(val);
        let v0 = cell(0, chunk).ok_or("bad base64char")?;
        let v1 = cell(1, chunk).ok_or("bad base64char")?;
        let v2 = chunk.get(2).copied().and_then(val).unwrap_or(0);
        let v3 = chunk.get(3).copied().and_then(val).unwrap_or(0);
        let n = ((v0 as u32) << 18) | ((v1 as u32) << 12) | ((v2 as u32) << 6) | v3 as u32;
        out.push((n >> 16) as u8);
        if chunk.len() > 2 {
            out.push((n >> 8) as u8);
        }
        if chunk.len() > 3 {
            out.push(n as u8);
        }
    }
    Ok(out)
}

/// JSON for Value-shaped headers. Map keys use serde_json's canonical
/// BTreeMap order; Record uses its own ordered struct for the SET payload's
/// house field order, so neither depends on serde_json's preserve_order
/// feature leaking into downstream workspaces.
pub fn canonical_json(v: &serde_json::Value) -> std::result::Result<Vec<u8>, String> {
    serde_json::to_vec(v).map_err(|e| e.to_string())
}

// ---- time ------------------------------------------------------------------------------------

thread_local! {
    static NOW: std::cell::Cell<i64> = const { std::cell::Cell::new(0) };
}

/// The wall clock, unix seconds. Zero means "unset"; tests pin via [`set_now`].
pub fn now() -> i64 {
    let t = NOW.with(|c| c.get());
    if t != 0 {
        t
    } else {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0)
    }
}

/// Test support: pin the clock so records are reproducible.
pub fn set_now(t: i64) {
    NOW.with(|c| c.set(t));
}

/// The `time` field of the secevent log line (RFC 3339, UTC).
pub fn now_rfc3339() -> String {
    format_epoch_rfc3339(now())
}

fn format_epoch_rfc3339(t: i64) -> String {
    // Civil-from-days (Howard Hinnant's algorithm).
    let days = t.div_euclid(86400);
    let sod = t.rem_euclid(86400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        sod / 3600,
        sod / 60 % 60,
        sod % 60
    )
}

/// `jti`: 128 bits of CSPRNG output, hex.
pub fn random_jti() -> String {
    let b = kryptering::backend::random_bytes(16).expect("the system CSPRNG");
    hex::encode(&b[..16])
}
