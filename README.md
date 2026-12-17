# siros-set

Security Event Token (RFC 8417) audit emission for the SIROS core services —
a wire-compatible Rust port of [go-siros-set](https://github.com/sirosfoundation/go-siros-set)'s
`set` + `emit` packages.

- Records: identical claim layout (`iss, iat, jti, sub, txn, toe, prev, bseq, events`),
  `urn:siros:audit:*` event registry, compact JWS `typ: secevent+jwt`
- Chain: per-node hash chain (`prev = SHA-256(prev JWS)`, `bseq`), block size 100
- Signing: kryptering (`Arc<dyn Signer>` — ES256/ES384, HSM-ready)
- Destination is configuration: `stderr` (default) | `file://` | `unix://` | `https://`
  (grammar shared with go-siros-set's v2), validated at startup
- Errors propagate: `emit` returns delivery errors; `fail_closed` refuses the audited operation
- Wire-compatibility is test-enforced against the actual Go library (see `fixtures/gen.go`):
  Go-emitted records verify here, and vice versa; `cmd/set-checkpoint` ingests our lines unchanged

BSD-2-Clause.
