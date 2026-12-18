# siros-set

Security Event Token (RFC 8417) audit emission for the SIROS core services —
a wire-compatible Rust port of [go-siros-set](https://github.com/sirosfoundation/go-siros-set)'s
`set` + `emit` packages.

- Records: identical claim layout (`iss, iat, jti, sub, txn, toe, prev, bseq, events`),
  `urn:siros:audit:*` event registry, compact JWS `typ: secevent+jwt`
- Registry parity is test-enforced: `fixtures/registry.json` is generated from
  go-siros-set's `set/record.go`, and `tests/registry_parity.rs` fails if a URI
  there has no constant here
- Chain: per-node hash chain (`prev = SHA-256(prev JWS)`, `bseq`), block size 100
- Signing: kryptering (`Arc<dyn Signer>` — ES256/ES384, HSM-ready)
- Destination is configuration: `stderr` (default) | `file://` | `unix://` | `https://`
  (grammar shared with go-siros-set), validated at startup. The fsync interval
  takes bare seconds or any Go duration — `interval:30`, `interval:1h30m`,
  `interval:500ms` — following `time.ParseDuration`'s algorithm rather than
  approximating it, so the same string means the same thing on either side.
  `tests/fsync_grammar.rs` asserts verdict and value against what the real
  `emit.Open` did with each of 78 specs — verdict, fsync mode and duration —
  from `1.5h` to the i64 nanosecond ceiling to percent-encoded forms like
  `interval:%2B30s`. Destination paths are percent-decoded as `url.Parse`
  decodes them, so one destination string names one file either side. CI regenerates that fixture against the published library and
  diffs it, so it stays a statement about the current go-siros-set rather
  than about whenever it was last written
- Errors propagate: `emit` returns delivery errors; `fail_closed` refuses the audited operation
- Wire-compatibility is test-enforced against the actual Go library (see `fixtures/gen.go`):
  Go-emitted records verify here, and vice versa; `cmd/set-checkpoint` ingests our lines unchanged

BSD-2-Clause.
