// Fixture generator + reverse-verification harness for siros-set.
//
//   go run gen.go emit      → writes go_records.json (private JWK + records)
//   go run gen.go verify <file>  → verifies each JWS line with that JWK
package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"log/slog"
	"math/big"
	"os"

	"github.com/sirosfoundation/go-siros-set/emit"
	"github.com/sirosfoundation/go-siros-set/set"
)

type bufw struct{ bytes.Buffer }

func (w *bufw) Write(p []byte) (int, error) { return w.Buffer.Write(p) }

func b64u(b []byte) string {
	const tab = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	var out []byte
	for i := 0; i < len(b); i += 3 {
		var n uint32
		rem := len(b) - i
		n = uint32(b[i]) << 16
		if rem > 1 {
			n |= uint32(b[i+1]) << 8
		}
		if rem > 2 {
			n |= uint32(b[i+2])
		}
		out = append(out, tab[(n>>18)&63], tab[(n>>12)&63])
		if rem > 1 {
			out = append(out, tab[(n>>6)&63])
		}
		if rem > 2 {
			out = append(out, tab[n&63])
		}
	}
	return string(out)
}

func main() {
	mode := "emit"
	if len(os.Args) > 1 {
		mode = os.Args[1]
	}
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	jwk := map[string]any{
		"kty": "EC", "crv": "P-256",
		"x": b64u(priv.X.Bytes()), "y": b64u(priv.Y.Bytes()),
		"d": b64u(priv.D.Bytes()),
	}
	switch mode {
	case "emit":
		emitRecords(priv, jwk)
	case "verify":
		if len(os.Args) < 3 {
			fmt.Fprintln(os.Stderr, "usage: gen.go verify <jws-lines-file>")
			os.Exit(2)
		}
		// The fixture's key is the verifier: Rust records are signed with it.
		fixture, err := os.ReadFile("go_records.json")
		if err != nil {
			panic(err)
		}
		var f struct {
			PrivateJwk map[string]any `json:"private_jwk"`
		}
		if err := json.Unmarshal(fixture, &f); err != nil {
			panic(err)
		}
		verifyRecords(os.Args[2], keyFromJwk(f.PrivateJwk))
	default:
		fmt.Fprintln(os.Stderr, "unknown mode")
		os.Exit(2)
	}
}

func emitRecords(priv *ecdsa.PrivateKey, jwk map[string]any) {
	w := &bufw{}
	signer, err := set.NewSigner(priv, "ES256", "audit-key-1")
	if err != nil {
		panic(err)
	}
	e := emit.New("https://r2ps.siros.org", signer, emit.WithLogger(slog.New(slog.NewJSONHandler(w, nil))))
	if err := e.Emit(set.EventKeySign, map[string]any{"key_id": "k-1234"}); err != nil {
		panic(err)
	}
	if err := e.EmitWithSubject(set.EventWKAIssued, "client:alice", map[string]any{"wka_id": "w-1"}); err != nil {
		panic(err)
	}
	var records []map[string]any
	dec := json.NewDecoder(&w.Buffer)
	for dec.More() {
		var line map[string]any
		if err := dec.Decode(&line); err != nil {
			panic(err)
		}
		records = append(records, map[string]any{"jws": line["jws"]})
	}
	out := map[string]any{"private_jwk": jwk, "records": records}
	b, _ := json.Marshal(out)
	if err := os.WriteFile("go_records.json", b, 0o600); err != nil {
		panic(err)
	}
	fmt.Println("go_records.json written:", len(records), "records")
}

func keyFromJwk(m map[string]any) *ecdsa.PrivateKey {
	b64d := func(s string) []byte {
		const tab = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
		var out []byte
		for i := 0; i < len(s); i += 4 {
			var vals [4]byte
			for j := 0; j < 4 && i+j < len(s); j++ {
				c := s[i+j]
				switch {
				case c >= 'A' && c <= 'Z':
					vals[j] = c - 'A'
				case c >= 'a' && c <= 'z':
					vals[j] = c - 'a' + 26
				case c >= '0' && c <= '9':
					vals[j] = c - '0' + 52
				case c == '-':
					vals[j] = 62
				case c == '_':
					vals[j] = 63
				}
			}
			n := uint32(vals[0])<<18 | uint32(vals[1])<<12 | uint32(vals[2])<<6 | uint32(vals[3])
			out = append(out, byte(n>>16))
			if i+2 < len(s) {
				out = append(out, byte(n>>8))
			}
			if i+3 < len(s) {
				out = append(out, byte(n))
			}
		}
		return out
	}
	x := new(big.Int).SetBytes(b64d(m["x"].(string)))
	y := new(big.Int).SetBytes(b64d(m["y"].(string)))
	d := new(big.Int).SetBytes(b64d(m["d"].(string)))
	pub := ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}
	return &ecdsa.PrivateKey{PublicKey: pub, D: d}
}

func verifyRecords(path string, priv *ecdsa.PrivateKey) {
	data, err := os.ReadFile(path)
	if err != nil {
		panic(err)
	}
	n := 0
	for _, line := range bytes.Split(bytes.TrimSpace(data), []byte("\n")) {
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		rec, err := set.Parse(string(line), priv.Public())
		if err != nil {
			fmt.Printf("verify: FAIL %v\n", err)
			os.Exit(1)
		}
		prev := ""
		if rec.Prev != "" {
			prev = rec.Prev[:8]
		}
		fmt.Printf("verify: OK jti=%s prev=%s bseq=%d\n", rec.JTI, prev, rec.BlockSeq)
		n++
	}
	fmt.Printf("verify: %d records verified\n", n)
}
