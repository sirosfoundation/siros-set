//go:build ignore

// Probe: run each fsync spec through go-siros-set's real emit.Open and
// report what the Go implementation does with it. The output is
// go_grammar_verdicts.tsv, which tests/fsync_grammar.rs asserts against,
// so the shared destination grammar stays shared.
//
//	go run grammar_probe.go > go_grammar_verdicts.tsv
//
// Build-tagged out of the fixtures module: it needs a go-siros-set
// release carrying emit.Open, which gen.go pinned v0.1.0 predates.
package main

import (
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/sirosfoundation/go-siros-set/emit"
)

func main() {
	dir, _ := os.MkdirTemp("", "probe")
	defer func() { _ = os.RemoveAll(dir) }()
	specs := []string{
		"30",
		"90",
		"30s",
		"2m",
		"1h",
		"1h30m",
		"2m30s",
		"1h0m30s",
		"1h30m45s",
		"1h0m0.5s",
		"1.5h",
		"0.5m",
		"1.5s",
		"0.25h",
		".5s",
		"5.s",
		"1.0000000000000000000000000000000000000000s",
		"1.0000000000000000005s",
		"1.9999999999999999999s",
		"0.0000000005s",
		"0.000000001s",
		"0.1ns",
		"1000ms",
		"30000ms",
		"500ms",
		"1500ms",
		"1000000us",
		"1000000µs",
		"1000000μs",
		"1µs",
		"1μs",
		"1000000000ns",
		"1ns",
		"0",
		"0s",
		"0ms",
		"-30s",
		"-0s",
		"4294967295",
		"4294967296",
		"5000000000",
		"99999999999999999999",
		"2562047h",
		"2562048h",
		"5124096h",
		"3000000h",
		"2562047h47m16.854775807s",
		"9223372036854775807ns",
		"9223372036854775808ns",
		"9223372036854775807s",
		"abc",
		"30x",
		"1h30",
		"h",
		"s",
		".",
		"1.2.3s",
		"",
		"1e3s",
		"1hs",
		"30S",
		"1H",
		"%2B30s",
		"%2B1h30m",
		"%2D30s",
		"%2B30",
		"+30",
		"3%30s",
		"30%73",
		"1h%33%30m",
		"%33%30",
		"%ZZ",
		"30%",
		"%2",
		"%20",
		"%2B0s",
		"always",
	}
	for i, spec := range specs {
		path := filepath.Join(dir, fmt.Sprintf("a%d.log", i))
		s, err := emit.Open("file://" + path + "?fsync=interval:" + spec)
		if err != nil {
			fmt.Printf("%s\tREJECT\t\t\n", spec)
			continue
		}
		_ = s.Close()
		// The verdict above is observed from the real emit.Open. The
		// duration mirrors what that call stored: emit reads the spec as
		// a bare count of seconds, else as a Go duration.
		//
		// Read the spec back out of the URL rather than using the string
		// we put in. emit receives the query value *decoded*, so for
		// interval:%2B30s it parses "+30s" and gets 30s, while the raw
		// text parses as nothing at all. Deriving this column from the
		// raw spec reported 0 for every percent-encoded case.
		raw := ""
		if u, uerr := url.Parse("file://" + path + "?fsync=interval:" + spec); uerr == nil {
			raw = u.Query().Get("fsync")
		}
		// A malformed escape makes Go drop the whole pair, so fsync is
		// absent and the policy is "always" - not an interval of zero.
		// The mode has to be reported, or a reader cannot tell the two
		// apart from the duration alone.
		if raw == "" || raw == "always" {
			fmt.Printf("%s\tACCEPT\talways\t\n", spec)
			continue
		}
		decoded := strings.TrimPrefix(raw, "interval:")
		var d time.Duration
		if secs, perr := strconv.ParseUint(decoded, 10, 32); perr == nil {
			d = time.Duration(secs) * time.Second
		} else {
			d, _ = time.ParseDuration(decoded)
		}
		fmt.Printf("%s\tACCEPT\tinterval\t%d\n", spec, d.Nanoseconds())
	}
}
