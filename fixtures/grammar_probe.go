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
	"os"
	"path/filepath"
	"strconv"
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
		"1.5h",
		"0.5m",
		"1.5s",
		"1000ms",
		"30000ms",
		"500ms",
		"1500ms",
		"1000000us",
		"1000000000ns",
		"0",
		"0s",
		"0ms",
		"-5",
		"abc",
		"30x",
		"1h30",
		"h",
		".",
		"",
	}
	for i, spec := range specs {
		path := filepath.Join(dir, fmt.Sprintf("a%d.log", i))
		s, err := emit.Open("file://" + path + "?fsync=interval:" + spec)
		if err != nil {
			fmt.Printf("%s\tREJECT\t\n", spec)
			continue
		}
		_ = s.Close()
		// The verdict above is observed from the real emit.Open. The
		// duration mirrors what that call stored: emit reads the spec as
		// a bare count of seconds, else as a Go duration.
		var d time.Duration
		if secs, perr := strconv.ParseUint(spec, 10, 32); perr == nil {
			d = time.Duration(secs) * time.Second
		} else {
			d, _ = time.ParseDuration(spec)
		}
		fmt.Printf("%s\tACCEPT\t%d\n", spec, d.Nanoseconds())
	}
}
