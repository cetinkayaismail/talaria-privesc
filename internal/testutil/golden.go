package testutil

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

var (
	// updateGolden controls whether golden files are written on disk.
	// Plain `go test` runs keep this false so goldens are never silently rewritten (T0.2.6).
	updateGolden = flag.Bool("update", false, "explicitly update golden files on disk")
	goldenMu     sync.RWMutex
)

const maxDiffLines = 12

// UpdateGoldenEnabled reports whether the explicit -update test flag was provided.
func UpdateGoldenEnabled() bool {
	goldenMu.RLock()
	defer goldenMu.RUnlock()
	return updateGolden != nil && *updateGolden
}

// setUpdateGoldenForTest temporarily overrides the -update flag state inside unit tests
// verifying the golden helper itself (T0.2.6) and returns a restore callback.
func setUpdateGoldenForTest(enabled bool) func() {
	goldenMu.Lock()
	prev := *updateGolden
	*updateGolden = enabled
	goldenMu.Unlock()
	return func() {
		goldenMu.Lock()
		*updateGolden = prev
		goldenMu.Unlock()
	}
}

// CompareGoldenFile compares got against the golden file at goldenPath.
// It writes to goldenPath ONLY when UpdateGoldenEnabled() is true (-update flag).
func CompareGoldenFile(goldenPath string, got []byte) error {
	return compareOrUpdateGolden(goldenPath, got, UpdateGoldenEnabled())
}

func compareOrUpdateGolden(goldenPath string, got []byte, allowUpdate bool) error {
	cleanPath := filepath.Clean(goldenPath)
	if cleanPath == "." || cleanPath == "" {
		return errors.New("golden path must not be empty")
	}

	if allowUpdate {
		if err := os.MkdirAll(filepath.Dir(cleanPath), 0700); err != nil {
			return fmt.Errorf("create golden directory for %s: %w", cleanPath, err)
		}
		if err := os.WriteFile(cleanPath, got, 0600); err != nil {
			return fmt.Errorf("write golden file %s: %w", cleanPath, err)
		}
		return nil
	}

	want, err := os.ReadFile(cleanPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("golden file %s does not exist (re-run with -update to create): %w", cleanPath, err)
		}
		return fmt.Errorf("read golden file %s: %w", cleanPath, err)
	}

	if bytes.Equal(want, got) {
		return nil
	}

	return fmt.Errorf("golden mismatch for %s (re-run with -update only if intentional):\n%s",
		cleanPath, FormatLineDiff(string(want), string(got)))
}

// AssertGoldenBytes asserts that got matches the golden file at goldenPath.
func AssertGoldenBytes(t testing.TB, goldenPath string, got []byte) {
	t.Helper()
	if err := CompareGoldenFile(goldenPath, got); err != nil {
		t.Fatalf("%v", err)
	}
}

// AssertGoldenText normalizes got with opts and asserts that it matches goldenPath.
func AssertGoldenText(t testing.TB, goldenPath string, got string, opts ...NormalizeOptions) {
	t.Helper()
	normalized := NormalizeText(got, opts...)
	AssertGoldenBytes(t, goldenPath, []byte(normalized))
}

// AssertGoldenJSON marshals v with stable 2-space indentation, normalizes nondeterministic
// tokens when opts are provided, and asserts that it matches goldenPath.
func AssertGoldenJSON(t testing.TB, goldenPath string, v any, opts ...NormalizeOptions) {
	t.Helper()
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatalf("failed to marshal golden JSON for %s: %v", goldenPath, err)
	}
	raw = append(raw, '\n')
	if len(opts) > 0 {
		raw = NormalizeBytes(raw, opts...)
	}
	AssertGoldenBytes(t, goldenPath, raw)
}

// FormatLineDiff produces a compact, bounded line-by-line diff summary between want and got.
func FormatLineDiff(want, got string) string {
	wantLines := strings.Split(want, "\n")
	gotLines := strings.Split(got, "\n")
	maxLen := len(wantLines)
	if len(gotLines) > maxLen {
		maxLen = len(gotLines)
	}

	var b strings.Builder
	diffs := 0
	for i := 0; i < maxLen; i++ {
		var wLine, gLine string
		hasW := i < len(wantLines)
		hasG := i < len(gotLines)
		if hasW {
			wLine = wantLines[i]
		}
		if hasG {
			gLine = gotLines[i]
		}
		if hasW && hasG && wLine == gLine {
			continue
		}
		diffs++
		if diffs <= maxDiffLines {
			fmt.Fprintf(&b, "line %d:\n  - want: %q\n  + got : %q\n", i+1, wLine, gLine)
		}
	}
	if diffs > maxDiffLines {
		fmt.Fprintf(&b, "... (%d additional differing lines omitted)\n", diffs-maxDiffLines)
	}
	return b.String()
}
