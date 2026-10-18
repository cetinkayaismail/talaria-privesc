package testutil

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestT0_2_6_GoldenUpdateRequiresExplicitFlag verifies that a plain `go test` run
// never creates or rewrites golden files on disk unless `-update` is explicitly enabled (T0.2.6).
func TestT0_2_6_GoldenUpdateRequiresExplicitFlag(t *testing.T) {
	if UpdateGoldenEnabled() {
		t.Fatalf("T0.2.6: expected -update flag to be false by default during standard go test run")
	}

	tmpDir := t.TempDir()
	missingPath := filepath.Join(tmpDir, "nested", "missing_output.txt")

	// 1. Missing file with default update=false must error and MUST NOT create the file.
	err := CompareGoldenFile(missingPath, []byte("new content\n"))
	if err == nil {
		t.Fatal("T0.2.6: expected CompareGoldenFile on missing file with update=false to fail")
	}
	if _, statErr := os.Stat(missingPath); !os.IsNotExist(statErr) {
		t.Fatalf("T0.2.6: plain go test created missing golden file %s (stat err: %v)", missingPath, statErr)
	}

	// 2. Existing file with mismatched content and update=false must error and MUST NOT overwrite disk bytes.
	existingPath := filepath.Join(tmpDir, "existing_output.txt")
	originalBytes := []byte("canonical line 1\ncanonical line 2\n")
	if writeErr := os.WriteFile(existingPath, originalBytes, 0600); writeErr != nil {
		t.Fatalf("T0.2.6: failed to seed test file: %v", writeErr)
	}

	mutatedBytes := []byte("canonical line 1\ntampered line 2\n")
	err = CompareGoldenFile(existingPath, mutatedBytes)
	if err == nil {
		t.Fatal("T0.2.6: expected CompareGoldenFile on mismatched bytes to return an error")
	}
	if !strings.Contains(err.Error(), "line 2:") {
		t.Errorf("T0.2.6: expected diff output to pinpoint line 2, got: %v", err)
	}

	diskAfterFailedCompare, readErr := os.ReadFile(existingPath)
	if readErr != nil {
		t.Fatalf("T0.2.6: failed to read back file after mismatch: %v", readErr)
	}
	if !bytes.Equal(diskAfterFailedCompare, originalBytes) {
		t.Fatalf("T0.2.6: plain CompareGoldenFile silently modified golden file!\nwant: %q\ngot : %q",
			originalBytes, diskAfterFailedCompare)
	}

	// 3. Matching content with update=false succeeds without mutating the file.
	if matchErr := CompareGoldenFile(existingPath, originalBytes); matchErr != nil {
		t.Fatalf("T0.2.6: expected exact match to pass, got: %v", matchErr)
	}

	// 4. Explicit update=true creates/updates the file with 0600 permissions, and subsequent read-only check passes.
	restore := setUpdateGoldenForTest(true)
	defer restore()

	if !UpdateGoldenEnabled() {
		t.Fatal("T0.2.6: expected UpdateGoldenEnabled() to be true when explicitly enabled")
	}
	if updateErr := CompareGoldenFile(missingPath, mutatedBytes); updateErr != nil {
		t.Fatalf("T0.2.6: expected CompareGoldenFile with explicit -update to write file, got: %v", updateErr)
	}
	restore()

	info, statErr := os.Stat(missingPath)
	if statErr != nil {
		t.Fatalf("T0.2.6: expected updated file to exist: %v", statErr)
	}
	if perm := info.Mode().Perm(); perm != 0600 {
		t.Errorf("T0.2.6: expected golden file mode 0600, got %04o", perm)
	}
	if verifyErr := CompareGoldenFile(missingPath, mutatedBytes); verifyErr != nil {
		t.Fatalf("T0.2.6: expected read-only CompareGoldenFile to pass after explicit update: %v", verifyErr)
	}
}

// TestAssertGoldenTextAndJSONHelpers verifies AssertGoldenText and AssertGoldenJSON
// normalize nondeterministic tokens and match canonical golden files.
func TestAssertGoldenTextAndJSONHelpers(t *testing.T) {
	tmpDir := t.TempDir()
	textPath := filepath.Join(tmpDir, "report_text.txt")
	jsonPath := filepath.Join(tmpDir, "report_json.json")

	opts := NormalizeOptions{
		Hostnames: []string{"node-alpha"},
	}

	wantText := "Host: <HOSTNAME>\nTime: 2026-01-01T00:00:00Z\n"
	if err := os.WriteFile(textPath, []byte(wantText), 0600); err != nil {
		t.Fatalf("failed to write text fixture: %v", err)
	}

	gotText := "Host: node-alpha\nTime: 2026-10-18T10:22:52+03:00\n"
	AssertGoldenText(t, textPath, gotText, opts)

	sample := struct {
		Host string `json:"host"`
		Time string `json:"time"`
	}{
		Host: "node-alpha",
		Time: "2026-10-18T10:22:52Z",
	}

	wantJSON := "{\n  \"host\": \"<HOSTNAME>\",\n  \"time\": \"2026-01-01T00:00:00Z\"\n}\n"
	if err := os.WriteFile(jsonPath, []byte(wantJSON), 0600); err != nil {
		t.Fatalf("failed to write json fixture: %v", err)
	}

	AssertGoldenJSON(t, jsonPath, sample, opts)
}
