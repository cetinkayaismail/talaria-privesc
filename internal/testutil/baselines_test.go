package testutil

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func containsString(items []string, target string) bool {
	for _, s := range items {
		if s == target {
			return true
		}
	}
	return false
}

// TestT0_6_1_FunctionLengthBaselineInventory verifies that scripts/length_baseline.txt
// accurately tracks every production function > 80 lines without undocumented additions or growth (T0.6.1).
func TestT0_6_1_FunctionLengthBaselineInventory(t *testing.T) {
	repoRoot := RepoRoot(t)
	spans, err := ScanProductionFunctionsOverLimit(repoRoot, MaxFunctionLines)
	if err != nil {
		t.Fatalf("T0.6.1: ScanProductionFunctionsOverLimit failed: %v", err)
	}

	baselinePath := filepath.Join(repoRoot, "scripts", "length_baseline.txt")
	if UpdateGoldenEnabled() {
		content := FormatLengthBaseline(spans)
		if writeErr := os.WriteFile(baselinePath, []byte(content), 0600); writeErr != nil {
			t.Fatalf("T0.6.1: failed to write %s: %v", baselinePath, writeErr)
		}
	}

	baselineMap, err := ParseLengthBaseline(baselinePath)
	if err != nil {
		t.Fatalf("T0.6.1: ParseLengthBaseline(%s) failed: %v", baselinePath, err)
	}

	currentMap := make(map[string]FunctionSpan, len(spans))
	for _, s := range spans {
		currentMap[s.Key()] = s
		allowedLines, ok := baselineMap[s.Key()]
		if !ok {
			t.Errorf("T0.6.1: new function exceeds %d lines and is not in scripts/length_baseline.txt: %s (%d lines)",
				MaxFunctionLines, s.Key(), s.Lines)
			continue
		}
		if s.Lines > allowedLines {
			t.Errorf("T0.6.1: function %s grew from baseline %d lines to %d lines",
				s.Key(), allowedLines, s.Lines)
		}
	}

	for key, baseLines := range baselineMap {
		if _, stillOver := currentMap[key]; !stillOver {
			t.Errorf("T0.6.1: stale baseline entry %s (%d lines) is now <= %d lines or removed; delete it from scripts/length_baseline.txt",
				key, baseLines, MaxFunctionLines)
		}
	}
}

// TestT0_6_5_PackageImportGraphSnapshot verifies the package import graph baseline
// and architectural dependency boundaries across production packages (T0.6.5).
func TestT0_6_5_PackageImportGraphSnapshot(t *testing.T) {
	repoRoot := RepoRoot(t)
	snap, err := BuildImportGraphSnapshot(repoRoot)
	if err != nil {
		t.Fatalf("T0.6.5: BuildImportGraphSnapshot failed: %v", err)
	}

	snapshotPath := filepath.Join(repoRoot, "testdata", "import_graph_baseline.json")
	if UpdateGoldenEnabled() {
		raw, marshalErr := json.MarshalIndent(snap, "", "  ")
		if marshalErr != nil {
			t.Fatalf("T0.6.5: MarshalIndent failed: %v", marshalErr)
		}
		raw = append(raw, '\n')
		if writeErr := os.WriteFile(snapshotPath, raw, 0600); writeErr != nil {
			t.Fatalf("T0.6.5: WriteFile(%s) failed: %v", snapshotPath, writeErr)
		}
	}

	rawBaseline, err := os.ReadFile(snapshotPath)
	if err != nil {
		t.Fatalf("T0.6.5: failed to read %s (run with -update to materialize): %v", snapshotPath, err)
	}
	var baselineSnap ImportGraphSnapshot
	if err := json.Unmarshal(rawBaseline, &baselineSnap); err != nil {
		t.Fatalf("T0.6.5: invalid JSON in %s: %v", snapshotPath, err)
	}
	if baselineSnap.DocumentedViolation == "" {
		t.Errorf("T0.6.5: expected baseline snapshot to document pre-M04 talaria/models -> talaria/scanners violation")
	}

	// Enforce architectural package boundaries on live code.
	for _, pkg := range snap.Packages {
		switch pkg.Package {
		case "talaria/scanners":
			if containsString(pkg.DirectTalaria, "talaria/core") || containsString(pkg.DirectTalaria, "talaria/cmd") {
				t.Errorf("T0.6.5: forbidden import from talaria/scanners: %v", pkg.DirectTalaria)
			}
		case "talaria/core":
			if containsString(pkg.DirectTalaria, "talaria/cmd") {
				t.Errorf("T0.6.5: forbidden import from talaria/core: %v", pkg.DirectTalaria)
			}
		case "talaria/models":
			if containsString(pkg.DirectTalaria, "talaria/core") || containsString(pkg.DirectTalaria, "talaria/cmd") {
				t.Errorf("T0.6.5: forbidden import from talaria/models: %v", pkg.DirectTalaria)
			}
		}
	}
}
