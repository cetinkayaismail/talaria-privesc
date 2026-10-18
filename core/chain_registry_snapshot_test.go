package core

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"talaria/internal/testutil"
)

type chainRegistryEntry struct {
	Index      int    `json:"index"`
	StructName string `json:"struct_name"`
}

type chainRegistryGolden struct {
	Count  int                  `json:"count"`
	Chains []chainRegistryEntry `json:"chains"`
}

type chainCoverageGapGolden struct {
	TotalChains            int      `json:"total_chains"`
	FullyCoveredChains     []string `json:"fully_covered_chains"`
	PositiveOnlyOffenders  []string `json:"positive_only_offenders"`
	UntestedInUnitSuite    []string `json:"untested_in_unit_suite_offenders"`
	TotalOffenderCount     int      `json:"total_offender_count"`
	ScheduledResolutionRef string   `json:"scheduled_resolution_ref"`
}

// TestT0_3_4_ChainRegistrySnapshot pins the 52 registered attack-chain struct names,
// registration order, and count (T0.3.4).
func TestT0_3_4_ChainRegistrySnapshot(t *testing.T) {
	if len(registeredChains) != 52 {
		t.Fatalf("T0.3.4: expected 52 registered chains, got %d", len(registeredChains))
	}

	snap := chainRegistryGolden{
		Count:  len(registeredChains),
		Chains: make([]chainRegistryEntry, 0, len(registeredChains)),
	}
	seen := make(map[string]bool, len(registeredChains))
	for i, c := range registeredChains {
		name := strings.TrimPrefix(fmt.Sprintf("%T", c), "*core.")
		if name == "" {
			t.Errorf("T0.3.4: chain[%d] resolved to empty struct name", i)
		}
		if seen[name] {
			t.Errorf("T0.3.4: duplicate chain struct %q at index %d", name, i)
		}
		seen[name] = true
		snap.Chains = append(snap.Chains, chainRegistryEntry{
			Index:      i,
			StructName: name,
		})
	}

	goldenPath := filepath.Join(testutil.RepoRoot(t), "testdata", "golden", "chain_registry.golden.json")
	testutil.AssertGoldenJSON(t, goldenPath, snap)
}

// TestT0_3_5_ChainPositiveAndNegativeTestCoverageAudit scans core/intelligence_test.go
// to verify which chains have dedicated positive and negative unit test assertions,
// pinning the known-gap offender list for resolution in M09 (T0.3.5).
func TestT0_3_5_ChainPositiveAndNegativeTestCoverageAudit(t *testing.T) {
	repoRoot := testutil.RepoRoot(t)
	intelTestPath := filepath.Join(repoRoot, "core", "intelligence_test.go")
	data, err := os.ReadFile(intelTestPath)
	if err != nil {
		t.Fatalf("T0.3.5: failed to read %s: %v", intelTestPath, err)
	}
	src := string(data)

	var fullyCovered, posOnly, untested []string
	for _, c := range registeredChains {
		name := strings.TrimPrefix(fmt.Sprintf("%T", c), "*core.")
		idx := strings.Index(src, "&"+name+"{}")
		if idx == -1 {
			untested = append(untested, name)
			continue
		}

		// Inspect the window following the struct instantiation for positive and negative checks.
		window := src[idx:]
		if len(window) > 1600 {
			window = window[:1600]
		}
		hasPos := strings.Contains(window, "!= 1") || strings.Contains(window, "posResults")
		hasNeg := strings.Contains(window, "!= 0") || strings.Contains(window, "negResults")

		if hasPos && hasNeg {
			fullyCovered = append(fullyCovered, name)
		} else {
			posOnly = append(posOnly, name)
		}
	}

	snap := chainCoverageGapGolden{
		TotalChains:            len(registeredChains),
		FullyCoveredChains:     fullyCovered,
		PositiveOnlyOffenders:  posOnly,
		UntestedInUnitSuite:    untested,
		TotalOffenderCount:     len(posOnly) + len(untested),
		ScheduledResolutionRef: "M09 (T2.2.2/T2.2.3)",
	}

	goldenPath := filepath.Join(repoRoot, "testdata", "golden", "chain_coverage_gaps.golden.json")
	testutil.AssertGoldenJSON(t, goldenPath, snap)
}
