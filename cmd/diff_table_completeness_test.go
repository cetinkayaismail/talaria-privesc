package cmd

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"talaria/core"
	"talaria/internal/testutil"
)

type diffTableRow struct {
	Index         string
	Section       string
	ElementType   string
	CmdRule       string
	CoreRule      string
	CanonicalRule string
	FixtureTally  string
	Status        string
}

func parseM03DiffTable(t *testing.T, path string) map[string]diffTableRow {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("T1.0.9: read %s: %v", path, err)
	}
	rows := make(map[string]diffTableRow)
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "|") || !strings.HasSuffix(line, "|") {
			continue
		}
		// Split markdown row while respecting escaped `\|` inside rules.
		placeholder := "\x00PIPE\x00"
		escaped := strings.ReplaceAll(line, `\|`, placeholder)
		parts := strings.Split(strings.Trim(escaped, "|"), "|")
		if len(parts) != 8 {
			continue
		}
		for i := range parts {
			parts[i] = strings.TrimSpace(strings.ReplaceAll(parts[i], placeholder, `|`))
		}
		if parts[0] == "#" || strings.HasPrefix(parts[0], ":") {
			continue
		}
		sec := strings.Trim(parts[1], "`")
		rows[sec] = diffTableRow{
			Index:         parts[0],
			Section:       sec,
			ElementType:   strings.Trim(parts[2], "`"),
			CmdRule:       parts[3],
			CoreRule:      parts[4],
			CanonicalRule: parts[5],
			FixtureTally:  parts[6],
			Status:        parts[7],
		}
	}
	return rows
}

// TestT1_0_9_DiffTableCompleteness verifies via reflection over models.ScanReport that every
// finding section appears in docs/refactor/M03-diff-table.md with both legacy rules, the
// canonical D1 rule, and verified fixture tallies (T1.0.9).
func TestT1_0_9_DiffTableCompleteness(t *testing.T) {
	root := testutil.RepoRoot(t)
	tablePath := filepath.Join(root, "docs", "refactor", "M03-diff-table.md")
	rows := parseM03DiffTable(t, tablePath)

	fixture := testutil.NewDeterministicReport()
	rt := reflect.TypeOf(*fixture)

	var expectedSections []string
	for i := 0; i < rt.NumField(); i++ {
		ft := rt.Field(i)
		if !ft.IsExported() || ft.Type.Kind() == reflect.String || ft.Type.Kind() == reflect.Bool {
			continue
		}
		expectedSections = append(expectedSections, ft.Name)

		row, ok := rows[ft.Name]
		if !ok {
			t.Errorf("T1.0.9: ScanReport section %q is missing from docs/refactor/M03-diff-table.md", ft.Name)
			continue
		}
		if row.CmdRule == "" || row.CoreRule == "" || row.CanonicalRule == "" || row.Status == "" {
			t.Errorf("T1.0.9: section %q has empty rule/status column in diff table: %+v", ft.Name, row)
		}

		// Verify live legacy cmd and core CTF tallies match the documented row.
		isolated := isolateSingleSectionReport(fixture, i, false)
		cmdC, cmdH, cmdM := countFindingsBySeverity(isolated)
		coreTally, _ := runCorePrintSummary(t, isolated, core.ModeCTF)

		wantPrefix := fmt.Sprintf("`%d/%d/%d` → `%d/%d/%d` →",
			cmdC, cmdH, cmdM, coreTally.Critical, coreTally.High, coreTally.Medium)
		if !strings.HasPrefix(row.FixtureTally, wantPrefix) {
			t.Errorf("T1.0.9: section %q documented tally %q does not start with live legacy prefix %q",
				ft.Name, row.FixtureTally, wantPrefix)
		}
	}

	if len(rows) != len(expectedSections) {
		t.Fatalf("T1.0.9: expected %d sections in M03 diff table, got %d", len(expectedSections), len(rows))
	}
}
