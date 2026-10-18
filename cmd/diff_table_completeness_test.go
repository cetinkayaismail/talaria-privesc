package cmd

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"talaria/internal/testutil"
	"talaria/models"
	"talaria/scanners"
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

		// Verify documented legacy cmd, legacy core, and canonical D1 CTF tallies match the table row.
		isolated := isolateSingleSectionReport(fixture, i, false)
		cmdC, cmdH, cmdM := legacyCmdCountOnly(isolated)
		coreC, coreH, coreM := legacyCoreCountOnly(isolated)
		d1C, d1H, d1M := models.CountFindingsBySeverity(isolated)

		wantPrefix := fmt.Sprintf("`%d/%d/%d` → `%d/%d/%d` → **`%d/%d/%d`**",
			cmdC, cmdH, cmdM, coreC, coreH, coreM, d1C, d1H, d1M)
		if !strings.HasPrefix(row.FixtureTally, wantPrefix) {
			t.Errorf("T1.0.9: section %q documented tally %q does not start with live prefix %q",
				ft.Name, row.FixtureTally, wantPrefix)
		}
	}

	if len(rows) != len(expectedSections) {
		t.Fatalf("T1.0.9: expected %d sections in M03 diff table, got %d", len(expectedSections), len(rows))
	}
}

// TestT1_0_8_NoUnintentionalUnknownSeverityInFixture verifies that no fixture finding in a
// risk-bearing section normalizes to UNKNOWN unintentionally (only the explicit "" and "unknown"
// boundary test variants from T0.1.5 may normalize to UNKNOWN) (T1.0.8).
func TestT1_0_8_NoUnintentionalUnknownSeverityInFixture(t *testing.T) {
	fixture := testutil.NewDeterministicReport()
	rv := reflect.ValueOf(fixture).Elem()
	rt := rv.Type()

	for i := 0; i < rt.NumField(); i++ {
		ft := rt.Field(i)
		sf := rv.Field(i)
		if !ft.IsExported() || sf.Kind() != reflect.Slice || sf.Len() == 0 {
			continue
		}
		elemType := sf.Type().Elem()
		if elemType.Kind() != reflect.Struct {
			continue
		}
		riskField := ""
		if _, ok := elemType.FieldByName("RiskLevel"); ok {
			riskField = "RiskLevel"
		} else if _, ok := elemType.FieldByName("RiskSummary"); ok {
			riskField = "RiskSummary"
		}
		if riskField == "" {
			continue
		}
		for j := 0; j < sf.Len(); j++ {
			raw := sf.Index(j).FieldByName(riskField).String()
			sev := models.NormalizeSeverity(raw)
			if sev == models.SeverityUnknown && raw != "" && raw != "unknown" {
				t.Errorf("T1.0.8: section %s[%d] has unintentional UNKNOWN severity from %q", ft.Name, j, raw)
			}
		}
	}
}

// TestT1_0_4_DifferentialSeededRandomReportsMatchesDocumentedDeltaSet generates 1,000 seeded
// random ScanReport instances and verifies that every disagreement between legacy cmd, legacy
// core, and canonical D1 belongs strictly to the documented F4/D1 delta set (T1.0.4).
func TestT1_0_4_DifferentialSeededRandomReportsMatchesDocumentedDeltaSet(t *testing.T) {
	root := testutil.RepoRoot(t)
	rows := parseM03DiffTable(t, filepath.Join(root, "docs", "refactor", "M03-diff-table.md"))

	fixture := testutil.NewDeterministicReport()
	rt := reflect.TypeOf(*fixture)
	var sectionIndices []int
	for i := 0; i < rt.NumField(); i++ {
		ft := rt.Field(i)
		if ft.IsExported() && ft.Type.Kind() != reflect.String && ft.Type.Kind() != reflect.Bool {
			sectionIndices = append(sectionIndices, i)
		}
	}

	riskPool := []string{"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "high", "HIGH (confirmed)", "", "unknown", "NOT HIGH"}
	seed := uint64(0x54414c4152494133)
	nextRand := func() uint64 {
		seed ^= seed << 13
		seed ^= seed >> 7
		seed ^= seed << 17
		return seed
	}

	disagreements := 0
	for iter := 0; iter < 1000; iter++ {
		fIdx := sectionIndices[int(nextRand()%uint64(len(sectionIndices)))]
		ft := rt.Field(fIdx)
		riskStr := riskPool[int(nextRand()%uint64(len(riskPool)))]
		isDang := (nextRand() & 1) == 1
		auditMode := (nextRand() & 2) != 0

		rep := buildRandomSingleSectionReport(ft, fIdx, riskStr, isDang, auditMode, nextRand())
		cmdC, cmdH, cmdM := legacyCmdCountOnly(rep)
		coreC, coreH, coreM := legacyCoreCountOnly(rep)
		d1C, d1H, d1M := models.CountFindingsBySeverity(rep)

		cmdT := severityTally{cmdC, cmdH, cmdM}
		coreT := severityTally{coreC, coreH, coreM}
		d1T := severityTally{d1C, d1H, d1M}

		if cmdT == coreT && cmdT == d1T {
			continue
		}
		disagreements++
		row := rows[ft.Name]
		// If the section is marked IDENTICAL in the diff table, all three counters must agree unless
		// the synthetic input exercises a string normalization edge case ("high", "HIGH (confirmed)", "NOT HIGH").
		isNormEdge := riskStr == "high" || riskStr == "HIGH (confirmed)" || riskStr == "NOT HIGH"
		if strings.HasPrefix(row.Status, "IDENTICAL") && !isNormEdge {
			t.Fatalf("T1.0.4: unexpected disagreement on IDENTICAL section %q (iter=%d, risk=%q, isDang=%v): cmd=%+v core=%+v d1=%+v",
				ft.Name, iter, riskStr, isDang, cmdT, coreT, d1T)
		}
		// Cmd vs D1 may only disagree on DockerSockets, TmpfilesD, or string normalization edge cases.
		if cmdT != d1T && ft.Name != "DockerSockets" && ft.Name != "TmpfilesD" && !isNormEdge {
			t.Fatalf("T1.0.4: unexpected cmd vs D1 disagreement on section %q (iter=%d, risk=%q, isDang=%v): cmd=%+v d1=%+v",
				ft.Name, iter, riskStr, isDang, cmdT, d1T)
		}
	}
	if disagreements == 0 {
		t.Fatal("T1.0.4: expected seeded random reports to exercise F4/D1 disagreements")
	}
}

func buildRandomSingleSectionReport(ft reflect.StructField, fieldIdx int, risk string, isDang, auditMode bool, rnd uint64) *models.ScanReport {
	r := &models.ScanReport{AuditMode: auditMode}
	rv := reflect.ValueOf(r).Elem()
	if ft.Type.Kind() == reflect.Ptr {
		ptr := reflect.New(ft.Type.Elem())
		setRandomElemFields(ptr.Elem(), risk, isDang, rnd)
		rv.Field(fieldIdx).Set(ptr)
		return r
	}
	elem := reflect.New(ft.Type.Elem()).Elem()
	setRandomElemFields(elem, risk, isDang, rnd)
	sl := reflect.MakeSlice(ft.Type, 1, 1)
	sl.Index(0).Set(elem)
	rv.Field(fieldIdx).Set(sl)
	return r
}

func setRandomElemFields(elem reflect.Value, risk string, isDang bool, rnd uint64) {
	if df := elem.FieldByName("IsDangerous"); df.IsValid() && df.CanSet() {
		df.SetBool(isDang)
	}
	if rf := elem.FieldByName("RiskLevel"); rf.IsValid() && rf.CanSet() {
		rf.SetString(risk)
	}
	if sf := elem.FieldByName("RiskSummary"); sf.IsValid() && sf.CanSet() {
		sf.SetString(risk)
	}
	if ww := elem.FieldByName("IsWorldWritable"); ww.IsValid() && ww.CanSet() {
		ww.SetBool((rnd & 4) != 0)
	}
	if cw := elem.FieldByName("CanWrite"); cw.IsValid() && cw.CanSet() {
		cw.SetBool((rnd & 8) != 0)
	}
	if np := elem.FieldByName("NoPassword"); np.IsValid() && np.CanSet() {
		np.SetBool((rnd & 16) != 0)
	}
	if vf := elem.FieldByName("Vulnerabilities"); vf.IsValid() && vf.CanSet() {
		ps := "unpatched"
		if (rnd & 32) != 0 {
			ps = "likely_patched"
		}
		sub := scanners.KernelVulnerability{CVE: "CVE-RND", IsCritical: (rnd & 64) != 0, PatchStatus: ps}
		vf.Set(reflect.ValueOf([]scanners.KernelVulnerability{sub}))
	}
}

var (
	legacyCmdOmitted = map[string]bool{"DockerSockets": true, "TmpfilesD": true, "SecretContent": true}
	legacyUncondRisk = map[string]bool{
		"Secrets": true, "HistorySecrets": true, "NetworkConnections": true, "Logrotate": true,
		"EnvFileResults": true, "SudoersDropin": true, "ShellRC": true, "AtJobs": true,
		"Fstab": true, "SnapAudit": true, "GitHooks": true, "Xinetd": true,
		"DockerSockets": true, "TmpfilesD": true,
	}
	legacyGuardedRisk = map[string]bool{
		"SudoTokens": true, "Writeable": true, "Wildcards": true, "PythonHijack": true,
		"ELFRPathResults": true, "ProcEnvResults": true, "MountResults": true, "UdevResults": true,
		"CronDirResults": true, "LDNSSResults": true, "ModprobeResults": true, "CloudMetaResults": true,
		"VenvWrapResults": true, "SystemdOverrides": true, "PAMResults": true, "SysctlResults": true,
		"SubUIDResults": true, "Packages": true, "KernelConfig": true, "AuditdResults": true,
	}
)

// legacyCmdCountOnly preserves the pre-M03.3 cmd/report.go countFindingsBySeverity algorithm
// so differential tests (T1.0.4, T1.0.9) continue to verify the F4/D1 delta set after M03.3.
func legacyCmdCountOnly(r *models.ScanReport) (int, int, int) {
	c, h, m := 0, 0, 0
	addSubstr := func(risk string) {
		switch {
		case strings.Contains(strings.ToUpper(risk), "CRITICAL"):
			c++
		case strings.Contains(strings.ToUpper(risk), "HIGH"):
			h++
		case strings.Contains(strings.ToUpper(risk), "MEDIUM"):
			m++
		}
	}
	rv := reflect.ValueOf(r).Elem()
	rt := rv.Type()
	for i := 0; i < rt.NumField(); i++ {
		name := rt.Field(i).Name
		if legacyCmdOmitted[name] {
			continue
		}
		c1, h1, m1 := legacyCmdFieldCount(r, name, rv.Field(i), addSubstr)
		c += c1
		h += h1
		m += m1
	}
	return c, h, m
}

func legacyCmdFieldCount(r *models.ScanReport, name string, fv reflect.Value, addSubstr func(string)) (int, int, int) {
	c := 0
	switch name {
	case "SudoPrivileges", "NFSExports", "FilePermissions", "Vulnerabilities":
		return legacyCmdSpecialSection(r, name)
	case "PtraceScope":
		if r.PtraceScope != nil && r.PtraceScope.IsDangerous {
			c++
		}
	default:
		if fv.Kind() != reflect.Slice {
			return 0, 0, 0
		}
		for j := 0; j < fv.Len(); j++ {
			el := fv.Index(j)
			if legacyUncondRisk[name] {
				addSubstr(el.FieldByName("RiskLevel").String())
			} else if legacyGuardedRisk[name] {
				if el.FieldByName("IsDangerous").Bool() {
					addSubstr(el.FieldByName("RiskLevel").String())
				}
			} else if df := el.FieldByName("IsDangerous"); df.IsValid() && df.Bool() {
				c++
			}
		}
	}
	return c, 0, 0
}

func legacyCmdSpecialSection(r *models.ScanReport, name string) (int, int, int) {
	var single models.ScanReport
	single.AuditMode = r.AuditMode
	c, h, m := 0, 0, 0
	switch name {
	case "SudoPrivileges":
		single.SudoPrivileges = r.SudoPrivileges
	case "NFSExports":
		single.NFSExports = r.NFSExports
	case "FilePermissions":
		for _, f := range r.FilePermissions {
			if f.IsDangerous {
				c++
			} else if f.IsWorldWritable || f.CanWrite {
				h++
			}
		}
		return c, h, 0
	case "Vulnerabilities":
		single.Vulnerabilities = r.Vulnerabilities
		return models.CountFindingsBySeverity(&single)
	}
	addSubstr := func(risk string) {
		switch {
		case strings.Contains(strings.ToUpper(risk), "CRITICAL"):
			c++
		case strings.Contains(strings.ToUpper(risk), "HIGH"):
			h++
		case strings.Contains(strings.ToUpper(risk), "MEDIUM"):
			m++
		}
	}
	for _, s := range single.SudoPrivileges {
		if s.HasLDPreload || s.IsDangerous {
			c++
		} else if s.NoPassword {
			h++
		} else {
			addSubstr(s.RiskLevel)
		}
	}
	for _, n := range single.NFSExports {
		if n.HasNoRootSquash {
			c++
		} else {
			addSubstr(n.RiskSummary)
		}
	}
	return c, h, m
}

// legacyCoreCountOnly preserves the pre-M03.3 core/reporting.go PrintSummary counting algorithm
// so differential tests (T1.0.4, T1.0.9) continue to verify the F4/D1 delta set after M03.3.
func legacyCoreCountOnly(r *models.ScanReport) (int, int, int) {
	c, h, m := 0, 0, 0
	countRisk := func(level string) {
		switch strings.ToUpper(level) {
		case "CRITICAL":
			c++
		case "HIGH":
			h++
		case "MEDIUM":
			m++
		}
	}
	rv := reflect.ValueOf(r).Elem()
	rt := rv.Type()
	for i := 0; i < rt.NumField(); i++ {
		name := rt.Field(i).Name
		if name == "SecretContent" {
			continue
		}
		c1, h1, m1 := legacyCoreFieldCount(r, name, rv.Field(i), countRisk)
		c += c1
		h += h1
		m += m1
	}
	return c, h, m
}

func legacyCoreFieldCount(r *models.ScanReport, name string, fv reflect.Value, countRisk func(string)) (int, int, int) {
	c, h, m := 0, 0, 0
	switch name {
	case "Writeable":
		for _, w := range r.Writeable {
			switch w.RiskLevel {
			case "CRITICAL":
				c++
			case "HIGH":
				h++
			case "MEDIUM":
				m++
			}
		}
	case "SudoPrivileges", "NFSExports", "FilePermissions", "Vulnerabilities":
		return legacyCoreSpecialSection(r, name, countRisk)
	case "PtraceScope":
		if r.PtraceScope != nil && r.PtraceScope.IsDangerous {
			c++
		}
	default:
		if fv.Kind() != reflect.Slice {
			return 0, 0, 0
		}
		for j := 0; j < fv.Len(); j++ {
			el := fv.Index(j)
			if legacyUncondRisk[name] || name == "SudoTokens" || name == "KernelConfig" {
				countRisk(el.FieldByName("RiskLevel").String())
			} else if legacyGuardedRisk[name] {
				if el.FieldByName("IsDangerous").Bool() {
					countRisk(el.FieldByName("RiskLevel").String())
				}
			} else if df := el.FieldByName("IsDangerous"); df.IsValid() && df.Bool() {
				c++
			}
		}
	}
	return c, h, m
}

func legacyCoreSpecialSection(r *models.ScanReport, name string, countRisk func(string)) (int, int, int) {
	c, h, m := 0, 0, 0
	switch name {
	case "SudoPrivileges":
		for _, s := range r.SudoPrivileges {
			if s.HasLDPreload || s.IsDangerous {
				c++
			} else if s.NoPassword {
				h++
			}
		}
	case "NFSExports":
		for _, n := range r.NFSExports {
			if n.HasNoRootSquash {
				c++
			} else {
				countRisk(n.RiskSummary)
			}
		}
	case "FilePermissions":
		for _, s := range r.FilePermissions {
			if s.IsDangerous {
				c++
			} else if s.CanWrite {
				h++
			}
		}
	case "Vulnerabilities":
		for _, s := range r.Vulnerabilities {
			if s.IsDangerous && !(s.Software == "Kernel" && r.AuditMode) {
				c++
			}
		}
	}
	return c, h, m
}

