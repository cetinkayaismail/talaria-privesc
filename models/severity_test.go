package models

import (
	"reflect"
	"testing"

	"talaria/scanners"
)

// TestT1_0_6_NormalizeSeverityTable verifies leading whole-word token normalization
// across all required boundary strings (T1.0.6, Decision D1).
func TestT1_0_6_NormalizeSeverityTable(t *testing.T) {
	cases := []struct {
		input string
		want  Severity
		str   string
	}{
		{"HIGH", SeverityHigh, "HIGH"},
		{"high", SeverityHigh, "HIGH"},
		{" High ", SeverityHigh, "HIGH"},
		{"HIGH (confirmed)", SeverityHigh, "HIGH"},
		{"HIGHLY", SeverityUnknown, "UNKNOWN"},
		{"NOT HIGH", SeverityUnknown, "UNKNOWN"},
		{"Critical – exploitable", SeverityCritical, "CRITICAL"},
		{"", SeverityUnknown, "UNKNOWN"},
		{"n/a", SeverityUnknown, "UNKNOWN"},
		{"CRITICAL", SeverityCritical, "CRITICAL"},
		{"critical", SeverityCritical, "CRITICAL"},
		{"MEDIUM", SeverityMedium, "MEDIUM"},
		{"medium (backported)", SeverityMedium, "MEDIUM"},
		{"LOW", SeverityLow, "LOW"},
		{"low", SeverityLow, "LOW"},
		{"INFO", SeverityInfo, "INFO"},
		{"info", SeverityInfo, "INFO"},
		{"unknown", SeverityUnknown, "UNKNOWN"},
		{"HIGH_RISK", SeverityUnknown, "UNKNOWN"},
	}

	for _, tc := range cases {
		got := NormalizeSeverity(tc.input)
		if got != tc.want {
			t.Errorf("T1.0.6: NormalizeSeverity(%q) = %v (%s), want %v (%s)",
				tc.input, got, got.String(), tc.want, tc.want.String())
		}
		if got.String() != tc.str {
			t.Errorf("T1.0.6: Severity(%v).String() = %q, want %q", got, got.String(), tc.str)
		}
	}
}

// TestT1_0_5_InformationalSectionsNeverCounted verifies that informational sections with no
// severity concept (SecretContent) never increment Critical, High, or Medium (T1.0.5).
func TestT1_0_5_InformationalSectionsNeverCounted(t *testing.T) {
	r := &ScanReport{
		SecretContent: []scanners.SensitiveContentResult{
			{Path: "/etc/app.conf", Snippet: "password=123"},
			{Path: "/opt/key.pem", Snippet: "PRIVATE KEY"},
		},
	}
	c, h, m := CountFindingsBySeverity(r)
	if c != 0 || h != 0 || m != 0 {
		t.Fatalf("T1.0.5: expected 0/0/0 for SecretContent, got %d/%d/%d", c, h, m)
	}
}

// TestT1_0_3_T1_0_7_SpecialAndDisagreementRules verifies the canonical D1 resolution on
// DockerSockets, TmpfilesD, Vulnerabilities, Writeable, KernelConfig, SudoTokens,
// FilePermissions, NFSExports, and SudoPrivileges (T1.0.3, T1.0.7).
func TestT1_0_3_T1_0_7_SpecialAndDisagreementRules(t *testing.T) {
	// 1. Omitted sections in legacy cmd (DockerSockets, TmpfilesD) are counted.
	rOmitted := &ScanReport{
		DockerSockets: []scanners.DockerSocketResult{
			{Path: "/var/run/docker.sock", RiskLevel: "CRITICAL", IsDangerous: true},
		},
		TmpfilesD: []scanners.TmpfilesResult{
			{Path: "/etc/tmpfiles.d/app.conf", RiskLevel: "HIGH (confirmed)", IsDangerous: true},
		},
	}
	if c, h, m := CountFindingsBySeverity(rOmitted); c != 1 || h != 1 || m != 0 {
		t.Fatalf("T1.0.3/T1.0.7 (DockerSockets+TmpfilesD): got %d/%d/%d, want 1/1/0", c, h, m)
	}

	// 2. IsDangerous FP guards preserved on Writeable, KernelConfig, SudoTokens.
	rGuarded := &ScanReport{
		Writeable:    []scanners.WriteableResult{{Path: "/tmp/a", RiskLevel: "CRITICAL", IsDangerous: false}, {Path: "/etc/a", RiskLevel: "HIGH", IsDangerous: true}},
		KernelConfig: []scanners.KernelConfigResult{{RiskLevel: "HIGH", IsDangerous: false}, {RiskLevel: "CRITICAL", IsDangerous: true}},
		SudoTokens:   []scanners.SudoTokenResult{{RiskLevel: "CRITICAL", IsDangerous: false}, {RiskLevel: "MEDIUM", IsDangerous: true}},
	}
	if c, h, m := CountFindingsBySeverity(rGuarded); c != 1 || h != 1 || m != 1 {
		t.Fatalf("T1.0.3/T1.0.7 (IsDangerous guards): got %d/%d/%d, want 1/1/1", c, h, m)
	}

	// 3. Vulnerabilities per-CVE PatchStatus == "likely_patched" and AuditMode kernel guard.
	rVuln := &ScanReport{
		AuditMode: false,
		Vulnerabilities: []scanners.VersionInfo{
			{
				Software:    "Kernel",
				IsDangerous: true,
				Vulnerabilities: []scanners.KernelVulnerability{
					{CVE: "CVE-2022-0847", IsCritical: true, PatchStatus: "unpatched"},
					{CVE: "CVE-2021-4034", IsCritical: true, PatchStatus: "likely_patched"},
					{CVE: "CVE-2020-0001", IsCritical: false, PatchStatus: "unpatched"},
				},
			},
			{
				Software:    "Sudo",
				IsDangerous: true,
				Vulnerabilities: []scanners.KernelVulnerability{
					{CVE: "CVE-2021-3156", IsCritical: true, PatchStatus: "unpatched"},
					{CVE: "CVE-2019-14287", IsCritical: true, PatchStatus: "likely_patched"},
				},
			},
		},
	}
	if c, h, m := CountFindingsBySeverity(rVuln); c != 2 || h != 0 || m != 1 {
		t.Fatalf("T1.0.3/T1.0.7 (Vulnerabilities CTF): got %d/%d/%d, want 2/0/1", c, h, m)
	}
	rVuln.AuditMode = true
	if c, h, m := CountFindingsBySeverity(rVuln); c != 1 || h != 0 || m != 1 {
		t.Fatalf("T1.0.3/T1.0.7 (Vulnerabilities AuditMode): got %d/%d/%d, want 1/0/1", c, h, m)
	}

	// 4. FilePermissions IsWorldWritable || CanWrite and SudoPrivileges RiskLevel fallthrough.
	rBranches := &ScanReport{
		FilePermissions: []scanners.FilePermissionResult{
			{Path: "/etc/shadow", IsDangerous: true},
			{Path: "/etc/world", IsWorldWritable: true},
			{Path: "/etc/groupw", CanWrite: true},
		},
		SudoPrivileges: []scanners.SudoPrivilegeResult{
			{Command: "/bin/sh", IsDangerous: true},
			{Command: "/usr/bin/id", NoPassword: true},
			{Command: "/usr/bin/less", RiskLevel: "MEDIUM"},
		},
	}
	if c, h, m := CountFindingsBySeverity(rBranches); c != 2 || h != 3 || m != 1 {
		t.Fatalf("T1.0.3/T1.0.7 (FilePermissions+SudoPrivileges): got %d/%d/%d, want 2/3/1", c, h, m)
	}
}

// TestT1_0_1_PerSectionCanonicalSeverityMatrix tests every section of ScanReport across
// {CRITICAL, HIGH, MEDIUM, LOW, INFO, lowercase, empty, "HIGH (confirmed)", unknown} (T1.0.1).
func TestT1_0_1_PerSectionCanonicalSeverityMatrix(t *testing.T) {
	variants := []struct {
		raw  string
		want Severity
	}{
		{"CRITICAL", SeverityCritical},
		{"HIGH", SeverityHigh},
		{"MEDIUM", SeverityMedium},
		{"LOW", SeverityLow},
		{"INFO", SeverityInfo},
		{"high", SeverityHigh},
		{"", SeverityUnknown},
		{"HIGH (confirmed)", SeverityHigh},
		{"unknown", SeverityUnknown},
	}

	rt := reflect.TypeOf(ScanReport{})
	for i := 0; i < rt.NumField(); i++ {
		ft := rt.Field(i)
		if !ft.IsExported() || ft.Type.Kind() == reflect.String || ft.Type.Kind() == reflect.Bool {
			continue
		}
		for _, v := range variants {
			r := buildSingleSectionVariantReport(ft, i, v.raw)
			c, h, m := CountFindingsBySeverity(r)
			verifySectionVariantTally(t, ft.Name, v.raw, v.want, c, h, m)
		}
	}
}

func buildSingleSectionVariantReport(ft reflect.StructField, fieldIdx int, rawRisk string) *ScanReport {
	r := &ScanReport{}
	rv := reflect.ValueOf(r).Elem()
	if ft.Type.Kind() == reflect.Ptr {
		ptr := reflect.New(ft.Type.Elem())
		populateVariantElement(ptr.Elem(), rawRisk)
		rv.Field(fieldIdx).Set(ptr)
		return r
	}
	elem := reflect.New(ft.Type.Elem()).Elem()
	populateVariantElement(elem, rawRisk)
	sl := reflect.MakeSlice(ft.Type, 1, 1)
	sl.Index(0).Set(elem)
	rv.Field(fieldIdx).Set(sl)
	return r
}

func populateVariantElement(elem reflect.Value, rawRisk string) {
	if df := elem.FieldByName("IsDangerous"); df.IsValid() && df.CanSet() && df.Kind() == reflect.Bool {
		df.SetBool(true)
	}
	if rf := elem.FieldByName("RiskLevel"); rf.IsValid() && rf.CanSet() && rf.Kind() == reflect.String {
		rf.SetString(rawRisk)
	}
	if sf := elem.FieldByName("RiskSummary"); sf.IsValid() && sf.CanSet() && sf.Kind() == reflect.String {
		sf.SetString(rawRisk)
	}
	if vf := elem.FieldByName("Vulnerabilities"); vf.IsValid() && vf.CanSet() && vf.Kind() == reflect.Slice {
		sub := scanners.KernelVulnerability{CVE: "CVE-TEST-1", IsCritical: true, PatchStatus: "unpatched"}
		vf.Set(reflect.ValueOf([]scanners.KernelVulnerability{sub}))
	}
}

func verifySectionVariantTally(t *testing.T, section, raw string, sev Severity, c, h, m int) {
	t.Helper()
	if section == "SecretContent" {
		if c != 0 || h != 0 || m != 0 {
			t.Fatalf("T1.0.1 (%s %q): expected 0/0/0, got %d/%d/%d", section, raw, c, h, m)
		}
		return
	}
	// Sections driven by RiskLevel or RiskSummary when IsDangerous=true (except SudoPrivileges, CronJobs, DBusPolicy where IsDangerous forces CRITICAL).
	boolForceCrit := map[string]bool{
		"Processes": true, "SUID": true, "SGID": true, "Capabilities": true,
		"CronJobs": true, "SystemdTimers": true, "ContainerEscape": true, "PolkitRules": true,
		"Sockets": true, "FilePermsExploit": true, "Groups": true, "PATHHijack": true,
		"SSHKeys": true, "PtraceScope": true, "DBusPolicy": true, "Services": true,
		"SessionHijack": true, "XAuthority": true, "SudoPrivileges": true,
		"FilePermissions": true, "Vulnerabilities": true,
	}
	if boolForceCrit[section] {
		if c != 1 || h != 0 || m != 0 {
			t.Fatalf("T1.0.1 (%s %q): expected 1/0/0 for bool-critical section, got %d/%d/%d", section, raw, c, h, m)
		}
		return
	}
	wantC, wantH, wantM := 0, 0, 0
	switch sev {
	case SeverityCritical:
		wantC = 1
	case SeverityHigh:
		wantH = 1
	case SeverityMedium:
		wantM = 1
	}
	if c != wantC || h != wantH || m != wantM {
		t.Fatalf("T1.0.1 (%s %q): got %d/%d/%d, want %d/%d/%d", section, raw, c, h, m, wantC, wantH, wantM)
	}
}
