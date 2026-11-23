package scanners

import (
	"os"
	"testing"
)

func TestParseKernelVersion(t *testing.T) {
	tests := []struct {
		input    string
		expected [3]int
	}{
		{"5.15.0-91-generic", [3]int{5, 15, 0}},
		{"6.6.14", [3]int{6, 6, 14}},
		{"3.10.0-1160.el7.x86_64", [3]int{3, 10, 0}},
	}

	for _, tt := range tests {
		got := parseKernelVersion(tt.input)
		if got != tt.expected {
			t.Errorf("parseKernelVersion(%q) = %v; want %v", tt.input, got, tt.expected)
		}
	}
}

func TestCheckKernelRange_SmartContextMetadata(t *testing.T) {
	// Dirty Pipe range: 5.8.0 to 5.16.11
	parsed := [3]int{5, 10, 0}
	rawVer := "5.10.0-8-amd64"
	distro := DistroInfo{ID: "debian", VersionID: "11"}

	vulns := checkKernelRange(parsed, rawVer, distro)
	if len(vulns) == 0 {
		t.Fatalf("expected vulnerabilities for kernel 5.10.0, got 0")
	}

	// Verify all returned kernel CVEs have advisory demotion
	foundDirtyPipe := false
	for _, v := range vulns {
		if v.Confidence != "advisory_unverified" {
			t.Errorf("CVE %s has confidence %q; expected 'advisory_unverified'", v.CVE, v.Confidence)
		}
		if v.Severity != "INFO" {
			t.Errorf("CVE %s has severity %q; expected 'INFO'", v.CVE, v.Severity)
		}
		if v.CVE == "CVE-2022-0847" {
			foundDirtyPipe = true
		}
	}
	if !foundDirtyPipe {
		t.Errorf("expected CVE-2022-0847 (Dirty Pipe) to be found in range 5.10.0")
	}
}

func TestCheckKernelRange_ContainerAwareness(t *testing.T) {
	// Temporarily simulate CI environment
	origCI := os.Getenv("CI")
	os.Setenv("CI", "true")
	defer func() {
		if origCI == "" {
			os.Unsetenv("CI")
		} else {
			os.Setenv("CI", origCI)
		}
	}()

	parsed := [3]int{5, 10, 0}
	rawVer := "5.10.0-generic"
	distro := DistroInfo{ID: "ubuntu", VersionID: "20.04"}

	vulns := checkKernelRange(parsed, rawVer, distro)
	if len(vulns) == 0 {
		t.Fatalf("expected vulnerabilities in test kernel, got 0")
	}

	for _, v := range vulns {
		if v.ContainerNote == "" {
			t.Errorf("expected non-empty ContainerNote when CI/container is active for %s", v.CVE)
		}
	}
}

func TestCheckKernelRange_NegativeBoundary_OutOfRange(t *testing.T) {
	// Future kernel well beyond any known CVE range
	parsed := [3]int{9, 99, 99}
	rawVer := "9.99.99-custom"
	distro := DistroInfo{ID: "ubuntu", VersionID: "24.04"}

	vulns := checkKernelRange(parsed, rawVer, distro)
	if len(vulns) != 0 {
		t.Errorf("expected 0 vulnerabilities for future kernel 9.99.99, got %d", len(vulns))
	}
}

func TestParseVersionAndCompare(t *testing.T) {
	tests := []struct {
		v1       string
		v2       string
		expected int
	}{
		{"1.9.5", "1.9.5p2", -1},
		{"1.9.5p2", "1.9.5", 1},
		{"1.9.4", "1.9.5", -1},
		{"1.9.5.1", "1.9.5", 1},
		{"0.120", "0.120", 0},
		{"0.119", "0.120", -1},
		{"255", "259", -1},
	}

	for _, tt := range tests {
		cmp := compareVersionParsed(tt.v1, tt.v2)
		if cmp != tt.expected {
			t.Errorf("compareVersionParsed(%q, %q) = %d; want %d", tt.v1, tt.v2, cmp, tt.expected)
		}
	}
}

func TestClassifyKernelVersion(t *testing.T) {
	tests := []struct {
		name         string
		kernelVer    string
		distro       DistroInfo
		wantDanger   bool
		wantCVE      string
		wantNotCVE   string
		wantTrimmedV string
	}{
		{
			name:         "vulnerable kernel with whitespace",
			kernelVer:    "  5.10.0-8-amd64\n",
			distro:       DistroInfo{ID: "debian", VersionID: "11"},
			wantDanger:   true,
			wantCVE:      "CVE-2022-0847",
			wantTrimmedV: "5.10.0-8-amd64",
		},
		{
			name:         "exact min boundary Dirty Pipe",
			kernelVer:    "5.8.0",
			distro:       DistroInfo{ID: "unknown", VersionID: "unknown"},
			wantDanger:   true,
			wantCVE:      "CVE-2022-0847",
			wantTrimmedV: "5.8.0",
		},
		{
			name:         "exact max boundary Dirty Pipe",
			kernelVer:    "5.16.11",
			distro:       DistroInfo{ID: "unknown", VersionID: "unknown"},
			wantDanger:   true,
			wantCVE:      "CVE-2022-0847",
			wantTrimmedV: "5.16.11",
		},
		{
			name:         "ubuntu unpatched CVE-2023-32629",
			kernelVer:    "5.4.0-152-generic",
			distro:       DistroInfo{ID: "ubuntu", VersionID: "20.04"},
			wantDanger:   true,
			wantCVE:      "CVE-2023-32629",
			wantTrimmedV: "5.4.0-152-generic",
		},
		{
			name:         "ubuntu patched CVE-2023-32629",
			kernelVer:    "5.4.0-153-generic",
			distro:       DistroInfo{ID: "ubuntu", VersionID: "20.04"},
			wantDanger:   true,
			wantNotCVE:   "CVE-2023-32629",
			wantTrimmedV: "5.4.0-153-generic",
		},
		{
			name:         "safe future kernel",
			kernelVer:    "9.99.99-custom",
			distro:       DistroInfo{ID: "ubuntu", VersionID: "24.04"},
			wantDanger:   false,
			wantTrimmedV: "9.99.99-custom",
		},
		{
			name:         "empty kernel version",
			kernelVer:    "",
			distro:       DistroInfo{ID: "ubuntu", VersionID: "24.04"},
			wantDanger:   false,
			wantTrimmedV: "",
		},
		{
			name:         "unparsable kernel version",
			kernelVer:    "invalid-kernel",
			distro:       DistroInfo{ID: "ubuntu", VersionID: "24.04"},
			wantDanger:   false,
			wantTrimmedV: "invalid-kernel",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := classifyKernelVersion(tt.kernelVer, tt.distro)
			if got.Software != "Kernel" {
				t.Errorf("Software = %q; want Kernel", got.Software)
			}
			if got.Version != tt.wantTrimmedV || got.FullOutput != tt.wantTrimmedV {
				t.Errorf("Version/FullOutput = (%q, %q); want %q", got.Version, got.FullOutput, tt.wantTrimmedV)
			}
			if got.IsDangerous != tt.wantDanger {
				t.Errorf("IsDangerous = %v; want %v", got.IsDangerous, tt.wantDanger)
			}
			if got.ComplianceTag != "CIS-Linux-1.2.2 / NIST-SI-2" {
				t.Errorf("ComplianceTag = %q; want CIS-Linux-1.2.2 / NIST-SI-2", got.ComplianceTag)
			}
			if tt.wantDanger && got.Remediation == "" {
				t.Errorf("expected non-empty Remediation for vulnerable kernel")
			}
			if !tt.wantDanger && got.Remediation != "" {
				t.Errorf("expected empty Remediation for safe kernel, got %q", got.Remediation)
			}
			checkKernelCVEExpectations(t, got.Vulnerabilities, tt.wantCVE, tt.wantNotCVE)
		})
	}
}

func checkKernelCVEExpectations(t *testing.T, vulns []KernelVulnerability, wantCVE, wantNotCVE string) {
	t.Helper()
	if wantCVE != "" {
		found := false
		for _, v := range vulns {
			if v.CVE == wantCVE {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("expected CVE %s in vulnerabilities", wantCVE)
		}
	}
	if wantNotCVE != "" {
		for _, v := range vulns {
			if v.CVE == wantNotCVE {
				t.Errorf("did not expect patched CVE %s in vulnerabilities", wantNotCVE)
			}
		}
	}
}

func TestClassifySudoVersion(t *testing.T) {
	tests := []struct {
		ver        string
		wantOK     bool
		wantDanger bool
	}{
		{"1.9.4", true, true},
		{"1.9.5", true, true},
		{"1.9.5p2", true, false},
		{"1.9.15", true, false},
		{"invalid", true, true},
		{"", false, false},
	}

	for _, tt := range tests {
		got, ok := classifySudoVersion(tt.ver)
		if ok != tt.wantOK {
			t.Errorf("classifySudoVersion(%q) ok = %v; want %v", tt.ver, ok, tt.wantOK)
			continue
		}
		if !ok {
			continue
		}
		if got.Software != "Sudo" || got.Version != tt.ver || got.IsDangerous != tt.wantDanger {
			t.Errorf("classifySudoVersion(%q) = %+v; want dangerous=%v", tt.ver, got, tt.wantDanger)
		}
		if got.ComplianceTag != "CIS-Linux-1.2.2 / NIST-SI-2" {
			t.Errorf("classifySudoVersion(%q) ComplianceTag = %q", tt.ver, got.ComplianceTag)
		}
		if tt.wantDanger && got.Remediation == "" {
			t.Errorf("classifySudoVersion(%q) expected non-empty Remediation", tt.ver)
		}
		if !tt.wantDanger && got.Remediation != "" {
			t.Errorf("classifySudoVersion(%q) expected empty Remediation, got %q", tt.ver, got.Remediation)
		}
	}
}

func TestClassifyPkexecVersion(t *testing.T) {
	tests := []struct {
		ver        string
		wantOK     bool
		wantDanger bool
	}{
		{"0.119", true, true},
		{"0.120", true, true},
		{"0.121", true, false},
		{"invalid", true, true},
		{"", false, false},
	}

	for _, tt := range tests {
		got, ok := classifyPkexecVersion(tt.ver)
		if ok != tt.wantOK {
			t.Errorf("classifyPkexecVersion(%q) ok = %v; want %v", tt.ver, ok, tt.wantOK)
			continue
		}
		if !ok {
			continue
		}
		if got.Software != "Polkit/pkexec" || got.Version != tt.ver || got.IsDangerous != tt.wantDanger {
			t.Errorf("classifyPkexecVersion(%q) = %+v; want dangerous=%v", tt.ver, got, tt.wantDanger)
		}
		if got.ComplianceTag != "CIS-Linux-1.2.2 / NIST-SI-2" {
			t.Errorf("classifyPkexecVersion(%q) ComplianceTag = %q", tt.ver, got.ComplianceTag)
		}
		if tt.wantDanger {
			if got.Remediation == "" || len(got.Vulnerabilities) != 1 || got.Vulnerabilities[0].CVE != "CVE-2021-4034" {
				t.Errorf("classifyPkexecVersion(%q) expected PwnKit vuln & remediation, got %+v", tt.ver, got)
			}
		} else if got.Remediation != "" || len(got.Vulnerabilities) != 0 {
			t.Errorf("classifyPkexecVersion(%q) expected safe result, got %+v", tt.ver, got)
		}
	}
}

func TestClassifySystemdVersion(t *testing.T) {
	tests := []struct {
		ver    string
		wantOK bool
	}{
		{"259", true},
		{"255", false},
		{"260", false},
		{"abc", false},
		{"", false},
	}

	for _, tt := range tests {
		got, ok := classifySystemdVersion(tt.ver)
		if ok != tt.wantOK {
			t.Errorf("classifySystemdVersion(%q) ok = %v; want %v", tt.ver, ok, tt.wantOK)
			continue
		}
		if !ok {
			continue
		}
		if got.Software != "Systemd" || got.Version != "259" || !got.IsDangerous {
			t.Errorf("classifySystemdVersion(%q) = %+v", tt.ver, got)
		}
		if len(got.Vulnerabilities) != 2 ||
			got.Vulnerabilities[0].CVE != "CVE-2026-4105" ||
			got.Vulnerabilities[1].CVE != "CVE-2026-40224" {
			t.Errorf("classifySystemdVersion(%q) unexpected vulns: %+v", tt.ver, got.Vulnerabilities)
		}
	}
}

func TestScanSystemVersions_Smoke(t *testing.T) {
	results, err := ScanSystemVersions()
	if err != nil {
		t.Fatalf("ScanSystemVersions() unexpected error: %v", err)
	}

	order := map[string]int{
		"Kernel":        1,
		"Sudo":          2,
		"Polkit/pkexec": 3,
		"Systemd":       4,
	}
	prevOrder := 0
	for _, r := range results {
		if r.Software == "" || r.Version == "" {
			t.Errorf("unexpected empty Software or Version in %+v", r)
		}
		idx, ok := order[r.Software]
		if !ok {
			t.Errorf("unexpected Software %q", r.Software)
			continue
		}
		if idx <= prevOrder {
			t.Errorf("results out of canonical order at %q (idx=%d <= prev=%d)", r.Software, idx, prevOrder)
		}
		prevOrder = idx
	}
}
