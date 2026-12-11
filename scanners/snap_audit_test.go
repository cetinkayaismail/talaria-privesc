package scanners

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestScanSnapAudit(t *testing.T) {
	origOverride := flatpakGlobalOverridePath
	flatpakGlobalOverridePath = filepath.Join(t.TempDir(), "no-flatpak-global")
	t.Cleanup(func() { flatpakGlobalOverridePath = origOverride })

	tmpDir := t.TempDir()

	mockConfine := filepath.Join(tmpDir, "snap-confine")
	if err := os.WriteFile(mockConfine, []byte("#!/bin/sh\n"), 0755); err != nil {
		t.Fatalf("failed to write mock confine: %v", err)
	}

	// 1. TP: Vulnerable version 2.54.2 with checkSUID=false (testing version comparison)
	results, err := scanSnapAuditInternal([]string{mockConfine}, "2.54.2", "", filepath.Join(tmpDir, "snap"), false)
	if err != nil {
		t.Fatalf("scan failed: %v", err)
	}
	found := false
	for _, r := range results {
		if r.CVE == "CVE-2021-44731" {
			found = true
			if r.RiskLevel != "CRITICAL" {
				t.Errorf("expected CRITICAL, got: %s", r.RiskLevel)
			}
		}
	}
	if !found {
		t.Errorf("expected CVE-2021-44731 finding for snapd 2.54.2, got none")
	}

	// 2. FP: Patched version 2.58.0
	results, err = scanSnapAuditInternal([]string{mockConfine}, "2.58.0", "", filepath.Join(tmpDir, "snap"), false)
	if err != nil {
		t.Fatalf("scan failed: %v", err)
	}
	if len(results) != 0 {
		t.Errorf("expected 0 findings for patched snapd 2.58.0, got: %+v", results)
	}

	// 3. FP: SUID bit check enforced and mockConfine lacks SUID bit
	results, err = scanSnapAuditInternal([]string{mockConfine}, "2.54.2", "", filepath.Join(tmpDir, "snap"), true)
	if err != nil {
		t.Fatalf("scan failed: %v", err)
	}
	if len(results) != 0 {
		t.Errorf("expected 0 findings when checkSUID=true and file lacks SUID bit, got: %+v", results)
	}

	// 4. TP: Devmode snap package
	snapDir := filepath.Join(tmpDir, "snap")
	metaDir := filepath.Join(snapDir, "testapp", "current", "meta")
	if err := os.MkdirAll(metaDir, 0755); err != nil {
		t.Fatalf("failed to mkdir: %v", err)
	}
	snapYaml := filepath.Join(metaDir, "snap.yaml")
	if err := os.WriteFile(snapYaml, []byte("name: testapp\nversion: 1.0\nconfinement: devmode\n"), 0644); err != nil {
		t.Fatalf("failed to write snap.yaml: %v", err)
	}

	results, err = scanSnapAuditInternal([]string{}, "", "", snapDir, false)
	if err != nil {
		t.Fatalf("scan failed: %v", err)
	}
	foundDevmode := false
	for _, r := range results {
		if r.Binary == "testapp" && r.RiskLevel == "MEDIUM" {
			foundDevmode = true
		}
	}
	if !foundDevmode {
		t.Errorf("expected devmode finding for testapp, got none")
	}
}

func TestParseSnapDevmode(t *testing.T) {
	longPad := strings.Repeat("a", 70*1024)

	tests := []struct {
		name string
		r    io.Reader
		want bool
	}{
		{name: "nil_reader", r: nil, want: false},
		{name: "empty", r: strings.NewReader(""), want: false},
		{name: "comment_only", r: strings.NewReader("# confinement: devmode\n# another comment\n"), want: false},
		{name: "blank_lines", r: strings.NewReader("\n\n   \n\t\n"), want: false},
		{name: "crlf_devmode", r: strings.NewReader("name: app\r\nconfinement: devmode\r\n"), want: true},
		{name: "tabs_vs_spaces", r: strings.NewReader("name: app\n\tconfinement:\tdevmode\n"), want: true},
		{name: "bom_devmode", r: strings.NewReader("\ufeffconfinement: devmode\n"), want: true},
		{name: "bom_with_space_devmode", r: strings.NewReader("\ufeff  confinement: devmode\r\n"), want: true},
		{name: "long_line_over_64kib_devmode", r: strings.NewReader("description: " + longPad + "\nconfinement: devmode\n"), want: true},
		{name: "long_line_over_64kib_strict", r: strings.NewReader("description: " + longPad + "\nconfinement: strict\n"), want: false},
		{name: "non_utf8_and_nul_only", r: strings.NewReader("\xff\xfe\x00\x00\n# binary\n"), want: false},
		{name: "non_utf8_and_nul_before_devmode", r: strings.NewReader("\xff\xfe\x00\nconfinement: devmode\n"), want: true},
		{name: "confinement_strict_negative", r: strings.NewReader("name: app\nconfinement: strict\n"), want: false},
		{name: "confinement_classic_negative", r: strings.NewReader("name: app\nconfinement: classic\n"), want: false},
		{name: "confinement_devmode_positive", r: strings.NewReader("name: app\nconfinement: devmode\n"), want: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := parseSnapDevmode(tc.r); got != tc.want {
				t.Errorf("parseSnapDevmode() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestClassifySnapConfineVersion(t *testing.T) {
	const confinePath = "/usr/lib/snapd/snap-confine"
	tests := []struct {
		name     string
		ver      string
		wantOK   bool
		wantCVE  string
		wantRisk string
	}{
		{name: "empty", ver: "", wantOK: false},
		{name: "vuln_2_54_2", ver: "2.54.2", wantOK: true, wantCVE: "CVE-2021-44731", wantRisk: "CRITICAL"},
		{name: "boundary_2_54_3", ver: "2.54.3", wantOK: true, wantCVE: "CVE-2022-3328", wantRisk: "CRITICAL"},
		{name: "vuln_2_57_5", ver: "2.57.5", wantOK: true, wantCVE: "CVE-2022-3328", wantRisk: "CRITICAL"},
		{name: "patched_2_57_6", ver: "2.57.6", wantOK: false},
		{name: "patched_2_58_0", ver: "2.58.0", wantOK: false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := classifySnapConfineVersion(confinePath, tc.ver)
			if ok != tc.wantOK {
				t.Fatalf("classifySnapConfineVersion(%q) ok = %v, want %v (got=%+v)", tc.ver, ok, tc.wantOK, got)
			}
			if !ok {
				return
			}
			if got.Path != confinePath || got.Binary != "snap-confine" || got.Version != tc.ver {
				t.Errorf("unexpected identity fields: %+v", got)
			}
			if got.CVE != tc.wantCVE || got.ComplianceTag != tc.wantCVE || got.RiskLevel != tc.wantRisk || !got.IsDangerous {
				t.Errorf("unexpected classification fields: %+v, want CVE=%s Risk=%s", got, tc.wantCVE, tc.wantRisk)
			}
		})
	}
}

func TestClassifyFlatpakVersion(t *testing.T) {
	const flatpakPath = "/usr/bin/flatpak"
	tests := []struct {
		name    string
		ver     string
		wantOK  bool
		wantCVE string
	}{
		{name: "empty", ver: "", wantOK: false},
		{name: "vuln_1_10_3", ver: "1.10.3", wantOK: true, wantCVE: "CVE-2021-41133"},
		{name: "patched_1_10_4", ver: "1.10.4", wantOK: false},
		{name: "patched_1_14_4", ver: "1.14.4", wantOK: false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := classifyFlatpakVersion(flatpakPath, tc.ver)
			if ok != tc.wantOK {
				t.Fatalf("classifyFlatpakVersion(%q) ok = %v, want %v (got=%+v)", tc.ver, ok, tc.wantOK, got)
			}
			if !ok {
				return
			}
			if got.Path != flatpakPath || got.Binary != "flatpak" || got.Version != tc.ver {
				t.Errorf("unexpected identity fields: %+v", got)
			}
			if got.CVE != tc.wantCVE || got.ComplianceTag != tc.wantCVE || got.RiskLevel != "HIGH" || got.IsDangerous {
				t.Errorf("unexpected classification fields: %+v", got)
			}
		})
	}
}

func TestSnapAuditDevmodePackages(t *testing.T) {
	t.Run("missing_snap_dir", func(t *testing.T) {
		got := auditSnapDevmodePackages(filepath.Join(t.TempDir(), "nonexistent"))
		if len(got) != 0 {
			t.Errorf("expected 0 results for missing snapDir, got %+v", got)
		}
	})

	t.Run("strict_classic_devmode_and_bin_skipped", func(t *testing.T) {
		snapDir := t.TempDir()

		writeSnapYAML := func(name, content string) {
			t.Helper()
			metaDir := filepath.Join(snapDir, name, "current", "meta")
			if err := os.MkdirAll(metaDir, 0755); err != nil {
				t.Fatalf("mkdir %s: %v", metaDir, err)
			}
			if err := os.WriteFile(filepath.Join(metaDir, "snap.yaml"), []byte(content), 0644); err != nil {
				t.Fatalf("write snap.yaml for %s: %v", name, err)
			}
		}

		writeSnapYAML("strictapp", "name: strictapp\nconfinement: strict\n")
		writeSnapYAML("classicapp", "name: classicapp\nconfinement: classic\n")
		writeSnapYAML("devapp", "name: devapp\nconfinement: devmode\n")
		// Even if bin somehow contains a snap.yaml, it must be skipped.
		writeSnapYAML("bin", "name: bin\nconfinement: devmode\n")
		// Non-directory entry in snapDir should be skipped.
		if err := os.WriteFile(filepath.Join(snapDir, "README"), []byte("ignore\n"), 0644); err != nil {
			t.Fatalf("write README: %v", err)
		}

		got := auditSnapDevmodePackages(snapDir)
		if len(got) != 1 {
			t.Fatalf("expected exactly 1 finding, got %d: %+v", len(got), got)
		}
		if got[0].Binary != "devapp" || got[0].RiskLevel != "MEDIUM" || got[0].ComplianceTag != "AppArmor-Snap-Confinement" {
			t.Errorf("unexpected finding: %+v", got[0])
		}
	})
}

func TestSnapAuditFlatpakOverrides(t *testing.T) {
	nonOwnerCtx := &UserContext{UID: 65534, GID: 65534, Username: "nobody"}

	t.Run("positive_0666_filesystems_host", func(t *testing.T) {
		overridePath := filepath.Join(t.TempDir(), "global")
		if err := os.WriteFile(overridePath, []byte("[Context]\nfilesystems=host;\n"), 0644); err != nil {
			t.Fatalf("write override: %v", err)
		}
		if err := os.Chmod(overridePath, 0666); err != nil {
			t.Fatalf("chmod 0666: %v", err)
		}

		got := auditFlatpakOverrides(overridePath, nonOwnerCtx)
		if len(got) != 1 {
			t.Fatalf("expected 1 finding, got %d: %+v", len(got), got)
		}
		if got[0].Path != overridePath || got[0].Binary != "flatpak" || got[0].RiskLevel != "CRITICAL" || !got[0].IsDangerous {
			t.Errorf("unexpected finding: %+v", got[0])
		}
		if !strings.Contains(got[0].Reason, "filesystems=host") {
			t.Errorf("expected Reason to mention filesystems=host, got: %s", got[0].Reason)
		}
	})

	t.Run("positive_0644_dangerous_overrides_high", func(t *testing.T) {
		overridePath := filepath.Join(t.TempDir(), "global")
		content := "[Context]\nfilesystems=home;xdg-download;\nshared=network;\nsockets=session-bus;system-bus;\ndevices=all;\n"
		if err := os.WriteFile(overridePath, []byte(content), 0644); err != nil {
			t.Fatalf("write override: %v", err)
		}

		got := auditFlatpakOverrides(overridePath, nonOwnerCtx)
		if len(got) != 1 {
			t.Fatalf("expected 1 finding, got %d: %+v", len(got), got)
		}
		if got[0].RiskLevel != "HIGH" || !got[0].IsDangerous || got[0].Binary != "flatpak" {
			t.Errorf("unexpected finding: %+v", got[0])
		}
		for _, wantToken := range []string{"filesystems=home", "shared=network", "sockets=session-bus", "sockets=system-bus", "devices=all"} {
			if !strings.Contains(got[0].Reason, wantToken) {
				t.Errorf("expected Reason to mention %q, got: %s", wantToken, got[0].Reason)
			}
		}
	})

	t.Run("negative_missing_file", func(t *testing.T) {
		got := auditFlatpakOverrides(filepath.Join(t.TempDir(), "nonexistent-global"), nonOwnerCtx)
		if len(got) != 0 {
			t.Errorf("expected 0 findings for missing file, got: %+v", got)
		}
	})

	t.Run("negative_benign_0644", func(t *testing.T) {
		overridePath := filepath.Join(t.TempDir(), "global")
		content := "[Context]\n# filesystems=host;\n; devices=all;\nfilesystems=xdg-download;!host;\n"
		if err := os.WriteFile(overridePath, []byte(content), 0644); err != nil {
			t.Fatalf("write override: %v", err)
		}

		got := auditFlatpakOverrides(overridePath, nonOwnerCtx)
		if len(got) != 0 {
			t.Errorf("expected 0 findings for benign 0644 override, got: %+v", got)
		}
	})
}
