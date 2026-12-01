package core

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"talaria/internal/testutil"
	"talaria/models"
)

// TestT2_2_1_ChainRegistrySnapshotParity verifies that registeredChains retains exact
// 52-chain count and structural registration ordering after domain extractions (T2.2.1).
func TestT2_2_1_ChainRegistrySnapshotParity(t *testing.T) {
	if len(registeredChains) != 52 {
		t.Fatalf("T2.2.1: expected exactly 52 registered chains, got %d", len(registeredChains))
	}

	goldenPath := filepath.Join(testutil.RepoRoot(t), "testdata", "golden", "chain_registry.golden.json")
	data, err := os.ReadFile(goldenPath)
	if err != nil {
		t.Fatalf("T2.2.1: read chain registry golden %s: %v", goldenPath, err)
	}

	var golden struct {
		Count  int `json:"count"`
		Chains []struct {
			Index      int    `json:"index"`
			StructName string `json:"struct_name"`
		} `json:"chains"`
	}
	if err := json.Unmarshal(data, &golden); err != nil {
		t.Fatalf("T2.2.1: unmarshal golden: %v", err)
	}

	if golden.Count != len(registeredChains) {
		t.Fatalf("T2.2.1: golden count %d != live count %d", golden.Count, len(registeredChains))
	}

	for i, c := range registeredChains {
		structName := strings.TrimPrefix(fmt.Sprintf("%T", c), "*core.")
		expected := golden.Chains[i].StructName
		if structName != expected {
			t.Fatalf("T2.2.1: chain[%d] struct mismatch: want %q, got %q", i, expected, structName)
		}
	}
}

// TestT2_2_2_And_T2_2_3_WritableScheduledChain verifies positive trigger and negative boundary (T2.2.2/T2.2.3).
func TestT2_2_2_And_T2_2_3_WritableScheduledChain(t *testing.T) {
	chain := &WritableScheduledChain{}

	posRep := &models.ScanReport{
		Writeable: []models.WriteableResult{{
			Path:         "/usr/local/bin/backup.sh",
			IsExecutable: true,
		}},
		CronJobs: []models.CronJobResult{{
			Command:   "/usr/local/bin/backup.sh --daily",
			IsRootJob: true,
		}},
	}
	res := chain.Evaluate(posRep)
	if len(res) != 1 {
		t.Fatalf("T2.2.2: expected 1 finding for writable cron script, got %d", len(res))
	}
	if res[0].RiskLevel != "100% CONFIRMED" || res[0].TargetPath != "/usr/local/bin/backup.sh" {
		t.Errorf("T2.2.2: unexpected result values: %+v", res[0])
	}
	enrichTriggerAndMitre(&res[0])
	if res[0].TriggerType != "⏰ SCHEDULED" {
		t.Errorf("T2.2.2: expected ⏰ SCHEDULED trigger, got %q", res[0].TriggerType)
	}

	negRep := &models.ScanReport{
		Writeable: []models.WriteableResult{{
			Path:         "/tmp/notes.txt",
			IsExecutable: false,
		}},
		CronJobs: []models.CronJobResult{{
			Command:   "/usr/bin/safe-backup",
			IsRootJob: false,
		}},
	}
	if n := len(chain.Evaluate(negRep)); n != 0 {
		t.Errorf("T2.2.3: expected 0 findings for benign non-executable, got %d", n)
	}
}

// TestT2_2_2_And_T2_2_3_LogrotateRootChain verifies positive trigger and negative boundary (T2.2.2/T2.2.3).
func TestT2_2_2_And_T2_2_3_LogrotateRootChain(t *testing.T) {
	chain := &LogrotateRootChain{}

	posRep := &models.ScanReport{
		Logrotate: []models.LogrotateResult{
			{ConfigPath: "/etc/logrotate.d/app", IsWritable: true},
			{ConfigPath: "/etc/logrotate.d/sys", IsWritable: false, PostrotatePaths: []string{"/opt/rotate.sh"}},
		},
	}
	res := chain.Evaluate(posRep)
	if len(res) != 2 {
		t.Fatalf("T2.2.2: expected 2 logrotate findings, got %d", len(res))
	}
	for _, r := range res {
		if r.RiskLevel != "100% CONFIRMED" {
			t.Errorf("T2.2.2: expected 100%% CONFIRMED, got %q", r.RiskLevel)
		}
		enrichTriggerAndMitre(&r)
		if r.TriggerType != "⏰ SCHEDULED" {
			t.Errorf("T2.2.2: expected ⏰ SCHEDULED trigger, got %q", r.TriggerType)
		}
	}

	negRep := &models.ScanReport{
		Logrotate: []models.LogrotateResult{
			{ConfigPath: "/etc/logrotate.d/safe", IsWritable: false, PostrotatePaths: nil},
		},
	}
	if n := len(chain.Evaluate(negRep)); n != 0 {
		t.Errorf("T2.2.3: expected 0 findings for read-only logrotate, got %d", n)
	}
}

// TestT2_2_2_And_T2_2_3_CronDirRootChain verifies positive trigger and negative boundary (T2.2.2/T2.2.3).
func TestT2_2_2_And_T2_2_3_CronDirRootChain(t *testing.T) {
	chain := &CronDirRootChain{}

	posRep := &models.ScanReport{
		CronDirResults: []models.CronDirResult{{
			Path:        "/etc/cron.d",
			IsDangerous: true,
			RiskLevel:   "CRITICAL",
			Reason:      "Cron directory is world-writable",
			ExploitHint: "echo * * * * * root /tmp/pwn > /etc/cron.d/pwn",
		}},
	}
	res := chain.Evaluate(posRep)
	if len(res) != 1 {
		t.Fatalf("T2.2.2: expected 1 finding for dangerous cron directory, got %d", len(res))
	}
	if res[0].RiskLevel != "CRITICAL" || !strings.Contains(res[0].Name, "Cron directory permission drift") {
		t.Errorf("T2.2.2: unexpected cron dir finding: %+v", res[0])
	}
	enrichTriggerAndMitre(&res[0])
	if res[0].TriggerType != "⏰ SCHEDULED" {
		t.Errorf("T2.2.2: expected ⏰ SCHEDULED trigger, got %q", res[0].TriggerType)
	}

	negRep := &models.ScanReport{
		CronDirResults: []models.CronDirResult{{
			Path:        "/etc/cron.d",
			IsDangerous: false,
		}},
	}
	if n := len(chain.Evaluate(negRep)); n != 0 {
		t.Errorf("T2.2.3: expected 0 findings for safe cron directory, got %d", n)
	}
}

// TestT2_2_2_And_T2_2_3_AtJobRootChain verifies positive trigger and negative boundary (T2.2.2/T2.2.3).
func TestT2_2_2_And_T2_2_3_AtJobRootChain(t *testing.T) {
	chain := &AtJobRootChain{}

	posRep := &models.ScanReport{
		AtJobs: []models.AtJobResult{{
			Path:        "/var/spool/cron/atjobs/a0000101",
			IsDangerous: true,
			Reason:      "at job spool file is writable",
			ExploitHint: "inject payload into job file",
		}},
	}
	res := chain.Evaluate(posRep)
	if len(res) != 1 {
		t.Fatalf("T2.2.2: expected 1 finding for dangerous at job, got %d", len(res))
	}
	if res[0].RiskLevel != "100% CONFIRMED" || res[0].MitreID != "T1053.002" || res[0].TriggerType != "⏰ SCHEDULED" {
		t.Errorf("T2.2.2: unexpected at job finding: %+v", res[0])
	}

	negRep := &models.ScanReport{
		AtJobs: []models.AtJobResult{{
			Path:        "/var/spool/cron/atjobs/a0000202",
			IsDangerous: false,
			Reason:      "standard job",
		}},
	}
	resNeg := chain.Evaluate(negRep)
	if len(resNeg) != 1 || resNeg[0].RiskLevel != "POTENTIAL" {
		t.Errorf("T2.2.3: expected POTENTIAL finding for non-dangerous at job, got %+v", resNeg)
	}
	if n := len(chain.Evaluate(&models.ScanReport{})); n != 0 {
		t.Errorf("T2.2.3: expected 0 findings for empty report, got %d", n)
	}
}

// TestT2_2_2_And_T2_2_3_TmpfilesDropinChain verifies positive trigger and negative boundary (T2.2.2/T2.2.3).
func TestT2_2_2_And_T2_2_3_TmpfilesDropinChain(t *testing.T) {
	chain := &TmpfilesDropinChain{}

	posRep := &models.ScanReport{
		TmpfilesD: []models.TmpfilesResult{{
			Path:        "/etc/tmpfiles.d/custom.conf",
			IsDangerous: true,
			RiskLevel:   "CRITICAL",
			Type:        "WritableConfig",
			Reason:      "Directive permits SUID binary creation",
			ExploitHint: "f /tmp/root 4755 root root",
		}},
	}
	res := chain.Evaluate(posRep)
	if len(res) != 1 {
		t.Fatalf("T2.2.2: expected 1 finding for dangerous tmpfiles drop-in, got %d", len(res))
	}
	if res[0].RiskLevel != "CRITICAL" || res[0].MitreID != "T1543.002" || res[0].TriggerType != "⏰ SCHEDULED" {
		t.Errorf("T2.2.2: unexpected tmpfiles finding: %+v", res[0])
	}

	negRep := &models.ScanReport{
		TmpfilesD: []models.TmpfilesResult{{
			Path:        "/usr/lib/tmpfiles.d/systemd.conf",
			IsDangerous: false,
		}},
	}
	if n := len(chain.Evaluate(negRep)); n != 0 {
		t.Errorf("T2.2.3: expected 0 findings for safe tmpfiles config, got %d", n)
	}
}

// TestT2_2_2_And_T2_2_3_BinaryPreloadAndShadowChains tests preload, shadow, and PATH SUID chains (T2.2.2/T2.2.3).
func TestT2_2_2_And_T2_2_3_BinaryPreloadAndShadowChains(t *testing.T) {
	// LDPreloadChain
	ldpChain := &LDPreloadChain{}
	posLdp := &models.ScanReport{SudoPrivileges: []models.SudoPrivilegeResult{{HasLDPreload: true, NoPassword: true}}}
	if res := ldpChain.Evaluate(posLdp); len(res) != 1 || res[0].RiskLevel != "100% CONFIRMED" {
		t.Errorf("T2.2.2 LDPreload: expected 1 confirmed finding, got %+v", res)
	}
	negLdp := &models.ScanReport{SudoPrivileges: []models.SudoPrivilegeResult{{HasLDPreload: false, NoPassword: true}}}
	if res := ldpChain.Evaluate(negLdp); len(res) != 0 {
		t.Errorf("T2.2.3 LDPreload: expected 0 findings, got %d", len(res))
	}

	// LdSoPreloadChain
	ldSoChain := &LdSoPreloadChain{}
	posSo := &models.ScanReport{Writeable: []models.WriteableResult{{Path: "/etc/ld.so.preload", IsDangerous: true}}}
	if res := ldSoChain.Evaluate(posSo); len(res) != 1 || res[0].RiskLevel != "100% CONFIRMED" {
		t.Errorf("T2.2.2 LdSoPreload: expected 1 finding, got %+v", res)
	}
	negSo := &models.ScanReport{Writeable: []models.WriteableResult{{Path: "/etc/ld.so.preload", IsDangerous: false}}}
	if res := ldSoChain.Evaluate(negSo); len(res) != 0 {
		t.Errorf("T2.2.3 LdSoPreload: expected 0 findings, got %d", len(res))
	}

	// SGIDShadowChain
	sgidChain := &SGIDShadowChain{}
	posSgid := &models.ScanReport{SGID: []models.SGIDResult{{Path: "/sbin/chkpwd", OwnerGroup: "shadow", IsDangerous: true}}}
	if res := sgidChain.Evaluate(posSgid); len(res) != 1 || res[0].RiskLevel != "100% CONFIRMED" {
		t.Errorf("T2.2.2 SGIDShadow: expected 1 finding, got %+v", res)
	}
	negSgid := &models.ScanReport{SGID: []models.SGIDResult{{Path: "/usr/bin/mail", OwnerGroup: "mail", IsDangerous: false}}}
	if res := sgidChain.Evaluate(negSgid); len(res) != 0 {
		t.Errorf("T2.2.3 SGIDShadow: expected 0 findings, got %d", len(res))
	}

	// WritablePATHSUIDChain
	pathChain := &WritablePATHSUIDChain{}
	posPath := &models.ScanReport{
		PATHHijack: []models.PATHHijackResult{{Directory: "/tmp", IsDangerous: true, IsWriteable: true}},
		SUID:       []models.SUIDResult{{Path: "/usr/local/bin/backup.sh", IsDangerous: true}},
	}
	if res := pathChain.Evaluate(posPath); len(res) != 1 || res[0].RiskLevel != "100% CONFIRMED" {
		t.Errorf("T2.2.2 WritablePATHSUID: expected 1 finding, got %+v", res)
	}
	negPath := &models.ScanReport{
		PATHHijack: []models.PATHHijackResult{{Directory: "/usr/bin", IsDangerous: false, IsWriteable: false}},
		SUID:       []models.SUIDResult{{Path: "/usr/bin/passwd", IsDangerous: false}},
	}
	if res := pathChain.Evaluate(negPath); len(res) != 0 {
		t.Errorf("T2.2.3 WritablePATHSUID: expected 0 findings, got %d", len(res))
	}
}

// TestT2_2_2_And_T2_2_3_BinaryPermsAndCapabilitiesChains tests perms, caps, and SUID lib chains (T2.2.2/T2.2.3).
func TestT2_2_2_And_T2_2_3_BinaryPermsAndCapabilitiesChains(t *testing.T) {
	// CriticalFilePermissionsChain
	cfpChain := &CriticalFilePermissionsChain{}
	posCfp := &models.ScanReport{FilePermissions: []models.FilePermissionResult{
		{Path: "/etc/passwd", IsDangerous: true, IsWorldWritable: true},
	}}
	if res := cfpChain.Evaluate(posCfp); len(res) != 1 || res[0].RiskLevel != "100% CONFIRMED" {
		t.Errorf("T2.2.2 CriticalFilePerms: expected 1 finding, got %+v", res)
	}
	negCfp := &models.ScanReport{FilePermissions: []models.FilePermissionResult{
		{Path: "/etc/passwd", IsDangerous: false},
	}}
	if res := cfpChain.Evaluate(negCfp); len(res) != 0 {
		t.Errorf("T2.2.3 CriticalFilePerms: expected 0 findings, got %d", len(res))
	}

	// DangerousCapabilitiesChain
	capChain := &DangerousCapabilitiesChain{}
	posCap := &models.ScanReport{Capabilities: []models.CapabilityResult{
		{Path: "/usr/bin/python3", IsDangerous: true, Capabilities: "cap_setuid+ep"},
	}}
	if res := capChain.Evaluate(posCap); len(res) != 1 || res[0].RiskLevel != "100% CONFIRMED" {
		t.Errorf("T2.2.2 DangerousCapabilities: expected 1 finding, got %+v", res)
	}
	negCap := &models.ScanReport{Capabilities: []models.CapabilityResult{
		{Path: "/usr/bin/ping", IsDangerous: false, Capabilities: "cap_net_raw+ep"},
	}}
	if res := capChain.Evaluate(negCap); len(res) != 0 {
		t.Errorf("T2.2.3 DangerousCapabilities: expected 0 findings, got %d", len(res))
	}

	// SuidWritableLibChain
	libChain := &SuidWritableLibChain{}
	posLib := &models.ScanReport{SUID: []models.SUIDResult{
		{Path: "/usr/local/bin/app", WritableLibraryPaths: []string{"/tmp/lib"}},
	}}
	if res := libChain.Evaluate(posLib); len(res) != 1 || res[0].RiskLevel != "100% CONFIRMED" {
		t.Errorf("T2.2.2 SuidWritableLib: expected 1 finding, got %+v", res)
	}
	negLib := &models.ScanReport{SUID: []models.SUIDResult{
		{Path: "/usr/bin/sudo", WritableLibraryPaths: nil},
	}}
	if res := libChain.Evaluate(negLib); len(res) != 0 {
		t.Errorf("T2.2.3 SuidWritableLib: expected 0 findings, got %d", len(res))
	}

	// FilePermExploitChain
	fpeChain := &FilePermExploitChain{}
	posFpe := &models.ScanReport{FilePermsExploit: []models.FilePermExploitResult{
		{Path: "/usr/local/bin/vuln", IsDangerous: true, ExploitMethod: "relative PATH hijack"},
	}}
	if res := fpeChain.Evaluate(posFpe); len(res) != 1 || res[0].RiskLevel != "100% CONFIRMED" || !strings.Contains(res[0].Name, "uses relative calls") {
		t.Errorf("T2.2.2 FilePermExploit: expected 1 confirmed relative-call finding, got %+v", res)
	}
	nonStdFpe := &models.ScanReport{FilePermsExploit: []models.FilePermExploitResult{
		{
			Path:                  "/opt/benign-suid-abs",
			IsDangerous:           true,
			ExploitMethod:         "SUID Root (Non-Standard Path)",
			PotentialAttackVector: "SUID binary outside standard system directories — higher abuse potential",
		},
	}}
	if res := fpeChain.Evaluate(nonStdFpe); len(res) != 1 ||
		res[0].Name != "Privileged Binary '/opt/benign-suid-abs' in non-standard path → SUID Root (Non-Standard Path)" ||
		strings.Contains(res[0].Name, "uses relative calls") ||
		res[0].RiskLevel != "POTENTIAL" {
		t.Errorf("FilePermExploitChain non-standard path: unexpected result %+v", res)
	}
	negFpe := &models.ScanReport{FilePermsExploit: []models.FilePermExploitResult{
		{Path: "/bin/ls", IsDangerous: false},
	}}
	if res := fpeChain.Evaluate(negFpe); len(res) != 0 {
		t.Errorf("T2.2.3 FilePermExploit: expected 0 findings, got %d", len(res))
	}
}

// TestT2_2_2_And_T2_2_3_BinaryRPathNSSAndScriptChains tests RPATH, NSS, Venv, Wildcard, and Python chains (T2.2.2/T2.2.3).
func TestT2_2_2_And_T2_2_3_BinaryRPathNSSAndScriptChains(t *testing.T) {
	// ELFRPathChain
	rpathChain := &ELFRPathChain{}
	posRpath := &models.ScanReport{ELFRPathResults: []models.ELFRPathResult{
		{Path: "/usr/bin/vuln", IsDangerous: true, TagType: "RPATH", Value: "/tmp", RiskLevel: "100% CONFIRMED"},
	}}
	if res := rpathChain.Evaluate(posRpath); len(res) != 1 || res[0].RiskLevel != "100% CONFIRMED" {
		t.Errorf("T2.2.2 ELFRPath: expected 1 finding, got %+v", res)
	}
	negRpath := &models.ScanReport{ELFRPathResults: []models.ELFRPathResult{{Path: "/usr/bin/safe", IsDangerous: false}}}
	if res := rpathChain.Evaluate(negRpath); len(res) != 0 {
		t.Errorf("T2.2.3 ELFRPath: expected 0 findings, got %d", len(res))
	}

	// LDNSSChain
	ldnssChain := &LDNSSChain{}
	posNss := &models.ScanReport{LDNSSResults: []models.LDNSSResult{
		{Path: "/etc/nsswitch.conf", IsDangerous: true, RiskLevel: "100% CONFIRMED"},
	}}
	if res := ldnssChain.Evaluate(posNss); len(res) != 1 || res[0].RiskLevel != "100% CONFIRMED" {
		t.Errorf("T2.2.2 LDNSS: expected 1 finding, got %+v", res)
	}
	negNss := &models.ScanReport{LDNSSResults: []models.LDNSSResult{{Path: "/etc/nsswitch.conf", IsDangerous: false}}}
	if res := ldnssChain.Evaluate(negNss); len(res) != 0 {
		t.Errorf("T2.2.3 LDNSS: expected 0 findings, got %d", len(res))
	}

	// VenvWrapChain
	venvChain := &VenvWrapChain{}
	posVenv := &models.ScanReport{VenvWrapResults: []models.VenvWrapResult{
		{Path: "/opt/app/bin/activate", IsDangerous: true, TargetType: "Virtualenv", RiskLevel: "100% CONFIRMED"},
	}}
	if res := venvChain.Evaluate(posVenv); len(res) != 1 || res[0].RiskLevel != "100% CONFIRMED" {
		t.Errorf("T2.2.2 VenvWrap: expected 1 finding, got %+v", res)
	}
	negVenv := &models.ScanReport{VenvWrapResults: []models.VenvWrapResult{{Path: "/opt/app/bin/activate", IsDangerous: false}}}
	if res := venvChain.Evaluate(negVenv); len(res) != 0 {
		t.Errorf("T2.2.3 VenvWrap: expected 0 findings, got %d", len(res))
	}

	// WildcardInjectionChain
	wildChain := &WildcardInjectionChain{}
	posWild := &models.ScanReport{Wildcards: []models.WildcardResult{
		{SourceFile: "/opt/run.sh", VulnerableCmd: "tar *", IsDangerous: true, IsWritableDir: true},
	}}
	if res := wildChain.Evaluate(posWild); len(res) != 1 || res[0].RiskLevel != "100% CONFIRMED" {
		t.Errorf("T2.2.2 Wildcard: expected 1 finding, got %+v", res)
	}
	negWild := &models.ScanReport{Wildcards: []models.WildcardResult{{SourceFile: "/opt/run.sh", IsDangerous: false}}}
	if res := wildChain.Evaluate(negWild); len(res) != 0 {
		t.Errorf("T2.2.3 Wildcard: expected 0 findings, got %d", len(res))
	}

	// PythonHijackChain
	pyChain := &PythonHijackChain{}
	posPy := &models.ScanReport{PythonHijack: []models.PythonHijackResult{
		{Path: "/opt/app/script.py", Type: "Writable Script Directory", IsDangerous: true},
	}}
	if res := pyChain.Evaluate(posPy); len(res) != 1 || res[0].RiskLevel != "100% CONFIRMED" {
		t.Errorf("T2.2.2 PythonHijack: expected 1 finding, got %+v", res)
	}
	negPy := &models.ScanReport{PythonHijack: []models.PythonHijackResult{{Path: "/opt/app/script.py", IsDangerous: false}}}
	if res := pyChain.Evaluate(negPy); len(res) != 0 {
		t.Errorf("T2.2.3 PythonHijack: expected 0 findings, got %d", len(res))
	}
}
