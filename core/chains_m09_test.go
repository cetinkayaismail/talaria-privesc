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
