package core

import (
	"strings"
	"testing"

	"talaria/models"
)

// TestT2_2_10_PasswordReuseChainEvaluate covers all evaluation scenarios for PasswordReuseChain
// (each credential source alone, in pairs, all combined, negative boundaries, deduplication, and result capping).
func TestT2_2_10_PasswordReuseChainEvaluate(t *testing.T) {
	chain := &PasswordReuseChain{}

	t.Run("EmptyReport_ReturnsNilOrEmpty", func(t *testing.T) {
		report := &models.ScanReport{}
		results := chain.Evaluate(report)
		if len(results) != 0 {
			t.Fatalf("expected 0 results on empty report, got %d", len(results))
		}
	})

	t.Run("UnrelatedSectionsOnly_ReturnsEmpty", func(t *testing.T) {
		report := &models.ScanReport{
			TargetUser: "root",
			Secrets: []models.SensitiveFileResult{
				{Path: "/etc/shadow", RiskLevel: "HIGH"},
				{Path: "/root/.my.cnf", RiskLevel: "CRITICAL"},
				{Path: "/var/log/app.log", RiskLevel: "LOW"},
			},
			EnvFileResults: []models.EnvFileResult{
				{EnvFilePath: "/app/.env", IsWritable: false, RiskLevel: "HIGH"},
			},
		}
		results := chain.Evaluate(report)
		if len(results) != 0 {
			t.Fatalf("expected 0 results when only unrelated Secrets/EnvFiles are present, got %d", len(results))
		}
	})

	t.Run("SecretContentAlone_PositiveAndNegative", func(t *testing.T) {
		// Valid secret snippet
		posReport := &models.ScanReport{
			TargetUser: "alice",
			SecretContent: []models.SensitiveContentResult{
				{Path: "/etc/myapp/database.yml", Snippet: "password: ValidSecretPass123"},
			},
		}
		posRes := chain.Evaluate(posReport)
		if len(posRes) == 0 {
			t.Fatalf("expected findings for valid SecretContent snippet, got 0")
		}
		// Verify output fields
		first := posRes[0]
		if first.RiskLevel != "POTENTIAL - PASSWORD REUSE" {
			t.Errorf("expected RiskLevel 'POTENTIAL - PASSWORD REUSE', got %q", first.RiskLevel)
		}
		if !strings.HasPrefix(first.Name, "Potential Credential Reuse:") {
			t.Errorf("expected Name to start with 'Potential Credential Reuse:', got %q", first.Name)
		}
		if !strings.Contains(first.Description, "ValidSecretPass123") && !strings.Contains(first.Description, "/etc/myapp/database.yml") {
			t.Errorf("expected Description to reference source path, got %q", first.Description)
		}
		if !strings.HasPrefix(first.Exploit, "Verify offline or test manually: su - ") {
			t.Errorf("expected Exploit su command, got %q", first.Exploit)
		}
		if first.TargetPath != "/etc/myapp/database.yml" {
			t.Errorf("expected TargetPath '/etc/myapp/database.yml', got %q", first.TargetPath)
		}

		// Negative boundary snippets
		negReport := &models.ScanReport{
			TargetUser: "alice",
			SecretContent: []models.SensitiveContentResult{
				{Path: "/etc/myapp/a.yml", Snippet: "hostname: internal.database.net"},    // no pass/secret/pwd
				{Path: "/etc/myapp/b.yml", Snippet: "password: 12"},                        // length < 4
				{Path: "/etc/myapp/c.yml", Snippet: "password: " + strings.Repeat("A", 65)}, // length > 64
				{Path: "/etc/myapp/d.yml", Snippet: "password: has some space"},            // contains space
				{Path: "/etc/myapp/e.yml", Snippet: "password_no_colon_delimiter"},         // no colon
			},
		}
		negRes := chain.Evaluate(negReport)
		if len(negRes) != 0 {
			t.Fatalf("expected 0 results for negative boundary snippets, got %d", len(negRes))
		}
	})

	t.Run("HistorySecretsAlone_AssignmentAndCliFlags", func(t *testing.T) {
		// Valid history secrets with reAssignPwd and reCliFlagPwd
		posReport := &models.ScanReport{
			TargetUser: "charlie",
			HistorySecrets: []models.HistorySecretResult{
				{HistoryFile: "/home/dev/.bash_history", User: "dev", Command: "export DB_PASS=ComplexDevPass99!"},
				{HistoryFile: "/home/dev/.bash_history", User: "dev", Command: "mysql -u root --password=CliPass888!"},
				{HistoryFile: "/home/dev/.bash_history", User: "dev", Command: "mysqldump -u admin -pFlagPass777!"},
			},
		}
		posRes := chain.Evaluate(posReport)
		if len(posRes) == 0 {
			t.Fatalf("expected findings for HistorySecrets, got 0")
		}

		// Verify that candidates are NOT reported for their own user (targetUser == cand.User)
		selfReport := &models.ScanReport{
			TargetUser: "dev",
			HistorySecrets: []models.HistorySecretResult{
				{HistoryFile: "/home/dev/.bash_history", User: "dev", Command: "export DB_PASS=ComplexDevPass99!"},
			},
		}
		selfRes := chain.Evaluate(selfReport)
		for _, r := range selfRes {
			if strings.Contains(r.Name, "dev credential found") {
				t.Errorf("candidate cred should not be tested against its own user (dev): %s", r.Name)
			}
		}

		// Negative history commands
		negReport := &models.ScanReport{
			TargetUser: "charlie",
			HistorySecrets: []models.HistorySecretResult{
				{HistoryFile: "/home/dev/.bash_history", User: "dev", Command: "ls -la /var/log"},
				{HistoryFile: "/home/dev/.bash_history", User: "dev", Command: "export PASS=12"}, // length < 4
				{HistoryFile: "/home/dev/.bash_history", User: "dev", Command: "mysql -p" + strings.Repeat("B", 65)}, // length > 64
			},
		}
		negRes := chain.Evaluate(negReport)
		if len(negRes) != 0 {
			t.Fatalf("expected 0 results for negative HistorySecrets, got %d", len(negRes))
		}
	})

	t.Run("ProcEnvResultsAlone_PositiveAndNegative", func(t *testing.T) {
		// Valid dangerous proc env
		posReport := &models.ScanReport{
			TargetUser: "bob",
			ProcEnvResults: []models.ProcEnvResult{
				{PID: 1024, ProcessName: "backend", Key: "SERVICE_SECRET", ValueSample: "EnvSecretPass123", IsDangerous: true},
				{PID: 2048, ProcessName: "worker", Key: "REDIS_PWD", ValueSample: "RedisPassword456", IsDangerous: true},
			},
		}
		posRes := chain.Evaluate(posReport)
		if len(posRes) == 0 {
			t.Fatalf("expected findings for dangerous ProcEnvResults, got 0")
		}
		foundPID := false
		for _, r := range posRes {
			if strings.Contains(r.TargetPath, "/proc/1024/environ (backend)") {
				foundPID = true
				break
			}
		}
		if !foundPID {
			t.Errorf("expected TargetPath with /proc/1024/environ (backend), got %+v", posRes)
		}

		// Negative proc env: not dangerous, wrong key names, or invalid value lengths
		negReport := &models.ScanReport{
			TargetUser: "bob",
			ProcEnvResults: []models.ProcEnvResult{
				{PID: 1024, ProcessName: "backend", Key: "SERVICE_SECRET", ValueSample: "EnvSecretPass123", IsDangerous: false}, // not dangerous
				{PID: 1025, ProcessName: "backend", Key: "JAVA_HOME", ValueSample: "/usr/lib/jvm", IsDangerous: true},            // no PASS/SECRET/PWD
				{PID: 1026, ProcessName: "backend", Key: "MY_PASSWORD", ValueSample: "abc", IsDangerous: true},                   // length < 4
				{PID: 1027, ProcessName: "backend", Key: "MY_PASSWORD", ValueSample: strings.Repeat("X", 65), IsDangerous: true}, // length > 64
			},
		}
		negRes := chain.Evaluate(negReport)
		if len(negRes) != 0 {
			t.Fatalf("expected 0 results for negative ProcEnvResults, got %d", len(negRes))
		}
	})

	t.Run("CredentialSources_InPairsAndAllCombined", func(t *testing.T) {
		pairSecretHistory := &models.ScanReport{
			TargetUser: "operator",
			SecretContent: []models.SensitiveContentResult{
				{Path: "/opt/app/sec.txt", Snippet: "secret: SecContentPass1"},
			},
			HistorySecrets: []models.HistorySecretResult{
				{HistoryFile: "/home/dev/.bash_history", User: "dev", Command: "export PWD_TOKEN=HistPass2"},
			},
		}
		resPair1 := chain.Evaluate(pairSecretHistory)
		if len(resPair1) < 2 {
			t.Errorf("expected at least 2 findings for SecretContent+History, got %d", len(resPair1))
		}

		pairSecretProc := &models.ScanReport{
			TargetUser: "operator",
			SecretContent: []models.SensitiveContentResult{
				{Path: "/opt/app/sec.txt", Snippet: "pwd: SecContentPass1"},
			},
			ProcEnvResults: []models.ProcEnvResult{
				{PID: 999, ProcessName: "daemon", Key: "DB_PASS", ValueSample: "ProcEnvPass3", IsDangerous: true},
			},
		}
		resPair2 := chain.Evaluate(pairSecretProc)
		if len(resPair2) < 2 {
			t.Errorf("expected at least 2 findings for SecretContent+ProcEnv, got %d", len(resPair2))
		}

		allCombined := &models.ScanReport{
			TargetUser: "operator",
			SecretContent: []models.SensitiveContentResult{
				{Path: "/opt/app/sec.txt", Snippet: "secret: AllPass111"},
			},
			HistorySecrets: []models.HistorySecretResult{
				{HistoryFile: "/home/dev/.bash_history", User: "dev", Command: "export PASS=AllPass222"},
			},
			ProcEnvResults: []models.ProcEnvResult{
				{PID: 888, ProcessName: "svc", Key: "KEY_SECRET", ValueSample: "AllPass333", IsDangerous: true},
			},
		}
		resAll := chain.Evaluate(allCombined)
		if len(resAll) < 3 {
			t.Errorf("expected at least 3 findings for all combined sources, got %d", len(resAll))
		}
	})

	t.Run("Deduplication_SamePasswordMultipleSources", func(t *testing.T) {
		// Same password "SharedSecret999!" appears in both SecretContent and HistorySecrets
		report := &models.ScanReport{
			TargetUser: "root",
			SecretContent: []models.SensitiveContentResult{
				{Path: "/etc/app.conf", Snippet: "password: SharedSecret999!"},
			},
			HistorySecrets: []models.HistorySecretResult{
				{HistoryFile: "/home/user/.bash_history", User: "user", Command: "export PASS=SharedSecret999!"},
			},
		}
		results := chain.Evaluate(report)
		// Check that no duplicate (targetUser, password) results exist
		seen := make(map[string]int)
		for _, r := range results {
			seen[r.Name]++
			if seen[r.Name] > 1 {
				t.Errorf("duplicate finding generated: %s", r.Name)
			}
		}
	})

	t.Run("CapAtFiveResults", func(t *testing.T) {
		// Generate many unique passwords across multiple candidates
		manyCandidates := &models.ScanReport{
			TargetUser: "root",
			SecretContent: []models.SensitiveContentResult{
				{Path: "/f1", Snippet: "password: AlphaSecret01"},
				{Path: "/f2", Snippet: "password: BetaSecret02"},
				{Path: "/f3", Snippet: "password: GammaSecret03"},
				{Path: "/f4", Snippet: "password: DeltaSecret04"},
				{Path: "/f5", Snippet: "password: EpsilonSecret05"},
				{Path: "/f6", Snippet: "password: ZetaSecret06"},
				{Path: "/f7", Snippet: "password: EtaSecret07"},
			},
		}
		results := chain.Evaluate(manyCandidates)
		if len(results) > 5 {
			t.Fatalf("expected len(results) capped at 5, got %d", len(results))
		}
		if len(results) != 5 {
			t.Fatalf("expected exactly 5 results due to cap, got %d", len(results))
		}
	})
}
