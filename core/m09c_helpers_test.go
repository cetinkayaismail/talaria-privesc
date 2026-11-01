package core

import (
	"path/filepath"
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

// legacyResolveCommandPathForTest is the verbatim pre-refactor reference implementation
// used to differentially verify byte-identical and logic-identical behavior for T2.2.9.
func legacyResolveCommandPathForTest(command string, targetPath string) bool {
	if command == "" || targetPath == "" {
		return false
	}
	cleanTarget := filepath.Clean(targetPath)

	// Direct match (absolute path used in command)
	if strings.Contains(command, cleanTarget) || strings.Contains(command, targetPath) {
		return true
	}

	// Basename match for PATH-resolved execution
	baseName := filepath.Base(cleanTarget)
	if baseName != "." && baseName != "/" {
		if command == baseName || strings.HasPrefix(command, baseName+" ") || strings.Contains(command, " "+baseName) || strings.Contains(command, "./"+baseName) {
			return true
		}
	}

	// Normalize chained commands: split by &&, ||, ;, |
	cmdNormalized := command
	for _, op := range []string{"&&", "||", ";", "|"} {
		cmdNormalized = strings.ReplaceAll(cmdNormalized, op, "\n")
	}
	parts := strings.Split(cmdNormalized, "\n")

	var currentDir string
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}

		if strings.HasPrefix(part, "cd ") {
			currentDir = strings.TrimSpace(strings.TrimPrefix(part, "cd "))
			currentDir = strings.Trim(currentDir, "\"'")
			continue
		}

		cmdFields := strings.Fields(part)
		if len(cmdFields) == 0 {
			continue
		}

		// Skip variable assignments e.g. VAR=val
		idx := 0
		for idx < len(cmdFields) && strings.Contains(cmdFields[idx], "=") && !strings.HasPrefix(cmdFields[idx], "-") {
			idx++
		}

		// Strip wrappers: sudo, env, nice, nohup
		for idx < len(cmdFields) {
			base := filepath.Base(cmdFields[idx])
			if base == "sudo" {
				idx++
				for idx < len(cmdFields) && strings.HasPrefix(cmdFields[idx], "-") {
					if cmdFields[idx] == "-u" || cmdFields[idx] == "-g" {
						idx += 2
					} else {
						idx++
					}
				}
				continue
			}
			if base == "env" || base == "nohup" || base == "nice" {
				idx++
				for idx < len(cmdFields) && strings.HasPrefix(cmdFields[idx], "-") {
					idx++
				}
				continue
			}
			break
		}
		if idx >= len(cmdFields) {
			continue
		}

		execName := cmdFields[idx]
		baseExec := filepath.Base(execName)
		interpreters := map[string]bool{"bash": true, "sh": true, "dash": true, "zsh": true, "python": true, "python2": true, "python3": true, "perl": true, "ruby": true, "php": true, "node": true}
		if interpreters[baseExec] && idx+1 < len(cmdFields) {
			for a := idx + 1; a < len(cmdFields); a++ {
				arg := cmdFields[a]
				if !strings.HasPrefix(arg, "-") {
					execName = arg
					break
				}
			}
		}

		if execName != "" {
			execName = strings.Trim(execName, "\"'")
			execName = strings.TrimPrefix(execName, "./")

			var resolvedPath string
			if filepath.IsAbs(execName) {
				resolvedPath = filepath.Clean(execName)
			} else if currentDir != "" {
				resolvedPath = filepath.Clean(filepath.Join(currentDir, execName))
			} else {
				resolvedPath = execName
			}

			if resolvedPath == cleanTarget {
				return true
			}
			if absResolved, err := filepath.Abs(resolvedPath); err == nil && absResolved == cleanTarget {
				return true
			}
		}
	}
	return false
}

// TestT2_2_9_ResolveCommandPath verifies table-driven and differential correctness
// for resolveCommandPath against legacyResolveCommandPathForTest (T2.2.9).
func TestT2_2_9_ResolveCommandPath(t *testing.T) {
	testCases := []struct {
		name     string
		command  string
		target   string
		expected bool
	}{
		// 1. Empty / flags-only / missing
		{"EmptyCommand", "", "/usr/bin/python3", false},
		{"EmptyTarget", "/usr/bin/python3", "", false},
		{"BothEmpty", "", "", false},
		{"FlagsOnly", "-f -v --all", "/usr/bin/python3", false},
		{"WhitespaceCommand", "   \t  \n  ", "/usr/bin/python3", false},

		// 2. Direct absolute path matches and mismatches
		{"DirectAbsMatch", "/usr/local/bin/backup.sh", "/usr/local/bin/backup.sh", true},
		{"DirectAbsMatchWithArgs", "/usr/local/bin/backup.sh --full --dir /tmp", "/usr/local/bin/backup.sh", true},
		{"DirectAbsMismatch", "/usr/local/bin/backup.sh", "/usr/local/bin/restore.sh", false},
		{"DirectAbsNormalized", "/usr/local/bin/../bin/backup.sh", "/usr/local/bin/backup.sh", true},

		// 3. Basename & PATH-resolved execution
		{"BasenameAlone", "python3", "/usr/bin/python3", true},
		{"BasenamePrefixWithArgs", "python3 script.py", "/usr/bin/python3", true},
		{"BasenameContainsWithLeadingSpace", "sudo python3 script.py", "/usr/bin/python3", true},
		{"BasenameDotSlashPrefix", "./backup.sh", "/var/backup.sh", true},
		{"BasenameMismatch", "python3", "/usr/bin/ruby", false},

		// 4. Relative paths and cd + command
		{"CdThenDotSlash", "cd /var/www && ./app.bin", "/var/www/app.bin", true},
		{"CdThenDirect", "cd /opt/myapp && python3 worker.py", "/opt/myapp/worker.py", true},
		{"CdQuotedDir", "cd \"/opt/custom app\" && ./run.sh", "/opt/custom app/run.sh", true},
		{"CdSingleQuotedDir", "cd '/opt/custom app' && ./run.sh", "/opt/custom app/run.sh", true},
		{"CdMismatchTarget", "cd /var/www && ./app.bin", "/var/www/other.bin", false},

		// 5. Environment variable assignments (VAR=val cmd)
		{"EnvPrefixSingle", "VAR=1 /opt/bin/daemon", "/opt/bin/daemon", true},
		{"EnvPrefixMultiple", "FOO=bar BAZ=123 PORT=8080 /opt/bin/daemon", "/opt/bin/daemon", true},
		{"EnvPrefixThenCd", "ENV=prod cd /opt && node server.js", "/opt/server.js", true},

		// 6. Wrappers (sudo, env, nice, nohup)
		{"SudoDirect", "sudo /usr/local/bin/cleanup", "/usr/local/bin/cleanup", true},
		{"SudoUserFlag", "sudo -u root /usr/local/bin/cleanup", "/usr/local/bin/cleanup", true},
		{"SudoUserAndGroupFlags", "sudo -u root -g staff /usr/local/bin/cleanup", "/usr/local/bin/cleanup", true},
		{"EnvWrapper", "env -i /opt/bin/tool", "/opt/bin/tool", true},
		{"NohupWrapper", "nohup /opt/bin/long_task &", "/opt/bin/long_task", true},
		{"NiceWrapper", "nice -n 19 /opt/bin/task", "/opt/bin/task", true},
		{"NestedWrappers", "sudo env FOO=bar nice -n 10 /opt/bin/task", "/opt/bin/task", true},

		// 7. Interpreters (bash, sh, dash, zsh, python, perl, ruby, php, node)
		{"BashScriptArg", "bash /opt/scripts/deploy.sh", "/opt/scripts/deploy.sh", true},
		{"ShFlagThenScript", "sh -x /opt/scripts/deploy.sh", "/opt/scripts/deploy.sh", true},
		{"Python3Module", "python3 -m unittest", "/opt/scripts/deploy.sh", false},
		{"PythonScriptArg", "python -u /opt/app/main.py", "/opt/app/main.py", true},
		{"NodeScriptArg", "node --inspect /var/www/index.js", "/var/www/index.js", true},

		// 8. Chained operators (&&, ||, ;, |)
		{"AndOperatorSecond", "echo starting && /usr/bin/worker", "/usr/bin/worker", true},
		{"OrOperatorSecond", "false || /usr/bin/worker", "/usr/bin/worker", true},
		{"SemicolonOperatorSecond", "ls -la; /usr/bin/worker", "/usr/bin/worker", true},
		{"PipeOperatorFirst", "/usr/bin/worker | grep error", "/usr/bin/worker", true},
		{"MultipleChainedOperators", "cd /opt && ./build.sh || echo fail; /opt/bin/app", "/opt/bin/app", true},

		// 9. Quoted paths & arguments
		{"DoubleQuotedExec", "\"/opt/my tools/backup.sh\"", "/opt/my tools/backup.sh", true},
		{"SingleQuotedExec", "'/opt/my tools/backup.sh'", "/opt/my tools/backup.sh", true},
		{"CdWithQuotedScript", "cd /opt && \"./run app.sh\"", "/opt/run app.sh", true},

		// 10. Flag terminators and flags
		{"SudoDoubleDash", "sudo -- /opt/bin/target", "/opt/bin/target", true},
		{"BashDoubleDash", "bash -- /opt/scripts/run.sh", "/opt/scripts/run.sh", true},
	}

	for _, tc := range testCases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			got := resolveCommandPath(tc.command, tc.target)
			legacy := legacyResolveCommandPathForTest(tc.command, tc.target)

			// Differential check: must match legacy verbatim
			if got != legacy {
				t.Fatalf("differential mismatch for cmd=%q target=%q: got=%v, legacy=%v",
					tc.command, tc.target, got, legacy)
			}

			// Expected check
			if got != tc.expected {
				t.Errorf("expected %v for cmd=%q target=%q, got %v",
					tc.expected, tc.command, tc.target, got)
			}
		})
	}
}
