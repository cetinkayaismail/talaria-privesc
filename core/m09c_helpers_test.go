package core

import (
	"fmt"
	"math/rand"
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
				{Path: "/etc/myapp/a.yml", Snippet: "hostname: internal.database.net"},      // no pass/secret/pwd
				{Path: "/etc/myapp/b.yml", Snippet: "password: 12"},                         // length < 4
				{Path: "/etc/myapp/c.yml", Snippet: "password: " + strings.Repeat("A", 65)}, // length > 64
				{Path: "/etc/myapp/d.yml", Snippet: "password: has some space"},             // contains space
				{Path: "/etc/myapp/e.yml", Snippet: "password_no_colon_delimiter"},          // no colon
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
				{HistoryFile: "/home/dev/.bash_history", User: "dev", Command: "export PASS=12"},                     // length < 4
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
				{PID: 1024, ProcessName: "backend", Key: "SERVICE_SECRET", ValueSample: "EnvSecretPass123", IsDangerous: false},  // not dangerous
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

// legacyEnrichTriggerAndMitreForTest is the verbatim pre-refactor reference implementation
// used to differentially verify byte-identical TriggerType and MitreID assignment for T2.2.8.
func legacyEnrichTriggerAndMitreForTest(res *ChainResult) {
	nameLower := strings.ToLower(res.Name)
	fullLower := strings.ToLower(res.Name + " " + res.Description)

	if res.TriggerType == "" {
		switch {
		case strings.Contains(nameLower, "cron") || strings.Contains(nameLower, "logrotate") || strings.Contains(nameLower, "timer") || strings.Contains(nameLower, "at job") || strings.Contains(nameLower, "scheduled") || strings.Contains(nameLower, "anacron") ||
			strings.Contains(fullLower, "cron") || strings.Contains(fullLower, "logrotate") || strings.Contains(fullLower, "timer") || strings.Contains(fullLower, "at job") || strings.Contains(fullLower, "scheduled"):
			res.TriggerType = "⏰ SCHEDULED"
		case strings.Contains(nameLower, "login") || strings.Contains(nameLower, "pam") || strings.Contains(nameLower, "motd") || strings.Contains(nameLower, "profile") || strings.Contains(nameLower, "shell rc") || strings.Contains(nameLower, "git hook") ||
			strings.Contains(fullLower, "pam") || strings.Contains(fullLower, "motd") || strings.Contains(fullLower, "profile") || strings.Contains(fullLower, "shell rc") || strings.Contains(fullLower, "git hook"):
			res.TriggerType = "🔑 ON-LOGIN"
		case strings.Contains(nameLower, "service") || strings.Contains(nameLower, "systemd") || strings.Contains(nameLower, "wildcard") || strings.Contains(nameLower, "package hook") || strings.Contains(nameLower, "virtualenv") ||
			strings.Contains(fullLower, "service") || strings.Contains(fullLower, "systemd") || strings.Contains(fullLower, "wildcard") || strings.Contains(fullLower, "package hook") || strings.Contains(fullLower, "virtualenv"):
			res.TriggerType = "⏰ SCHEDULED"
		default:
			res.TriggerType = "⚡ INSTANT"
		}
	}

	if res.MitreID == "" {
		// First pass: match on specific finding Name
		switch {
		case strings.Contains(nameLower, "motd") || strings.Contains(nameLower, "profile") || strings.Contains(nameLower, "shell rc") || strings.Contains(nameLower, "shell initialization"):
			res.MitreID = "T1546.004"
		case strings.Contains(nameLower, "sudo") || strings.Contains(nameLower, "sudoers"):
			res.MitreID = "T1548.003"
		case strings.Contains(nameLower, "cron"):
			res.MitreID = "T1053.003"
		case strings.Contains(nameLower, "at job") || strings.Contains(nameLower, "at daemon"):
			res.MitreID = "T1053.002"
		case strings.Contains(nameLower, "timer") || strings.Contains(nameLower, "systemd"):
			res.MitreID = "T1543.002"
		case strings.Contains(nameLower, "ssh") || strings.Contains(nameLower, "authorized_keys"):
			res.MitreID = "T1098.004"
		case strings.Contains(nameLower, "docker") || strings.Contains(nameLower, "lxd") || strings.Contains(nameLower, "escape") || strings.Contains(nameLower, "container"):
			res.MitreID = "T1611"
		case strings.Contains(nameLower, "ptrace"):
			res.MitreID = "T1055.008"
		case strings.Contains(nameLower, "ld_preload") || strings.Contains(nameLower, "ld.so") || strings.Contains(nameLower, "rpath") || strings.Contains(nameLower, "runpath") || strings.Contains(nameLower, "nss"):
			res.MitreID = "T1574.006"
		case strings.Contains(nameLower, "path"):
			res.MitreID = "T1574.007"
		case strings.Contains(nameLower, "shadow") || strings.Contains(nameLower, "passwd"):
			res.MitreID = "T1003.008"
		case strings.Contains(nameLower, "pam"):
			res.MitreID = "T1556.004"
		case strings.Contains(nameLower, "udev"):
			res.MitreID = "T1546.016"
		case strings.Contains(nameLower, "session") || strings.Contains(nameLower, "tmux") || strings.Contains(nameLower, "screen"):
			res.MitreID = "T1563.001"
		case strings.Contains(nameLower, "cve") || strings.Contains(nameLower, "kernel") || strings.Contains(nameLower, "namespace") || strings.Contains(nameLower, "userns"):
			res.MitreID = "T1068"
		case strings.Contains(nameLower, "cloud") || strings.Contains(nameLower, "token") || strings.Contains(nameLower, "secret") || strings.Contains(nameLower, "procenv"):
			res.MitreID = "T1552"
		case strings.Contains(nameLower, "nfs"):
			res.MitreID = "T1136.001"
		case strings.Contains(nameLower, "sgid") || strings.Contains(nameLower, "suid"):
			res.MitreID = "T1548.001"
		case strings.Contains(nameLower, "password reuse"):
			res.MitreID = "T1078.003"
		}

		// Second pass: match on full description if name didn't resolve
		if res.MitreID == "" {
			switch {
			case strings.Contains(fullLower, "motd") || strings.Contains(fullLower, "profile") || strings.Contains(fullLower, "shell rc"):
				res.MitreID = "T1546.004"
			case strings.Contains(fullLower, "sudo") || strings.Contains(fullLower, "sudoers"):
				res.MitreID = "T1548.003"
			case strings.Contains(fullLower, "cron"):
				res.MitreID = "T1053.003"
			case strings.Contains(fullLower, "at job") || strings.Contains(fullLower, "at daemon"):
				res.MitreID = "T1053.002"
			case strings.Contains(fullLower, "timer") || strings.Contains(fullLower, "systemd"):
				res.MitreID = "T1543.002"
			case strings.Contains(fullLower, "authorized_keys") || strings.Contains(fullLower, "id_rsa"):
				res.MitreID = "T1098.004"
			case strings.Contains(fullLower, "docker") || strings.Contains(fullLower, "container escape"):
				res.MitreID = "T1611"
			case strings.Contains(fullLower, "ptrace"):
				res.MitreID = "T1055.008"
			case strings.Contains(fullLower, "ld_preload") || strings.Contains(fullLower, "ld.so") || strings.Contains(fullLower, "rpath") || strings.Contains(fullLower, "nss"):
				res.MitreID = "T1574.006"
			case strings.Contains(fullLower, "path"):
				res.MitreID = "T1574.007"
			case strings.Contains(fullLower, "shadow") || strings.Contains(fullLower, "passwd"):
				res.MitreID = "T1003.008"
			case strings.Contains(fullLower, "pam"):
				res.MitreID = "T1556.004"
			case strings.Contains(fullLower, "udev"):
				res.MitreID = "T1546.016"
			case strings.Contains(fullLower, "tmux") || strings.Contains(fullLower, "screen"):
				res.MitreID = "T1563.001"
			case strings.Contains(fullLower, "cve") || strings.Contains(fullLower, "kernel") || strings.Contains(fullLower, "namespace"):
				res.MitreID = "T1068"
			case strings.Contains(fullLower, "cloud") || strings.Contains(fullLower, "token") || strings.Contains(fullLower, "procenv"):
				res.MitreID = "T1552"
			case strings.Contains(fullLower, "nfs"):
				res.MitreID = "T1136.001"
			case strings.Contains(fullLower, "sgid") || strings.Contains(fullLower, "suid"):
				res.MitreID = "T1548.001"
			default:
				res.MitreID = "T1548"
			}
		}
	}
}

// TestT2_2_8_EnrichTriggerAndMitreDifferential tests that enrichTriggerAndMitre produces
// identical TriggerType and MitreID to legacyEnrichTriggerAndMitreForTest across all keywords,
// registered chains, pre-set combinations, and 1,000 fuzzed multi-keyword permutations (R12).
func TestT2_2_8_EnrichTriggerAndMitreDifferential(t *testing.T) {
	keywords := []string{
		"cron", "logrotate", "timer", "at job", "at daemon", "scheduled", "anacron",
		"login", "pam", "motd", "profile", "shell rc", "shell initialization", "git hook",
		"service", "systemd", "wildcard", "package hook", "virtualenv",
		"sudo", "sudoers", "ssh", "authorized_keys", "id_rsa",
		"docker", "lxd", "escape", "container", "container escape", "ptrace",
		"ld_preload", "ld.so", "rpath", "runpath", "nss", "path",
		"shadow", "passwd", "udev", "session", "tmux", "screen",
		"cve", "kernel", "namespace", "userns",
		"cloud", "token", "secret", "procenv",
		"nfs", "sgid", "suid", "password reuse",
		"unrecognized_arbitrary_string",
	}

	// 1. Single keyword in Name alone
	for _, kw := range keywords {
		checkDifferential(t, ChainResult{Name: "Trigger test: " + kw})
		checkDifferential(t, ChainResult{Name: "UPPER: " + strings.ToUpper(kw)})
	}

	// 2. Single keyword in Description alone
	for _, kw := range keywords {
		checkDifferential(t, ChainResult{Name: "Generic Finding", Description: "Details: " + kw})
		checkDifferential(t, ChainResult{Name: "Generic Finding", Description: "UPPER: " + strings.ToUpper(kw)})
	}

	// 3. Different keywords in Name and Description
	for i := 0; i < len(keywords); i += 3 {
		kw1 := keywords[i]
		kw2 := keywords[(i+5)%len(keywords)]
		checkDifferential(t, ChainResult{
			Name:        fmt.Sprintf("Chain %s Vector", kw1),
			Description: fmt.Sprintf("Underlying mechanism exploits %s privilege drift", kw2),
		})
	}

	// 4. Pre-populated TriggerType and MitreID (must be preserved verbatim)
	presetCases := []ChainResult{
		{Name: "cron", TriggerType: "CUSTOM_TRIGGER"},
		{Name: "sudo", MitreID: "CUSTOM_MITRE"},
		{Name: "docker escape", TriggerType: "PRESET", MitreID: "T9999"},
		{Name: "", Description: ""},
		{Name: "   ", Description: "   "},
	}
	for _, c := range presetCases {
		checkDifferential(t, c)
	}

	// 5. All 52 registered chains with dummy report
	dummyReport := &models.ScanReport{TargetUser: "root"}
	for _, chain := range registeredChains {
		results := chain.Evaluate(dummyReport)
		for _, res := range results {
			checkDifferential(t, res)
		}
	}

	// 6. 1,000 deterministic pseudo-random fuzzed combinations (testing R12 precedence)
	rng := rand.New(rand.NewSource(42))
	for iter := 0; iter < 1000; iter++ {
		// Pick 1-4 random keywords for Name
		nameParts := make([]string, rng.Intn(4)+1)
		for j := range nameParts {
			nameParts[j] = keywords[rng.Intn(len(keywords))]
		}
		// Pick 1-4 random keywords for Description
		descParts := make([]string, rng.Intn(4)+1)
		for j := range descParts {
			descParts[j] = keywords[rng.Intn(len(keywords))]
		}

		res := ChainResult{
			Name:        strings.Join(nameParts, " + "),
			Description: strings.Join(descParts, " -> "),
		}

		// Randomly pre-set TriggerType or MitreID 10% of the time
		if rng.Intn(10) == 0 {
			res.TriggerType = "PRESET_TRIGGER"
		}
		if rng.Intn(10) == 0 {
			res.MitreID = "PRESET_MITRE"
		}

		checkDifferential(t, res)
	}
}

func checkDifferential(t *testing.T, input ChainResult) {
	t.Helper()
	got := input
	want := input

	enrichTriggerAndMitre(&got)
	legacyEnrichTriggerAndMitreForTest(&want)

	if got.TriggerType != want.TriggerType {
		t.Fatalf("TriggerType mismatch for input %+v:\n got:  %q\n want: %q",
			input, got.TriggerType, want.TriggerType)
	}
	if got.MitreID != want.MitreID {
		t.Fatalf("MitreID mismatch for input %+v:\n got:  %q\n want: %q",
			input, got.MitreID, want.MitreID)
	}
}
