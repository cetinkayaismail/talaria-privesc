package cmd

import (
	"fmt"
	"os"
	"strconv"

	"talaria/core"
	"talaria/models"
	"talaria/scanners"
)

func credentialsModuleDescriptors() []ModuleDescriptor {
	return []ModuleDescriptor{
		{Name: "secrets", Phase: 1, NeedsIO: true, Run: runSecretsModule},
		{Name: "sudo", Aliases: []string{"sudotokens", "sudokens"}, Phase: 1, NeedsIO: false, Run: runSudoModule},
		{Name: "groups", Phase: 1, NeedsIO: false, Run: runGroupsModule},
		{Name: "sshkeys", Phase: 1, NeedsIO: true, Run: runSSHKeysModule},
		{Name: "sessions", Aliases: []string{"xauthority", "xauth"}, Phase: 1, NeedsIO: false, Run: runSessionsModule},
		{Name: "history", Phase: 1, NeedsIO: false, Run: runHistoryModule},
		{Name: "pam", Phase: 1, NeedsIO: false, Run: runPAMModule},
		{Name: "procenv", Phase: 2, NeedsIO: false, Run: runProcEnvModule},
		{Name: "sudoers_dropin", Aliases: []string{"sudoers_d", "sudoersdropin"}, Phase: 1, NeedsIO: false, Run: runSudoersDropinModule},
	}
}

func runSecretsModule(ctx *DispatchContext) error {
	scanTargetSecrets(ctx)
	scanRootSecrets(ctx)
	scanMailSpools(ctx)
	return nil
}

func scanTargetSecrets(ctx *DispatchContext) {
	searchTargets := ctx.SecretsTargetPaths()
	for _, target := range searchTargets {
		if _, err := os.Stat(target); os.IsNotExist(err) {
			continue
		}
		files, content := scanners.ScanSecrets(target)
		ctx.WithReport(func(r *models.ScanReport) {
			r.Secrets = append(r.Secrets, files...)
			r.SecretContent = append(r.SecretContent, content...)
		})

		if len(files) > 0 {
			ctx.PrintSectionHeader(fmt.Sprintf("Secrets: %s", target))
			for _, f := range files {
				ctx.PrintFinding(f.RiskLevel, "Secret Found", map[string]string{
					"Type": f.Type,
					"Path": f.Path,
				}, f.Remediation)
			}
		}
	}
}

func scanRootSecrets(ctx *DispatchContext) {
	rootFiles, rootContent := scanners.ScanRootSecrets(ctx.RootPath())
	if len(rootFiles) > 0 {
		ctx.WithReport(func(r *models.ScanReport) {
			r.Secrets = append(r.Secrets, rootFiles...)
			r.SecretContent = append(r.SecretContent, rootContent...)
		})

		ctx.PrintSectionHeader("Root Secrets")
		for _, f := range rootFiles {
			ctx.PrintFinding("CRITICAL", "Root Secret Found", map[string]string{
				"Type": f.Type,
				"Path": f.Path,
			}, f.Remediation)
		}
	}
}

func scanMailSpools(ctx *DispatchContext) {
	mailFiles, mailContent := scanners.ScanMailSpools(ctx.RootPath())
	if len(mailFiles) > 0 {
		ctx.WithReport(func(r *models.ScanReport) {
			r.Secrets = append(r.Secrets, mailFiles...)
			r.SecretContent = append(r.SecretContent, mailContent...)
		})

		ctx.PrintSectionHeader("User Mailbox Spools (/var/mail)")
		for _, f := range mailFiles {
			ctx.PrintFinding(f.RiskLevel, "Mailbox Spool Found", map[string]string{
				"Type": f.Type,
				"Path": f.Path,
			}, f.Remediation)
		}
	}
}

func runSudoModule(ctx *DispatchContext) error {
	var sudoPassword string
	if ctx != nil && ctx.Config != nil {
		sudoPassword = ctx.Config.SudoPassword
	}
	results, err := scanners.ScanSudoPrivileges(ctx.Timeout, sudoPassword)
	if err == nil {
		ctx.WithReport(func(r *models.ScanReport) {
			r.SudoPrivileges = results
		})
		if len(results) > 0 {
			ctx.PrintSectionHeader("Sudo Privileges")
			for _, r := range results {
				if r.NoPassword {
					ctx.PrintFinding("CRITICAL", "NOPASSWD Sudo", map[string]string{
						"Command": r.Command,
						"RunAs":   r.RunAs,
					}, r.Remediation)
				} else {
					ctx.PrintFinding("INFO", "Sudo Command", map[string]string{
						"Command": r.Command,
						"RunAs":   r.RunAs,
					}, r.Remediation)
				}
			}
		}
	}

	tokenResults, err := scanners.ScanSudoTokensAndTTY()
	if err == nil {
		ctx.WithReport(func(r *models.ScanReport) {
			r.SudoTokens = tokenResults
		})
		for _, r := range tokenResults {
			if r.IsDangerous {
				ctx.PrintFinding(r.RiskLevel, r.Vector, map[string]string{
					"Target": r.Path,
					"Reason": r.Reason,
				}, r.Remediation)
			}
		}
	}
	return nil
}

func runGroupsModule(ctx *DispatchContext) error {
	results, err := scanners.ScanGroups()
	if err == nil {
		ctx.WithReport(func(r *models.ScanReport) {
			r.Groups = results
		})

		sec := core.NewSection("Group Memberships")
		for _, r := range results {
			if r.IsDangerous {
				hint := ""
				if !ctx.AuditMode() && r.ExploitHint != "" {
					hint = r.ExploitHint
				}
				sec.AddFinding("CRITICAL", "Privileged Group Membership", map[string]string{
					"Group":  r.GroupName,
					"Reason": r.Reason,
				}, hint)
			}
		}
		if ctx != nil && ctx.Out != nil {
			ctx.Out.FlushSection(sec)
		}
	}
	return nil
}

func runSSHKeysModule(ctx *DispatchContext) error {
	results, _ := scanners.ScanSSHKeys()
	ctx.WithReport(func(r *models.ScanReport) {
		r.SSHKeys = results
	})
	if len(results) > 0 {
		ctx.PrintSectionHeader("SSH Keys")
		for _, r := range results {
			if r.IsDangerous {
				if r.Type == "private_key" {
					ctx.PrintFinding("CRITICAL", "SSH Private Key Exposed", map[string]string{
						"Path":    r.Path,
						"Owner":   r.TargetUser,
						"Preview": r.Preview,
					}, fmt.Sprintf("chmod 400 %s && ssh -i %s %s@localhost", r.Path, r.Path, r.TargetUser))
				} else {
					ctx.PrintFinding("CRITICAL", "SSH Key Vector", map[string]string{
						"Path":   r.Path,
						"Type":   r.Type,
						"Reason": r.Reason,
					}, "")
				}
			} else if r.Type == "private_key" && r.Preview == "" {
				ctx.PrintFinding("INFO", "SSH Private Key Found (not readable)", map[string]string{
					"Path":  r.Path,
					"Owner": r.TargetUser,
				}, "")
			}
		}
	}
	return nil
}

func runSessionsModule(ctx *DispatchContext) error {
	results, err := scanners.ScanSessionHijack()
	if err == nil {
		ctx.WithReport(func(r *models.ScanReport) {
			r.SessionHijack = results
		})
		if len(results) > 0 {
			ctx.PrintSectionHeader("Session Hijack")
			for _, r := range results {
				if r.IsDangerous {
					ctx.PrintFinding("CRITICAL", "Session Hijack Vector", map[string]string{
						"Socket": r.Path,
						"Owner":  r.TargetUser,
						"Reason": r.Reason,
					}, "")
				}
			}
		}
	}

	xauthResults, err := scanners.ScanXAuthority()
	if err == nil && len(xauthResults) > 0 {
		ctx.WithReport(func(r *models.ScanReport) {
			r.XAuthority = xauthResults
		})
		if len(xauthResults) > 0 {
			ctx.PrintSectionHeader("X11 Authority")
			for _, r := range xauthResults {
				if r.IsDangerous {
					ctx.PrintFinding("CRITICAL", "X11 Session Hijack", map[string]string{
						"Path":   r.Path,
						"Owner":  r.TargetUser,
						"Reason": r.Reason,
					}, "")
				}
			}
		}
	}
	return nil
}

func runHistoryModule(ctx *DispatchContext) error {
	results, err := scanners.ScanHistoryFiles()
	if err == nil {
		ctx.WithReport(func(r *models.ScanReport) {
			r.HistorySecrets = results
		})
		if len(results) > 0 {
			ctx.PrintSectionHeader("Shell History Secrets")
			for _, r := range results {
				ctx.PrintFinding(r.RiskLevel, "Discovered Shell History Secret", map[string]string{
					"User":   r.User,
					"File":   r.HistoryFile,
					"Line":   strconv.Itoa(r.LineNumber),
					"Cmd":    r.Command,
					"Reason": r.Reason,
				}, "")
			}
		}
	}
	return nil
}

func runPAMModule(ctx *DispatchContext) error {
	results, err := scanners.ScanPAM()
	if err == nil {
		ctx.WithReport(func(r *models.ScanReport) {
			r.PAMResults = results
		})
		if len(results) > 0 {
			ctx.PrintSectionHeader("PAM Security Policies")
			for _, r := range results {
				if r.IsDangerous {
					hint := ctx.ExploitHint(r.ExploitHint)
					ctx.PrintFinding(r.RiskLevel, "PAM Misconfiguration", map[string]string{
						"Path":   r.Path,
						"Type":   r.Type,
						"Reason": r.Reason,
					}, hint)
				}
			}
		}
	}
	return nil
}

func runProcEnvModule(ctx *DispatchContext) error {
	procs := ctx.ProcessesSnapshot()
	results, err := scanners.ScanProcEnvAuditor(procs)
	if err == nil {
		ctx.WithReport(func(r *models.ScanReport) {
			r.ProcEnvResults = results
		})
		if len(results) > 0 {
			ctx.PrintSectionHeader("Process Environment Exposed Secrets (/proc)")
			for _, r := range results {
				if r.IsDangerous {
					hint := ctx.ExploitHint(r.ExploitHint)
					ctx.PrintFinding(r.RiskLevel, "Exposed Secret in Process Environ", map[string]string{
						"PID":     strconv.Itoa(r.PID),
						"Process": r.ProcessName,
						"Key":     r.Key,
						"Preview": r.ValueSample,
						"Reason":  r.Reason,
					}, hint)
				}
			}
		}
	}
	return nil
}

func runSudoersDropinModule(ctx *DispatchContext) error {
	results, err := scanners.ScanSudoersDropin()
	if err == nil && len(results) > 0 {
		ctx.WithReport(func(r *models.ScanReport) {
			r.SudoersDropin = results
		})
		ctx.PrintSectionHeader("Sudoers Drop-In Audit (/etc/sudoers.d)")
		for _, r := range results {
			hint := ctx.ExploitHint(r.ExploitHint)
			ctx.PrintFinding(r.RiskLevel, "Sudoers Drop-In Writable", map[string]string{
				"Path":   r.Path,
				"Reason": r.Reason,
			}, hint)
		}
	}
	return nil
}
