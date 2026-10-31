package cmd

import (
	"fmt"
	"strings"

	"talaria/core"
	"talaria/models"
	"talaria/scanners"
)

func servicesCronModuleDescriptors() []ModuleDescriptor {
	return []ModuleDescriptor{
		{Name: "cronjobs", Aliases: []string{"cron", "wildcards"}, Phase: 1, NeedsIO: true, Run: runCronJobsModule},
		{Name: "initscripts", Aliases: []string{"sysv", "init"}, Phase: 1, NeedsIO: true, Run: runInitScriptsModule},
		{Name: "logrotate", Aliases: []string{"logrotated"}, Phase: 1, NeedsIO: true, Run: runLogrotateModule},
		{Name: "environmentfile", Aliases: []string{"envfile", "envfiles"}, Phase: 1, NeedsIO: true, Run: runEnvironmentFileModule},
		{Name: "services", Phase: 1, NeedsIO: false, Run: runServicesModule},
		{Name: "polkit", Phase: 1, NeedsIO: false, Run: runPolkitModule},
		{Name: "systemdoverrides", Phase: 1, NeedsIO: false, Run: runSystemdOverridesModule},
		{Name: "udev", Phase: 1, NeedsIO: false, Run: runUdevModule},
		{Name: "crondirs", Phase: 1, NeedsIO: false, Run: runCronDirsModule},
		{Name: "auditd", Phase: 2, NeedsIO: false, Run: runAuditdModule},
		{Name: "at_jobs", Aliases: []string{"atjobs", "atdaemon"}, Phase: 1, NeedsIO: false, Run: runAtJobsModule},
		{Name: "xinetd", Aliases: []string{"xinetd_service"}, Phase: 1, NeedsIO: false, Run: runXinetdModule},
	}
}

func runCronJobsModule(ctx *DispatchContext) error {
	sec := core.NewSection("Cron Jobs & Timers")
	scanCronJobsList(ctx, sec)
	scanSystemdTimersList(ctx, sec)
	scanWildcardInjectionsList(ctx, sec)
	if ctx != nil && ctx.Out != nil {
		ctx.Out.FlushSection(sec)
	}
	return nil
}

func scanCronJobsList(ctx *DispatchContext, sec *core.Section) {
	results, err := scanners.ScanCronJobs()
	if err != nil {
		return
	}
	ctx.WithReport(func(r *models.ScanReport) {
		r.CronJobs = results
	})
	for _, r := range results {
		risk := r.RiskLevel
		if risk == "" {
			if r.IsDangerous {
				risk = "CRITICAL"
			} else if r.IsRootJob {
				risk = "INFO"
			}
		}
		if r.IsDangerous {
			title := "CronJob Found"
			if strings.Contains(strings.ToLower(r.Reason), "anomalous") || strings.Contains(strings.ToLower(r.Reason), "suspicious") {
				title = "Suspicious Root CronJob"
			}
			sec.AddFinding(risk, title, map[string]string{
				"Command": r.Command,
				"Reason":  r.Reason,
			}, r.Remediation)
		} else if r.IsRootJob {
			sec.AddFinding("INFO", "Root CronJob", map[string]string{
				"Command": r.Command,
			}, r.Remediation)
		}
	}
}

func scanSystemdTimersList(ctx *DispatchContext, sec *core.Section) {
	systemdResults, err := scanners.ScanSystemdTimers()
	if err != nil {
		return
	}
	ctx.WithReport(func(r *models.ScanReport) {
		r.SystemdTimers = systemdResults
	})
	for _, r := range systemdResults {
		if r.IsDangerous {
			sec.AddFinding("CRITICAL", "Systemd Timer Found", map[string]string{
				"Path":   r.Path,
				"Reason": r.Reason,
			}, r.Remediation)
		}
	}
}

func scanWildcardInjectionsList(ctx *DispatchContext, sec *core.Section) {
	wildcardResults, err := scanners.ScanWildcardInjections()
	if err != nil {
		return
	}
	ctx.WithReport(func(r *models.ScanReport) {
		r.Wildcards = wildcardResults
	})
	for _, r := range wildcardResults {
		if r.IsDangerous {
			sec.AddFinding(r.RiskLevel, "Wildcard Injection Target", map[string]string{
				"Command":     r.Command,
				"Utility":     r.VulnerableCmd,
				"WorkingDir":  r.WorkingDir,
				"Source":      r.SourceFile,
				"Reason":      r.Reason,
				"ExploitHint": r.ExploitHint,
			}, r.Remediation)
		}
	}
}

func runInitScriptsModule(ctx *DispatchContext) error {
	results, err := scanners.ScanInitScripts()
	if err != nil {
		return err
	}
	ctx.WithReport(func(r *models.ScanReport) {
		r.Writeable = append(r.Writeable, results...)
	})
	if len(results) > 0 {
		ctx.PrintSectionHeader("SysV Init Scripts")
		for _, r := range results {
			ctx.PrintFinding(r.RiskLevel, "Writable SysV Init Script", map[string]string{
				"Path":   r.Path,
				"Type":   r.Type,
				"Reason": r.Reason,
			}, r.Remediation)
		}
	}
	return nil
}

func runLogrotateModule(ctx *DispatchContext) error {
	results, err := scanners.ScanLogrotate()
	if err != nil {
		return err
	}
	ctx.WithReport(func(r *models.ScanReport) {
		r.Logrotate = results
	})
	if len(results) > 0 {
		ctx.PrintSectionHeader("Logrotate Configurations")
		for _, r := range results {
			ctx.PrintFinding(r.RiskLevel, "Writable Logrotate Config", map[string]string{
				"Path":   r.ConfigPath,
				"Reason": r.Reason,
			}, "")
		}
	}
	return nil
}

func runEnvironmentFileModule(ctx *DispatchContext) error {
	results, err := scanners.ScanSystemdEnvFiles()
	if err != nil {
		return err
	}
	ctx.WithReport(func(r *models.ScanReport) {
		r.EnvFileResults = results
	})
	if len(results) > 0 {
		ctx.PrintSectionHeader("Systemd EnvironmentFile")
		for _, r := range results {
			hint := ""
			if !ctx.AuditMode() {
				hint = fmt.Sprintf("echo 'LD_PRELOAD=/tmp/evil.so' >> %s && systemctl restart %s", r.EnvFilePath, r.ServiceName)
			}
			ctx.PrintFinding(r.RiskLevel, "Writable Systemd EnvironmentFile", map[string]string{
				"ServiceFile": r.ServiceFile,
				"EnvFile":     r.EnvFilePath,
				"Injection":   r.InjectionType,
				"Reason":      r.Reason,
			}, hint)
		}
	}
	return nil
}

func runServicesModule(ctx *DispatchContext) error {
	results, err := scanners.ScanLocalServices()
	if err == nil {
		ctx.WithReport(func(r *models.ScanReport) {
			r.Services = results
		})
		if len(results) > 0 {
			ctx.PrintSectionHeader("Local Services")
			for _, r := range results {
				if r.IsDangerous {
					hint := ctx.ExploitHint(r.ExploitHint)
					ctx.PrintFinding("CRITICAL", "Service Vulnerability", map[string]string{
						"Service": r.ServiceName,
						"Reason":  r.Reason,
					}, hint)
				}
			}
		}
	}
	return nil
}

func runPolkitModule(ctx *DispatchContext) error {
	results, err := scanners.ScanPolkitRules()
	if err == nil {
		ctx.WithReport(func(r *models.ScanReport) {
			r.PolkitRules = results
		})
		if len(results) > 0 {
			ctx.PrintSectionHeader("Polkit Rules")
			for _, r := range results {
				if r.IsDangerous {
					ctx.PrintFinding("CRITICAL", "Dangerous Polkit Rule", map[string]string{
						"File":       r.FilePath,
						"Action":     r.Action,
						"Authorized": r.Authorized,
						"Reason":     r.Reason,
					}, "")
				}
			}
		}
	}
	return nil
}

func runSystemdOverridesModule(ctx *DispatchContext) error {
	results, err := scanners.ScanSystemdOverrides()
	if err == nil {
		ctx.WithReport(func(r *models.ScanReport) {
			r.SystemdOverrides = results
		})
		if len(results) > 0 {
			ctx.PrintSectionHeader("Systemd Unit Overrides & Drop-ins")
			for _, r := range results {
				if r.IsDangerous {
					hint := ctx.ExploitHint(r.ExploitHint)
					ctx.PrintFinding(r.RiskLevel, "Systemd Override Vulnerability", map[string]string{
						"Service": r.ServiceName,
						"Path":    r.Path,
						"Type":    r.Type,
						"Reason":  r.Reason,
					}, hint)
				}
			}
		}
	}
	return nil
}

func runUdevModule(ctx *DispatchContext) error {
	results, err := scanners.ScanUdevAuditor()
	if err == nil {
		ctx.WithReport(func(r *models.ScanReport) {
			r.UdevResults = results
		})
		if len(results) > 0 {
			ctx.PrintSectionHeader("Udev Event Rules & Execution Targets")
			for _, r := range results {
				if r.IsDangerous {
					hint := ctx.ExploitHint(r.ExploitHint)
					ctx.PrintFinding(r.RiskLevel, "Udev Rule Vulnerability", map[string]string{
						"RuleFile":  r.RuleFile,
						"Directive": r.Directive,
						"Target":    r.Path,
						"Reason":    r.Reason,
					}, hint)
				}
			}
		}
	}
	return nil
}

func runCronDirsModule(ctx *DispatchContext) error {
	results, err := scanners.ScanCronDirsAuditor()
	if err == nil {
		ctx.WithReport(func(r *models.ScanReport) {
			r.CronDirResults = results
		})
		if len(results) > 0 {
			ctx.PrintSectionHeader("Cron & Timer Directory Permissions")
			for _, r := range results {
				if r.IsDangerous {
					hint := ctx.ExploitHint(r.ExploitHint)
					ctx.PrintFinding(r.RiskLevel, "Cron Directory Writable", map[string]string{
						"Path":   r.Path,
						"Reason": r.Reason,
					}, hint)
				}
			}
		}
	}
	return nil
}

func runAuditdModule(ctx *DispatchContext) error {
	procs := ctx.ProcessesSnapshot()
	results, err := scanners.ScanAuditdAuditor(procs)
	if err == nil {
		ctx.WithReport(func(r *models.ScanReport) {
			r.AuditdResults = results
		})
		if len(results) > 0 {
			ctx.PrintSectionHeader("Active System Audit Daemons & Logging")
			for _, r := range results {
				if r.IsDangerous {
					hint := ctx.ExploitHint(r.ExploitHint)
					ctx.PrintFinding(r.RiskLevel, "Audit Daemon Active", map[string]string{
						"Daemon": r.DaemonName,
						"Rules":  fmt.Sprintf("%d active rules", r.RuleCount),
						"Reason": r.Reason,
					}, hint)
				}
			}
		}
	}
	return nil
}

func runAtJobsModule(ctx *DispatchContext) error {
	results, err := scanners.ScanAtJobInjection()
	if err == nil && len(results) > 0 {
		ctx.WithReport(func(r *models.ScanReport) {
			r.AtJobs = results
		})
		ctx.PrintSectionHeader("at Daemon Spool & Scheduled Jobs Audit")
		for _, r := range results {
			hint := ctx.ExploitHint(r.ExploitHint)
			ctx.PrintFinding(r.RiskLevel, "at Daemon Access / Spool Misconfiguration", map[string]string{
				"Path":   r.Path,
				"Reason": r.Reason,
			}, hint)
		}
	}
	return nil
}

func runXinetdModule(ctx *DispatchContext) error {
	results, err := scanners.ScanXinetd()
	if err == nil && len(results) > 0 {
		ctx.WithReport(func(r *models.ScanReport) {
			r.Xinetd = results
		})
		ctx.PrintSectionHeader("xinetd Service Configuration Audit")
		for _, r := range results {
			hint := ctx.ExploitHint(r.ExploitHint)
			fields := map[string]string{
				"ConfigFile": r.ConfigFile,
				"Service":    r.ServiceName,
				"Reason":     r.Reason,
			}
			if r.ServerBinary != "" {
				fields["ServerBinary"] = r.ServerBinary
			}
			ctx.PrintFinding(r.RiskLevel, "xinetd Misconfiguration", fields, hint)
		}
	}
	return nil
}
