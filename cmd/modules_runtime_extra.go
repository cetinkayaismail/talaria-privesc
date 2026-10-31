package cmd

import (
	"strconv"

	"talaria/core"
	"talaria/models"
	"talaria/scanners"
)

func runtimeEnvModuleDescriptors() []ModuleDescriptor {
	return []ModuleDescriptor{
		{Name: "processes", Phase: 1, NeedsIO: false, Run: runProcessesModule},
		{Name: "nfs", Phase: 1, NeedsIO: false, Run: runNFSModule},
		{Name: "network", Phase: 1, NeedsIO: false, Run: runNetworkModule},
		{Name: "vulnerabilities", Phase: 1, NeedsIO: false, Run: runVulnerabilitiesModule},
		{Name: "sockets", Phase: 1, NeedsIO: true, Run: runSocketsModule},
		{Name: "packages", Phase: 1, NeedsIO: false, Run: runPackagesModule},
		{Name: "pathhijack", Phase: 1, NeedsIO: false, Run: runPATHHijackModule},
		{Name: "ptrace", Phase: 1, NeedsIO: false, Run: runPtraceModule},
		{Name: "container", Phase: 1, NeedsIO: true, Run: runContainerModule},
		{Name: "dbus", Phase: 1, NeedsIO: true, Run: runDBusModule},
		{Name: "kernelconfig", Phase: 1, NeedsIO: true, Run: runKernelConfigModule},
		{Name: "sysctl", Phase: 1, NeedsIO: false, Run: runSysctlModule},
		{Name: "subuid", Phase: 1, NeedsIO: false, Run: runSubUIDModule},
		{Name: "ldnss", Phase: 1, NeedsIO: false, Run: runLDNSSModule},
		{Name: "modprobe", Phase: 1, NeedsIO: false, Run: runModprobeModule},
		{Name: "cloudmeta", Phase: 1, NeedsIO: false, Run: runCloudMetaModule},
		{Name: "venvwrap", Phase: 1, NeedsIO: false, Run: runVenvWrapModule},
		{Name: "python_hijack", Aliases: []string{"python", "pythonhijack"}, Phase: 1, NeedsIO: false, Run: runPythonHijackModule},
		{Name: "shell_rc", Aliases: []string{"shellrc", "bashrc"}, Phase: 1, NeedsIO: false, Run: runShellRCModule},
		{Name: "snap_audit", Aliases: []string{"snap", "flatpak"}, Phase: 1, NeedsIO: false, Run: runSnapAuditModule},
		{Name: "git_hooks", Aliases: []string{"githooks"}, Phase: 1, NeedsIO: true, Run: runGitHooksModule},
		{Name: "docker_socket", Aliases: []string{"dockersocket", "docker_sock"}, Phase: 1, NeedsIO: false, Run: runDockerSocketModule},
	}
}

func runSysctlModule(ctx *DispatchContext) error {
	results, err := scanners.ScanSysctlHardening()
	if err == nil {
		ctx.WithReport(func(r *models.ScanReport) {
			r.SysctlResults = results
		})
		if len(results) > 0 {
			ctx.PrintSectionHeader("Kernel Sysctl Hardening")
			for _, r := range results {
				if r.IsDangerous {
					hint := ctx.ExploitHint(r.ExploitHint)
					ctx.PrintFinding(r.RiskLevel, "Kernel Hardening Gap", map[string]string{
						"Sysctl":   r.Key,
						"Current":  r.CurrentValue,
						"Expected": r.ExpectedVal,
						"Reason":   r.Reason,
					}, hint)
				}
			}
		}
	}
	return nil
}

func runSubUIDModule(ctx *DispatchContext) error {
	results, err := scanners.ScanSubUIDAuditor()
	if err == nil {
		ctx.WithReport(func(r *models.ScanReport) {
			r.SubUIDResults = results
		})

		sec := core.NewSection("Unprivileged User Namespaces & SubUID/SubGID")
		for _, r := range results {
			if r.IsDangerous {
				hint := ctx.ExploitHint(r.ExploitHint)
				sec.AddFinding(r.RiskLevel, "SubUID/UserNS Misconfiguration", map[string]string{
					"Type":   r.Type,
					"User":   r.TargetUser,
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

func runLDNSSModule(ctx *DispatchContext) error {
	results, err := scanners.ScanLDNSSConfiguration()
	if err == nil {
		ctx.WithReport(func(r *models.ScanReport) {
			r.LDNSSResults = results
		})
		if len(results) > 0 {
			ctx.PrintSectionHeader("Dynamic Linker & NSS Configurations")
			for _, r := range results {
				if r.IsDangerous {
					hint := ctx.ExploitHint(r.ExploitHint)
					ctx.PrintFinding(r.RiskLevel, "Dynamic Linker / NSS Finding", map[string]string{
						"Path":   r.Path,
						"Reason": r.Reason,
					}, hint)
				}
			}
		}
	}
	return nil
}

func runModprobeModule(ctx *DispatchContext) error {
	results, err := scanners.ScanModprobeRules()
	if err == nil {
		ctx.WithReport(func(r *models.ScanReport) {
			r.ModprobeResults = results
		})
		if len(results) > 0 {
			ctx.PrintSectionHeader("Modprobe Kernel Module Rules")
			for _, r := range results {
				if r.IsDangerous {
					hint := ctx.ExploitHint(r.ExploitHint)
					details := map[string]string{
						"Path":   r.Path,
						"Reason": r.Reason,
					}
					if r.Directive != "" {
						details["Directive"] = r.Directive
					}
					ctx.PrintFinding(r.RiskLevel, "Modprobe Rule Finding", details, hint)
				}
			}
		}
	}
	return nil
}

func runCloudMetaModule(ctx *DispatchContext) error {
	results, err := scanners.ScanCloudAndContainerMetadata()
	if err == nil {
		ctx.WithReport(func(r *models.ScanReport) {
			r.CloudMetaResults = results
		})
		if len(results) > 0 {
			ctx.PrintSectionHeader("Cloud Metadata & Kubernetes ServiceAccounts")
			for _, r := range results {
				if r.IsDangerous {
					hint := ctx.ExploitHint(r.ExploitHint)
					details := map[string]string{
						"Provider": r.Provider,
						"Reason":   r.Reason,
					}
					if r.Path != "" {
						details["Path"] = r.Path
					}
					ctx.PrintFinding(r.RiskLevel, "Cloud / K8s Metadata Finding", details, hint)
				}
			}
		}
	}
	return nil
}

func runVenvWrapModule(ctx *DispatchContext) error {
	results, err := scanners.ScanVirtualEnvsAndWrappers()
	if err == nil {
		ctx.WithReport(func(r *models.ScanReport) {
			r.VenvWrapResults = results
		})
		if len(results) > 0 {
			ctx.PrintSectionHeader("Python VirtualEnvs & Script Wrappers")
			for _, r := range results {
				if r.IsDangerous {
					hint := ctx.ExploitHint(r.ExploitHint)
					ctx.PrintFinding(r.RiskLevel, "VirtualEnv / Wrapper Vulnerability", map[string]string{
						"Type":   r.TargetType,
						"Path":   r.Path,
						"Reason": r.Reason,
					}, hint)
				}
			}
		}
	}
	return nil
}

func runPythonHijackModule(ctx *DispatchContext) error {
	results, err := scanners.ScanPythonHijack()
	if err != nil {
		return err
	}
	ctx.WithReport(func(r *models.ScanReport) {
		r.PythonHijack = results
	})
	if len(results) > 0 {
		ctx.PrintSectionHeader("Python Library & Search Path Hijacking")
		for _, r := range results {
			ctx.PrintFinding(r.RiskLevel, r.Type, map[string]string{
				"Path":        r.Path,
				"Script":      r.ScriptName,
				"Reason":      r.Reason,
				"ExploitHint": r.ExploitHint,
			}, r.Remediation)
		}
	}
	return nil
}

func runShellRCModule(ctx *DispatchContext) error {
	results, err := scanners.ScanShellRC()
	if err == nil && len(results) > 0 {
		ctx.WithReport(func(r *models.ScanReport) {
			r.ShellRC = results
		})
		ctx.PrintSectionHeader("Root & System Shell Startup Files Audit")
		for _, r := range results {
			hint := ctx.ExploitHint(r.ExploitHint)
			ctx.PrintFinding(r.RiskLevel, "Shell Startup File Writable", map[string]string{
				"Path":   r.Path,
				"Reason": r.Reason,
			}, hint)
		}
	}
	return nil
}

func runSnapAuditModule(ctx *DispatchContext) error {
	results, err := scanners.ScanSnapAudit()
	if err == nil && len(results) > 0 {
		ctx.WithReport(func(r *models.ScanReport) {
			r.SnapAudit = results
		})
		ctx.PrintSectionHeader("Snap & Flatpak SUID Helper / Confinement Audit")
		for _, r := range results {
			hint := ctx.ExploitHint(r.ExploitHint)
			fields := map[string]string{
				"Binary": r.Binary,
				"Path":   r.Path,
				"Reason": r.Reason,
			}
			if r.CVE != "" {
				fields["CVE"] = r.CVE
			}
			if r.Version != "" {
				fields["Version"] = r.Version
			}
			ctx.PrintFinding(r.RiskLevel, "Snap/Flatpak Security Finding", fields, hint)
		}
	}
	return nil
}

func runGitHooksModule(ctx *DispatchContext) error {
	results, err := scanners.ScanGitHooks()
	if err == nil && len(results) > 0 {
		ctx.WithReport(func(r *models.ScanReport) {
			r.GitHooks = results
		})
		ctx.PrintSectionHeader("Shared Git Repository Hooks Audit")
		for _, r := range results {
			hint := ctx.ExploitHint(r.ExploitHint)
			ctx.PrintFinding(r.RiskLevel, "Shared Git Hook Writable", map[string]string{
				"Repo":     r.RepoPath,
				"HookPath": r.HookPath,
				"HookName": r.HookName,
				"OwnerUID": strconv.Itoa(r.OwnerUID),
				"Reason":   r.Reason,
			}, hint)
		}
	}
	return nil
}

func runDockerSocketModule(ctx *DispatchContext) error {
	results, err := scanners.ScanDockerSocket()
	if err == nil && len(results) > 0 {
		ctx.WithReport(func(r *models.ScanReport) {
			r.DockerSockets = results
		})
		ctx.PrintSectionHeader("Host Container Daemon Sockets Audit")
		for _, r := range results {
			hint := ctx.ExploitHint(r.ExploitHint)
			ctx.PrintFinding(r.RiskLevel, "Container Daemon Socket Accessible", map[string]string{
				"Path":     r.Path,
				"Type":     r.Type,
				"OwnerUID": strconv.Itoa(r.SocketOwnerUID),
				"Reason":   r.Reason,
			}, hint)
		}
	}
	return nil
}
