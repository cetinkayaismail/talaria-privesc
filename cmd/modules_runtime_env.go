package cmd

import (
	"fmt"
	"strings"

	"talaria/core"
	"talaria/models"
	"talaria/scanners"
)

func runProcessesModule(ctx *DispatchContext) error {
	results, err := scanners.ScanProcesses()
	if err != nil {
		return err
	}
	ctx.WithReport(func(r *models.ScanReport) {
		r.Processes = results
	})

	sec := core.NewSection("Suspicious Running Processes")
	for _, r := range results {
		if r.IsDangerous {
			fields := map[string]string{
				"PID":     fmt.Sprintf("%d", r.PID),
				"Command": r.Command,
				"User":    r.User,
			}
			if r.Reason != "" {
				fields["Reason"] = r.Reason
			}
			sec.AddFinding("HIGH", "Suspicious Process", fields, "")
		}
	}
	if ctx != nil && ctx.Out != nil {
		ctx.Out.FlushSection(sec)
	}
	return nil
}

func runNFSModule(ctx *DispatchContext) error {
	results, err := scanners.ScanNFSExports(ctx.Timeout)
	if err != nil {
		return err
	}
	ctx.WithReport(func(r *models.ScanReport) {
		r.NFSExports = results
	})
	if len(results) > 0 {
		ctx.PrintSectionHeader("NFS Exports")
		for _, r := range results {
			if r.IsDangerous {
				ctx.PrintFinding("CRITICAL", "Dangerous NFS Export", map[string]string{
					"Path":       r.Path,
					"ExportedTo": r.ExportedTo,
				}, r.Remediation)
			}
		}
	}
	return nil
}

func runNetworkModule(ctx *DispatchContext) error {
	results, err := scanners.ScanNetworkConnections()
	if err != nil {
		return err
	}
	ctx.WithReport(func(r *models.ScanReport) {
		r.NetworkConnections = results
	})

	sec := core.NewSection("Network Connections")
	for _, r := range results {
		if r.State == "LISTEN" {
			sec.AddFinding(r.RiskLevel, "Active Listener", map[string]string{
				"Address": fmt.Sprintf("%s:%d", r.LocalAddr, r.LocalPort),
				"Process": r.ProcessName,
				"PID":     fmt.Sprintf("%d", r.PID),
			}, "")
		} else if r.RiskLevel == "INFO" && (r.State == "CONFIGURED" || r.State == "HOST-ALIAS" || r.State == "SEARCH-DOMAIN") {
			sec.AddFinding(r.RiskLevel, "Network Context ("+strings.ToUpper(r.Protocol)+")", map[string]string{
				"Target": r.LocalAddr,
				"Detail": r.ProcessName,
				"Reason": r.Reason,
			}, "")
		}
	}
	if ctx != nil && ctx.Out != nil {
		ctx.Out.FlushSection(sec)
	}
	return nil
}

func runVulnerabilitiesModule(ctx *DispatchContext) error {
	results, err := scanners.ScanSystemVersions()
	if err == nil {
		ctx.WithReport(func(r *models.ScanReport) {
			r.Vulnerabilities = results
		})
		if len(results) > 0 {
			ctx.PrintSectionHeader("System Vulnerabilities")
			for _, r := range results {
				if !r.IsDangerous {
					continue
				}
				for _, v := range r.Vulnerabilities {
					details := map[string]string{
						"CVE":      v.CVE,
						"Name":     v.Name,
						"Version":  r.Version,
						"Software": r.Software,
					}
					if v.PatchStatus == "likely_patched" {
						details["Status"] = "Likely patched (backport detected)"
					}
					printVulnerabilityFinding(ctx, r, v, details)
				}
			}
		}
	}
	return nil
}

func printVulnerabilityFinding(ctx *DispatchContext, r models.VersionInfo, v models.KernelVulnerability, details map[string]string) {
	if r.Software == "Kernel" {
		isCTF := ctx != nil && ctx.Config != nil && ctx.Config.CTFMode
		includeKernel := ctx != nil && ctx.Config != nil && ctx.Config.IncludeKernelCVEs
		if isCTF {
			severity := "CRITICAL"
			if v.PatchStatus == "likely_patched" {
				severity = "POTENTIAL"
			}
			ctx.PrintFinding(severity, "Kernel LPE (CTF Vector)", details, v.ExploitHint)
		} else if v.ContainerNote != "" {
			ctx.PrintFinding("INFO", "Kernel Advisory (Containerized)", details, v.ContainerNote)
		} else if includeKernel {
			ctx.PrintFinding("MEDIUM", "Kernel CVE Advisory (Unverified)", details, "Distro livepatch/reboot status unverified. "+v.ExploitHint)
		} else {
			ctx.PrintFinding("INFO", "Kernel Advisory (Unverified)", details, "Heuristic match; unverified without reboot. Pass --include-kernel-cves to promote.")
		}
	} else {
		severity := "CRITICAL"
		if v.PatchStatus == "likely_patched" {
			severity = "POTENTIAL"
		}
		ctx.PrintFinding(severity, "Vulnerability Found", details, v.ExploitHint)
	}
}

func runSocketsModule(ctx *DispatchContext) error {
	results, err := scanners.ScanUnixDomainSockets()
	if err == nil {
		ctx.WithReport(func(r *models.ScanReport) {
			r.Sockets = results
		})
		if len(results) > 0 {
			ctx.PrintSectionHeader("Sockets")
			for _, r := range results {
				if r.IsDangerous {
					ctx.PrintFinding("CRITICAL", "Dangerous Socket", map[string]string{
						"Path":    r.Path,
						"Service": r.Service,
					}, "")
				} else if r.IsWritable {
					ctx.PrintFinding("INFO", "Writable Socket", map[string]string{"Path": r.Path}, "")
				}
			}
		}
	}
	return nil
}

func runPackagesModule(ctx *DispatchContext) error {
	results, err := scanners.ScanPackages()
	if err == nil {
		ctx.WithReport(func(r *models.ScanReport) {
			r.Packages = results
		})
		if len(results) > 0 {
			ctx.PrintSectionHeader("Package Managers")
			for _, r := range results {
				if r.IsDangerous {
					hint := ctx.ExploitHint(r.ExploitHint)
					severity := "CRITICAL"
					if r.RiskLevel != "" {
						severity = r.RiskLevel
					}
					details := map[string]string{
						"Tool":   r.Name,
						"Reason": r.Reason,
					}
					if r.Path != "" {
						details["Path"] = r.Path
					}
					title := "Package Misconfiguration"
					if r.RiskLevel == "INFO" {
						title = "Available Build Utility"
					}
					ctx.PrintFinding(severity, title, details, hint)
				} else if r.RiskLevel == "INFO" {
					details := map[string]string{
						"Tool":   r.Name,
						"Reason": r.Reason,
					}
					if r.Path != "" {
						details["Path"] = r.Path
					}
					ctx.PrintFinding("INFO", "Installed Build Tool / Compiler", details, "")
				}
			}
		}
	}
	return nil
}

func runPATHHijackModule(ctx *DispatchContext) error {
	results, err := scanners.ScanPATH()
	if err != nil {
		return err
	}
	ctx.WithReport(func(r *models.ScanReport) {
		r.PATHHijack = results
	})
	if len(results) > 0 {
		ctx.PrintSectionHeader("PATH Hijacking")
		for _, r := range results {
			if r.IsDangerous {
				ctx.PrintFinding("CRITICAL", "PATH Hijacking Vector", map[string]string{
					"Dir":    r.Directory,
					"Reason": r.Reason,
				}, "")
			}
		}
	}
	return nil
}

func runPtraceModule(ctx *DispatchContext) error {
	if result, err := scanners.ScanPtraceScope(); err == nil {
		ctx.WithReport(func(r *models.ScanReport) {
			r.PtraceScope = result
		})
		if result.IsDangerous {
			ctx.PrintSectionHeader("Ptrace Scope")
			ctx.PrintFinding("CRITICAL", "Ptrace Scope Vulnerability", map[string]string{
				"Scope":  fmt.Sprintf("%d", result.Scope),
				"Reason": result.Reason,
			}, "")
		}
	}
	return nil
}

func runContainerModule(ctx *DispatchContext) error {
	results, err := scanners.ScanContainer()
	if err == nil {
		ctx.WithReport(func(r *models.ScanReport) {
			r.ContainerEscape = results
		})
		if len(results) > 0 {
			ctx.PrintSectionHeader("Container Escape")
			for _, r := range results {
				severity := "INFO"
				if r.IsDangerous {
					severity = "CRITICAL"
				}
				ctx.PrintFinding(severity, "Container Escape Vector", map[string]string{
					"Vector": r.Vector,
					"Reason": r.Reason,
				}, "")
			}
		}
	}
	return nil
}

func runDBusModule(ctx *DispatchContext) error {
	results, err := scanners.ScanDBusPolicy()
	if err == nil {
		ctx.WithReport(func(r *models.ScanReport) {
			r.DBusPolicy = results
		})
		if len(results) > 0 {
			sec := core.NewSection("D-Bus System Policy Audit")
			for _, r := range results {
				if r.RiskLevel == "INFO" {
					continue
				}
				details := map[string]string{
					"Service": r.ServiceName,
					"Config":  r.ConfigFile,
					"Running": fmt.Sprintf("%v", r.ServiceRunning),
					"Reason":  r.Reason,
				}
				if r.ExploitHint != "" {
					details["Hint"] = r.ExploitHint
				}
				if r.CVENote != "" {
					details["CVE"] = r.CVENote
				}
				sec.AddFinding(r.RiskLevel, "D-Bus Policy Exposure", details, r.ExploitHint)
			}
			if ctx != nil && ctx.Out != nil {
				ctx.Out.FlushSection(sec)
			}
		}
	}
	return nil
}

func runKernelConfigModule(ctx *DispatchContext) error {
	results, err := scanners.ScanKernelConfig()
	if err == nil {
		ctx.WithReport(func(r *models.ScanReport) {
			r.KernelConfig = results
		})
		if len(results) > 0 {
			ctx.PrintSectionHeader("Kernel Config")
			for _, r := range results {
				if r.IsDangerous {
					ctx.PrintFinding(r.RiskLevel, "Kernel Config Issue", map[string]string{
						"Config": r.ConfigKey,
						"Reason": r.Reason,
					}, "")
				}
			}
		}
	}
	return nil
}
