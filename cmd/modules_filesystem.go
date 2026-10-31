package cmd

import (
	"strings"

	"talaria/core"
	"talaria/models"
	"talaria/scanners"
)

func filesystemModuleDescriptors() []ModuleDescriptor {
	return []ModuleDescriptor{
		{Name: "suid", Phase: 1, NeedsIO: true, Run: runSUIDModule},
		{Name: "sgid", Phase: 1, NeedsIO: true, Run: runSGIDModule},
		{Name: "capabilities", Phase: 1, NeedsIO: true, Run: runCapabilitiesModule},
		{Name: "writeable", Aliases: []string{"writable"}, Phase: 1, NeedsIO: true, Run: runWriteableModule},
		{Name: "filepermissions", Phase: 1, NeedsIO: true, Run: runFilePermissionsModule},
		{Name: "filepermsexploit", Phase: 1, NeedsIO: true, Run: runFilePermsExploitModule},
		{Name: "mounts", Phase: 1, NeedsIO: false, Run: runMountsModule},
		{Name: "elfrpath", Phase: 2, NeedsIO: false, Run: runELFRPathModule},
		{Name: "fstab", Aliases: []string{"mounts_fstab"}, Phase: 1, NeedsIO: false, Run: runFstabModule},
		{Name: "tmpfiles_d", Aliases: []string{"tmpfiles", "systemd_tmpfiles"}, Phase: 1, NeedsIO: true, Run: runTmpfilesDModule},
	}
}

func runSUIDModule(ctx *DispatchContext) error {
	results, err := scanners.ScanSUID(ctx.RootPath(), ctx.DeepELF())
	if err != nil {
		return err
	}
	ctx.WithReport(func(r *models.ScanReport) {
		r.SUID = results
	})

	sec := core.NewSection("SUID Binaries")
	for _, r := range results {
		if r.IsDangerous {
			sec.AddFinding("CRITICAL", "Dangerous SUID Binary", map[string]string{
				"Path": r.Path,
			}, r.Remediation)
		} else {
			sec.AddFinding("INFO", "SUID Binary", map[string]string{
				"Path": r.Path,
			}, r.Remediation)
		}
	}
	ctx.Out.FlushSection(sec)
	return nil
}

func runSGIDModule(ctx *DispatchContext) error {
	results, err := scanners.ScanSGID(ctx.RootPath())
	if err != nil {
		return err
	}
	ctx.WithReport(func(r *models.ScanReport) {
		r.SGID = results
	})

	sec := core.NewSection("SGID Binaries")
	for _, r := range results {
		sec.AddFinding("INFO", "SGID Binary", map[string]string{
			"Path":   r.Path,
			"Reason": r.Reason,
		}, r.Remediation)
	}
	ctx.Out.FlushSection(sec)
	return nil
}

func runCapabilitiesModule(ctx *DispatchContext) error {
	results, err := scanners.ScanCapabilities(ctx.RootPath())
	if err != nil {
		return err
	}
	ctx.WithReport(func(r *models.ScanReport) {
		r.Capabilities = results
	})
	if len(results) > 0 {
		ctx.PrintSectionHeader("Capabilities")
		for _, r := range results {
			if r.IsDangerous {
				ctx.PrintFinding("CRITICAL", "Dangerous Capability", map[string]string{
					"Path":         r.Path,
					"Capabilities": r.Capabilities,
				}, r.Remediation)
			} else {
				ctx.PrintFinding("INFO", "Capability Found", map[string]string{
					"Path":         r.Path,
					"Capabilities": r.Capabilities,
				}, r.Remediation)
			}
		}
	}
	return nil
}

func runWriteableModule(ctx *DispatchContext) error {
	results, err := scanners.ScanWriteable(ctx.RootPath())
	if err != nil {
		return err
	}
	ctx.WithReport(func(r *models.ScanReport) {
		r.Writeable = append(r.Writeable, results...)
	})
	if len(results) > 0 {
		ctx.PrintSectionHeader("Writable Files")
		for _, r := range results {
			if r.IsDangerous {
				ctx.PrintFinding(r.RiskLevel, "Dangerous Writable File", map[string]string{
					"Path":   r.Path,
					"Type":   r.Type,
					"Reason": r.Reason,
				}, r.Remediation)
			}
		}
	}

	scanWriteableExtras(ctx)
	return nil
}

func scanWriteableExtras(ctx *DispatchContext) {
	if genResults, err := scanners.ScanSystemdGenerators(); err == nil && len(genResults) > 0 {
		ctx.WithReport(func(r *models.ScanReport) {
			r.Writeable = append(r.Writeable, genResults...)
		})
		for _, r := range genResults {
			ctx.PrintFinding("CRITICAL", "Systemd Generator Writable", map[string]string{
				"Path":   r.Path,
				"Reason": r.Reason,
			}, r.Remediation)
		}
	}

	if svcResults, err := scanners.ScanWritableServices(); err == nil && len(svcResults) > 0 {
		ctx.WithReport(func(r *models.ScanReport) {
			r.Writeable = append(r.Writeable, svcResults...)
		})
		for _, r := range svcResults {
			ctx.PrintFinding("CRITICAL", "Writable Systemd Service", map[string]string{
				"Path":   r.Path,
				"Reason": r.Reason,
			}, r.Remediation)
		}
	}

	if motdResults, err := scanners.ScanMotdProfiledHijack(); err == nil && len(motdResults) > 0 {
		ctx.WithReport(func(r *models.ScanReport) {
			r.Writeable = append(r.Writeable, motdResults...)
		})
		for _, r := range motdResults {
			ctx.PrintFinding("CRITICAL", r.Type, map[string]string{
				"Path":   r.Path,
				"Reason": r.Reason,
			}, r.Remediation)
		}
	}

	if anacronResults, err := scanners.ScanAnacronWritability(); err == nil && len(anacronResults) > 0 {
		ctx.WithReport(func(r *models.ScanReport) {
			r.Writeable = append(r.Writeable, anacronResults...)
		})
		for _, r := range anacronResults {
			ctx.PrintFinding("CRITICAL", r.Type, map[string]string{
				"Path":   r.Path,
				"Reason": r.Reason,
			}, r.Remediation)
		}
	}
}

func runFilePermissionsModule(ctx *DispatchContext) error {
	results, err := scanners.ScanFilePermissions()
	if err == nil {
		ctx.WithReport(func(r *models.ScanReport) {
			r.FilePermissions = results
		})
		if len(results) > 0 {
			ctx.PrintSectionHeader("File Permissions")
			for _, r := range results {
				severity := "INFO"
				if r.IsDangerous {
					severity = "CRITICAL"
				} else if r.IsWorldWritable {
					severity = "HIGH"
				}

				ctx.PrintFinding(severity, "File Permission Issue", map[string]string{
					"Path":   r.Path,
					"Reason": r.Issue,
				}, "")
			}
		}
	}
	return nil
}

func runFilePermsExploitModule(ctx *DispatchContext) error {
	results, err := scanners.ScanFilePermissionsExploit(ctx.Timeout)
	if err == nil {
		ctx.WithReport(func(r *models.ScanReport) {
			r.FilePermsExploit = results
		})
		if len(results) > 0 {
			ctx.PrintSectionHeader("File Permissions Exploit")
			for _, r := range results {
				if r.IsDangerous {
					hint := ""
					if !ctx.AuditMode() {
						if strings.Contains(r.ExploitMethod, "PATH Hijacking") {
							hint = "Prepend a malicious binary to your PATH and run the target."
						} else {
							gtfoHint := scanners.GetExploitHint(r.Path, "suid")
							if gtfoHint != "" {
								hint = gtfoHint
							}
						}
					}
					ctx.PrintFinding("CRITICAL", "File Permissions Exploit", map[string]string{
						"Path":   r.Path,
						"Method": r.ExploitMethod,
						"Vector": r.PotentialAttackVector,
					}, hint)
				}
			}
		}
	}
	return nil
}

func runMountsModule(ctx *DispatchContext) error {
	results, err := scanners.ScanMountAuditor()
	if err == nil {
		ctx.WithReport(func(r *models.ScanReport) {
			r.MountResults = results
		})
		if len(results) > 0 {
			ctx.PrintSectionHeader("Shared Memory & Temp Mount Flags")
			for _, r := range results {
				if r.IsDangerous {
					hint := ctx.ExploitHint(r.ExploitHint)
					ctx.PrintFinding(r.RiskLevel, "Mount Flag Hardening Gap", map[string]string{
						"MountPoint": r.MountPoint,
						"Missing":    r.MissingFlag,
						"Options":    r.Options,
						"Reason":     r.Reason,
					}, hint)
				}
			}
		}
	}
	return nil
}

func runELFRPathModule(ctx *DispatchContext) error {
	suidBinaries := ctx.SUIDSnapshot()
	if len(suidBinaries) == 0 {
		return nil
	}
	results, err := scanners.ScanELFRPathAuditor(suidBinaries)
	if err == nil {
		ctx.WithReport(func(r *models.ScanReport) {
			r.ELFRPathResults = results
		})
		if len(results) > 0 {
			ctx.PrintSectionHeader("Dynamic ELF RPATH / RUNPATH Header Inspection")
			for _, r := range results {
				if r.IsDangerous {
					hint := ctx.ExploitHint(r.ExploitHint)
					ctx.PrintFinding(r.RiskLevel, "ELF RPATH/RUNPATH Vector", map[string]string{
						"Binary": r.Path,
						"Tag":    r.TagType,
						"Value":  r.Value,
						"Reason": r.Reason,
					}, hint)
				}
			}
		}
	}
	return nil
}

func runFstabModule(ctx *DispatchContext) error {
	results, err := scanners.ScanFstab()
	if err == nil && len(results) > 0 {
		ctx.WithReport(func(r *models.ScanReport) {
			r.Fstab = results
		})
		ctx.PrintSectionHeader("Persistent Mount Configuration Audit (/etc/fstab)")
		for _, r := range results {
			hint := ctx.ExploitHint(r.ExploitHint)
			ctx.PrintFinding(r.RiskLevel, "Insecure Mount Option in fstab", map[string]string{
				"MountPoint": r.MountPoint,
				"Device":     r.Device,
				"Options":    r.Options,
				"Reason":     r.Reason,
			}, hint)
		}
	}
	return nil
}

func runTmpfilesDModule(ctx *DispatchContext) error {
	results, err := scanners.ScanTmpfilesD()
	if err == nil && len(results) > 0 {
		ctx.WithReport(func(r *models.ScanReport) {
			r.TmpfilesD = results
		})
		ctx.PrintSectionHeader("systemd-tmpfiles Configuration & Drop-ins Audit")
		for _, r := range results {
			hint := ctx.ExploitHint(r.ExploitHint)
			fields := map[string]string{
				"Path":   r.Path,
				"Type":   r.Type,
				"Reason": r.Reason,
			}
			if r.Target != "" {
				fields["Target"] = r.Target
			}
			if r.Directive != "" {
				fields["Directive"] = r.Directive
			}
			ctx.PrintFinding(r.RiskLevel, "systemd-tmpfiles Vulnerability", fields, hint)
		}
	}
	return nil
}
