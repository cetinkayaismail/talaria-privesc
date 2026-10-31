package cmd

import (
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"talaria/core"
	"talaria/models"
	"talaria/scanners"
)

// DispatchContext holds the shared state for scanner execution.
type DispatchContext struct {
	Report          *models.ScanReport
	Mu              *sync.Mutex
	Config          *Config
	Timeout         time.Duration
	IOSemaphore     chan struct{}
	SelectedModules map[string]bool
	ExcludedModules map[string]bool
	RunAll          bool
	// Out buffers this module's terminal output so concurrent modules cannot
	// interleave. runPhase assigns a fresh buffer per module; nil streams directly.
	Out *core.ModuleOutput
}

// ModuleDescriptor defines a declarative scanner module with phased execution (OPT-02).
type ModuleDescriptor struct {
	Name    string
	Aliases []string
	Phase   int  // 1: Independent scanners; 2: Correlated scanners
	NeedsIO bool // Gate with IOSemaphore to prevent file descriptor exhaustion
	Run     func(ctx *DispatchContext) error
}

// BuildModuleRegistry returns the complete table-driven scanner module registry.
func BuildModuleRegistry() []ModuleDescriptor {
	return []ModuleDescriptor{
		// ── PHASE 1: Independent Scanners ────────────────────────────────────
		{
			Name:    "secrets",
			Phase:   1,
			NeedsIO: true,
			Run:     runSecretsModule,
		},
		{
			Name:    "suid",
			Phase:   1,
			NeedsIO: true,
			Run:     runSUIDModule,
		},
		{
			Name:    "sgid",
			Phase:   1,
			NeedsIO: true,
			Run:     runSGIDModule,
		},
		{
			Name:    "processes",
			Phase:   1,
			NeedsIO: false,
			Run: func(ctx *DispatchContext) error {
				results, err := scanners.ScanProcesses()
				if err != nil {
					return err
				}
				ctx.Mu.Lock()
				ctx.Report.Processes = results
				ctx.Mu.Unlock()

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
				ctx.Out.FlushSection(sec)
				return nil
			},
		},
		{
			Name:    "cronjobs",
			Aliases: []string{"cron", "wildcards"},
			Phase:   1,
			NeedsIO: true,
			Run:     runCronJobsModule,
		},
		{
			Name:    "sudo",
			Aliases: []string{"sudotokens", "sudokens"},
			Phase:   1,
			NeedsIO: false,
			Run:     runSudoModule,
		},
		{
			Name:    "capabilities",
			Phase:   1,
			NeedsIO: true,
			Run:     runCapabilitiesModule,
		},
		{
			Name:    "nfs",
			Phase:   1,
			NeedsIO: false,
			Run: func(ctx *DispatchContext) error {
				results, err := scanners.ScanNFSExports(ctx.Timeout)
				if err != nil {
					return err
				}
				ctx.Mu.Lock()
				ctx.Report.NFSExports = results
				ctx.Mu.Unlock()
				if len(results) > 0 {
					ctx.Out.PrintSectionHeader("NFS Exports")
					for _, r := range results {
						if r.IsDangerous {
							ctx.Out.PrintFinding("CRITICAL", "Dangerous NFS Export", map[string]string{
								"Path":       r.Path,
								"ExportedTo": r.ExportedTo,
							}, r.Remediation)
						}
					}
				}
				return nil
			},
		},
		{
			Name:    "network",
			Phase:   1,
			NeedsIO: false,
			Run: func(ctx *DispatchContext) error {
				results, err := scanners.ScanNetworkConnections()
				if err != nil {
					return err
				}
				ctx.Mu.Lock()
				ctx.Report.NetworkConnections = results
				ctx.Mu.Unlock()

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
				ctx.Out.FlushSection(sec)
				return nil
			},
		},
		{
			Name:    "vulnerabilities",
			Phase:   1,
			NeedsIO: false,
			Run: func(ctx *DispatchContext) error {
				results, err := scanners.ScanSystemVersions()
				if err == nil {
					ctx.Mu.Lock()
					ctx.Report.Vulnerabilities = results
					ctx.Mu.Unlock()
					if len(results) > 0 {
						ctx.Out.PrintSectionHeader("System Vulnerabilities")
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

								if r.Software == "Kernel" {
									if ctx.Config.CTFMode {
										severity := "CRITICAL"
										if v.PatchStatus == "likely_patched" {
											severity = "POTENTIAL"
										}
										ctx.Out.PrintFinding(severity, "Kernel LPE (CTF Vector)", details, v.ExploitHint)
									} else if v.ContainerNote != "" {
										ctx.Out.PrintFinding("INFO", "Kernel Advisory (Containerized)", details, v.ContainerNote)
									} else if ctx.Config.IncludeKernelCVEs {
										ctx.Out.PrintFinding("MEDIUM", "Kernel CVE Advisory (Unverified)", details, "Distro livepatch/reboot status unverified. "+v.ExploitHint)
									} else {
										ctx.Out.PrintFinding("INFO", "Kernel Advisory (Unverified)", details, "Heuristic match; unverified without reboot. Pass --include-kernel-cves to promote.")
									}
								} else {
									severity := "CRITICAL"
									if v.PatchStatus == "likely_patched" {
										severity = "POTENTIAL"
									}
									ctx.Out.PrintFinding(severity, "Vulnerability Found", details, v.ExploitHint)
								}
							}
						}
					}
				}
				return nil
			},
		},
		{
			Name:    "writeable",
			Aliases: []string{"writable"},
			Phase:   1,
			NeedsIO: true,
			Run:     runWriteableModule,
		},
		{
			Name:    "initscripts",
			Aliases: []string{"sysv", "init"},
			Phase:   1,
			NeedsIO: true,
			Run:     runInitScriptsModule,
		},
		{
			Name:    "logrotate",
			Aliases: []string{"logrotated"},
			Phase:   1,
			NeedsIO: true,
			Run:     runLogrotateModule,
		},
		{
			Name:    "environmentfile",
			Aliases: []string{"envfile", "envfiles"},
			Phase:   1,
			NeedsIO: true,
			Run:     runEnvironmentFileModule,
		},
		{
			Name:    "sockets",
			Phase:   1,
			NeedsIO: true,
			Run: func(ctx *DispatchContext) error {
				results, err := scanners.ScanUnixDomainSockets()
				if err == nil {
					ctx.Mu.Lock()
					ctx.Report.Sockets = results
					ctx.Mu.Unlock()
					if len(results) > 0 {
						ctx.Out.PrintSectionHeader("Sockets")
						for _, r := range results {
							if r.IsDangerous {
								ctx.Out.PrintFinding("CRITICAL", "Dangerous Socket", map[string]string{
									"Path":    r.Path,
									"Service": r.Service,
								}, "")
							} else if r.IsWritable {
								ctx.Out.PrintFinding("INFO", "Writable Socket", map[string]string{"Path": r.Path}, "")
							}
						}
					}
				}
				return nil
			},
		},
		{
			Name:    "filepermissions",
			Phase:   1,
			NeedsIO: true,
			Run:     runFilePermissionsModule,
		},
		{
			Name:    "filepermsexploit",
			Phase:   1,
			NeedsIO: true,
			Run:     runFilePermsExploitModule,
		},
		{
			Name:    "groups",
			Phase:   1,
			NeedsIO: false,
			Run:     runGroupsModule,
		},
		{
			Name:    "services",
			Phase:   1,
			NeedsIO: false,
			Run:     runServicesModule,
		},
		{
			Name:    "packages",
			Phase:   1,
			NeedsIO: false,
			Run: func(ctx *DispatchContext) error {
				results, err := scanners.ScanPackages()
				if err == nil {
					ctx.Mu.Lock()
					ctx.Report.Packages = results
					ctx.Mu.Unlock()
					if len(results) > 0 {
						ctx.Out.PrintSectionHeader("Package Managers")
						for _, r := range results {
							if r.IsDangerous {
								hint := ""
								if !ctx.Config.AuditMode && r.ExploitHint != "" {
									hint = r.ExploitHint
								}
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
								ctx.Out.PrintFinding(severity, title, details, hint)
							} else if r.RiskLevel == "INFO" {
								details := map[string]string{
									"Tool":   r.Name,
									"Reason": r.Reason,
								}
								if r.Path != "" {
									details["Path"] = r.Path
								}
								ctx.Out.PrintFinding("INFO", "Installed Build Tool / Compiler", details, "")
							}
						}
					}
				}
				return nil
			},
		},
		{
			Name:    "pathhijack",
			Phase:   1,
			NeedsIO: false,
			Run: func(ctx *DispatchContext) error {
				results, err := scanners.ScanPATH()
				if err != nil {
					return err
				}
				ctx.Mu.Lock()
				ctx.Report.PATHHijack = results
				ctx.Mu.Unlock()
				if len(results) > 0 {
					ctx.Out.PrintSectionHeader("PATH Hijacking")
					for _, r := range results {
						if r.IsDangerous {
							ctx.Out.PrintFinding("CRITICAL", "PATH Hijacking Vector", map[string]string{
								"Dir":    r.Directory,
								"Reason": r.Reason,
							}, "")
						}
					}
				}
				return nil
			},
		},
		{
			Name:    "sshkeys",
			Phase:   1,
			NeedsIO: true,
			Run:     runSSHKeysModule,
		},
		{
			Name:    "ptrace",
			Phase:   1,
			NeedsIO: false,
			Run: func(ctx *DispatchContext) error {
				if result, err := scanners.ScanPtraceScope(); err == nil {
					ctx.Mu.Lock()
					ctx.Report.PtraceScope = result
					ctx.Mu.Unlock()
					if result.IsDangerous {
						ctx.Out.PrintSectionHeader("Ptrace Scope")
						ctx.Out.PrintFinding("CRITICAL", "Ptrace Scope Vulnerability", map[string]string{
							"Scope":  fmt.Sprintf("%d", result.Scope),
							"Reason": result.Reason,
						}, "")
					}
				}
				return nil
			},
		},
		{
			Name:    "container",
			Phase:   1,
			NeedsIO: true,
			Run: func(ctx *DispatchContext) error {
				results, err := scanners.ScanContainer()
				if err == nil {
					ctx.Mu.Lock()
					ctx.Report.ContainerEscape = results
					ctx.Mu.Unlock()
					if len(results) > 0 {
						ctx.Out.PrintSectionHeader("Container Escape")
						for _, r := range results {
							severity := "INFO"
							if r.IsDangerous {
								severity = "CRITICAL"
							}
							ctx.Out.PrintFinding(severity, "Container Escape Vector", map[string]string{
								"Vector": r.Vector,
								"Reason": r.Reason,
							}, "")
						}
					}
				}
				return nil
			},
		},
		{
			Name:    "dbus",
			Phase:   1,
			NeedsIO: true,
			Run: func(ctx *DispatchContext) error {
				results, err := scanners.ScanDBusPolicy()
				if err == nil {
					ctx.Mu.Lock()
					ctx.Report.DBusPolicy = results
					ctx.Mu.Unlock()
					if len(results) > 0 {
						sec := core.NewSection("D-Bus System Policy Audit")
						for _, r := range results {
							if r.RiskLevel == "INFO" {
								continue // Suppress INFO from terminal output — available in JSON/SARIF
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
						ctx.Out.FlushSection(sec)
					}
				}
				return nil
			},
		},
		{
			Name:    "sessions",
			Aliases: []string{"xauthority", "xauth"},
			Phase:   1,
			NeedsIO: false,
			Run:     runSessionsModule,
		},
		{
			Name:    "kernelconfig",
			Phase:   1,
			NeedsIO: true,
			Run: func(ctx *DispatchContext) error {
				results, err := scanners.ScanKernelConfig()
				if err == nil {
					ctx.Mu.Lock()
					ctx.Report.KernelConfig = results
					ctx.Mu.Unlock()
					if len(results) > 0 {
						ctx.Out.PrintSectionHeader("Kernel Config")
						for _, r := range results {
							if r.IsDangerous {
								ctx.Out.PrintFinding(r.RiskLevel, "Kernel Config Issue", map[string]string{
									"Config": r.ConfigKey,
									"Reason": r.Reason,
								}, "")
							}
						}
					}
				}
				return nil
			},
		},
		{
			Name:    "polkit",
			Phase:   1,
			NeedsIO: false,
			Run:     runPolkitModule,
		},
		{
			Name:    "history",
			Phase:   1,
			NeedsIO: false,
			Run:     runHistoryModule,
		},
		{
			Name:    "pam",
			Phase:   1,
			NeedsIO: false,
			Run:     runPAMModule,
		},
		{
			Name:    "sysctl",
			Phase:   1,
			NeedsIO: false,
			Run: func(ctx *DispatchContext) error {
				results, err := scanners.ScanSysctlHardening()
				if err == nil {
					ctx.Mu.Lock()
					ctx.Report.SysctlResults = results
					ctx.Mu.Unlock()
					if len(results) > 0 {
						ctx.Out.PrintSectionHeader("Kernel Sysctl Hardening")
						for _, r := range results {
							if r.IsDangerous {
								hint := ""
								if !ctx.Config.AuditMode {
									hint = r.ExploitHint
								}
								ctx.Out.PrintFinding(r.RiskLevel, "Kernel Hardening Gap", map[string]string{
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
			},
		},
		{
			Name:    "systemdoverrides",
			Phase:   1,
			NeedsIO: false,
			Run:     runSystemdOverridesModule,
		},
		{
			Name:    "subuid",
			Phase:   1,
			NeedsIO: false,
			Run: func(ctx *DispatchContext) error {
				results, err := scanners.ScanSubUIDAuditor()
				if err == nil {
					ctx.Mu.Lock()
					ctx.Report.SubUIDResults = results
					ctx.Mu.Unlock()

					sec := core.NewSection("Unprivileged User Namespaces & SubUID/SubGID")
					for _, r := range results {
						if r.IsDangerous {
							hint := ""
							if !ctx.Config.AuditMode {
								hint = r.ExploitHint
							}
							sec.AddFinding(r.RiskLevel, "SubUID/UserNS Misconfiguration", map[string]string{
								"Type":   r.Type,
								"User":   r.TargetUser,
								"Reason": r.Reason,
							}, hint)
						}
					}
					ctx.Out.FlushSection(sec)
				}
				return nil
			},
		},
		{
			Name:    "mounts",
			Phase:   1,
			NeedsIO: false,
			Run:     runMountsModule,
		},
		{
			Name:    "udev",
			Phase:   1,
			NeedsIO: false,
			Run:     runUdevModule,
		},
		{
			Name:    "crondirs",
			Phase:   1,
			NeedsIO: false,
			Run:     runCronDirsModule,
		},
		{
			Name:    "ldnss",
			Phase:   1,
			NeedsIO: false,
			Run: func(ctx *DispatchContext) error {
				results, err := scanners.ScanLDNSSConfiguration()
				if err == nil {
					ctx.Mu.Lock()
					ctx.Report.LDNSSResults = results
					ctx.Mu.Unlock()
					if len(results) > 0 {
						ctx.Out.PrintSectionHeader("Dynamic Linker & NSS Configurations")
						for _, r := range results {
							if r.IsDangerous {
								hint := ""
								if !ctx.Config.AuditMode {
									hint = r.ExploitHint
								}
								ctx.Out.PrintFinding(r.RiskLevel, "Dynamic Linker / NSS Finding", map[string]string{
									"Path":   r.Path,
									"Reason": r.Reason,
								}, hint)
							}
						}
					}
				}
				return nil
			},
		},
		{
			Name:    "modprobe",
			Phase:   1,
			NeedsIO: false,
			Run: func(ctx *DispatchContext) error {
				results, err := scanners.ScanModprobeRules()
				if err == nil {
					ctx.Mu.Lock()
					ctx.Report.ModprobeResults = results
					ctx.Mu.Unlock()
					if len(results) > 0 {
						ctx.Out.PrintSectionHeader("Modprobe Kernel Module Rules")
						for _, r := range results {
							if r.IsDangerous {
								hint := ""
								if !ctx.Config.AuditMode {
									hint = r.ExploitHint
								}
								details := map[string]string{
									"Path":   r.Path,
									"Reason": r.Reason,
								}
								if r.Directive != "" {
									details["Directive"] = r.Directive
								}
								ctx.Out.PrintFinding(r.RiskLevel, "Modprobe Rule Finding", details, hint)
							}
						}
					}
				}
				return nil
			},
		},
		{
			Name:    "cloudmeta",
			Phase:   1,
			NeedsIO: false,
			Run: func(ctx *DispatchContext) error {
				results, err := scanners.ScanCloudAndContainerMetadata()
				if err == nil {
					ctx.Mu.Lock()
					ctx.Report.CloudMetaResults = results
					ctx.Mu.Unlock()
					if len(results) > 0 {
						ctx.Out.PrintSectionHeader("Cloud Metadata & Kubernetes ServiceAccounts")
						for _, r := range results {
							if r.IsDangerous {
								hint := ""
								if !ctx.Config.AuditMode {
									hint = r.ExploitHint
								}
								details := map[string]string{
									"Provider": r.Provider,
									"Reason":   r.Reason,
								}
								if r.Path != "" {
									details["Path"] = r.Path
								}
								ctx.Out.PrintFinding(r.RiskLevel, "Cloud / K8s Metadata Finding", details, hint)
							}
						}
					}
				}
				return nil
			},
		},
		{
			Name:    "venvwrap",
			Phase:   1,
			NeedsIO: false,
			Run: func(ctx *DispatchContext) error {
				results, err := scanners.ScanVirtualEnvsAndWrappers()
				if err == nil {
					ctx.Mu.Lock()
					ctx.Report.VenvWrapResults = results
					ctx.Mu.Unlock()
					if len(results) > 0 {
						ctx.Out.PrintSectionHeader("Python VirtualEnvs & Script Wrappers")
						for _, r := range results {
							if r.IsDangerous {
								hint := ""
								if !ctx.Config.AuditMode {
									hint = r.ExploitHint
								}
								ctx.Out.PrintFinding(r.RiskLevel, "VirtualEnv / Wrapper Vulnerability", map[string]string{
									"Type":   r.TargetType,
									"Path":   r.Path,
									"Reason": r.Reason,
								}, hint)
							}
						}
					}
				}
				return nil
			},
		},
		{
			Name:    "python_hijack",
			Aliases: []string{"python", "pythonhijack"},
			Phase:   1,
			NeedsIO: false,
			Run: func(ctx *DispatchContext) error {
				results, err := scanners.ScanPythonHijack()
				if err != nil {
					return err
				}
				ctx.Mu.Lock()
				ctx.Report.PythonHijack = results
				ctx.Mu.Unlock()
				if len(results) > 0 {
					ctx.Out.PrintSectionHeader("Python Library & Search Path Hijacking")
					for _, r := range results {
						ctx.Out.PrintFinding(r.RiskLevel, r.Type, map[string]string{
							"Path":        r.Path,
							"Script":      r.ScriptName,
							"Reason":      r.Reason,
							"ExploitHint": r.ExploitHint,
						}, r.Remediation)
					}
				}
				return nil
			},
		},

		// ── PHASE 2: Correlated Scanners (Consume Phase 1 results) ───────────
		{
			Name:    "elfrpath",
			Phase:   2,
			NeedsIO: false,
			Run:     runELFRPathModule,
		},
		{
			Name:    "auditd",
			Phase:   2,
			NeedsIO: false,
			Run:     runAuditdModule,
		},
		{
			Name:    "procenv",
			Phase:   2,
			NeedsIO: false,
			Run:     runProcEnvModule,
		},
		{
			Name:    "sudoers_dropin",
			Aliases: []string{"sudoers_d", "sudoersdropin"},
			Phase:   1,
			NeedsIO: false,
			Run:     runSudoersDropinModule,
		},
		{
			Name:    "shell_rc",
			Aliases: []string{"shellrc", "bashrc"},
			Phase:   1,
			NeedsIO: false,
			Run: func(ctx *DispatchContext) error {
				results, err := scanners.ScanShellRC()
				if err == nil && len(results) > 0 {
					ctx.Mu.Lock()
					ctx.Report.ShellRC = results
					ctx.Mu.Unlock()
					ctx.Out.PrintSectionHeader("Root & System Shell Startup Files Audit")
					for _, r := range results {
						hint := ""
						if !ctx.Config.AuditMode {
							hint = r.ExploitHint
						}
						ctx.Out.PrintFinding(r.RiskLevel, "Shell Startup File Writable", map[string]string{
							"Path":   r.Path,
							"Reason": r.Reason,
						}, hint)
					}
				}
				return nil
			},
		},
		{
			Name:    "at_jobs",
			Aliases: []string{"atjobs", "atdaemon"},
			Phase:   1,
			NeedsIO: false,
			Run:     runAtJobsModule,
		},
		{
			Name:    "fstab",
			Aliases: []string{"mounts_fstab"},
			Phase:   1,
			NeedsIO: false,
			Run:     runFstabModule,
		},
		{
			Name:    "snap_audit",
			Aliases: []string{"snap", "flatpak"},
			Phase:   1,
			NeedsIO: false,
			Run: func(ctx *DispatchContext) error {
				results, err := scanners.ScanSnapAudit()
				if err == nil && len(results) > 0 {
					ctx.Mu.Lock()
					ctx.Report.SnapAudit = results
					ctx.Mu.Unlock()
					ctx.Out.PrintSectionHeader("Snap & Flatpak SUID Helper / Confinement Audit")
					for _, r := range results {
						hint := ""
						if !ctx.Config.AuditMode {
							hint = r.ExploitHint
						}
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
						ctx.Out.PrintFinding(r.RiskLevel, "Snap/Flatpak Security Finding", fields, hint)
					}
				}
				return nil
			},
		},
		{
			Name:    "git_hooks",
			Aliases: []string{"githooks"},
			Phase:   1,
			NeedsIO: true,
			Run: func(ctx *DispatchContext) error {
				results, err := scanners.ScanGitHooks()
				if err == nil && len(results) > 0 {
					ctx.Mu.Lock()
					ctx.Report.GitHooks = results
					ctx.Mu.Unlock()
					ctx.Out.PrintSectionHeader("Shared Git Repository Hooks Audit")
					for _, r := range results {
						hint := ""
						if !ctx.Config.AuditMode {
							hint = r.ExploitHint
						}
						ctx.Out.PrintFinding(r.RiskLevel, "Shared Git Hook Writable", map[string]string{
							"Repo":     r.RepoPath,
							"HookPath": r.HookPath,
							"HookName": r.HookName,
							"OwnerUID": strconv.Itoa(r.OwnerUID),
							"Reason":   r.Reason,
						}, hint)
					}
				}
				return nil
			},
		},
		{
			Name:    "xinetd",
			Aliases: []string{"xinetd_service"},
			Phase:   1,
			NeedsIO: false,
			Run:     runXinetdModule,
		},
		{
			Name:    "docker_socket",
			Aliases: []string{"dockersocket", "docker_sock"},
			Phase:   1,
			NeedsIO: false,
			Run: func(ctx *DispatchContext) error {
				results, err := scanners.ScanDockerSocket()
				if err == nil && len(results) > 0 {
					ctx.Mu.Lock()
					ctx.Report.DockerSockets = results
					ctx.Mu.Unlock()
					ctx.Out.PrintSectionHeader("Host Container Daemon Sockets Audit")
					for _, r := range results {
						hint := ""
						if !ctx.Config.AuditMode {
							hint = r.ExploitHint
						}
						ctx.Out.PrintFinding(r.RiskLevel, "Container Daemon Socket Accessible", map[string]string{
							"Path":     r.Path,
							"Type":     r.Type,
							"OwnerUID": strconv.Itoa(r.SocketOwnerUID),
							"Reason":   r.Reason,
						}, hint)
					}
				}
				return nil
			},
		},
		{
			Name:    "tmpfiles_d",
			Aliases: []string{"tmpfiles", "systemd_tmpfiles"},
			Phase:   1,
			NeedsIO: true,
			Run:     runTmpfilesDModule,
		},
	}
}

// DispatchRegistry executes the registered scanners in phased concurrent groups (OPT-02).
func DispatchRegistry(ctx *DispatchContext, registry []ModuleDescriptor) {
	// Execute Phase 1 scanners
	runPhase(ctx, registry, 1)

	// Execute Phase 2 correlated scanners
	runPhase(ctx, registry, 2)
}

func runPhase(ctx *DispatchContext, registry []ModuleDescriptor, phase int) {
	var wg sync.WaitGroup

	for _, module := range registry {
		if module.Phase != phase {
			continue
		}

		mod := module

		isExcluded := ctx.ExcludedModules[mod.Name]
		if !isExcluded {
			for _, alias := range mod.Aliases {
				if ctx.ExcludedModules[alias] {
					isExcluded = true
					break
				}
			}
		}
		if isExcluded {
			continue
		}

		isSelected := ctx.RunAll || ctx.SelectedModules[mod.Name]
		if !isSelected {
			for _, alias := range mod.Aliases {
				if ctx.SelectedModules[alias] {
					isSelected = true
					break
				}
			}
		}
		if !isSelected {
			continue
		}

		wg.Add(1)
		go func(m ModuleDescriptor) {
			defer wg.Done()
			if m.NeedsIO && ctx.IOSemaphore != nil {
				ctx.IOSemaphore <- struct{}{}
				defer func() { <-ctx.IOSemaphore }()
			}
			// Shallow copy: shared pointers (Report, Mu, Config, maps) are kept;
			// only Out is per-module.
			modCtx := *ctx
			modCtx.Out = core.NewModuleOutput()
			err := m.Run(&modCtx)
			modCtx.Out.Flush()
			core.PrintModuleError(m.Name, err)
		}(mod)
	}

	wg.Wait()
}
