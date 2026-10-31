package cmd

import (
	"sync"
	"time"

	"talaria/core"
	"talaria/models"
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
			Run:     runProcessesModule,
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
			Run:     runNFSModule,
		},
		{
			Name:    "network",
			Phase:   1,
			NeedsIO: false,
			Run:     runNetworkModule,
		},
		{
			Name:    "vulnerabilities",
			Phase:   1,
			NeedsIO: false,
			Run:     runVulnerabilitiesModule,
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
			Run:     runSocketsModule,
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
			Run:     runPackagesModule,
		},
		{
			Name:    "pathhijack",
			Phase:   1,
			NeedsIO: false,
			Run:     runPATHHijackModule,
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
			Run:     runPtraceModule,
		},
		{
			Name:    "container",
			Phase:   1,
			NeedsIO: true,
			Run:     runContainerModule,
		},
		{
			Name:    "dbus",
			Phase:   1,
			NeedsIO: true,
			Run:     runDBusModule,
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
			Run:     runKernelConfigModule,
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
			Run:     runSysctlModule,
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
			Run:     runSubUIDModule,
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
			Run:     runLDNSSModule,
		},
		{
			Name:    "modprobe",
			Phase:   1,
			NeedsIO: false,
			Run:     runModprobeModule,
		},
		{
			Name:    "cloudmeta",
			Phase:   1,
			NeedsIO: false,
			Run:     runCloudMetaModule,
		},
		{
			Name:    "venvwrap",
			Phase:   1,
			NeedsIO: false,
			Run:     runVenvWrapModule,
		},
		{
			Name:    "python_hijack",
			Aliases: []string{"python", "pythonhijack"},
			Phase:   1,
			NeedsIO: false,
			Run:     runPythonHijackModule,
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
			Run:     runShellRCModule,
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
			Run:     runSnapAuditModule,
		},
		{
			Name:    "git_hooks",
			Aliases: []string{"githooks"},
			Phase:   1,
			NeedsIO: true,
			Run:     runGitHooksModule,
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
			Run:     runDockerSocketModule,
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
