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

var moduleRegistryOrder = []string{
	"secrets",
	"suid",
	"sgid",
	"processes",
	"cronjobs",
	"sudo",
	"capabilities",
	"nfs",
	"network",
	"vulnerabilities",
	"writeable",
	"initscripts",
	"logrotate",
	"environmentfile",
	"sockets",
	"filepermissions",
	"filepermsexploit",
	"groups",
	"services",
	"packages",
	"pathhijack",
	"sshkeys",
	"ptrace",
	"container",
	"dbus",
	"sessions",
	"kernelconfig",
	"polkit",
	"history",
	"pam",
	"sysctl",
	"systemdoverrides",
	"subuid",
	"mounts",
	"udev",
	"crondirs",
	"ldnss",
	"modprobe",
	"cloudmeta",
	"venvwrap",
	"python_hijack",
	"elfrpath",
	"auditd",
	"procenv",
	"sudoers_dropin",
	"shell_rc",
	"at_jobs",
	"fstab",
	"snap_audit",
	"git_hooks",
	"xinetd",
	"docker_socket",
	"tmpfiles_d",
}

// BuildModuleRegistry returns the complete table-driven scanner module registry.
func BuildModuleRegistry() []ModuleDescriptor {
	all := make([]ModuleDescriptor, 0, len(moduleRegistryOrder))
	all = append(all, filesystemModuleDescriptors()...)
	all = append(all, credentialsModuleDescriptors()...)
	all = append(all, servicesCronModuleDescriptors()...)
	all = append(all, runtimeEnvModuleDescriptors()...)

	byName := make(map[string]ModuleDescriptor, len(all))
	for _, m := range all {
		byName[m.Name] = m
	}

	ordered := make([]ModuleDescriptor, 0, len(moduleRegistryOrder))
	for _, name := range moduleRegistryOrder {
		if m, ok := byName[name]; ok {
			ordered = append(ordered, m)
		}
	}
	return ordered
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
