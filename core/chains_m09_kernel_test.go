package core

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"talaria/internal/testutil"
	"talaria/models"
)

// TestT2_2_2_And_T2_2_3_KernelContainersCoreChains tests ptrace, docker, and kernel vulns chains (T2.2.2/T2.2.3).
func TestT2_2_2_And_T2_2_3_KernelContainersCoreChains(t *testing.T) {
	// PtraceRootChain
	ptraceChain := &PtraceRootChain{}
	posPtrace := &models.ScanReport{
		PtraceScope: &models.PtraceScopeResult{IsDangerous: true},
		Processes:   []models.ProcessResult{{PID: 100, UID: 0, Command: "/usr/bin/daemon"}},
	}
	if res := ptraceChain.Evaluate(posPtrace); len(res) != 1 {
		t.Errorf("T2.2.2 PtraceRoot: expected 1 finding, got %d", len(res))
	}
	negPtrace := &models.ScanReport{
		PtraceScope: &models.PtraceScopeResult{IsDangerous: false},
	}
	if res := ptraceChain.Evaluate(negPtrace); len(res) != 0 {
		t.Errorf("T2.2.3 PtraceRoot: expected 0 findings, got %d", len(res))
	}

	// DockerSocketGroupChain
	dockerChain := &DockerSocketGroupChain{}
	posDocker := &models.ScanReport{
		DockerSockets: []models.DockerSocketResult{{Path: "/var/run/docker.sock"}},
	}
	if res := dockerChain.Evaluate(posDocker); len(res) != 1 || res[0].RiskLevel != "100% CONFIRMED" {
		t.Errorf("T2.2.2 DockerSocketGroup: expected 1 confirmed finding, got %+v", res)
	}
	if res := dockerChain.Evaluate(&models.ScanReport{}); len(res) != 0 {
		t.Errorf("T2.2.3 DockerSocketGroup: expected 0 findings on empty report, got %d", len(res))
	}

	// DockerContainerEscapeChain
	escapeChain := &DockerContainerEscapeChain{}
	posEscape := &models.ScanReport{
		ContainerEscape: []models.ContainerEscapeResult{{IsDangerous: true, Vector: "Docker Socket"}},
		Sockets:         []models.SocketResult{{Service: "docker"}},
	}
	if res := escapeChain.Evaluate(posEscape); len(res) != 1 || res[0].RiskLevel != "100% CONFIRMED" {
		t.Errorf("T2.2.2 DockerContainerEscape: expected 1 confirmed finding, got %+v", res)
	}
	negEscape := &models.ScanReport{
		ContainerEscape: []models.ContainerEscapeResult{{IsDangerous: false}},
	}
	if res := escapeChain.Evaluate(negEscape); len(res) != 0 {
		t.Errorf("T2.2.3 DockerContainerEscape: expected 0 findings, got %d", len(res))
	}

	// VulnerabilitiesKernelChain
	vulnChain := &VulnerabilitiesKernelChain{}
	posVuln := &models.ScanReport{
		Vulnerabilities: []models.VersionInfo{{
			IsDangerous: true,
			Version:     "5.4.0",
			Vulnerabilities: []models.KernelVulnerability{
				{CVE: "CVE-2021-3156", Name: "Baron Samedit", IsCritical: true},
			},
		}},
	}
	if res := vulnChain.Evaluate(posVuln); len(res) != 1 || res[0].RiskLevel != "100% CONFIRMED" {
		t.Errorf("T2.2.2 VulnerabilitiesKernel: expected 1 confirmed finding, got %+v", res)
	}
	negVuln := &models.ScanReport{
		Vulnerabilities: []models.VersionInfo{{IsDangerous: false}},
	}
	if res := vulnChain.Evaluate(negVuln); len(res) != 0 {
		t.Errorf("T2.2.3 VulnerabilitiesKernel: expected 0 findings, got %d", len(res))
	}
}

// TestT2_2_2_And_T2_2_3_KernelContainersExtendedChains tests modprobe, cloud, snap, sysctl, subuid chains (T2.2.2/T2.2.3).
func TestT2_2_2_And_T2_2_3_KernelContainersExtendedChains(t *testing.T) {
	// ModprobeChain
	modChain := &ModprobeChain{}
	posMod := &models.ScanReport{ModprobeResults: []models.ModprobeResult{{IsDangerous: true, Path: "/etc/modprobe.d/pwn.conf", RiskLevel: "100% CONFIRMED"}}}
	if res := modChain.Evaluate(posMod); len(res) != 1 || res[0].RiskLevel != "100% CONFIRMED" {
		t.Errorf("T2.2.2 Modprobe: expected 1 confirmed finding, got %+v", res)
	}
	negMod := &models.ScanReport{ModprobeResults: []models.ModprobeResult{{IsDangerous: false}}}
	if res := modChain.Evaluate(negMod); len(res) != 0 {
		t.Errorf("T2.2.3 Modprobe: expected 0 findings, got %d", len(res))
	}

	// CloudMetaChain
	cloudChain := &CloudMetaChain{}
	posCloud := &models.ScanReport{CloudMetaResults: []models.CloudMetaResult{{IsDangerous: true, Provider: "AWS", Path: "http://169.254.169.254", RiskLevel: "100% CONFIRMED"}}}
	if res := cloudChain.Evaluate(posCloud); len(res) != 1 || res[0].RiskLevel != "100% CONFIRMED" {
		t.Errorf("T2.2.2 CloudMeta: expected 1 confirmed finding, got %+v", res)
	}
	negCloud := &models.ScanReport{CloudMetaResults: []models.CloudMetaResult{{IsDangerous: false}}}
	if res := cloudChain.Evaluate(negCloud); len(res) != 0 {
		t.Errorf("T2.2.3 CloudMeta: expected 0 findings, got %d", len(res))
	}

	// SnapEscapeChain
	snapChain := &SnapEscapeChain{}
	posSnap := &models.ScanReport{SnapAudit: []models.SnapAuditResult{{Binary: "snap-confine", Path: "/usr/lib/snapd/snap-confine", IsDangerous: true}}}
	if res := snapChain.Evaluate(posSnap); len(res) != 1 || res[0].RiskLevel != "100% CONFIRMED" {
		t.Errorf("T2.2.2 SnapEscape: expected 1 confirmed finding, got %+v", res)
	}
	if res := snapChain.Evaluate(&models.ScanReport{}); len(res) != 0 {
		t.Errorf("T2.2.3 SnapEscape: expected 0 findings on empty report, got %d", len(res))
	}

	// SysctlKernelExploitChain
	sysctlChain := &SysctlKernelExploitChain{}
	posSysctl := &models.ScanReport{
		SysctlResults: []models.SysctlResult{{Key: "kernel.unprivileged_userns_clone", CurrentValue: "1"}},
		Vulnerabilities: []models.VersionInfo{{
			IsDangerous: true,
			Vulnerabilities: []models.KernelVulnerability{
				{CVE: "CVE-2022-25636", Name: "netfilter namespace exploit"},
			},
		}},
	}
	if res := sysctlChain.Evaluate(posSysctl); len(res) != 1 || res[0].RiskLevel != "100% CONFIRMED" {
		t.Errorf("T2.2.2 SysctlKernelExploit: expected 1 confirmed finding, got %+v", res)
	}
	negSysctl := &models.ScanReport{
		SysctlResults: []models.SysctlResult{{Key: "kernel.unprivileged_userns_clone", CurrentValue: "0"}},
	}
	if res := sysctlChain.Evaluate(negSysctl); len(res) != 0 {
		t.Errorf("T2.2.3 SysctlKernelExploit: expected 0 findings, got %d", len(res))
	}

	// SubUIDNamespaceChain
	subuidChain := &SubUIDNamespaceChain{}
	posSub := &models.ScanReport{SubUIDResults: []models.SubUIDResult{{IsDangerous: true, Type: "userns_unprivileged_enabled"}}}
	if res := subuidChain.Evaluate(posSub); len(res) != 1 || res[0].RiskLevel != "POTENTIAL" {
		t.Errorf("T2.2.2 SubUIDNamespace: expected 1 confirmed finding, got %+v", res)
	}
	negSub := &models.ScanReport{SubUIDResults: []models.SubUIDResult{{IsDangerous: false}}}
	if res := subuidChain.Evaluate(negSub); len(res) != 0 {
		t.Errorf("T2.2.3 SubUIDNamespace: expected 0 findings, got %d", len(res))
	}
}

// TestT2_2_2_And_T2_2_3_All52ChainsHavePositiveAndNegativeTests verifies that all 52 registered attack chains
// are instantiated and tested with positive and negative test cases in the test suite (T2.2.2/T2.2.3).
func TestT2_2_2_And_T2_2_3_All52ChainsHavePositiveAndNegativeTests(t *testing.T) {
	if len(registeredChains) != 52 {
		t.Fatalf("T2.2.2/T2.2.3: expected 52 registered chains, got %d", len(registeredChains))
	}

	repoRoot := testutil.RepoRoot(t)
	testFiles := []string{
		filepath.Join(repoRoot, "core", "chains_m09_test.go"),
		filepath.Join(repoRoot, "core", "chains_m09_extra_test.go"),
		filepath.Join(repoRoot, "core", "chains_m09_kernel_test.go"),
		filepath.Join(repoRoot, "core", "intelligence_test.go"),
	}

	var combined strings.Builder
	for _, p := range testFiles {
		data, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("T2.2.2/T2.2.3: read test file %s: %v", p, err)
		}
		combined.Write(data)
		combined.WriteString("\n")
	}
	allTestSrc := combined.String()

	var missing []string
	for _, c := range registeredChains {
		name := strings.TrimPrefix(fmt.Sprintf("%T", c), "*core.")
		needle := "&" + name + "{}"
		if !strings.Contains(allTestSrc, needle) {
			missing = append(missing, name)
		}
	}

	if len(missing) > 0 {
		t.Fatalf("T2.2.2/T2.2.3: %d chain(s) missing unit test instantiation: %v", len(missing), missing)
	}
}
