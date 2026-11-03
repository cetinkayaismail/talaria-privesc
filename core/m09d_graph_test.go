package core

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"talaria/internal/testutil"
	"talaria/models"
)

// TestT2_2_11_GraphDomainBuildersAndCombined tests the modular graph domain builders
// (addFilesystemEdges, addScheduledEdges, addPrivilegeEdges, addServiceAndContainerEdges in M09d) on the deterministic fixture and verifies
// that the combined graph snapshot matches testdata/golden/graph.golden.json (T2.2.11).
func TestT2_2_11_GraphDomainBuildersAndCombined(t *testing.T) {
	report := testutil.NewDeterministicReport()

	t.Run("AddFilesystemEdges_Isolated", func(t *testing.T) {
		g := NewGraph()
		currentUser := fmt.Sprintf("user:%s", report.TargetUser)
		g.AddNode(currentUser, "User")
		g.AddNode("goal:root", "Goal")
		g.AddNode("goal:sudo", "Goal")
		g.AddNode("goal:shadow", "Goal")
		g.AddNode("goal:docker_group", "Goal")

		addFilesystemEdges(g, report, currentUser)

		// Assert deterministic non-empty nodes and edges
		if len(g.Nodes) <= 5 {
			t.Fatalf("T2.2.11: expected filesystem nodes to be added, got %d total nodes", len(g.Nodes))
		}
		if len(g.Edges) == 0 {
			t.Fatalf("T2.2.11: expected filesystem edges to be added, got 0 edges")
		}

		// Verify specific expected filesystem nodes exist
		expectedNodes := []string{
			"file:/usr/local/bin/backup.sh",
			"file:/etc/shadow",
			"mount:/mnt/shared",
			"exploit:/usr/local/bin/suid_Wrapper",
		}
		for _, nodeID := range expectedNodes {
			if _, ok := g.Nodes[nodeID]; !ok {
				t.Errorf("T2.2.11: expected filesystem node %s to exist", nodeID)
			}
		}

		// Verify deterministic behavior over 20 iterations
		for i := 0; i < 20; i++ {
			gAgain := NewGraph()
			gAgain.AddNode(currentUser, "User")
			gAgain.AddNode("goal:root", "Goal")
			gAgain.AddNode("goal:sudo", "Goal")
			gAgain.AddNode("goal:shadow", "Goal")
			gAgain.AddNode("goal:docker_group", "Goal")

			addFilesystemEdges(gAgain, report, currentUser)

			if len(gAgain.Nodes) != len(g.Nodes) || len(gAgain.Edges) != len(g.Edges) {
				t.Fatalf("T2.2.11: addFilesystemEdges non-deterministic on iteration %d", i)
			}
		}
	})

	t.Run("AddScheduledEdges_Isolated", func(t *testing.T) {
		g := NewGraph()
		currentUser := fmt.Sprintf("user:%s", report.TargetUser)
		g.AddNode(currentUser, "User")
		g.AddNode("goal:root", "Goal")
		g.AddNode("goal:sudo", "Goal")
		g.AddNode("goal:shadow", "Goal")
		g.AddNode("goal:docker_group", "Goal")

		addScheduledEdges(g, report, currentUser)

		// Assert deterministic non-empty nodes and edges
		if len(g.Nodes) <= 5 {
			t.Fatalf("T2.2.11: expected scheduled nodes to be added, got %d total nodes", len(g.Nodes))
		}
		if len(g.Edges) == 0 {
			t.Fatalf("T2.2.11: expected scheduled edges to be added, got 0 edges")
		}

		// Verify specific expected scheduled nodes exist
		expectedNodes := []string{
			"file:/usr/local/bin/backup.sh",
			"file:/etc/cron.d",
			"file:/var/spool/cron/atjobs/a0000101",
			"timer:/etc/systemd/system/cleanup.timer",
			"logrotate:/etc/logrotate.d/app",
		}
		for _, nodeID := range expectedNodes {
			if _, ok := g.Nodes[nodeID]; !ok {
				t.Errorf("T2.2.11: expected scheduled node %s to exist", nodeID)
			}
		}

		// Verify deterministic behavior over 20 iterations
		for i := 0; i < 20; i++ {
			gAgain := NewGraph()
			gAgain.AddNode(currentUser, "User")
			gAgain.AddNode("goal:root", "Goal")
			gAgain.AddNode("goal:sudo", "Goal")
			gAgain.AddNode("goal:shadow", "Goal")
			gAgain.AddNode("goal:docker_group", "Goal")

			addScheduledEdges(gAgain, report, currentUser)

			if len(gAgain.Nodes) != len(g.Nodes) || len(gAgain.Edges) != len(g.Edges) {
				t.Fatalf("T2.2.11: addScheduledEdges non-deterministic on iteration %d", i)
			}
		}
	})

	t.Run("AddPrivilegeEdges_Isolated", func(t *testing.T) {
		g := NewGraph()
		currentUser := fmt.Sprintf("user:%s", report.TargetUser)
		g.AddNode(currentUser, "User")
		g.AddNode("goal:root", "Goal")
		g.AddNode("goal:sudo", "Goal")
		g.AddNode("goal:shadow", "Goal")
		g.AddNode("goal:docker_group", "Goal")

		addPrivilegeEdges(g, report, currentUser)

		// Assert deterministic non-empty nodes and edges
		if len(g.Nodes) <= 5 {
			t.Fatalf("T2.2.11: expected privilege nodes to be added, got %d total nodes", len(g.Nodes))
		}
		if len(g.Edges) == 0 {
			t.Fatalf("T2.2.11: expected privilege edges to be added, got 0 edges")
		}

		// Verify specific expected privilege nodes exist
		expectedNodes := []string{
			"file:/usr/bin/python3.10",
			"file:/etc/polkit-1/rules.d/10-admin.rules",
			"file:/etc/pam.d/common-auth",
			"file:/usr/local/bin/custom_suid",
			"file:/etc/ld.so.conf.d/custom.conf",
			"file:/opt/venv/bin/activate",
			"cmd:wildcard:tar:/etc/crontab",
			"file:/usr/lib/python3/dist-packages",
			"file:/etc/sudoers.d/90-cloud-init-users",
			"binary:/usr/lib/snapd/snap-confine",
			"token:/run/sudo/ts/tester",
			"sgid:/usr/bin/wall",
		}
		for _, nodeID := range expectedNodes {
			if _, ok := g.Nodes[nodeID]; !ok {
				t.Errorf("T2.2.11: expected privilege node %s to exist", nodeID)
			}
		}

		// Verify deterministic behavior over 20 iterations
		for i := 0; i < 20; i++ {
			gAgain := NewGraph()
			gAgain.AddNode(currentUser, "User")
			gAgain.AddNode("goal:root", "Goal")
			gAgain.AddNode("goal:sudo", "Goal")
			gAgain.AddNode("goal:shadow", "Goal")
			gAgain.AddNode("goal:docker_group", "Goal")

			addPrivilegeEdges(gAgain, report, currentUser)

			if len(gAgain.Nodes) != len(g.Nodes) || len(gAgain.Edges) != len(g.Edges) {
				t.Fatalf("T2.2.11: addPrivilegeEdges non-deterministic on iteration %d", i)
			}
		}
	})

	t.Run("AddServiceAndContainerEdges_Isolated", func(t *testing.T) {
		g := NewGraph()
		currentUser := fmt.Sprintf("user:%s", report.TargetUser)
		g.AddNode(currentUser, "User")
		g.AddNode("goal:root", "Goal")
		g.AddNode("goal:sudo", "Goal")
		g.AddNode("goal:shadow", "Goal")
		g.AddNode("goal:docker_group", "Goal")

		addServiceAndContainerEdges(g, report, currentUser)

		// Assert deterministic non-empty nodes and edges
		if len(g.Nodes) <= 5 {
			t.Fatalf("T2.2.11: expected service & container nodes to be added, got %d total nodes", len(g.Nodes))
		}
		if len(g.Edges) == 0 {
			t.Fatalf("T2.2.11: expected service & container edges to be added, got 0 edges")
		}

		// Verify specific expected service/container/kernel nodes exist
		expectedNodes := []string{
			"sock:docker.sock",
			"file:/etc/systemd/system/ssh.service.d/override.conf",
			"file:/etc/default/app",
			"sysctl:kernel.unprivileged_userns_clone",
			"tmpfile:/etc/tmpfiles.d/app.conf",
			"subuid:subuid",
			"userns:subuid",
			"file:/etc/modprobe.d/custom.conf",
			"file:/etc/xinetd.d/backdoor",
			"cve:DirtyPipe",
			"container:PrivilegedContainer",
			"dbus:org.custom.Admin",
			"ptrace:scope0",
		}
		for _, nodeID := range expectedNodes {
			if _, ok := g.Nodes[nodeID]; !ok {
				t.Errorf("T2.2.11: expected service/container node %s to exist", nodeID)
			}
		}

		// Verify deterministic behavior over 20 iterations
		for i := 0; i < 20; i++ {
			gAgain := NewGraph()
			gAgain.AddNode(currentUser, "User")
			gAgain.AddNode("goal:root", "Goal")
			gAgain.AddNode("goal:sudo", "Goal")
			gAgain.AddNode("goal:shadow", "Goal")
			gAgain.AddNode("goal:docker_group", "Goal")

			addServiceAndContainerEdges(gAgain, report, currentUser)

			if len(gAgain.Nodes) != len(g.Nodes) || len(gAgain.Edges) != len(g.Edges) {
				t.Fatalf("T2.2.11: addServiceAndContainerEdges non-deterministic on iteration %d", i)
			}
		}
	})

	t.Run("AddCredentialAndGroupEdges_Isolated", func(t *testing.T) {
		g := NewGraph()
		currentUser := fmt.Sprintf("user:%s", report.TargetUser)
		g.AddNode(currentUser, "User")
		g.AddNode("goal:root", "Goal")
		g.AddNode("goal:sudo", "Goal")
		g.AddNode("goal:shadow", "Goal")
		g.AddNode("goal:docker_group", "Goal")

		addCredentialAndGroupEdges(g, report, currentUser)

		// Assert deterministic non-empty nodes and edges
		if len(g.Nodes) <= 5 {
			t.Fatalf("T2.2.11: expected credential & group nodes to be added, got %d total nodes", len(g.Nodes))
		}
		if len(g.Edges) == 0 {
			t.Fatalf("T2.2.11: expected credential & group edges to be added, got 0 edges")
		}

		// Verify specific expected credential / group / session nodes exist
		expectedNodes := []string{
			"group:docker",
			"session:/tmp/tmux-0/default",
			"file:/root/.ssh/authorized_keys",
			"procenv:1042:AWS_SECRET_ACCESS_KEY",
			"file:/var/run/secrets/kubernetes.io/serviceaccount/token",
			"file:/root/.bashrc",
			"x11:root",
		}
		for _, nodeID := range expectedNodes {
			if _, ok := g.Nodes[nodeID]; !ok {
				t.Errorf("T2.2.11: expected credential/group node %s to exist", nodeID)
			}
		}

		// Verify deterministic behavior over 20 iterations
		for i := 0; i < 20; i++ {
			gAgain := NewGraph()
			gAgain.AddNode(currentUser, "User")
			gAgain.AddNode("goal:root", "Goal")
			gAgain.AddNode("goal:sudo", "Goal")
			gAgain.AddNode("goal:shadow", "Goal")
			gAgain.AddNode("goal:docker_group", "Goal")

			addCredentialAndGroupEdges(gAgain, report, currentUser)

			if len(gAgain.Nodes) != len(g.Nodes) || len(gAgain.Edges) != len(g.Edges) {
				t.Fatalf("T2.2.11: addCredentialAndGroupEdges non-deterministic on iteration %d", i)
			}
		}
	})

	t.Run("CombinedGraphMatchesGolden", func(t *testing.T) {
		snap := buildGraphSnapshot(report)
		if snap.NodeCount == 0 || snap.EdgeCount == 0 {
			t.Fatalf("T2.2.11: expected non-empty graph, got %d nodes and %d edges", snap.NodeCount, snap.EdgeCount)
		}

		goldenPath := filepath.Join(testutil.RepoRoot(t), "testdata", "golden", "graph.golden.json")
		testutil.AssertGoldenJSON(t, goldenPath, snap)

		// Verify 20x determinism
		for i := 0; i < 20; i++ {
			again := buildGraphSnapshot(testutil.NewDeterministicReport())
			if !reflect.DeepEqual(again, snap) {
				t.Fatalf("T2.2.11: graph snapshot drifted on iteration %d", i)
			}
		}
	})
}

// TestM09d_T2_2_11_DomainEdgeBuilders runs domain edge builder parity tests (T2.2.11).
func TestM09d_T2_2_11_DomainEdgeBuilders(t *testing.T) {
	TestT2_2_11_GraphDomainBuildersAndCombined(t)
}

// TestT2_2_12_GraphPathSearchDFS verifies that FindPathsAndBest yields deterministic
// paths in consistent order, correctly scores the best path, and terminates cleanly on cyclic graphs without infinite loops (T2.2.12).
func TestT2_2_12_GraphPathSearchDFS(t *testing.T) {
	t.Run("DeterministicPathSearchAndBestScore", func(t *testing.T) {
		g := NewGraph()
		g.AddNode("user:tester", "User")
		g.AddNode("step:A", "Step")
		g.AddNode("step:B", "Step")
		g.AddNode("step:C", "Step")
		g.AddNode("goal:root", "Goal")

		// Path 1: tester -> A -> B -> root (weights 2 + 3 + 5 = 10)
		g.AddEdgeWeight("user:tester", "step:A", "tester to A", 2)
		g.AddEdgeWeight("step:A", "step:B", "A to B", 3)
		g.AddEdgeWeight("step:B", "goal:root", "B to root", 5)

		// Path 2: tester -> C -> root (weights 8 + 4 = 12)
		g.AddEdgeWeight("user:tester", "step:C", "tester to C", 8)
		g.AddEdgeWeight("step:C", "goal:root", "C to root", 4)

		allPaths, bestPath := g.FindPathsAndBest("user:tester", "goal:root", 5)
		if len(allPaths) != 2 {
			t.Fatalf("T2.2.12: expected 2 paths, got %d", len(allPaths))
		}
		if len(bestPath) != 2 {
			t.Fatalf("T2.2.12: expected bestPath of length 2, got %d", len(bestPath))
		}

		bestScore := 0
		for _, e := range bestPath {
			bestScore += e.Weight
		}
		if bestScore != 12 {
			t.Errorf("T2.2.12: expected bestPath score 12, got %d", bestScore)
		}

		// Verify 20x determinism: identical path ordering and edge counts
		for i := 0; i < 20; i++ {
			pathsAgain, bestAgain := g.FindPathsAndBest("user:tester", "goal:root", 5)
			if len(pathsAgain) != len(allPaths) || len(bestAgain) != len(bestPath) {
				t.Fatalf("T2.2.12: path search drifted on iteration %d", i)
			}
			for pIdx := range allPaths {
				if len(pathsAgain[pIdx]) != len(allPaths[pIdx]) {
					t.Fatalf("T2.2.12: path %d length drifted on iteration %d", pIdx, i)
				}
			}
		}

		// Missing start or target returns nil
		if p, b := g.FindPathsAndBest("user:nonexistent", "goal:root", 5); p != nil || b != nil {
			t.Errorf("T2.2.12: expected nil for nonexistent start node")
		}
		if p, b := g.FindPathsAndBest("user:tester", "goal:nonexistent", 5); p != nil || b != nil {
			t.Errorf("T2.2.12: expected nil for nonexistent target node")
		}

		// Depth limit boundary
		shortPaths, _ := g.FindPathsAndBest("user:tester", "goal:root", 1)
		if len(shortPaths) != 0 {
			t.Errorf("T2.2.12: expected 0 paths within maxDepth=1, got %d", len(shortPaths))
		}
	})

	t.Run("CycleSafetyAndCleanTermination", func(t *testing.T) {
		g := NewGraph()
		g.AddNode("node:A", "Step")
		g.AddNode("node:B", "Step")
		g.AddNode("node:C", "Step")
		g.AddNode("goal:root", "Goal")

		// Cycle: A -> B -> C -> A
		g.AddEdgeWeight("node:A", "node:B", "A to B", 1)
		g.AddEdgeWeight("node:B", "node:C", "B to C", 1)
		g.AddEdgeWeight("node:C", "node:A", "C to A (cycle)", 1)

		// Escape from cycle to root: C -> root
		g.AddEdgeWeight("node:C", "goal:root", "C to root", 5)

		// Self-loop on B
		g.AddEdgeWeight("node:B", "node:B", "B self-loop", 1)

		// Must terminate cleanly without infinite loop or stack overflow
		allPaths, bestPath := g.FindPathsAndBest("node:A", "goal:root", 10)
		if len(allPaths) != 1 {
			t.Fatalf("T2.2.12: expected 1 acyclic path to goal:root, got %d", len(allPaths))
		}
		if len(bestPath) != 3 {
			t.Fatalf("T2.2.12: expected bestPath length 3 (A->B->C->root), got %d", len(bestPath))
		}
		expectedScore := 1 + 1 + 5
		score := 0
		for _, e := range bestPath {
			score += e.Weight
		}
		if score != expectedScore {
			t.Errorf("T2.2.12: expected score %d, got %d", expectedScore, score)
		}
	})
}

// TestT2_2_13_BuildIntelligenceGraph_EmptyAndSingleSection tests BuildIntelligenceGraph
// against empty, nil, and single-section reports to ensure robust zero-panic handling (T2.2.13).
func TestT2_2_13_BuildIntelligenceGraph_EmptyAndSingleSection(t *testing.T) {
	t.Run("EmptyScanReport", func(t *testing.T) {
		empty := &models.ScanReport{}
		g := BuildIntelligenceGraph(empty)
		if g == nil {
			t.Fatalf("T2.2.13: expected non-nil graph for empty ScanReport")
		}
		if len(g.Nodes) != 5 {
			t.Errorf("T2.2.13: expected 5 initial nodes (user + 4 goals), got %d", len(g.Nodes))
		}
		if len(g.Edges) != 0 {
			t.Errorf("T2.2.13: expected 0 edges for empty report, got %d", len(g.Edges))
		}
	})

	t.Run("NilSlicesReport", func(t *testing.T) {
		nilRep := testutil.NewNilSlicesReport()
		g := BuildIntelligenceGraph(nilRep)
		if g == nil {
			t.Fatalf("T2.2.13: expected non-nil graph for NilSlicesReport")
		}
		if len(g.Nodes) != 5 {
			t.Errorf("T2.2.13: expected 5 initial nodes, got %d", len(g.Nodes))
		}
	})

	t.Run("EmptySlicesReport", func(t *testing.T) {
		emptySlices := testutil.NewEmptySlicesReport()
		g := BuildIntelligenceGraph(emptySlices)
		if g == nil {
			t.Fatalf("T2.2.13: expected non-nil graph for EmptySlicesReport")
		}
		if len(g.Nodes) != 5 {
			t.Errorf("T2.2.13: expected 5 initial nodes, got %d", len(g.Nodes))
		}
	})

	t.Run("SingleSectionReports", func(t *testing.T) {
		full := testutil.NewDeterministicReport()
		rt := reflect.TypeOf(models.ScanReport{})
		rv := reflect.ValueOf(full).Elem()

		for i := 0; i < rt.NumField(); i++ {
			field := rt.Field(i)
			if !field.IsExported() {
				continue
			}
			fVal := rv.Field(i)
			if fVal.Kind() != reflect.Slice && fVal.Kind() != reflect.Pointer {
				continue
			}

			single := &models.ScanReport{
				ScanTime:       full.ScanTime,
				TargetUser:     full.TargetUser,
				TargetScanPath: full.TargetScanPath,
				AuditMode:      full.AuditMode,
			}
			singleVal := reflect.ValueOf(single).Elem()
			singleVal.Field(i).Set(fVal)

			func() {
				defer func() {
					if r := recover(); r != nil {
						t.Fatalf("T2.2.13: panic on single section %s: %v", field.Name, r)
					}
				}()
				g := BuildIntelligenceGraph(single)
				if g == nil {
					t.Fatalf("T2.2.13: expected non-nil graph for single section %s", field.Name)
				}
			}()
		}
	})
}

// BenchmarkEngineAndGraph_T2_2_14 benchmarks the intelligence engine chains evaluation
// and intelligence graph construction together (T2.2.14).
func BenchmarkEngineAndGraph_T2_2_14(b *testing.B) {
	report := testutil.NewDeterministicReport()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = evaluateRegisteredChains(report)
		_ = BuildIntelligenceGraph(report)
	}
}

// TestT2_2_14_EngineAndGraphBenchmarkExecution executes one cycle of BenchmarkEngineAndGraph_T2_2_14
// under standard test runs (T2.2.14).
func TestT2_2_14_EngineAndGraphBenchmarkExecution(t *testing.T) {
	report := testutil.NewDeterministicReport()
	chains := evaluateRegisteredChains(report)
	if len(chains) == 0 {
		t.Fatalf("T2.2.14: expected non-empty chains from deterministic report")
	}
	g := BuildIntelligenceGraph(report)
	if g == nil || len(g.Nodes) == 0 || len(g.Edges) == 0 {
		t.Fatalf("T2.2.14: expected populated graph from deterministic report")
	}
}

// TestT2_2_15_CoreFunctionLengthsWithinBudget asserts that every function and function literal
// in core/ (excluding tests) is strictly <= 80 lines, BuildIntelligenceGraph is < 50 lines,
// and all domain graph builders + helpers are <= 75 lines (T2.2.15).
func TestT2_2_15_CoreFunctionLengthsWithinBudget(t *testing.T) {
	root := testutil.RepoRoot(t)
	coreDir := filepath.Join(root, "core")

	entries, err := os.ReadDir(coreDir)
	if err != nil {
		t.Fatalf("T2.2.15: read core dir: %v", err)
	}

	domainGraphBuilders := map[string]bool{
		"addFilesystemEdges":                 true,
		"addScheduledEdges":                  true,
		"addPrivilegeEdges":                  true,
		"addServiceAndContainerEdges":        true,
		"addCredentialAndGroupEdges":         true,
		"addWritableAndFilePermEdges":        true,
		"addMountAndFstabEdges":              true,
		"addNfsGitHookAndExploitEdges":       true,
		"addSudoPrivilegeEdges":              true,
		"addAuthPolicyEdges":                 true,
		"addSudoAndAuthPolicyEdges":          true,
		"addBinaryAndCapabilityEdges":        true,
		"addLibraryAndRuntimePrivilegeEdges": true,
		"addSystemdAndDaemonServiceEdges":    true,
		"addContainerAndSocketEdges":         true,
		"addPackageAndDriverEdges":           true,
		"addKernelAndVulnerabilityEdges":     true,
		"addGroupAndSessionEdges":            true,
		"addCredentialAndSecretEdges":        true,
	}

	fset := token.NewFileSet()
	var checkedFuncs, checkedLits int

	for _, entry := range entries {
		if entry.IsDir() || strings.HasSuffix(entry.Name(), "_test.go") || !strings.HasSuffix(entry.Name(), ".go") {
			continue
		}

		filePath := filepath.Join(coreDir, entry.Name())
		node, err := parser.ParseFile(fset, filePath, nil, 0)
		if err != nil {
			t.Fatalf("T2.2.15: parse %s: %v", entry.Name(), err)
		}

		ast.Inspect(node, func(n ast.Node) bool {
			switch fn := n.(type) {
			case *ast.FuncDecl:
				checkedFuncs++
				start := fset.Position(fn.Pos()).Line
				end := fset.Position(fn.End()).Line
				length := end - start + 1
				name := fn.Name.Name

				if length > 80 {
					t.Errorf("T2.2.15: function %s in %s exceeds 80 lines: %d lines (L%d-L%d)", name, entry.Name(), length, start, end)
				}
				if name == "BuildIntelligenceGraph" && length >= 50 {
					t.Errorf("T2.2.15: BuildIntelligenceGraph must be < 50 lines, got %d lines (L%d-L%d)", length, start, end)
				}
				if domainGraphBuilders[name] && length > 75 {
					t.Errorf("T2.2.15: domain graph builder %s in %s must be <= 75 lines, got %d lines (L%d-L%d)", name, entry.Name(), length, start, end)
				}

			case *ast.FuncLit:
				checkedLits++
				start := fset.Position(fn.Pos()).Line
				end := fset.Position(fn.End()).Line
				length := end - start + 1

				if length > 80 {
					t.Errorf("T2.2.15: func literal in %s exceeds 80 lines: %d lines (L%d-L%d)", entry.Name(), length, start, end)
				}
			}
			return true
		})
	}

	if checkedFuncs == 0 {
		t.Fatalf("T2.2.15: expected non-zero functions checked in core/")
	}
}

// TestT2_2_16_CoreDoesNotImportCmd_GraphSuite asserts that no Go source file in core/
// imports the talaria/cmd package (T2.2.16).
func TestT2_2_16_CoreDoesNotImportCmd_GraphSuite(t *testing.T) {
	root := testutil.RepoRoot(t)
	coreDir := filepath.Join(root, "core")

	entries, err := os.ReadDir(coreDir)
	if err != nil {
		t.Fatalf("T2.2.16: read core dir: %v", err)
	}

	fset := token.NewFileSet()
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".go") {
			continue
		}
		filePath := filepath.Join(coreDir, entry.Name())
		f, err := parser.ParseFile(fset, filePath, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatalf("T2.2.16: parse %s: %v", entry.Name(), err)
		}

		for _, imp := range f.Imports {
			path := strings.Trim(imp.Path.Value, `"`)
			if strings.HasPrefix(path, "talaria/cmd") || path == "talaria/cmd" {
				t.Fatalf("T2.2.16: illegal import of %q in %s", path, entry.Name())
			}
		}
	}
}
