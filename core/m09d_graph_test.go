package core

import (
	"fmt"
	"path/filepath"
	"reflect"
	"testing"

	"talaria/internal/testutil"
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

// TestM09d_T2_2_11_DomainEdgeBuilders runs domain edge builder parity tests.
func TestM09d_T2_2_11_DomainEdgeBuilders(t *testing.T) {
	TestT2_2_11_GraphDomainBuildersAndCombined(t)
}
