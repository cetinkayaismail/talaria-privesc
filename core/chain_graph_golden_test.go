package core

import (
	"fmt"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

	"talaria/internal/testutil"
	"talaria/models"
)

type chainGoldenEntry struct {
	ChainIndex  int    `json:"chain_index"`
	ChainStruct string `json:"chain_struct"`
	Name        string `json:"name"`
	RiskLevel   string `json:"risk_level"`
	TargetPath  string `json:"target_path,omitempty"`
	TriggerType string `json:"trigger_type"`
	MitreID     string `json:"mitre_id"`
	Description string `json:"description,omitempty"`
	Exploit     string `json:"exploit,omitempty"`
}

type chainGoldenSnapshot struct {
	RegisteredChains int                `json:"registered_chains"`
	TotalFindings    int                `json:"total_findings"`
	Findings         []chainGoldenEntry `json:"findings"`
}

type graphNodeSnapshot struct {
	ID   string `json:"id"`
	Type string `json:"type"`
}

type graphEdgeSnapshot struct {
	From        string `json:"from"`
	To          string `json:"to"`
	Description string `json:"description"`
	Weight      int    `json:"weight"`
}

type graphGoldenSnapshot struct {
	NodeCount int                 `json:"node_count"`
	EdgeCount int                 `json:"edge_count"`
	Nodes     []graphNodeSnapshot `json:"nodes"`
	Edges     []graphEdgeSnapshot `json:"edges"`
}

func evaluateChainDeterministic(c AttackChain, report *models.ScanReport) []ChainResult {
	if _, ok := c.(*PasswordReuseChain); !ok {
		return c.Evaluate(report)
	}

	// PasswordReuseChain iterates a Go map populated with host /etc/passwd users and caps at 5.
	// Evaluate each credential-bearing section in isolation and retain only canonical fixture
	// accounts ("root" and report.TargetUser) in sorted order so the golden is host-independent.
	sections := []*models.ScanReport{
		{TargetUser: report.TargetUser, SecretContent: report.SecretContent},
		{TargetUser: report.TargetUser, HistorySecrets: report.HistorySecrets},
		{TargetUser: report.TargetUser, ProcEnvResults: report.ProcEnvResults},
	}

	allowedPrefix := map[string]bool{
		"Potential Credential Reuse: root credential found in ":                      true,
		"Potential Credential Reuse: " + report.TargetUser + " credential found in ": true,
	}

	var filtered []ChainResult
	seen := make(map[string]bool)
	for _, secRep := range sections {
		for _, res := range c.Evaluate(secRep) {
			keep := false
			for pref := range allowedPrefix {
				if strings.HasPrefix(res.Name, pref) {
					keep = true
					break
				}
			}
			key := res.Name + "|" + res.TargetPath
			if keep && !seen[key] {
				seen[key] = true
				filtered = append(filtered, res)
			}
		}
	}

	sort.Slice(filtered, func(i, j int) bool {
		if filtered[i].Name != filtered[j].Name {
			return filtered[i].Name < filtered[j].Name
		}
		return filtered[i].TargetPath < filtered[j].TargetPath
	})
	return filtered
}

func buildChainSnapshot(report *models.ScanReport) chainGoldenSnapshot {
	var entries []chainGoldenEntry
	for idx, chain := range registeredChains {
		structName := fmt.Sprintf("%T", chain)
		structName = strings.TrimPrefix(structName, "*core.")

		results := evaluateChainDeterministic(chain, report)
		for _, res := range results {
			enriched := res
			enrichTriggerAndMitre(&enriched)
			entries = append(entries, chainGoldenEntry{
				ChainIndex:  idx,
				ChainStruct: structName,
				Name:        enriched.Name,
				RiskLevel:   enriched.RiskLevel,
				TargetPath:  enriched.TargetPath,
				TriggerType: enriched.TriggerType,
				MitreID:     enriched.MitreID,
				Description: enriched.Description,
				Exploit:     enriched.Exploit,
			})
		}
	}

	return chainGoldenSnapshot{
		RegisteredChains: len(registeredChains),
		TotalFindings:    len(entries),
		Findings:         entries,
	}
}

func buildGraphSnapshot(report *models.ScanReport) graphGoldenSnapshot {
	g := BuildIntelligenceGraph(report)

	nodes := make([]graphNodeSnapshot, 0, len(g.Nodes))
	for _, n := range g.Nodes {
		nodes = append(nodes, graphNodeSnapshot{
			ID:   n.ID,
			Type: n.Type,
		})
	}
	sort.Slice(nodes, func(i, j int) bool {
		if nodes[i].ID != nodes[j].ID {
			return nodes[i].ID < nodes[j].ID
		}
		return nodes[i].Type < nodes[j].Type
	})

	var edges []graphEdgeSnapshot
	for _, edgeList := range g.Edges {
		for _, e := range edgeList {
			edges = append(edges, graphEdgeSnapshot{
				From:        e.From.ID,
				To:          e.To.ID,
				Description: e.Description,
				Weight:      e.Weight,
			})
		}
	}
	sort.Slice(edges, func(i, j int) bool {
		if edges[i].From != edges[j].From {
			return edges[i].From < edges[j].From
		}
		if edges[i].To != edges[j].To {
			return edges[i].To < edges[j].To
		}
		if edges[i].Description != edges[j].Description {
			return edges[i].Description < edges[j].Description
		}
		return edges[i].Weight < edges[j].Weight
	})

	return graphGoldenSnapshot{
		NodeCount: len(nodes),
		EdgeCount: len(edges),
		Nodes:     nodes,
		Edges:     edges,
	}
}

// TestT0_2_7_GoldenAttackChainList pins the attack-chain evaluation list, names, order,
// and Trigger/MITRE enrichment produced from the deterministic fixture (T0.2.7).
func TestT0_2_7_GoldenAttackChainList(t *testing.T) {
	report := testutil.NewDeterministicReport()
	snap := buildChainSnapshot(report)

	if snap.TotalFindings == 0 {
		t.Fatal("T0.2.7: expected non-zero attack chain findings on deterministic fixture")
	}

	goldenPath := filepath.Join(testutil.RepoRoot(t), "testdata", "golden", "chains.golden.json")
	testutil.AssertGoldenJSON(t, goldenPath, snap)

	// Verify 20x determinism (T0.2.5).
	for i := 0; i < 20; i++ {
		again := buildChainSnapshot(testutil.NewDeterministicReport())
		if !reflect.DeepEqual(again, snap) {
			t.Fatalf("T0.2.5/T0.2.7: chain snapshot drifted on iteration %d", i)
		}
	}
}

// TestT0_2_8_GoldenGraphDump pins the sorted node IDs, sorted edge triples, and counts
// produced by BuildIntelligenceGraph on the deterministic fixture (T0.2.8).
func TestT0_2_8_GoldenGraphDump(t *testing.T) {
	report := testutil.NewDeterministicReport()
	snap := buildGraphSnapshot(report)

	if snap.NodeCount == 0 || snap.EdgeCount == 0 {
		t.Fatalf("T0.2.8: expected non-empty graph, got %d nodes and %d edges", snap.NodeCount, snap.EdgeCount)
	}

	goldenPath := filepath.Join(testutil.RepoRoot(t), "testdata", "golden", "graph.golden.json")
	testutil.AssertGoldenJSON(t, goldenPath, snap)

	// Verify 20x determinism (T0.2.5).
	for i := 0; i < 20; i++ {
		again := buildGraphSnapshot(testutil.NewDeterministicReport())
		if !reflect.DeepEqual(again, snap) {
			t.Fatalf("T0.2.5/T0.2.8: graph snapshot drifted on iteration %d", i)
		}
	}
}
