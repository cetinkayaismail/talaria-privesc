# Refactor Milestone Files

Master plan: [`../../refactoring_plan.md`](../../refactoring_plan.md) (decisions D1–D5, verified facts, risk register, operating principles, milestone map).

Each milestone file is self-contained: **Read first**, **Scope**, **Pain points**, **Test plan** (new / regression / gates), **Entry criteria**, **Exit criteria**, **Rollback**, **Commit plan**. Test IDs (`T0.*`–`T3.*`) are stable and each is **defined** in exactly one milestone file (later milestones may re-run it as a regression and mark it "defined in Mxx; re-run"). Split IDs: `T1.3.4`→`4a`(M06)/`4b`(M07), `T1.3.11`→`11a`/`11b`, `T1.3.13`→`13a`/`13b`.

| Milestone | File | Test IDs |
| :-- | :-- | :-- |
| M00 | [M00-test-harness.md](M00-test-harness.md) | T0.1.*, T0.2.6 |
| M01 | [M01-reporting-goldens.md](M01-reporting-goldens.md) | T0.2.1–5,7–9; T0.3.*; T0.4.1–2 |
| M02 | [M02-baselines-and-lab.md](M02-baselines-and-lab.md) | T0.6.*, T0.7.* |
| M03 | [M03-severity-reconciliation.md](M03-severity-reconciliation.md) | T1.0.* |
| M04 | [M04-models-move.md](M04-models-move.md) | T1.1.* |
| M05 | [M05-reporting-contract.md](M05-reporting-contract.md) | T1.2.*, T0.4.3 |
| M06 | [M06-counts-and-sarif-migration.md](M06-counts-and-sarif-migration.md) | T1.3.2, 4a, 5, 6, 7, 10, 11a, 13a |
| M07 | [M07-text-report-migration.md](M07-text-report-migration.md) | T1.3.1, 3, 4b, 8, 9, 11b, 12, 13b |
| M08 | [M08-cmd-registry-split.md](M08-cmd-registry-split.md) | T2.1.* |
| M09 | [M09-engine-chains-graph.md](M09-engine-chains-graph.md) | T2.2.* |
| M10 | [M10-standards-gate.md](M10-standards-gate.md) | T3.2.1–14 |
| M11 | [M11-scanner-characterization.md](M11-scanner-characterization.md) | T0.5.* |
| M12 | [M12-scanners-batch-c.md](M12-scanners-batch-c.md) | T3.0.*, T3.1.C* |
| M13 | [M13-scanners-batch-b.md](M13-scanners-batch-b.md) | T3.1.B* |
| M14 | [M14-scanners-batch-a.md](M14-scanners-batch-a.md) | T3.1.A*, T3.2.15 |

## Milestone file template
1. **Header table:** Status, Depends on, Blocks, Size, Behavior change, Decisions, Old plan ref.
2. **Read first:** the minimal set of files/sections to load before starting (keeps context small).
3. **Scope** and **Pain points**.
4. **Test plan:** *New tests*, *Regression tests*, *Gates*.
5. **Entry criteria / Exit criteria / Rollback / Commit plan.**
