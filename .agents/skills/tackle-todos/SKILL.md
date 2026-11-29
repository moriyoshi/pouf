---
name: tackle-todos
description: "Read .agents/docs/TODO.md and scan Go, C, and Python sources for TODO/FIXME comments, build a consolidated list, then dispatch parallel agents to address as many items as possible."
user-invocable: true
allowed-tools: Bash, Read, Write, Edit, Grep, Glob, Agent
---

# Tackle TODOs: Consolidate and Resolve Open Items

This skill scans the project for all outstanding work items — both from `.agents/docs/TODO.md` and from `TODO` / `FIXME` comments in source code — builds a consolidated, deduplicated, prioritized list, and then dispatches parallel agents to resolve as many items as possible.

**Use this skill when:** you want to make a focused sweep of outstanding TODOs and fix them in bulk.

## Arguments

- `[filter]` (optional): A provider, package, or keyword to restrict which TODOs to tackle (e.g., `ec2`, `gvnic`, `storvsp`, `vfiouser`). If omitted, all TODOs are considered.

## Step 0: Collect TODOs from TODO.md

Read `.agents/docs/TODO.md` and extract every unchecked `- [ ]` item. Record its slug, area (section heading), description, and source.

## Step 1: Scan Source Code for TODO/FIXME Comments

Use Grep to search `cmd/`, `internal/`, and `contrib/` for `TODO` and `FIXME` in `*.go`, `*.c`, `*.h`, `*.S`, `*.py`, and `*.bzl` files. Skip `bazel-*` symlinks and `testdata/` fixtures.

Group and deduplicate the results:
- Identical or near-identical comments repeated across files should be collapsed into a single work item with a note about which files/packages are affected.
- Comments that are informational-only (e.g., noting a known limitation that cannot be fixed without large design changes) should be flagged but deprioritized.

## Step 2: Build a Consolidated TODO List

Merge the two sources into a single list. Deduplicate items that appear in both TODO.md and as code comments.

For each item, assign a category:

| Category | Description | Priority |
|----------|-------------|----------|
| **systematic** | Same pattern repeated across many files | High — one fix propagates widely |
| **behavioral** | Missing or wrong guest-visible behavior in a device model, provider fixture, or runner | High — affects correctness |
| **validation** | Missing input validation, preflight check, or error/inconclusive reporting | Medium |
| **protocol** | Wire-format or protocol-state bugs (VMBus, NVMe, ENA, gVNIC, vfio-user, metadata) | Medium |
| **test-only** | TODO in test code noting a test gap, not a code defect | Low |
| **guest-run** | Needs a real guest run (KVM host, specific image, long TCG run) to verify | Deferred — flag for user |
| **design** | Requires significant design work or new abstractions (e.g., SMP backend, Virtualization.framework) | Deferred — flag for user |

Write the consolidated list to `.agents-workspace/tmp/consolidated-todos.md` for reference.

## Step 2b: Verify stale items before dispatch

Before dispatching agents on any TODO entry that is more than 24 hours old or marked *verify status*, verify the entry is still applicable: grep the relevant code and `.agents/docs/JOURNAL.md` for the symptom (the missing command, the unsupported option, the reported limitation). Skip or close stale entries instead of dispatching.

## Step 3: Filter (if argument provided)

If the user passed a `[filter]` argument, restrict the work list to items matching that filter (provider, package path, or keyword).

## Step 4: Plan Parallel Work Items

Group the consolidated TODOs into independent, parallelizable work units. Each work unit should:
- Be self-contained (touching one package or one cross-cutting concern)
- Not conflict with other parallel work units (no two agents editing the same file)
- Not require a guest integration run concurrently with another unit's guest run

Present the plan to the user and get confirmation before dispatching.

## Step 5: Dispatch Parallel Agents

For each approved work unit, launch an Agent (subagent_type: general-purpose) with a clear prompt that includes:

1. The specific TODO(s) to address
2. The files to modify
3. The expected behavior, with the permitted specification to follow (never GPL code; see `AGENTS.md`)
4. Instructions to add a regression test and run the local gate from `AGENTS.md` (`gofmt -l`, `go vet ./<pkg>/...`, `go test ./<pkg>/...`) and report the result
5. Instructions not to run guest integration tests unless the unit was explicitly approved for one, and never two at once

Launch the independent work units in a single batch. Never use `isolation: worktree` for these agents; it has repeatedly caused trouble.

## Step 6: Collect Results and Update TODO.md

After all agents complete:

1. Review each agent's results — check that the gate passed and the claims match what was tested (see `.agents/docs/QUALITY_GATE.md` §1).
2. For successfully resolved items, remove them from `.agents/docs/TODO.md` and remove the corresponding `TODO` comments from source code.
3. For items that could not be resolved, add notes about why and what was attempted.
4. Append a summary to `.agents/docs/JOURNAL.md` documenting what was tackled and the outcomes.

## Notes

- **Do not attempt design or guest-run items** without user approval.
- **Systematic items** are high-value because one fix can eliminate many TODOs at once.
- Respect `AGENTS.md` rules: no `git checkout`, no `git restore`, no discretionary commits. Agents should only edit files, not commit.
- When running tests, always use focused package targeting (`go test ./internal/<pkg>/...`) and `-run <pattern>` filters. `--maxfail` is a pytest flag, not a `go test` flag.
