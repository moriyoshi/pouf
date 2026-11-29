---
name: deep-sleep
description: "Consolidate related long-term memory documents under .agents/docs/LTM/ into broader synthesis documents and refresh the LTM index, without deleting the source documents. Use when LTM has grown into overlapping topic files."
user-invocable: true
allowed-tools: Bash, Read, Write, Edit, Grep, Glob
---

# Deep Sleep: Consolidate Long-Term Memory Documents

This skill reads `.agents/docs/LTM/INDEX.md` and the relevant documents under `.agents/docs/LTM/`, and groups overlapping LTM topics into broader synthesis documents so future agents can find context in one place.

Use this after `good-sleep` has already distilled chronological journal entries into topic-oriented LTM files and those files now need a second-stage consolidation.

## Goal

Turn a set of narrow LTM notes into a smaller set of durable synthesis documents while keeping the source documents intact for traceability.

## Step 1: Inspect the Existing LTM Set

Read `.agents/docs/LTM/INDEX.md` first, then inspect only the LTM documents needed to understand the candidate clusters.

Look for:

- Multiple documents about the same subsystem, provider, device, or investigation (e.g., several VMBus channel-lifetime notes, several mediated-DMA notes)
- Repeated pitfalls, file references, or test guidance across documents
- One overview document plus several implementation-detail documents that should be summarised together
- Provider- or device-specific facts (EC2/Nitro, GCE, Azure/VMBus, vfio-user) that are scattered across documents

Do not bulk-load every file unless the LTM set is still small enough that doing so is cheaper than selective reading.

## Step 2: Propose Consolidation Clusters

Before writing, present a plan to the user with:

- The synthesis documents you propose to create or refresh
- The source LTM documents that feed each synthesis document
- Any source documents that should remain standalone because they are already cohesive

Cluster by durable topic, not by date and not by arbitrary file-count balancing.

## Step 3: Write Synthesis Documents

Create new synthesis documents under `.agents/docs/LTM/` using descriptive kebab-case filenames such as:

- `vmbus-channel-lifetime-synthesis.md`
- `tcg-dma-coherency-and-mediation-synthesis.md`

Keep the original source LTM documents. Do not delete or overwrite them unless the user explicitly asks for replacement.

Use this structure:

```markdown
# <Synthesis Title>

## Summary

<2-4 sentence overview of the merged topic and why it matters>

## Included Documents

| Document | Focus |
|----------|-------|
| [source-a.md](./source-a.md) | <short note> |
| ... | ... |

## Stable Knowledge

<Bulleted list of the durable facts, constraints, and design decisions>

## Operational Guidance

<How an agent should approach work in this area>

## Files

<Important file paths and why they matter>

## Tests

<Regression coverage and command examples, if applicable>

## Pitfalls

<Failure modes, tricky assumptions, and gotchas>
```

## Step 4: Synthesize, Do Not Merely Concatenate

When merging documents:

- Deduplicate repeated explanations
- Convert chronological narratives into timeless guidance
- Preserve exact file paths, commands, environment variables, register/MSR values, and test names when they are useful
- Preserve the exact scope of every compatibility claim (provider, guest, architecture, accelerator, devices); never widen it while summarising
- Keep contradictions visible; if two source docs disagree, call that out explicitly instead of silently choosing one

Prefer compact synthesis over exhaustive restatement. The new document should help future agents orient quickly and then drill into the source docs only when needed.

## Step 5: Refresh the Index

Update `.agents/docs/LTM/INDEX.md` so it clearly distinguishes:

- Source topic documents
- Synthesis documents

Keep one table for synthesis docs and one table for source docs. Each synthesis entry should mention which source documents it consolidates.

## Step 6: Record the Consolidation

Append a short note to `.agents/docs/JOURNAL.md` describing:

- Which synthesis documents were created or refreshed
- Which source LTM documents they consolidate
- Any documents intentionally left standalone

Do not edit or delete existing journal sections. Only append.

## Guardrails

- Do not delete source LTM documents without explicit user approval
- Do not collapse unrelated topics just to reduce file count
- Prefer a few high-value synthesis documents over a full rewrite of the entire LTM tree
- Preserve the documentation style rules used in repo-authored docs: half-width parentheses and half-width colons

## Notes

- This skill complements `good-sleep`; it does not replace it
- Re-running this skill should extend or refresh synthesis documents when new source LTM files appear
- Durable knowledge that belongs in the canonical docs (`OVERVIEW.md`, `ARCHITECTURE.md`, `QUALITY_GATE.md`) is promoted by the `distill-memories` skill, not here
- If the current LTM set is already small and non-overlapping, say so and avoid forced consolidation
