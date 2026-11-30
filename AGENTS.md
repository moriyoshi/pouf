# Documents for both humans and coding agents

* [README.md](./README.md) ... essentials: what pouf is, requirements, build, a first run, and links into `docs/`.
* [docs/index.md](./docs/index.md) ... map of every user and developer document, with one-line descriptions. The main documents:
  * [docs/getting-started.md](./docs/getting-started.md) ... host requirements, CLI build, accelerators, and a first inspect and check.
  * [docs/usage/](./docs/usage/running.md) ... [running and checking images](./docs/usage/running.md), [configuration files and profiles](./docs/usage/configuration.md), [reproducible runs](./docs/usage/reproducibility.md), [reports and artifacts](./docs/usage/reports.md), and [reboot and reprovisioning verification](./docs/usage/verification.md).
  * docs/providers/ ... per-provider verification recipes: [EC2](./docs/providers/ec2.md), [GCE](./docs/providers/gce.md), and [Azure](./docs/providers/azure.md) (including `pouf msvm` and `pouf msvm-x64`).
  * [docs/hardware/provider-devices.md](./docs/hardware/provider-devices.md) ... provider storage and network device models (NVMe, Nitro EBS, ENA, GCE disks, gVNIC), their QEMU builds and vfio-user endpoints; [docs/hardware/nitro-x86-experiments.md](./docs/hardware/nitro-x86-experiments.md) ... Nitro LAPIC handoff and Hyper-V CPU experiments.
  * [docs/hardware/vmbus.md](./docs/hardware/vmbus.md) ... VMBus emulation design, implemented core, and remaining work.
  * [docs/networking/overlays.md](./docs/networking/overlays.md) and [docs/networking/egress.md](./docs/networking/egress.md) ... multi-VM overlays and opt-in egress; [docs/networking/overlay-design.md](./docs/networking/overlay-design.md) ... overlay network (multi-VM emulated VPC) design: fabric, router rules, runner attachment, `pouf cluster` and `pouf network`.
  * [docs/testing/tests.md](./docs/testing/tests.md) ... unit tests, guest scenarios, and every opt-in integration-test recipe with its environment variables; [docs/testing/e2e.md](./docs/testing/e2e.md) ... the `pouf-e2e` Starlark harness.
  * [docs/development/build.md](./docs/development/build.md) ... Bazel QEMU, plugin, firmware, and bundle targets; [docs/licensing.md](./docs/licensing.md) ... license details.
* Component guides: [cmd/pouf-msvm/README.md](./cmd/pouf-msvm/README.md), [contrib/msvm/README.md](./contrib/msvm/README.md), [contrib/qemu/README.md](./contrib/qemu/README.md), [contrib/qemu/tcg/README.md](./contrib/qemu/tcg/README.md).

# Documents for coding agents

* [./.agents/docs/OVERVIEW.md](./.agents/docs/OVERVIEW.md) ... project overview, scope, current guest boot matrix, and delivery phases.
* [./.agents/docs/ARCHITECTURE.md](./.agents/docs/ARCHITECTURE.md) ... repository layout, components, backends, provider requirements, networking, and device transports.
* [./.agents/docs/QUALITY_GATE.md](./.agents/docs/QUALITY_GATE.md) ... claim discipline, evidence and input-preservation rules, test conventions, and the local lint/test gate.
* [./.agents/docs/JOURNAL.md](./.agents/docs/JOURNAL.md) ... append-only log of findings, insights, experiments, and peer code review history.
* [./.agents/docs/LTM/INDEX.md](./.agents/docs/LTM/INDEX.md) ... long-term memory index for durable project knowledge under `./.agents/docs/LTM/`.
* [./.agents/docs/TODO.md](./.agents/docs/TODO.md) ... open to-do items. Check and update this file when picking up or finishing work.

# Rules and protocols

## General

* ❌ Do not refer to GPL code when implementing or debugging. Use appropriately permitted specifications and independently developed project code.
* Before claiming that something works, read [QUALITY_GATE.md](./.agents/docs/QUALITY_GATE.md) §1. State exactly what was exercised (provider, guest, architecture, accelerator, devices, assertions) and what remains unknown. A serial login is not proof of provisioning or hardware compatibility.
* Prefer small, explicit milestones. Surface blockers and test scope early instead of extending an open-ended investigation.

## Licensing

* pouf is `MIT OR Apache-2.0` ([docs/licensing.md](./docs/licensing.md)). New source files start with `SPDX-License-Identifier: MIT OR Apache-2.0` in the file's comment syntax, for example `// SPDX-License-Identifier: MIT OR Apache-2.0` and a blank line before a Go package clause. Keep the different SPDX tags of the existing files: QEMU device models are GPL-2.0-or-later, `pouf-ena.c` and `pouf-gve.c` are BSD-3-Clause, and the Nitro probes are MIT.
* ❌ Do not add a dependency to the Go C archives linked into QEMU (`cmd/pouf-vmbus-qemu`, `cmd/pouf-ena-qemu`) unless it is GPL-2.0-compatible: MIT, BSD or similar, not Apache-2.0-only.

## File Management

* When you'd make summary documents for your work, be sure to write them under `./.agents/docs`, not under `/tmp`.
* Temporary files should be created under `./.agents-workspace/tmp`, not under `/tmp`. This includes disposable disk images, overlays, EFI variable stores, report artefacts, and logs you create.
* ❌ Do not build binaries into the version-controlled tree or overwrite the user's `bin/pouf`. Build into `./.agents-workspace/tmp`, e.g. `go build -o .agents-workspace/tmp/pouf ./cmd/pouf`.
* ❌ Never modify a user-supplied guest image or firmware template. Work on disposable copies; Pouf's own runners already do so.
* ❌ Never delete user files without permission. Only safe to delete: files YOU created in THIS session that are in `./.agents-workspace/tmp/`. Always ask first if unsure. Assume all pre-existing files belong to user.

## Building

* Go 1.26 or newer is required. Plain `go build ./...`, `go test ./...` and `go vet ./...` work from the repository root.
* Bazel (`.bazelversion`) owns the pinned QEMU, plugins, c-archives, firmware, and bundles. See [docs/development/build.md](./docs/development/build.md) for targets and host dependencies.
* A Bazel server holds a lock on its output base, so concurrent `bazel` commands in the same workspace block one another. Do not start a second Bazel command while one is running; wait for it instead of killing it.
* QEMU builds are slow. Reuse existing `bazel-bin/` outputs when the inputs have not changed, and prefer the narrowest target that covers your change.

## Testing

* Make sure that regression tests are ready for your fix.
* Guest integration tests are opt-in (`POUF_INTEGRATION=1` plus image/QEMU paths; see [docs/testing/tests.md](./docs/testing/tests.md)). Run them one at a time with `-run` and an explicit `-timeout`; never run overlapping copies of the guest suite, especially under TCG or `-race`.
* Real guest tests can take minutes. Run long ones in the background, capture bounded diagnostics, and do not repeat an expensive test merely because output polling timed out.
* A skipped integration test is not a pass. Report skips as such.

## Local Lint Gate (per-package)

Before reporting any Go code change as done — and this applies to subagents as well — run on every package you modified:

```
gofmt -l <changed files or package dirs>
go vet ./<pkg>/...
go test ./<pkg>/...
```

* `gofmt -l` must print nothing; otherwise run `gofmt -w` on the listed files.
* Before declaring a milestone or a cross-package change complete, run `go test ./...` and `go vet ./...`.
* When Bazel files, `contrib/**`, or c-archive code change, also build or test the affected Bazel targets.
* When delegating Go changes to a subagent, instruct it to run this same gate before returning, and have it include the result in its final report.

## Python

* Python helpers live under `contrib/`. If there's a `pyproject.toml` file, run tests with `uv run pytest ...` and arbitrary scripts with `uv run python ...`.
  * ❌ If there's no `pyproject.toml`, never run a bare `pip install` out of a venv. Always use `uv pip ...` in combination with `uv venv`.

## Shell Pitfalls (prezto defaults)

The user's shell uses prezto, which sets aliases and options that break non-interactive scripts:

* ❌ `cp src dst` prompts interactively when `dst` exists (prezto aliases `cp` to `cp -i`). Always `rm -f dst` before `cp`, or use `/bin/cp`. Also kill any process using the destination file first (e.g., a running `qemu-system-*` or `pouf` holding a disk image).
* ❌ `cat > file <<'EOF'` and `echo > file` fail with `file exists` when the target exists (prezto enables `NO_CLOBBER`). Workaround: `rm -f file` before writing, or use `tee` / `/bin/cat`.
* ❌ `rm file` prompts for confirmation on some files (prezto aliases `rm` to `rm -i`). Always use `rm -f` for non-interactive deletion.
* Kill leftover `qemu-system-*` processes you started before retrying a guest run; a stale process can hold the disposable disk, QMP socket, or forwarded SSH port.

## Git Workflow

* ❌ Neither do `git checkout` nor `git restore`. The other coding agent may be concurrently working on the same directory.
* ❌ Never make discretionary commits.

## Documentation

* Try to write your work summary to one of the existing documents.
* ❌ Avoid editing any existing sections of JOURNAL.md. You should rather just append texts to it, as `## YYYY-MM-DD — <title>`. ( The sole exception is the `reconcile-journal-ltm` skill, which may remove entries that have already been consolidated into `.agents/docs/LTM/` per the canonical `## LTM Consolidation Record` table. )
* When evidence for a provider/OS combination changes, update the guest boot matrix in `.agents/docs/OVERVIEW.md` and the affected user documentation (the README or the pages under `docs/`) in the same change.
* Keep the existing American English spelling used throughout the repository (e.g., "behavior", "initialize").
* ❌ For repo-authored documentation only (e.g., `AGENTS.md`, `README.md`, `docs/**`, `.agents/docs/**`), never use full-width parentheses (`（` `）`). Instead, use half-width parentheses (`(` `)`) with a half-width space being put before/after an open/close parenthesis when it's preceded/followed by a non-white-space character.
* ❌ For repo-authored documentation only, never use full-width colons (`：`). Instead, use a half-width colon followed by a half-width space.

# Skills

Project skills live in `./.agents/skills/` (exposed to Claude Code through `./.claude/skills`):

* `good-sleep` ... distil `JOURNAL.md` into topic documents under `.agents/docs/LTM/` and extract to-dos.
* `deep-sleep` ... consolidate overlapping LTM documents into synthesis documents.
* `reconcile-journal-ltm` ... audit journal coverage in LTM and collapse consolidation records.
* `distill-memories` ... promote durable LTM knowledge into `OVERVIEW.md`, `ARCHITECTURE.md`, and `QUALITY_GATE.md`.
* `tackle-todos` ... consolidate `TODO.md` and code `TODO`/`FIXME` comments and resolve them in parallel.
