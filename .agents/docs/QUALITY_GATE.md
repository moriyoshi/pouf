# Pouf Quality Gate and Conventions

Checklist and conventions for any change to Pouf's runner, provider
profiles, device models, or documentation of their results. The overview of
the validation layers is in [OVERVIEW.md](OVERVIEW.md#validation-posture).

## 1. Claim Discipline

- Define the exact observation behind a compatibility claim before writing the
  test. Report what was exercised and what remains unknown; never imply
  certification by a cloud provider.
- Keep the layers distinct: guest login, driver attachment, I/O, provider
  metadata, provisioning, and full cloud fidelity are separate claims. A
  serial login alone does not prove the root device, network driver,
  metadata, provisioning, or provider compatibility.
- Results are passed, failed, unsupported, or inconclusive. Required checks
  that are unsupported or inconclusive prevent an overall pass for that
  scope. Insufficient evidence produces an inconclusive result.
- Backend or emulator limitations must not be reported as image defects. A
  failed preflight is not a guest failure, and a test-helper cancellation
  after a guest succeeded is not evidence that emulated hardware failed.
- Forced datasource selection does not count as automatic detection. Locally
  signed identity documents do not establish authentic provider identity, and
  unsupported identity services must not fabricate successful authentication.
- Describe the exact provider hardware, guest driver, architecture,
  accelerator, firmware and image tested. Do not generalize a passing matrix
  cell to other distributions, architectures, or backends.
- Correlated queue, ring, CPU, and interrupt observations narrow a problem but
  are not automatically causal, especially when a diagnostic perturbs
  scheduling. Use a minimal reproducer and a negative control. Write
  conclusions of a long investigation as established, correlated only, or
  not established.
- Integration-service claims are layered: an offer, guest negotiation, a
  host-request acknowledgement, guest-side readback, and an observed side
  effect (power-off, clock agreement) are separate results. An
  acknowledgement alone is not a shutdown test.
- A guest run after a lifetime or backpressure fix is a regression unless it
  is shown to reach the edge condition. The controlled unit or native test
  establishes the ordering behavior.

## 2. Inputs and Transformations

- Never silently repair inputs. Troubleshooting modifications use disposable
  copies and are disclosed in reports.
- Preserve the source image and firmware templates by construction, then
  verify their digests after the run.
- Automatically generated boot configuration (for example the Azure ARM64
  EFI-only volume) is a transformation: disclose layout assumptions, argument
  changes, temporary copies, and ambiguity behavior.
- Verify guest image architecture and test inputs before drawing conclusions
  from a control run. Record the image identity (digest, architecture) with
  every result: unrecorded or mismatched images have invalidated earlier
  Azure x64 SMP controls.

## 3. Evidence

- Record guest evidence independently from host-side DHCP or metadata
  counters: a packet emitted by the host is not proof the guest received or
  used it.
- Retain platform-side and serial evidence when SSH fails. Keep logs bounded.
- Record the input, architecture, accelerator, actual devices, assertions, and
  source integrity for each boot-matrix cell, and update the matrix in
  [OVERVIEW.md](OVERVIEW.md#guest-boot-matrix) when evidence changes.
- State what a digest or manifest does and does not authenticate.

## 4. Experimental Boundaries

- Use small controls to isolate a hardware interface, then graduate to an
  unchanged guest. Keep test-only interception and assumptions out of
  general-purpose device backends until their lifecycle and concurrency are
  understood.
- Do not promote a workaround (for example an intrusive stop/resume) to a
  supported backend without lifecycle and concurrency evidence.
- Label any approximation of observed hardware behavior and its activation
  conditions; preserve the original observation (for example the Nitro
  disabled-BSP handoff in `internal/nitro/lapic`).
- Mediated DMA is experimental and limited to the documented devices and TCG
  configurations. Maintain failure fences and mapping lifetimes when changing
  either DMA transport; ambiguous completion must fail-stop. Closing a socket
  does not prove QEMU discarded a write it already received; stop and reap
  the process before releasing the mapping.
- qtest-based mechanisms (mediated writes, direct MSI injection, the ARM64
  TCG wake) and qtest-programmed PCI routes are diagnostics. They grant broad
  guest access and can race guest configuration, so they must not be
  presented as production interrupt or DMA transports.
- Diagnostic fixture inputs that remain in a shipped path must be disclosed,
  for example the forced synthetic-timer CPUID bit and the pre-enabled SynIC
  in `pouf msvm-x64`.
- Test full channel and device lifetimes: outstanding memory pins, bounded
  queues, guest reset, retries, close/reopen, cancellation, process exit and
  guest shutdown are first-class correctness cases.

## 5. Licensing

- Do not refer to GPL code when implementing or debugging. Use appropriately
  permitted specifications (for example the NVMe, Hyper-V TLFS and vendor
  documentation) and independently developed project code. Where a layout is
  reproduced, name the specification in the package comment, as
  `internal/nitro/nvme` does.
- Sources used so far include the Hyper-V TLFS, the Intel SDM, SCSI, MMC and
  NVMe specifications, UEFI and ACPI, and MS-VHDX. Permissively licensed
  references include DPDK's BSD-licensed ENA and MIT-licensed gVNIC
  definitions, the BSD-2-Clause-Patent MSVM firmware headers, MIT-licensed
  OpenVMM and `amazon-ec2-utils`, FreeBSD's gVNIC driver, NetBSD drivers, and
  Google's Apache-licensed guest configs. Each LTM topic document lists its
  references under "Specification and reference sources".
- A GPL guest component cannot be extracted or studied as a stand-in, even
  for a test. For example, Debian's KVP daemon was rejected, so Debian KVP
  stays untested.

## 6. Tests

- Maintain pinned distro, agent, ISA, firmware, and backend combinations.
- Include real boot tests for good images and for failures: bootloaders,
  storage drivers, disabled datasources, stale caches, failed user data,
  metadata policy and token expiry, delayed services, GCE changes, Azure
  transitions, reboot, cancellation, timeouts, and concurrent isolation.
- Protocol unit tests verify semantics; VM tests establish actual guest
  behavior. Reset and retry must be exercised with real guest I/O as well as
  unit fixtures. Explicitly enabled real-cloud comparisons measure local/cloud
  discrepancies.
- Every bug fix needs a regression test at the lowest layer that reproduces it.
- Guest integration tests are opt-in through environment variables
  (`POUF_INTEGRATION=1`, `POUF_CLOUD_INIT_IMAGE`, `POUF_VMBUS_QEMU`, and
  the per-test variables listed in
  [docs/testing/tests.md](../../docs/testing/tests.md)). They skip on
  hosts without the required inputs; a skip is not a pass.
- Guest tests that go through `pouf check` options are Starlark scenarios in
  `e2e/scenarios/` run by `pouf-e2e` ([docs/testing/e2e.md](../../docs/testing/e2e.md)); write new ones there.
  Go integration tests remain for component probes (direct QEMU, KVM,
  vfio-user, the msvm runners) and for runs that need unexported runner
  hooks. Run `pouf-e2e --check e2e/scenarios/*.star` after editing a scenario.
- Tests must not download images or use the user's SSH identity; they create
  temporary keys and known-hosts files.
- Run guest integration tests sequentially, especially under TCG and the race
  detector. Use `-run` to select one test and a `-timeout` matching the
  guidance in docs/testing/tests.md.
- Real guest tests can take minutes. Reuse a live test process, capture
  bounded diagnostics, and distinguish guest progress from completed
  assertions. Do not repeat an expensive test merely because output polling
  timed out.

## 7. Local Gate

Before reporting a Go change as done (subagents included), run on every
package touched:

```sh
gofmt -l <changed files or package dirs>     # must print nothing
go vet ./<pkg>/...
go test ./<pkg>/...
```

- If `gofmt -l` lists files, run `gofmt -w` on them.
- Before declaring a milestone or a cross-package change complete, run the
  full suite: `go test ./...` and `go vet ./...` (add `-race` where the change
  touches concurrency).
- When `BUILD.bazel`, `MODULE.bazel`, `contrib/**` or c-archive code changes,
  also build or test the affected Bazel targets (for example
  `bazel build //:pouf`, `bazel test //:vmbus_tests`); see
  [docs/development/build.md](../../docs/development/build.md).
- Python helpers under `contrib/` have their own tests
  (`contrib/msvm/test_*.py`, `contrib/qemu/test-*.py`, `*_test.py`); run the
  ones next to any helper you change.
- Report the commands run and their results, including skips and failures.
