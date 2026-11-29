# Runner Lifecycle, Images and Reporting

## Summary

Pouf's runners (the ordinary QEMU runner behind `pouf run`/`pouf check`, the Azure ARM64 KVM/TCG MSVM runner and the Azure x64 TCG runner) share a common discipline: inspect and digest the source image, stage a private disposable disk, supervise QEMU through QMP, gate completion on serial and network evidence, classify failures precisely, and verify the source is unchanged afterward. This document collects the durable runner-side behavior for image formats, disposable disk staging and growth, serial input/assertion steps, post-serial network probing, result classification, structured diagnostics and the Bazel-built CLI.

## Key Facts

- Accepted inputs are raw, qcow2, VHD and a conservative subset of standalone VHDX (512-byte logical sectors, no differencing, empty log). VHDX is converted to a private qcow2 (QEMU runner) or private raw StorVSP disk (Azure runners) because the bundled TCG QEMU lacks the VHDX block driver.
- Every runner digests the source (SHA-256) before and after the run; firmware code and variable templates are digested too, and UEFI uses readonly code plus a private variable-store copy.
- `--serial-send-after`/`--serial-send` are repeatable and paired by position (at most 16 nonempty steps); the serial assertion is matched only after the final input.
- `--verify-guest-network` waits for the serial assertion, then pings `10.0.2.15` from the isolated gateway until a reply carries a fresh random token. A timeout is inconclusive, not failed.
- `--disk-size-mib` grows the private disk only (never shrinks, never touches the source) and reports `guest_disk_size_bytes`; GPT backup relocation and partition/filesystem growth are guest responsibilities.
- `--allow-guest-reboot` (ordinary runner) permits guest-originated resets without enabling SSH provisioning or reboot verification; it does not prove a reboot or impose a count limit.
- Azure x64 runner failure rules: a plugin failure marker, a nonzero QEMU exit, a signal other than the runner's own success-triggered SIGKILL, or an isolated-network error observed before the completion gate fails the run even if the serial marker appeared.
- Advisories in `guest_diagnostics` (Azure x64 ARM64-only EFI fallback loader, ARM64 NetBSD unconfigured-VMBus pattern) never stop the VM or change assertion/provisioning outcomes.
- The main CLI builds with Bazel as `//:pouf`; `go test ./...` remains the full Go suite.

## Details

### Original milestone and checklist status

The first provider milestone was: boot one unchanged EC2 Linux image through its own firmware, automatically select the EC2 datasource, provision through local IMDSv2 and pass an SSH assertion, preserving the input and retaining evidence for each failed stage. The runner-side items of the `PLAN.md` checklist that were complete at its last edit: Go CLI with image inspection and JSON output; self-contained raw/qcow2/VHD handling; SHA-256 input identification and post-run preservation check; disposable qcow2 overlays and copied UEFI variable stores; explicit guest architecture, BIOS/UEFI and KVM/HVF/TCG selection; QMP supervision with cancellation, deadlines and process cleanup; bounded serial/diagnostic logs and structured reports; user-supplied serial assertions distinct from cloud-readiness claims. Provider-side checklist items are in [provider-metadata-dns-and-provisioning](./provider-metadata-dns-and-provisioning.md) and [provider-hardware-selection-and-boot-matrix](./provider-hardware-selection-and-boot-matrix.md).

### Image formats and disposable staging

- **VHDX** (`internal/image/vhdx.go`): before invoking `qemu-img`, inspection checks the VHDX signature, redundant checksummed headers and region tables, active log, file parameters, parent locator and logical sector size against Microsoft's MS-VHDX specification. Rejected: differencing disks, nonempty logs, conflicting region tables, invalid required metadata, 4 KiB logical sectors. It is not a repair or log-replay implementation, and local support does not imply that every cloud import or disk type accepts VHDX. Staging may need substantial disk space.
- VHDX evidence: NetBSD 11.1 converted to VHDX booted under EC2 TCG with Nitro EBS and ENA (jumbo ICMP, verified TCP metadata transfer) and under the GCE legacy virtio profile (DHCP, metadata). Ubuntu ARM64 converted to VHDX passed the native two-vCPU Azure (ARM64 KVM) provisioning, VMBus storage/network and KVP workload. The first GCE attempt failed before boot because the bundled QEMU had no VHDX driver; private conversion resolved that.
- **Copy-on-write for raw Azure images** (`internal/hyperv/storvsp/clone_linux.go`): on Linux, StorVSP disk preparation attempts a filesystem CoW clone of a raw input before falling back to sparse `qemu-img` conversion. Both paths keep source digest checks and private ownership. A non-sector-aligned raw file is padded to its reported virtual size on the clone path, matching conversion. Unsupported cloning falls back; I/O and space errors are reported. On the development host's ext4 the real clone-isolation test skips; NetBSD 11.1 booted from StorVSP via the conversion fallback.

### Disk growth (`--disk-size-mib`)

- Ordinary QEMU runner: grows the private qcow2; copies the expanded capacity into the raw disk when an independent endpoint needs one; records `guest_disk_size_bytes`. Tests cover zero-filled expansion, raw-copy size, invalid and shrinking requests and digest preservation.
- Azure ARM64 KVM and x64 TCG runners accept the same option; their private raw disk can grow only before a VMBus storage lease or an external path lease is active; shrinking and non-sector-aligned sizes are rejected.
- Evidence: Debian 12 EC2-profile TCG observed 4 GiB and provisioned. The original NetBSD 11.1 ARM64 image grew its root into a 4 GiB disposable EBS disk with ENA, requested a reset and reached login on the next boot (needed `--allow-guest-reboot`; the first run stopped at the intentional reboot). The same image grew and rebooted under GCE (Google-identified SCSI, virtio-net, hostname fetched) and the Azure TCG fallback (accelerator-model NVMe, virtio-net, VM ID fetched), each twice. NetBSD printed a GPT/PMBR warning, so this does not establish that other images repair their partition tables. Ubuntu 22.04 Azure ARM64 KVM observed a 32 GiB root and passed provisioning, storage and network-rebind checks; Debian 12 x64 TCG observed 4 GiB and completed authenticated Azure provisioning.
- Azure x64 reset detection and whole-VM reboot continuation (fresh QEMU/VMBus instance per boot, up to three restarts, resource-disk retention, reprovisioning) are documented in [azure-x64-msvm-firmware-and-runner](./azure-x64-msvm-firmware-and-runner.md). Runner-generic points: when growth is requested without continuation, the x64 runner monitors QMP and reports `guest_reboot_requested` with an explicit unsupported-reset error; it distinguishes guest reset from host shutdown, guest power-off and hibernation, and reports a failed QMP handshake rather than treating it as success.

### Serial steps and assertions

`pouf run` and `pouf check` accept repeated `--serial-send-after` and `--serial-send` pairs (max 16 nonempty steps). Literal whitespace and carriage returns are preserved; a single pair remains compatible with the earlier interface. The report records whether the writes succeeded. A CLI TCG run used two pairs to select a Google-identified SCSI root and log into an unchanged NetBSD 10.2 image, passing serial-input, serial-assertion and source-preservation checks (virtio networking, no gVNIC claim).

Integration tests should also send login, CPU check and network workload as separate output-triggered steps: a single burst once reached the NetBSD root shell and reported two CPUs but lost the later network command and timed out. The x86-64 EBS/ENA NetBSD test's keyboard bootstrap recognizes images that reach a serial login without showing the boot menu on serial, and includes serial output when bootstrapping fails.

### Post-serial guest network verification

`--verify-guest-network` (shared probe in `internal/network/reachability.go`) is available in the QEMU EC2/GCE runner and in the Azure ARM64 KVM and x64 TCG runners. The Azure runners run it before completing or requesting optional guest shutdown and report separately whether it was requested and passed. It cannot be combined with offline networking, reboot or reprovisioning checks in the ordinary runner. It establishes guest reachability only, not provisioning or device fidelity.

Evidence: GCE TCG Debian 12 passed with gVNIC and Google-identified SCSI; NetBSD 11.1 passed with explicitly selected legacy virtio-net. A negative control selecting gVNIC for NetBSD passed serial login but got no echo and was reported inconclusive; that alone does not distinguish a missing driver from configuration or firewall behavior. Ubuntu Azure ARM64 passed through NetVSP under KVM; NetBSD 11.1 and Debian 12 passed through NetVSP under x64 TCG. A fake x64 guest that never echoed timed out without passing.

### Result classification and lifecycle (Azure x64 runner)

- The serial runner keeps the VMBus plugin failure marker across split writes and bounded-log truncation. Plugin failure, explicit nonzero exit, or a non-runner signal fails the run despite a success marker. A SIGKILL from another source after the completion gate fires cannot be distinguished from the runner's own kill. A fake-QEMU test emitting plugin failure then success was rejected in ten repeated runs.
- The runner monitors isolated-network errors and cancels QEMU on failure; network and process share a run context. After QEMU exits it joins network workers and checks for a previously reported error even if it raced with the serial marker. Errors not reported before cancellation (for example unprocessed in-flight bytes) are outside that guarantee.
- The network stays alive until QEMU has terminated. An earlier version cancelled the network context at the serial completion marker while a process still held the guest socket, producing a spurious plugin network failure (reproduced by a fake-QEMU test).
- EOF classification is ordered: the network records when it first reports an error and the gate records when completion begins; an EOF is ignored only if observed after completion began (and, in shutdown-verification mode, only with the power-off and acknowledgment evidence). Earlier EOFs and non-EOF errors fail. This records observation order, not when the guest physically closed the socket. A fake-QEMU regression that closes the network before the child writes the success marker must return failure; restoring the old rule made it pass incorrectly.

### Ordinary QEMU runner diagnostics

When a QMP status request fails, the runner briefly waits for process termination. If QEMU exits abnormally in that interval, the report keeps both the monitor error and the exit status; if it stays alive, the monitor error remains bounded and cleanup terminates it. This was added after one four-vCPU Debian EC2 attempt ended with a QMP connection reset and a test proxy socket reset whose cause was never established; three subsequent runs did not reproduce it.

### Structured guest diagnostics

- **Azure x64 EFI architecture advisory** (`internal/msvmx64/efi_arch.go`): the runner inspects its private raw copy with a bounded GPT and FAT reader. If the inspected EFI partitions contain an ARM64 fallback loader (`BOOTAA64.EFI`) and no x64 fallback (`BOOTX64.EFI`), it records an advisory in `guest_diagnostics` and, through a synchronous callback, the CLI prints it to standard error before QEMU starts. FAT16 and FAT32 are supported: FAT32 traversal uses the active FAT when mirroring is disabled, accepts high cluster numbers and chained directories, masks reserved FAT bits, and rejects cycles, unsupported versions, invalid cluster ranges and oversized directory chains. GPT header and entry checksums, partition bounds and overlap are verified first. Unsupported or malformed layouts produce no inference. The advisory cannot determine alternate firmware boot paths or the kernel architecture.
- Origin: two Debian x64 boot-control timeouts used a locally modified disk named like an amd64 image whose GPT/FAT16 ESP held only `BOOTAA64.EFI`; those runs therefore established no x64 firmware or SMP regression. The unchanged Debian 12 amd64 cloud image (SHA-256 `d8533680bab71d55bb181c95d60a1f394614aac761b73f1a6930938ecc0f9f54`) then passed the single-vCPU Azure x64 cloud-init, StorVSP and NetVSP regression. See [azure-x64-smp-investigation](./azure-x64-smp-investigation.md).
- **ARM64 MSVM NetBSD advisory** (`internal/hyperv/msvm/run_linux_arm64.go`): when serial shows a NetBSD banner, an unconfigured MSFT1000 VMBus device and an unknown boot device, the runner records a bounded advisory. A NetBSD 11.1 KVM test with the standard-SMCCC firmware produced it and reached the root-device prompt after 364 synthetic-disk reads; the stock kernel did not attach VMBus. See [azure-arm64-kvm-and-tcg](./azure-arm64-kvm-and-tcg.md).

### Automatic Azure ARM64 TCG EFI volume (runner transformation)

The runner can prepare the separate EFI-only boot volume from a supported Debian-style GPT image (`internal/qemu/azure_arm64_efi.go`, `internal/image/efi_only.go`). It works from a private raw copy, selects a unique kernel/initramfs pair and a Debian or Ubuntu EFI loader (or accepts explicit selections), and checks the resulting EFI-only GPT. The generated command line uses the root PARTUUID and a serial console instead of the image's original kernel arguments; the original command line is not preserved automatically.

- `--azure-arm64-tcg-kernel-args`: extra simple ASCII tokens appended after the generated root and console arguments (and able to override them).
- `--azure-arm64-tcg-root-partition`: explicit root GPT partition number. Without it, preparation selects a unique GPT Linux filesystem or ARM64 Linux root candidate and rejects ambiguous layouts; the GPT type is a heuristic.
- Evidence: Debian 12 ARM64 passed the TCG integration test with automatic preparation (VMBus root, synthetic NIC, SSH, Azure cloud-init, user data, network check); also with a test kernel argument checked in `/proc/cmdline`, and with a fixture whose root is partition 2 (`/dev/sda2`), both explicit and auto-selected. Ubuntu 22.04 Azure ARM64 passed the automatic-preparation boot test (VMBus root, synthetic NIC, login, DHCP, ICMP) without a provisioning assertion. NetBSD is unverified in this mode. Firmware, vCPU and lifecycle limits are in [azure-arm64-kvm-and-tcg](./azure-arm64-kvm-and-tcg.md).

### Bazel-built CLI

`//:pouf` builds the main CLI and its QEMU, EC2 and GCE Go packages. The ARM64 MSVM command's build constraints select the Linux/ARM64 backend only on that platform (`internal/msvmcli/platform_linux_arm64.go`), with an unsupported-platform stub elsewhere (`internal/msvmcli/platform_other.go`). Bazel CLI, provider and selected QEMU runner tests passed on Linux/ARM64; the CLI cross-built for Linux/x86-64 and macOS/ARM64 but was not executed there. The Bazel QEMU test target runs only a subset of runner tests. The Bazel-built CLI ran the Azure ARM64 TCG check on Debian 12 (serial login, post-login network, unchanged source; VMBus discovery, NetVSP and ext4 `sda1` in serial) using the separate EFI-only volume, without provisioning.

### Specification and reference sources

- Microsoft [MS-VHDX](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-vhdx/): signature, redundant headers, region tables, log, metadata and sector-size checks done before `qemu-img`.
- [UEFI 2.10, file system format](https://uefi.org/specs/UEFI/2.10/13_Protocols_Media_Access.html#file-system-format): FAT32 for EFI system partitions, used by the Azure x64 EFI architecture advisory.

## Files

- `cmd/pouf/main.go` - CLI options (`--serial-send-after`, `--serial-send`, `--verify-guest-network`, `--disk-size-mib`, `--allow-guest-reboot`, `--azure-arm64-tcg-kernel-args`, `--azure-arm64-tcg-root-partition`).
- `internal/qemu/run.go`, `internal/qemu/config.go`, `internal/qemu/qmp.go` - ordinary runner, configuration validation, QMP supervision.
- `internal/qemu/guest_diagnostics.go` - ordinary-runner guest diagnostics.
- `internal/qemu/azure_arm64_efi.go`, `internal/image/efi_only.go` - automatic Azure ARM64 TCG EFI-only volume.
- `internal/image/image.go`, `internal/image/vhdx.go` - image inspection, VHDX subset.
- `internal/hyperv/storvsp/clone_linux.go`, `internal/hyperv/storvsp/rawdisk.go` - CoW clone and private raw StorVSP disk.
- `internal/msvmx64/run.go`, `internal/msvmx64/efi_arch.go` - Azure x64 runner lifecycle, EOF ordering, EFI fallback advisory.
- `internal/hyperv/msvm/run_linux_arm64.go` - Azure ARM64 runner and NetBSD advisory.
- `internal/msvmcli/cli.go` - shared MSVM CLI front end.
- `internal/network/reachability.go` - shared post-serial echo probe.
- `internal/report/report.go` - report fields such as `guest_disk_size_bytes`.
- `BUILD.bazel` - `//:pouf` target.

## Test Coverage

- Image: `TestStandaloneVHDXOverlayAndValidation` (`internal/image/vhdx_test.go`).
- CoW clone: `TestRawCloneFallbackAndFailureCleanup`, `TestRawClonePreservesSourceOnWrite`, `TestRawCloneHelperSuccess`, `TestPreparedClonePadsAndIsolatesRawImage` (`internal/hyperv/storvsp/clone_linux_test.go`); real clone isolation skips on filesystems without cloning.
- EFI advisory: `TestEFIFallbackMismatch`, `TestEFIFallbackFAT32`, `TestEFIFallbackFAT32Formatted`, `TestEFIFallbackRealImages`, `TestEFIFallbackRunnerDiagnostic`, `TestEFIFallbackWrongArchitectureIntegration` (`internal/msvmx64/efi_arch_test.go`).
- Guest network: `TestGuestNetworkIntegration` (`internal/qemu/guest_network_integration_test.go`); boot matrix uses `POUF_BOOT_VERIFY_NETWORK`.
- Disk growth and reboots in the boot matrix: `POUF_BOOT_DISK_MIB`, `POUF_BOOT_ALLOW_REBOOT`, `POUF_BOOT_REQUIRE_RESIZE_REBOOT` with `TestProviderBootMatrix`.
- Fake-QEMU lifecycle controls in `internal/msvmx64/run_integration_test.go`: `TestRunnerRejectsPluginFailureAfterSerial`, `TestRunnerStopsOnPluginFailureWithoutSerial`, `TestRunnerNetworkFailureAndNormalStop`, `TestRunnerPreservesNetworkEOFAfterLateSerial`, `TestRunnerDoesNotFinishOnSerialWithoutGuestNetwork`, `TestRunnerExpandedDiskResetMonitor`, `TestGuestResetDuringDiskGrowth`. The source entries ran these under the race detector, repeated 5-10 times. The ordinary runner's QMP exit diagnostics also have a fake-QEMU race test.
- Guest integration tests are opt-in (`POUF_INTEGRATION=1`); see the README "Tests" section ([README](../../../README.md)).

## Pitfalls

- A skipped CoW clone test is not evidence of clone isolation on a reflink-capable filesystem.
- `--disk-size-mib` does not relocate a GPT backup. Images that do not self-repair need preparation; a guest that grows itself and reboots needs `--allow-guest-reboot`.
- `--verify-guest-network` timeouts are inconclusive: the guest may use another address or block ICMP.
- A SIGKILL from a foreign source after the completion gate is indistinguishable from the runner's own kill.
- EOF ordering reflects when the host observed events, not physical socket close time.
- Check image architecture before interpreting Azure x64 timeouts; file names can lie. The advisory is advisory only and does not reject the run.
- Automatic EFI preparation drops the image's original kernel arguments; GPT-type root selection is a heuristic and ambiguous layouts need `--azure-arm64-tcg-root-partition`.
- Bazel cross-builds were not executed on their targets; the Bazel QEMU test target is a subset of `go test ./...`.
- Long Ubuntu boots under TCG may need deadlines over five minutes (see [provider-metadata-dns-and-provisioning](./provider-metadata-dns-and-provisioning.md)).

## Sources

- `## First provider milestone`
- `## Ordered serial steps in the CLI`
- `## Standalone VHDX image support`
- `## Azure x64 runner failure reporting`
- `## Azure x64 network failure propagation`
- `## Copy-on-write preparation for raw Azure images`
- `## Post-serial guest network verification`
- `## Azure post-serial guest network verification`
- `## NetBSD ARM64 Azure serial diagnosis in structured results`
- `## Azure x64 idle-injection correlation` (runner shutdown race, EOF ordering, QMP exit diagnostics, serial-step split)
- `## EFI architecture diagnosis for Azure x64`
- `### Azure x64 FAT32 EFI architecture advisory`
- `### Early Azure x64 image advisory`
- `### Disposable guest disk capacity` (runner-generic parts)
- `### Bazel-built main CLI`
- `### Automatic Azure ARM64 TCG EFI volume` (runner transformation parts)
- `### EC2 NetBSD serial-console test` (keyboard bootstrap)
