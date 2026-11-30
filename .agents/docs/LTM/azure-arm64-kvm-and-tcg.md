# Azure ARM64 KVM and TCG Paths

## Summary

Pouf has two separate experimental Azure ARM64 paths. `pouf msvm` is a Linux/ARM64 KVM runner that boots MSVM firmware with native VMBus StorVSP root and NetVSP networking through a project-written KVM frontend (GICv3, PL011, SynIC, synthetic timers, serialized vCPUs). The `pouf check --profile azure --arch arm64 --accel tcg` mode is a single-vCPU QEMU TCG path built from an HVC-intercepting plugin, a separate EFI-only virtio boot volume and an ACPI installer; it grew out of a chain of controlled fixtures and a Debian/Ubuntu diagnostic. NetBSD 11.1 ARM64 does not attach VMBus on either path; its passing Azure-profile cells use generic NVMe and virtio-net.

## Key Facts

- KVM runner (`pouf msvm`, Linux/ARM64 host only): 1 through 8 vCPUs (`-cpus`, scheduled serially, never in parallel), 128-3072 MiB (`-memory-mib`, default 768). Firmware is source-built standard-SMCCC MSVM (SHA-256 `32687461eab1e7c5bd140c60f64fba6c44b5555d2787227a72b2a0d9c996a937`) or the digest-pinned mu_msvm v26.0.50 release with `-released-firmware-compat`. If the pinned release is supplied without that option, the runner rejects it before VM startup.
- TCG mode (`pouf check`): requires a Linux/ARM64 host, Azure profile, UEFI, TCG, `--cpus 1`, `--memory 1024`, isolated networking, an explicit plugin-capable QEMU, `--azure-arm64-tcg-plugin` and either `--azure-arm64-tcg-efi-boot` or `--azure-arm64-tcg-auto-efi`. Guest reboot, heartbeat verification, migration and multi-vCPU are unsupported. Firmware boots from a virtio EFI-only volume, never from StorVSP.
- `--provider-hardware` selects the TCG VMBus path only when the plugin and an EFI boot volume (or automatic preparation) are supplied; otherwise it is rejected.
- KVM results by guest: Ubuntu 22.04 Azure ARM64 passed provisioning, StorVSP, NetVSP (reopen/rebind), metadata, fabric and KVP checks with 1, 2, 3, 4 and 8 vCPUs (released and source firmware); Debian 12 ARM64 genericcloud passed provisioning. NetBSD 11.1 GENERIC64 reaches only the root-device prompt.
- TCG results: Debian 12 ARM64 passed authenticated Azure provisioning with StorVSP root (`/dev/sda1`, or `/dev/sda2` in a renumbered fixture) and NetVSP. Ubuntu 22.04 Azure ARM64 booted with VMBus root and network and authenticated over SSH, but cloud-init did not complete in 12 minutes (also reproduced in a virtio control).
- NetBSD 11.1 evbarm-aarch64 (`arm64.img.gz`, raw SHA-256 `77d55a499f702faea993f89f6a53de344aae5f1384e5cdc5cf11738c47e2bbde`) reports `VMBS (MSFT1000) at acpi0 not configured` and `boot device: <unknown>`; its embedded kernel config has ACPI but no `hyperv`/`vmbus`/`hvn`/`hvs` attachment and `/stand` has no matching `.kmod`.
- SynIC message/event pages on 4 KiB-page hosts use independent memfd backing remapped into the KVM slot; larger-page hosts fall back to content swapping. The conservative GPADL/direct-buffer alias guard is on in both cases; neither protects against uncoordinated external DMA.
- The ARM64 TCG wake mechanism uses a private QEMU qtest socket to raise GIC PPI 18; it is experimental (qtest grants powerful guest access, wakes can be spurious).

## Details

### KVM frontend foundations

- The ARM64 KVM prototype builds a GICv3 MADT, configures timer PPIs to match firmware, validates MMU-enabled HVC instruction addresses, and provides a bounded PL011 serial device (console base `0xeffec000`, interrupt 33) with level-triggered GIC SPI routing. Its event pump wakes an idle vCPU and polls devices on the stopped-vCPU thread.
- An early opt-in test used a generated GPT/FAT disk and small EFI program for firmware-to-disk handoff, but it instrumented a private firmware copy, so it does not establish unmodified firmware on the backend. Opt-in tests booted a caller-provided Debian 12 ARM64 raw image (mapped privately) through instrumented firmware and VMBus storage to `local-fs.target`, and to a serial login with UART input echo; the image needed serial console boot parameters.
- Topology: firmware CPU configuration, GIC redistributors, ACPI MADT (GICC entries, redistributor addresses, checksum) and the serialized vCPU scheduler are built from the requested count. The 4-vCPU limit was later raised to 8.

### Polling, kicks and frequent exits

- The frontend checks the elapsed host interval on its serialized owner thread before every vCPU entry. Previously the periodic poll depended on a kick producing an interrupted entry; a kick racing an ordinary exit, or falling between entries, could leave device work waiting under sustained exit traffic.
- After a deadline-driven poll the frontend grants an execution opportunity before another such poll, even if the poll itself overran the interval. Unhandled exits still require acknowledgement before polling or re-entry; poll errors are sticky and fatal to the frontend.
- A two-vCPU KVM regression reproduces the missed-kick case directly: during an MMIO exit, periodic ticks occur with neither vCPU running and no latched kick; after acknowledgement a device poll must run before the guest PC advances, and a forced-overdue deadline must still yield a guest entry. Removing the owner-side deadline check made it fail (guest reached another MMIO exit without a poll).

### Synthetic timers on ARM64

- Opt-in partitions with a reference counter expose message-mode synthetic timer registers through ARM64 memory and fast register hypercalls; unsupported x86 direct mode is rejected. Timer privileges remain unadvertised to guests.
- `KVMARM64SyntheticTimerPump` joins the wall-rate timer host and partition pump to one KVM vCPU's latched kick; callbacks run only while the vCPU is stopped. A host test programmed a one-shot, entered a real WFI-blocked `KVM_RUN`, observed the kick interrupt that run, and found the interrupt pending in the vGIC; pause, partition reset and resume are covered. A failed host kick cannot guarantee an active `KVM_RUN` returns. This pump is not used by the Azure runner.
- The Azure runner enables opt-in message timers through its existing periodic stopped-vCPU poll, so deadline precision is bounded by the polling interval. KVM guest fixtures execute an HVC to program a message timer, enter WFI, and verify the timer message and pending GIC interrupt. Ubuntu 22.04 Azure ARM64 passed provisioning, networking, storage and KVP after timer integration; this is not Linux/NetBSD guest timer use.

### PL011 receive timeout

- The receive-timeout interrupt stays asserted while unread bytes remain in the FIFO, including when more bytes arrive; a partial read does not restart the deadline. Emptying the FIFO or explicitly clearing the interrupt clears it (per ARM's PL011 TRM).
- A KVM control executes two guest loads against the data register through real MMIO exits with two bytes queued: the first leaves the interrupt asserted, the second deasserts it. Restoring the former behavior failed after the first read. This verifies the MMIO/interrupt path, not a Linux or NetBSD console workload.

### Serial matching

- The native ARM64 runner matches completion markers and input triggers incrementally in linear time, including self-overlapping patterns and markers at the 4096-byte limit, and ignores assertion output until requested guest input is fully accepted.

### SynIC page backing and alias guard

- The frontend swaps SynIC page contents (fallback path), so it enables the same conservative GPADL and direct-buffer alias guard as other content-swap frontends. Contact interrupt and monitor pages are validated but not retained or used, and are not part of the guard. A focused test (run under QEMU user-mode emulation, no KVM ioctls) checked both GPADL conflict orders.
- Feasibility experiment: per the KVM userspace API, changes to a registered host mapping become visible to the guest. An opt-in test registered a memfd RAM slot, stopped the vCPU at an MMIO exit, replaced one 4 KiB host page at the same virtual address, and the guest and `KVMGuestMemory` callbacks saw the replacement; restoring exposed the original contents. An initial probe that reset registers with an MMIO exit pending observed zero; it is not evidence about remapping.
- Implementation: the runner uses owned memfd-backed RAM on 4 KiB-page hosts. SynIC message and event pages get independent, initially zeroed backing at the same host addresses; removing them restores the original RAM. The vCPU quiescer and guest-memory lock cover each transition. A failed transition rolls back; a failed rollback poisons the quiescer and guest-memory callbacks so execution cannot resume against uncertain mappings. The owner and backing files live until the VM stops.

### Firmware selection and SMP runs

| vCPUs | Firmware | Guest | Checks passed |
|---|---|---|---|
| 2 | standard-SMCCC source (2048 MiB) | Ubuntu Azure | provisioning, CPU affinity, StorVSP I/O, NetVSP reopen, metadata, fabric, KVP |
| 2 | released, compat | Ubuntu 22.04 Azure | provisioning, VMBus storage and networking (after polling and PL011 changes) |
| 3, 4 | released, compat | Ubuntu Azure | provisioning, storage, metadata, KVP, per-CPU pinned process; 4 also network rebind |
| 4 | source (`32687461...`) | Ubuntu Azure | provisioning, per-CPU affinity, storage, metadata, KVP, rebind (leases 2 to 3) |
| 8 | released and source | Ubuntu Azure | provisioning, StorVSP, NetVSP, KVP, rebind, work pinned to every CPU |

- All runs preserved the source image (and firmware where stated). None establishes parallel-vCPU execution or lifts the overlay/DMA limitations.
- Several invalid runs are recorded: released firmware supplied without compatibility mode timed out before opening storage; a file with the pinned release digest run without compatibility also timed out. These are not guest regressions nor source-firmware failures, and motivated the pre-start digest check.

### Time sync and shutdown on ARM64 KVM

- `pouf msvm --time-sync` offers the opt-in Hyper-V time-sync service; UTC comes from the host wall clock paired with the guest-visible VM reference counter, and the JSON result includes the service snapshot. With source-built firmware, Ubuntu 22.04 Azure replied to three version-4 requests (an end-to-end `pouf msvm --time-sync --verify-provisioning` run reported four). This establishes repeated responses, not clock accuracy or guest adjustment.
- `POUF_TEST_MSVM_TIME_SYNC_PTP=1` reads the guest's Hyper-V PTP clock and compares it with the host-generated HTTP `Date` from local Azure metadata (2-second tolerance plus latency and 1-second header resolution), moves the disposable guest clock forward 60 s, checks PTP still matches and advances with monotonic time over 6.2 s, then restores. Without the offer, `/dev/ptp_hyperv` is absent. Not a long-term drift or pause/resume measurement.
- `-verify-shutdown` offers the Hyper-V shutdown service and requests power-off after provisioning, distinguishing the VMBus acknowledgement from the KVM terminal event and rejecting reboot, crash and hibernation as evidence. Ubuntu Azure negotiated, acknowledged one request and powered off (with time sync enabled). See [hyperv-integration-services](./hyperv-integration-services.md).

### NetBSD 11.1 ARM64

- KVM/StorVSP: the official image with source-built MSVM firmware booted GENERIC64 and stopped at the root-device prompt after `VMBS (MSFT1000) at acpi0 not configured` and `boot device: <unknown>`. The diagnostic requires firmware disk reads first (one run recorded 364 reads, 20,112,896 bytes), confirming firmware-to-kernel handoff only. With standard-SMCCC firmware the test matched the root prompt, sent `?`, and matched the response.
- The runner records a bounded advisory in `guest_diagnostics` when serial output contains a NetBSD banner, an unconfigured MSFT1000 device and an unknown boot device. It does not stop the VM or change assertion or provisioning outcomes.
- Generic NVMe fallback (QEMU Azure profile, ARM64 UEFI, TCG): both an expanded image and the original unexpanded release image reached an interactive root shell with boot/root wedge on the NVMe namespace, virtio-net DHCP, matching Azure VM ID from local metadata, and the post-serial echo; source image and both UEFI templates unchanged. Free space and clean provisioning were not asserted (earlier boots of the unexpanded image on other profiles reported a full filesystem). The report labels Azure-specific NVMe identity and storage as untested.
- QEMU's `nvme,help` exposes a serial option but no controller-model or vendor-specific namespace metadata, so a serial string alone cannot provide Azure NVMe identity (see Microsoft's azure-vm-utils disk-identification doc). No Azure NVMe implementation exists.
- Kernel probes (`POUF_BOOT_NETBSD_KERNEL_CONFIG=1`): `config -x /netbsd` must show an ACPI attachment, then reports `POUF_KCFG_PRESENT/ABSENT/ERROR` for `hyperv|vmbus|hvn|hvs` lines; a `/stand` search reports `POUF_KMOD_PRESENT/ABSENT/ERROR` for matching `.kmod` names (search failure is an error, not absence). Both reported absent for the original image under TCG. NetBSD-11 branch GENERIC64 has no VMBus attachment, while amd64 GENERIC configures VMBus, NetVSP and StorVSP (supporting evidence only). A presence result would not prove runtime VMBus support.

### ARM64 TCG fixture chain (controlled, single vCPU)

1. Native ABI: the VMBus archive exposes single-element ARM64 fast Get/Set VP Registers through an X0-X17 array (`PoufPartitionExecuteARM64Fast`), covering SMCCC and legacy Set/Get, returned register locations, invalid input and stale-generation preservation.
2. HVC fixture: a bare-metal guest's own HVC #0 and #1 are intercepted and passed to the real partition; it verifies Hyper-V UID, SMCCC fast Set/Get, legacy fast Get and disconnected SignalEvent status; without the plugin it does not report success.
3. Guest memory: plugin-forwarded guest RAM reads/writes; memory-based Set/Get, SynIC message/event pages, VMBus contact and a successful version response. Word operations are safe only under single-vCPU, no-DMA assumptions.
4. Interrupts: SynIC vector `0x51` maps to the first GICv3 redistributor's PPI 18 pending latch; the guest handles PPI 18 at EL1. Suppressing the pending write makes the guest fail (negative control). Fixed topology only: no general GIC routing, level deassertion or idle wake.
5. Privilege/PSCI: recognized calls are intercepted only from EL1; other HVC #0 function IDs pass through (EL0 UID attempt raises undefined-instruction; PSCI version reaches QEMU). Legacy HVC #1 uses a small call-code allowlist.
6. Translation: the PC is derived from the guest register and translated-block offset and must resolve to the same physical instruction as the recorded site; site records are released on plugin flush. Tested with an MMU-enabled alias mapping only.

### ARM64 TCG Linux diagnostic

- Guest mode observes HVC #0 outside the fixture page and passes non-Hyper-V calls through, with the boot wrapper's fixed 1 GiB RAM and GICv3 assumptions. Debian 12 reached login under it but issued no Hyper-V UID request.
- `-acpitable` is rejected by the ARM64 QEMU target, so a disposable unsigned EFI application installs the VMBus SSDT (MSFT1000, edge-triggered PPI 18) via the UEFI ACPI table protocol, then finds and starts the guest's default loader on another filesystem (an installer that simply returned landed in the firmware menu). The checked-in AML matches its ASL with the tested iasl. The table appeared in the kernel ACPI list, still without a UID request.
- SMCCC discovery: Debian queried `PSCI_FEATURES` for `SMCCC_VERSION`; unmodified QEMU yielded SMCCC 1.0 and no UID request. An opt-in shim reports the query supported, returns SMCCC 1.1, and returns not-supported for architecture feature queries; Debian then requested the UID. With the shim alone, `hv_vmbus` returned ENODEV.
- Setting the FADT hypervisor vendor identity to `MsHyperV` (checksum repaired) plus SSDT and SMCCC 1.1 shim made Debian 12 load `hv_vmbus` and negotiate VMBus 3.0; `hv_storvsc` detected a file-backed disposable disk, read a seed sector and wrote one the host verified (virtio root). The shim is not enabled in the public runner.
- Synthetic root (`POUF_ARM64_HVC_ROOT_PROBE`): two disposable copies; the root partition GUID is changed on the virtio firmware-boot copy so the original PARTUUID exists only on StorVSP. Debian 12 mounted `sda1` as root and reached login. Later `POUF_ARM64_HVC_EFI_ONLY_ROOT` replaced the second root copy with an EFI-only image built by `prepare_arm64_efi_only.py`.
- NetVSP: a bounded length-prefixed Ethernet bridge to the private network (virtio NIC removed). Debian loaded `hv_netvsc`, got DHCP, contacted metadata. The first idle callback polled up to 100 ms and could not wake a sleeping guest after that window. The asynchronous worker replaced it: it watches the socket and requests PPI 18 via qtest; a translated-block callback consumes the request and ticks the partition (the worker never touches guest memory or the partition). Controlled tests cover a halted WFI wake, transmit backpressure (writability watched only while output is pending; flush on next wake), QMP shutdown with worker join (a qtest-close race fixed by recording failures for the vCPU to report), pause beyond the 2-second I/O deadline, and network-peer failure (worker requests a PPI so the vCPU can stop the VM). A broken qtest channel itself has no independent failure notification. A wake fast path does an atomic load before the sequentially consistent exchange.
- Ubuntu 22.04 Azure diagnostic: with `console=ttyAMA0` and `systemd.mask=snapd.apparmor.service` on a previously inspected copy, it booted to login with StorVSP root and NetVSP; the guest opened the KVP channel but negotiation was not shown. A later opt-in diagnostic performed one asynchronous host KVP set with bounded wakeups; Ubuntu acknowledged it and a guest probe read the exact key/value from the external pool (one set/readback, no delete/enumeration/reset).

### ARM64 TCG runner

- The normal QEMU runner copies the guest to a private raw StorVSP disk, overlays the EFI boot volume, supplies NetVSP on the isolated network, embeds the ACPI installer (`azure_arm64_acpi_installer.raw.gz`, compared with a fresh build on ARM64 hosts with assembler tools), and fails the run if the wake worker reports failure (`Azure ARM64 TCG network wake worker failed`).
- The raw EFI boot image is checked by an in-process bounded primary-GPT parser (`image.ValidateEFIOnlyGPT`): header and table checksums, partition bounds, exactly one ESP. It does not inspect filesystems or prove which root mounts.
- Automatic preparation (`--azure-arm64-tcg-auto-efi`) works on a private raw copy, selects a unique kernel/initramfs pair (`--azure-arm64-tcg-kernel-version`) and a Debian or Ubuntu EFI loader (`--azure-arm64-tcg-efi-vendor`), and writes a command line with root PARTUUID and `console=ttyAMA0`; original kernel arguments are not preserved. `--azure-arm64-tcg-kernel-args` appends simple ASCII tokens (max 4096 bytes) after the generated arguments and can override them. Root selection: a unique GPT partition of type Linux filesystem (`0fc63daf-...`) or ARM64 Linux root (`b921b045-...`); ambiguous layouts are rejected; `--azure-arm64-tcg-root-partition N` selects explicitly. Host tools: `qemu-img`, `sfdisk`, `sgdisk`, `debugfs`, `dd`, `mcopy`, `mmd`.
- Debian 12 results: login, VMBus discovery, ext4 `sda1` root, synthetic NIC, DHCP and post-login ICMP; authenticated provisioning (Azure datasource, OVF media, temporary SSH key over NetVSP, identity, fabric readiness, cloud-init and user-data, `/dev/sda1` root assertion); automatic preparation; a `/proc/cmdline` argument assertion; a renumbered partition-2 fixture mounting `/dev/sda2` with explicit and automatic selection.
- Ubuntu 22.04 provisioning investigation (EFI volume prepared from the source, only `console=ttyAMA0` added): synthetic disk mounted, network, login, SSH authentication, Azure datasource and KVP negotiated, but cloud-init did not complete within 12 minutes, with and without the snap-profile mask. Snapshots (taken over the verifier's own SSH connection) showed `snapd.service`/`snapd.seeded.service` starting or running and `cloud-final.service` queued; one serial log showed `snapd.seeded` fail. A virtio control with the same EFI volume and serial argument also stalled at 12 minutes (fabric Ready); a direct-boot generic virtio control stopped after the EFI stub; an overlay control mounted `/dev/vdb1` and reached SSH. The controls differ in interrupt-controller configuration and advertise Azure SMBIOS identity without a KVP device, so the cause is not isolated and no emulator defect is established. With automatic preparation Ubuntu passed boot, VMBus root, synthetic NIC, DHCP and ICMP without asserting provisioning.

### Specification and reference sources

- Microsoft [Azure NVMe overview](https://learn.microsoft.com/en-us/azure/virtual-machines/nvme-overview): NVMe on some generation 2 VMs (context for the generic NVMe fallback).
- NetBSD 11 [evbarm GENERIC64](https://raw.githubusercontent.com/NetBSD/src/netbsd-11/sys/arch/evbarm/conf/GENERIC64) has no VMBus attachment, unlike [amd64 GENERIC](https://raw.githubusercontent.com/NetBSD/src/netbsd-11/sys/arch/amd64/conf/GENERIC).
- ARM [PL011 technical reference manual](https://documentation-service.arm.com/static/5e8e36c2fd977155116a90b5): receive-timeout behavior.
- [KVM userspace API, KVM_SET_USER_MEMORY_REGION](https://docs.kernel.org/virt/kvm/api.html#kvm-set-user-memory-region): registered-memory remapping.

## Files

- `internal/msvmcli/cli.go`: `pouf msvm` options (`-firmware`, `-released-firmware-compat`, `-cpus`, `-memory-mib`, `-time-sync`, `-verify-shutdown`, ...).
- `internal/hyperv/msvm/run_linux_arm64.go`: ARM64 KVM runner, serial assertions, `guest_diagnostics` NetBSD advisory, CPU/memory limits.
- `internal/hyperv/synic/kvm_frontend_linux_arm64.go`, `kvm_pump_linux_arm64.go`, `latched_kick.go`: owner-thread frontend, poll deadlines, kicks.
- `internal/hyperv/synic/kvm_timer_pump_linux_arm64.go`, `stimer.go`, `arm64_registers.go`, `arm64_fast.go`: synthetic timers and ARM64 hypercall register access.
- `internal/hyperv/synic/kvm_remappable_ram_linux_arm64.go`, `kvm_synic_overlay_linux_arm64.go`, `kvm_ram_linux_arm64.go`, `quiesce.go`: memfd RAM, SynIC remap/content-swap overlays, quiescing.
- `internal/hyperv/synic/msvm_pl011.go`, `msvm_acpi.go`, `kvm_machine_linux_arm64.go`: PL011, MADT, machine topology.
- `internal/hyperv/synic/msvm_released_firmware.go`: pinned release digest and HVC #1 to #0 rewrite. `contrib/msvm/standard-smccc.patch`: source-firmware conduit.
- `cmd/pouf-vmbus-qemu/partition_arm64.go`, `cmd/pouf-vmbus-qemu/pouf_vmbus.h`: ARM64 native ABI (`PoufPartitionExecuteARM64`, `...Fast`).
- `internal/qemu/run.go`, `internal/qemu/config.go`, `internal/qemu/azure_arm64_efi.go`: TCG runner, validation, automatic EFI preparation. `internal/image/efi_only.go`: GPT check.
- `internal/qemu/testdata/arm64_hvc_tcg_probe.c` (plugin used as `--azure-arm64-tcg-plugin`), `arm64_hvc_guest.S`, `arm64_hvc_boot_qemu.py`, `arm64_install_vmbus_acpi.S`, `arm64_vmbus_probe.asl`/`.aml`, `azure_arm64_acpi_installer.raw.gz`, `prepare_arm64_efi_only.py`, `arm64_net_backpressure_test.c`, `arm64_vmbus_driver_diag.sh`, `arm64_kvp_guest_diag.sh`.
- `cmd/pouf-msvm/README.md`, [Azure ARM64 TCG mode](../../../docs/providers/azure.md#azure-arm64-tcg-mode).

## Test Coverage

- KVM unit/controls (`internal/hyperv/synic`): `TestKVMARM64FrontendPollBetweenExits`, `TestKVMARM64FrontendGuestTimer`, `TestKVMARM64SyntheticTimerPumpIdle`, `TestKVMARM64GuestSyntheticTimer`, `TestARM64SyntheticTimerRegisters`, `TestARM64SyntheticTimerDisabled`, `TestMSVMPL011PartialReadKeepsReceiveDeadline`, `TestKVMARM64UARTTimeoutPartialRead`, `TestKVMARM64HyperVGuardsOverlayGPADLAliases`, `TestKVMARM64RegisteredSlotHostRemap`, `TestKVMARM64RemapQuiescesRunningVP`, `TestKVMRemappableRAMTransitionsAndRollback`, `TestKVMRemappedSynICOverlayAndFailureContainment`, `TestKVMRemappableRAMFailedRollbackPoisonsOwner`, `TestMSVMARM64MADTEightCPUs`, `TestARM64FastRegisterHVC`. KVM tests gate on `POUF_TEST_KVM_ARM64`.
- Runner (`internal/hyperv/msvm`): `TestSerialAssertionOverlappingMarkers`, `TestSerialAssertionStartsAfterAllInput`, `TestMSVMRejectsUnsupportedCPUCount`, `TestMSVMReleasedFirmwareRequiresCompatibility`, `TestNetBSDVMBusDiagnosticRequiresAllEvidence`; guest tests `TestAzureARM64UbuntuAzureImage` (`POUF_TEST_MSVM_UBUNTU_IMAGE`, `POUF_TEST_MSVM_CPUS`, `POUF_TEST_MSVM_MEMORY_MIB`, `POUF_TEST_MSVM_TIME_SYNC=1`, `POUF_TEST_MSVM_TIME_SYNC_PTP=1`, `POUF_TEST_MSVM_TIME_SYNC_PTP_DISABLED=1`), `TestAzureARM64UbuntuReleasedFirmware` (`POUF_TEST_MSVM_RELEASE_FIRMWARE`), `TestAzureARM64GuestShutdown` (`POUF_TEST_MSVM_SHUTDOWN=1`), `TestAzureARM64NetBSDInstaller` (`POUF_TEST_MSVM_NETBSD_IMAGE`, `POUF_TEST_MSVM_NETBSD_VERSION`, default 11.1). Bazel: `bazel test //internal/hyperv/msvm:msvm_test --test_strategy=standalone --test_env=POUF_TEST_MSVM_RUNNER=1 --test_env=POUF_TEST_MSVM_ARM64=... --test_env=POUF_TEST_MSVM_LINUX_IMAGE=...`.
- TCG fixtures (`internal/qemu`): `TestARM64TCGHypercallProbe` (`POUF_ARM64_HVC_QEMU`, `POUF_ARM64_HVC_PLUGIN`), `TestARM64VMBusDiagnosticACPI` (`POUF_TEST_IASL`); Bazel `//internal/qemu/testdata:arm64_hvc_tcg_probe.so` and `arm64_net_backpressure_test`.
- TCG diagnostic via `TestProviderBootMatrix`: `POUF_ARM64_HVC_BOOT_PLUGIN`, `POUF_ARM64_HVC_BOOT_ACPI=1`, `POUF_ARM64_HVC_FADT=1`, `POUF_ARM64_HVC_SMCCC11=1`, `POUF_ARM64_HVC_DRIVER_DIAG=1`, `POUF_ARM64_HVC_TEST_DISK`, `POUF_ARM64_HVC_ROOT_PROBE=1`, `POUF_ARM64_HVC_EFI_ONLY_ROOT=1`, `POUF_ARM64_HVC_NET`, `POUF_ARM64_HVC_ASYNC_NET`, `POUF_ARM64_HVC_DELAYED_PROBE`, `POUF_ARM64_HVC_KVP`, `POUF_ARM64_HVC_KVP_EXCHANGE`, `POUF_ARM64_HVC_KVP_GUEST_DIAG`. NetBSD probes: `POUF_BOOT_NETBSD_KERNEL_CONFIG=1`, `POUF_BOOT_NETBSD_AZURE_METADATA`.
- TCG runner: `TestAzureARM64TCGConfig`, `TestAzureARM64TCGArgs`, `TestAzureWakeWatcher`, `TestAzureARM64InstallerMatchesSource`, `TestAzureEFIRootPartition`, `TestAzureEFIKernelArgs`, `TestValidateEFIOnlyGPT`; guest tests `TestAzureARM64TCGRunnerBoot` (`POUF_AZURE_TCG_ROOT`, `_BOOT`, `_PLUGIN`, `_QEMU`, CODE/VARS, `POUF_AZURE_TCG_PROVISION=1`, `POUF_AZURE_TCG_ROOT_PARTITION`) and `TestAzureARM64TCGGenericProvisioningControl`.
- `POUF_TEST_MSVM_NETBSD_VERSION=11.1` with the 11.1 raw image selects the NetBSD ARM64 installer diagnostic.
- `pouf msvm --memory-mib` defaults to 768 and accepts 128 to 3072 (`internal/msvmcli/cli.go`).

## Pitfalls

- Always pair the pinned release firmware with `-released-firmware-compat`; several historical "timeouts before disk I/O" were invalid runs from this mismatch, not guest or firmware failures.
- ARM64 KVM vCPUs run serially: multi-vCPU passes test guest SMP behavior, not parallel execution, and runs are much slower.
- TCG mode's firmware boot disk is virtio; device discovery and serial login do not prove a StorVSP root. Assert the mount (`findmnt -n -o SOURCE /`) and driver binding.
- Automatic EFI preparation is a disclosed transformation: original kernel arguments are dropped, kernel args can override root/console, and layout selection is a GPT-type heuristic for Debian-style images only.
- An expanded NetBSD first-boot image triggers an automatic filesystem-resize reboot before the shell; use the unexpanded original for probes. One NetBSD NVMe run panicked with a soft-interrupt stall before the config check; a retry passed.
- `/dev/ptp_hyperv` exists only when time sync is offered; the PTP check bound is loose (2 s plus latency plus 1 s header resolution).
- qtest wake: if the qtest channel itself fails while the guest is halted, nothing independently notifies; delayed-ARP replies show delivery after a delay, not that the vCPU stayed halted.
- Generic controls for Ubuntu still advertise Azure SMBIOS identity without a KVP device, which adds a guest-side device wait; they are not clean negative controls.
- Neither SynIC backing path protects against uncoordinated external DMA; on larger-page hosts the content-swap fallback is used.

## Sources

- `### Azure ARM64 firmware and Linux progress` (ARM64 paragraphs only)
- `## KVM ARM64 host-timer vCPU adapter`
- `## ARM64 synthetic timer register calls`
- `## ARM64 Azure frontend timer polling`
- `## NetBSD 11.1 Azure ARM64 installer diagnosis`
- `## Azure ARM64 serial matching and timer regression`
- `## Azure ARM64 KVM time synchronization`
- `## ARM64 Azure graceful shutdown`
- `## NetBSD ARM64 Azure-profile NVMe boot check`
- `## NetBSD ARM64 Azure serial diagnosis in structured results`
- `## Unmodified NetBSD ARM64 image with Azure NVMe fallback`
- `## NetBSD ARM64 embedded kernel configuration`
- `## ARM64 KVM polling during frequent exits`
- `## ARM64 console receive timeout`
- `## ARM64 KVM content-swap alias guard`
- `## KVM registered-memory remapping experiment`
- `## ARM64 KVM SynIC backing implementation`
- `## Azure ARM64 four-vCPU boot`
- `## Azure ARM64 source firmware and compatibility validation`
- `## Azure ARM64 eight-vCPU runner`
- `### NetBSD ARM64 Azure synthetic boot guest support`
- `### ARM64 fast hypercall native interface`
- `### ARM64 TCG HVC instruction fixture`
- `### ARM64 TCG guest memory and VMBus contact fixture`
- `### ARM64 TCG synthetic interrupt fixture`
- `### ARM64 TCG HVC privilege and PSCI controls`
- `### ARM64 TCG translated HVC fixture`
- `### ARM64 TCG HVC diagnostic with a Linux guest`
- `### ARM64 TCG VMBus ACPI installation`
- `### ARM64 TCG SMCCC discovery and guest driver probe`
- `### ARM64 Azure diagnostic VMBus and storage I/O`
- `### ARM64 Azure diagnostic synthetic root boot`
- `### ARM64 Azure diagnostic NetVSP`
- `### ARM64 diagnostic asynchronous network wake experiment`
- `### ARM64 diagnostic transmit backpressure and shutdown`
- `### ARM64 diagnostic pause and network-peer failure`
- `### ARM64 EFI-only boot volume with synthetic root`
- `### Ubuntu ARM64 Azure diagnostic and KVP`
- `### ARM64 TCG KVP set and guest readback`
- `### EFI-only GPT validation`
- `### Azure ARM64 TCG runner integration`
- `### Azure ARM64 TCG authenticated provisioning`
- `### Azure ARM64 provider-hardware selection`
- `### Ubuntu ARM64 TCG provisioning investigation`
- `### ARM64 TCG wake fast path`
- `### Automatic Azure ARM64 TCG EFI volume`
