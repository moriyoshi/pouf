# Nitro EBS NVMe Device

## Summary

Pouf presents an Amazon EBS-identified NVMe root disk for its EC2 profile in two forms: `--root-device nitro-ebs`, a patched QEMU NVMe controller that adds only EBS PCI/Identify Controller identity, and `--root-device nitro-ebs-vfio`, an independently written NVMe controller served over vfio-user with its own admin/I/O queues, MSI-X, Write Zeroes, Dataset Management, a volatile write cache and the EBS vendor statistics log page. Evidence is from specific Debian 12 and NetBSD 11.1 guests under TCG on x86-64 and ARM64; it does not establish AWS volume access, real throttling or complete EBS fidelity.

## Key Facts

- `nitro-ebs` (QEMU bundle `qemu_nitro_tcg`): EBS PCI and Identify Controller subset staged into pinned QEMU `hw/nvme` by `contrib/qemu/nitro-ebs.py`; standard NVMe I/O is QEMU's controller. It does not implement EBS vendor commands.
- `nitro-ebs-vfio` (Linux hosts): the runner converts its disposable qcow2 overlay into a private sparse raw disk and supervises the `ebsvfio` server. The private raw copy can consume extra host disk space. Requires a QEMU that advertises `vfio-user-pci`.
- Volume identity: `--ebs-volume-id` (journal: introduced for a `nitro-ebs` root, including `--provider-hardware --profile ec2`; current `internal/qemu/config.go` also accepts it with `nitro-ebs-vfio`) accepts short (8-digit) and long (17-digit) lowercase hexadecimal IDs; the NVMe serial is the ID without the hyphen (`vol-0123456789abcdef0` gives serial `vol0123456789abcdef0`); the ID appears in the JSON report; default `vol-00000000000000000`. Other root controllers and malformed IDs are rejected.
- Launch mapping: with `nitro-ebs` or `nitro-ebs-vfio` (`internal/qemu/run.go`), EC2 metadata reports `/dev/sda1` for both `block-device-mapping/ami` and `root`, matching the controller's `sda1` mapping; other configurations keep the `/dev/vda` default.
- Independent controller limits: up to eight guest-created I/O queue pairs; nine MSI-X vectors (vector 0 admin, up to eight I/O completion vectors); one read-only firmware slot; 512-byte and 4 KiB logical block sizes; up to 256 Dataset Management ranges.
- Durability model: volatile write cache advertised and enabled by default; Get/Set Features toggle it; reset returns it to enabled; settings are not saved. Any failed backend Sync faults the controller rather than reporting success.
- Vendor Get Log Page `0xd0` (namespace 1) follows the layout in Amazon's MIT-licensed `ebsnvme` utility; it reports local service measurements, not AWS service latencies, and AWS IOPS/throughput exceeded-time counters are always zero.

## Details

### QEMU-patched `nitro-ebs` identity

The `qemu_nitro_tcg` build checks the PCI and Identify response through qtest (`contrib/qemu/test-nitro-ebs.py`). An authenticated Debian 12 amd64 guest (SHA-256 `d8533680bab71d55bb181c95d60a1f394614aac761b73f1a6930938ecc0f9f54`) issued NVMe Identify Controller, checked vendor IDs, volume serial, model and EBS launch mapping, and compared the mapping with EC2 `ami` and `root` metadata, together with a 9000-byte ENA echo. With `--ebs-volume-id vol-0123456789abcdef0` the sysfs serial and Identify both returned `vol0123456789abcdef0`. AWS documents the volume ID as the stable EBS NVMe identifier; this is an emulated identity only.

### Independent NVMe building blocks

- PRP resolution (`internal/nitro/nvme/prp.go`): PRP1, PRP2 and chained PRP lists become bounded guest-memory segments; alignment, overflow, list cycles and descriptor-read errors are checked before any data write. Tested with shared-memory and message-based vfio-user DMA against x86-64 and ARM64 TCG guest memory.
- EBS-style Identify Controller and Namespace payloads, Identify namespace descriptors and optional memory-buffer registers (the latter two added after a Debian guest probe found them missing).
- Register model: admin queue configuration, doorbells, interrupt masking, fatal controller status. NVM queue: read, write, flush, FUA, fatal backend errors. Admin create/delete of contiguous I/O queue pairs.
- Message-based DMA cannot safely do synchronous DMA over the same socket during an MMIO callback. The EBS control peer applies bounded socket backpressure instead of closing on a full queue, forbids outbound calls on its control socket, and requires shared-memory DMA or a separately negotiated DMA peer; message DMA on the control socket fails explicitly. This was motivated by vfio-user request-queue exhaustion in a four-core race run. Transport details: [vfio-user-transport-and-external-msi](./vfio-user-transport-and-external-msi.md).

### Boot history of the independent endpoint

- Standalone `ebsvfio`: Debian 12 reached login from a virtio root and initialized one EBS I/O queue (121 namespace reads); NetBSD 11.1 read a seeded block and wrote a block verified on the host.
- OVMF/Debian EBS-root first reached the UEFI shell because firmware created two I/O completion queues and the controller supported one. After adding a second queue pair, Debian 12 (12,874 backend reads) and NetBSD 11.1 (11,265 reads) booted to serial login from a disposable EBS disk through OVMF/TCG.
- Runner: `--root-device nitro-ebs-vfio --network-device ena-vfio` booted Debian 12 x86-64 TCG to login with both devices identified, DHCP twice and no NVMe I/O errors; NetBSD 11.1 booted from EBS, got DHCP on ENA, pinged the gateway, answered a runner ICMP probe and read the EC2 root-device mapping. A race-instrumented NetBSD run needed longer than the default (passed in 229 s after an earlier font-cache timeout). This does not establish complete EC2 provisioning.
- ARM64 (UEFI, TCG): with two vCPUs Debian 12 mounted root from EBS and passed authenticated cloud-init, DHCP, metadata and host-to-guest checks; NetBSD 11.1 booted from EBS with ENA, DHCP, gateway ping, metadata and host-to-guest checks. Four-vCPU cases confirmed four CPUs online; Debian verified its root is the EBS namespace partition, NetBSD mounted its root wedge on the namespace and brought up four ENA queues. These are single successful boots, not endurance tests.

### Shutdown, reprovisioning and reboot

- The controller accepts normal and abrupt shutdown notifications. Normal shutdown synchronizes the backing disk before reporting completion; sync failure is fatal; a reset is required before new commands. The first Debian two-boot attempt failed on a rejected posted CC write during shutdown.
- Reprovisioning captures the stopped EBS raw disk (not the unused qcow2 overlay) and starts a fresh instance from the captured qcow2. Debian 12 x86-64 TCG powered off, booted the capture with a new EC2 identity and passed cloud-init and persisted-state checks. Provisioning semantics are in [provider-metadata-dns-and-provisioning](./provider-metadata-dns-and-provisioning.md).
- `TestEC2VFIOReboot`: one graceful same-instance reboot of Debian 12 x64 with both endpoints; distinct boot IDs, same SSH host key and instance identity, persistent files, once-per-instance user data, root on the EBS namespace. Debian 12 ARM64 also completed a same-instance reboot. The shared reboot test requests the firmware-slot log on each boot and can query/toggle the write cache. Not a reset, crash-recovery or endurance test.

### Controller reset and interrupts

- Disabling an enabled controller (CC.EN) discards an unassigned retained interrupt; transport reset already did. An already-signalled eventfd cannot be recalled. An unchanged configuration keeps its pending interrupt.
- A Debian 12 ARM64 guest completed a guest-initiated NVMe controller reset and compared direct reads before and after; this does not reproduce the unassigned-eventfd timing.
- Queue negotiation: allocation follows the requested count up to eight and cannot change after first allocation; Set Features after a queue exists returns Command Sequence Error; controller reset allows a new allocation; queue creation enforces allocated SQ/CQ counts.
- MSI-X: per-vector mask state and pending delivery; the vfio-user relay retains events when no eventfd is assigned. A later controller-reset change clears the interrupt mask. The QEMU client's MSI-X remasking limitation still applies, and guest-visible PBA fidelity is unresolved.
- History: with eight queues sharing one vector, a four-vCPU Debian 12 x64 guest selected only one I/O queue. With nine vectors, four- and eight-vCPU Debian 12 x64 guests reported matching queue counts. The eight-vCPU runs preceded the final mask-clearing reset change.

### Per-queue and concurrent I/O

- `POUF_EBS_QUEUE_TRAFFIC`: CPU-pinned direct reads at distinct LBAs, observed by submission queue only after completion DMA is published (a fault-injection test verifies failed publications are not reported). Four- and eight-vCPU Debian 12 x64 completed at least one read per I/O queue.
- `POUF_EBS_QUEUE_MIXED`: CPU-pinned threads write distinct 4 KiB blocks in guarded unpartitioned space and verify each with a direct read; the host requires published read and write completions on every queue. Bounded; not throughput, power-loss durability or exhaustive interleaving.

### Write Zeroes, Dataset Management and deallocation

- Write Zeroes: namespace and LBA range checked, bounded chunked writes, sync before completion when FUA is set; protection information unsupported. A Debian 12 ARM64 guest issued it via NVMe passthrough to a guarded range of its disposable root copy.
- Dataset Management: enabled only when the disposable raw-disk filesystem passes a separate-file hole-punch and readback probe; only then does Identify advertise DSM and zero reads for deallocated blocks. Up to 256 descriptors are read via PRPs and all validated before any deallocation; read/write hints are accepted without data change; backend failure is fatal because earlier ranges may be deallocated already.
- Write Zeroes DEAC: advertised when discard is supported; the range is hole-punched (`fallocate` `KEEP_SIZE|PUNCH_HOLE`) and reads zero; unsupported DEAC is invalid. History: initially Write Zeroes rejected DEAC.
- Debian 12 x64 sent block discard and Write Zeroes with DEAC to guarded ranges; the guest read zeroes and the host saw holes with `SEEK_HOLE`. Confirms hole creation on the tested filesystem, not reclaimed physical space.

### Write cache semantics

Current: an enabled volatile write cache shared by all I/O queues; Flush, FUA and normal shutdown sync while enabled; when disabled, every modifying command syncs before completion; disabling first syncs pending writes; reset restores enabled. A Debian 12 ARM64 guest queried, disabled and re-enabled the feature on both sides of a reboot. History: an intermediate version reported no volatile cache and synced before completing every write, Write Zeroes and deallocation; standalone executors without a cache remain synchronous. Persistence is bounded by the host Sync contract and storage; no power-loss test has been done.

### Log pages

- Firmware-slot log (NVMe 1.4c): one read-only emulated slot with the Identify Controller revision; unsupported log IDs and extended fields rejected; no invented SMART or error-history data.
- Vendor `0xd0`: published read/write completions update attachment-lifetime operation and byte counters and bounded local service-time histograms across all queues; it also reports queued submissions awaiting completion. Counters persist across controller reset and start fresh with a new endpoint. Timings exclude time waiting in the emulated submission queue. AWS's utility requests 1025 dwords with a 4096-byte buffer; the emulator returns the 4096-byte page without the extra dword (values beyond a log page are undefined by NVMe). A Debian 12 x86-64 EC2 TCG guest read the page through its unmodified driver and saw counters and histograms advance. GCE NVMe does not expose this page (`TestGCENVMeDoesNotExposeEBSStats`). NetBSD 11.1 amd64 booted from the updated device but did not query the page.

### Specification and reference sources

- [AWS: identify the EBS device on NVMe](https://docs.aws.amazon.com/ebs/latest/userguide/identify-nvme-ebs-device.html): volume ID as serial without the hyphen.
- [NVMe 1.4c](https://www.nvmexpress.org/wp-content/uploads/NVM-Express-1_4c-2021.06.28-Ratified.pdf): firmware-slot log and the other base-specification layouts.
- [AWS detailed EBS performance statistics](https://docs.aws.amazon.com/ebs/latest/userguide/nvme-detailed-performance-stats.html) and the MIT-licensed [amazon-ec2-utils `ebsnvme`](https://github.com/amazonlinux/amazon-ec2-utils/blob/main/ebsnvme): vendor log `0xd0`.

## Files

- `internal/nitro/nvme/` - independent NVMe controller: `prp.go`, `identify.go`, `admin.go` (Identify, queues, features, firmware log), `io.go` (read/write/flush, Write Zeroes, DSM, cache), `registers.go`, `register_worker.go`, `stats.go` (vendor `0xd0`).
- `internal/nitro/ebsvfio/` - vfio-user EBS endpoint server and mediated variants.
- `internal/qemu/ebs_vfio_linux.go`, `internal/qemu/ebs_vfio_other.go` - runner raw-disk conversion, discard probe, endpoint supervision.
- `internal/qemu/reprovision.go` - reprovisioning capture of the EBS raw disk.
- `internal/provider/ec2/metadata.go` - EC2 block-device mapping (`/dev/sda1` for Nitro EBS).
- `internal/qemu/config.go`, `cmd/pouf/main.go` - `--root-device`, `--ebs-volume-id` validation.
- `contrib/qemu/nitro-ebs.py`, `contrib/qemu/test-nitro-ebs.py` - QEMU NVMe EBS identity patch and qtest probe.

## Test Coverage

- `internal/qemu/ebs_vfio_runner_integration_test.go`: `TestEC2VFIORunnerBoot`, `TestEC2VFIONetBSDRunnerBoot`, `TestEC2VFIOARM64RunnerBoot`, `TestEC2VFIOARM64FourCPURunnerBoot`, `TestEC2VFIOARM64EightCPURunnerBoot`, `TestEC2VFIONetBSDARM64RunnerBoot`, `TestEC2VFIONetBSDARM64FourCPURunnerBoot`, `TestEC2VFIOReboot`, `TestEC2VFIOARM64Reboot`, `TestEC2VFIOReprovisioning`, `TestEC2VFIOAMD64Discard`, `TestEC2VFIOARM64WriteZeroes`, `TestEC2VFIOEBSStatistics`. Flags include `POUF_EBS_DISCARD`, `POUF_EBS_DISCARD_FOUR`, `POUF_EBS_DISCARD_EIGHT`, `POUF_EBS_QUEUE_TRAFFIC`, `POUF_EBS_QUEUE_MIXED`, `POUF_EBS_CACHE_CHECK`, `POUF_EBS_STATS`, `POUF_EBS_REBOOT`, `POUF_EBS_ARM64_CONTROLLER_RESET`, `POUF_EBS_ARM64_ZEROES`, `POUF_EBS_ARM64_SMP`. [Tests](../../../docs/testing/tests.md#ebs-and-ena-endpoint-tests) has the setup.
- `internal/qemu/ebs_vfio_boot_integration_test.go`: `TestTCGVFIOUserEBSGuestController`, `TestTCGVFIOUserEBSNetBSDIO`, `TestTCGVFIOUserEBSRootBoot`.
- `TestENAJumboGuestIntegration` with `POUF_TEST_ENA_EBS=1` for the QEMU-patched identity plus Identify from the guest.
- Unit: `internal/nitro/nvme` (`TestWriteZeroes`, `TestWriteZeroes4KBlocks`, `TestWriteZeroesDeallocate`, `TestDatasetManagement`, `TestNonvolatileWriteCompletion`, `TestWriteCacheFeatureAcrossQueues`, `TestCachedZeroesAndDeallocation`, `TestEightIndependentIOQueues`, `TestQueueNegotiationLimitsAndReset`, `TestIndependentInterruptVectors`, `TestControllerShutdownAndReset`, `TestControllerShutdownSyncFailure`, `TestFirmwareSlotLog`, `TestEBSStatsRecordsCompletedIO`, `TestEBSStatsSaturationAndCompletionFailure`, `TestIOCompletionObserverRequiresPublishedCompletion`); `internal/nitro/ebsvfio` (`TestControllerResetDiscardsUnassignedCompletionInterrupt`, `TestIOQueuesSignalTheirAssignedVectors`, `TestPendingBitsInMSIXBAR`).

## Pitfalls

- A guest choosing fewer queues than offered is normal: with one MSI-X vector Linux used one I/O queue. Queue/vector counts must be checked inside the guest.
- Guest-run success after a reset or interrupt change does not reproduce the race timing covered by unit tests.
- Read the NVMe ioctl completion-result field, not the ioctl return value, when checking Get Features results.
- The NetBSD EBS test's boot-prompt bootstrap expects the standard live image; a serial-preconfigured image fails it.
- Sync-before-complete may reduce throughput; no throughput numbers exist.
- Four-core race-instrumented runs hit an intermittent QMP status timeout while another race guest ran; its cause is unresolved. A single passing repeat after removing redundant DHCP address reassignment does not establish reliability.
- Discard features depend on the host filesystem; on a filesystem that fails the hole-punch probe, DSM and DEAC are not advertised.

## Sources

- `## Combined Nitro EBS and ENA provisioning`
- `## Nitro EBS block-device metadata consistency`
- `## Nitro EBS Identify from an authenticated guest`
- `## Configurable Nitro EBS root volume ID`
- `## Go vfio-user connection` (NVMe/EBS parts)
- `## EBS shutdown and reprovisioning`
- `## ARM64 guests with the independent Nitro endpoints`
- `## Four-vCPU ARM64 Nitro guest checks`
- `## Independent EBS Write Zeroes`
- `## Independent EBS controller reset interrupt`
- `## Independent EBS Dataset Management`
- `## Independent EBS Write Zeroes deallocation`
- `## Independent EBS queue negotiation`
- `## Independent EBS MSI-X vectors`
- `## Independent EBS per-queue guest I/O`
- `## Concurrent EBS queue I/O`
- `## Independent EBS and ENA same-instance reboot`
- `## EBS firmware-slot log and ARM64 reboot`
- `## EBS no-volatile-cache completion`
- `## Independent EBS volatile write cache`
- `### Independent EBS vendor performance statistics`
- `### NetBSD independent EBS/ENA restart coverage`
