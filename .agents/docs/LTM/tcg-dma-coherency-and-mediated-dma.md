# TCG DMA Coherency and Mediated DMA

## Summary

Pouf's independent devices (vfio-user NVMe for EBS and GCE, ENA, gVNIC, and the private Azure x64 VMBus worker) write shared guest RAM from outside QEMU. Under TCG, QEMU can then keep executing stale translated code: a demonstrated hazard that applies on first boot as well as after reboot. The experimental mitigation, "mediated DMA", routes device guest-memory writes through QEMU's qtest memory-write channel and pairs it with a fail-stop guard and a QEMU process fence. It is opt-in per device, Linux TCG only, and supported by bounded guest runs, not by general reliability, IOMMU or atomicity proofs.

## Key Facts

- Hazard (ARM64 TCG): after the guest executes an instruction, an external shared-mapping write changes it, and TCG executes the old instruction again, even after guest instruction-cache maintenance. A qtest memory write of the same bytes executes the new instruction. On x86-64 TCG, a 16-bit fixture shows the same result (`11` direct, `12` qtest). Tests accept either shared-memory outcome for future QEMU versions and require the mediated one.
- Runner options (Linux, `--accel tcg`): `--root-device nitro-ebs-vfio --ec2-ebs-coherent-dma`, `--network-device ena-vfio --ec2-ena-coherent-dma`, `--root-device gce-nvme-vfio --gce-nvme-coherent-dma`, `--network-device gvnic-vfio --gce-gvnic-coherent-dma`. Each requires its device and TCG. Within a provider, the mediated devices share one serialized qtest writer and one QEMU process fence.
- Report checks: any independent device without mediation under TCG adds `tcg-shared-dma-coherency` (unsupported). Any mediated option adds `tcg-mediated-dma` (unsupported), stating the identity-mapped guest DMA requirement and that atomic publication, reset under load and full device compatibility are not established. Ambiguous DMA or unsafe reset stops the VM.
- Fail-stop rule: an ambiguous or failed qtest write, an unmap while any guarded write is in flight (the fence is temporal, not address-based: the guard cannot map an IOVA lease to the guest-physical range qtest writes), register-queue exhaustion, an asynchronous worker error, or a reset with pending work stops and reaps QEMU before the DMA mapping lease is released. Closing the socket alone does not prove QEMU discarded a write it already received.
- The qtest writer and the Azure broker apply a five-second deadline (`qtestWriteTimeout`) that covers waiting for the serialization gate or lease as well as the transfer. A wait that expires before acquisition leaves the connection usable.
- Azure x64: `worker-memory=on` is a private plugin diagnostic, not a public option. Its JSON result carries `shared_ram_coherency_warning`. Direct atomic and overlay writes are not mediated.
- Guest evidence is TCG only: Debian 12 ARM64 (EC2 and GCE), NetBSD 11.1 ARM64 (EC2 and GCE NVMe), NetBSD 11.1 amd64 (EC2), Debian 12 and NetBSD 11.1 x86-64 (Azure private mode, mostly one vCPU).

## Details

### Diagnostic progression (ARM64, NVMe)

- `TestTCGExternalDMACodeCoherency`: an original bare-metal ARM64 guest plus `DMASpace` shows the hazard and the qtest contrast. This establishes a hazard, not the sole cause of the NetBSD GCE NVMe reboot failure (see [gce-storage-identity-and-nvme.md](./gce-storage-identity-and-nvme.md)). A small-TCG-translation-cache experiment timed out on initial boot and was inconclusive.
- `TestTCGVFIOQTestReentry`: a project-authored ARM64 guest against the vfio-user PCI fixture and qtest. A qtest write completed while an isolated posted BAR write was in progress. It timed out while a non-posted BAR write or BAR read was pending, or when a posted BAR write was immediately followed by a synchronous read. Waiting for qtest DMA inside the serial device request handler is therefore ruled out. An asynchronous control (handler returns, worker issues the write later, the following BAR read is answered) completed. It shows scheduling only.
- `DMASpace.WriteSharedGuestWith` checks write permission and holds a shared mapping lease until a mediated write ends. Tests cover invalid ranges, read-only and nonshared mappings, and unmap waiting. The address remains an IOVA, so the caller must establish a safe physical translation.
- `QTestMemoryWriter`: a dedicated qtest physical-memory writer with serialized bounded chunked transfers, notification handling, cancellation, and connection shutdown after a failed or ambiguous response. The coherency reproducer verifies a 45,000-byte multi-chunk transfer and executes the updated instruction.
- `MediatedDMAGuard`: a guarded write that has not started while an unmap is in progress waits for the unmap to finish (it held no lease, so it cannot delay it) and then re-checks its mapping. If an unmap finds a write in flight, or a write fails ambiguously, it closes qtest and calls a caller-provided stop that must terminate and reap QEMU before the lease is released. All writes and unmaps must use the guard. Idle unmap and translation failure do not stop the guest. `TestTCGMediatedDMAUnmapStopsQEMU` uses a proxy that withholds QEMU's acknowledgement. A concurrent unmap makes the guard reap real QEMU before it releases the lease or completes the unmap, and the guest RAM write is verified.
- Ordered NVMe register worker: owns the controller, queues bounded register writes in order, and serves reads from the last published snapshot without waiting for blocked DMA. It offers a nonblocking idle reset. A reset while a write is pending returns a fatal busy error so the transport stops the guest instead of acknowledging an unsafe reset. A private deferred-IRQ-reset capability clears interrupts when a disable is applied, not when it is queued.
- `TestTCGMediatedNVMeReadCode`: real NVMe controller, ordered handler, guarded writer and real ARM64 TCG QEMU. The test reads a sector of instructions into already-executed RAM. Direct DMA ran the old code and guarded DMA the new, on both the installed and project-built QEMU. The host drives the register handler (no vfio-user PCI).
- `TestTCGVFIOUserMediatedNVMeRead`: a bare-metal ARM64 guest through QEMU's actual vfio-user PCI transport. Direct DMA printed `11`, mediated `12`. After QMP `system_reset` (reset observed at the device), mediated printed `1212`.
- `ServeMediated` (`internal/nitro/ebsvfio`) adds explicit guest-physical translation, fail-stop QEMU teardown, asynchronous worker error propagation, guarded unmap and reset observation. The register queue went from 128 entries (filled by NetBSD, correctly stopping QEMU) to 4096, with peak-depth and full-queue counters. This is a capacity adjustment, not a protocol-safe backpressure or coalescing design.
- CC readback: Debian's NVMe driver read CC after a configuration write and got the old snapshot, then issued an invalid enable. The worker returns the latest accepted CC write. Other registers still use completed-write snapshots, with no general read-after-write ordering. Validation failures remain fatal.

### gVNIC mediation

- An ordered gVNIC register worker queues MMIO writes without waiting for DMA. Configuration readback reflects accepted writes, and other reads use completed snapshots. Reset is rejected while work is pending or packet processing owns the device lock. Close waits for in-flight DMA, and a timed-out close does not release device resources. A full queue or asynchronous failure is fatal.
- First real Debian 12 ARM64 TCG boot (mediated gVNIC, GCE SCSI) reached userspace, then logged RX sequence-number errors, repeated NIC resets and finally an invalid-queue doorbell failure. Replacing four-byte qtest writes with one single-word command did not help and was removed.
- Root cause found by RX tracing: fragmented-packet publication let the first descriptor become visible while continuation descriptors were still being written. Mediated DMA widens this window. The RX queue prepares the full chain and publishes completions in reverse order, so the first descriptor becomes visible last. Sequence numbers and ring advancement follow packet order, and retry state preserves published continuations. This fix applies to the direct and mediated paths.
- Results after the fix (Debian 12 ARM64, TCG): boot and reboot with metadata, persistent data, host key, boot ID and source checks. Two runs with a 16 KiB SSH command per boot (TCP segmentation means this does not prove jumbo frames). 9000-byte ICMP workloads of four and 32 echoes per boot (the latter recorded 64 jumbo frames from the guest and 100 toward it). Combined NVMe and gVNIC sharing one writer and fence, with 32 echoes per boot plus a concurrent 64 KiB write/flush/evict/read-back disk loop that had to progress during traffic (64 from the guest, 96 toward it).

### EC2 mediation

- The ENA ordered worker keeps MMIO reads available while a readless-register DMA response is blocked. Otherwise it follows the gVNIC rules. The ENA endpoint uses guarded writes. Debian 12 ARM64 TCG booted and rebooted with mediated ENA and independent EBS (EBS still direct) in four runs. Two checked ENA PCI identity and token-based metadata on both boots. One ran eight 9000-byte echoes per boot (16 jumbo frames from the guest, 46 toward it).
- `ServeMediated` gained the Nitro EBS identity. Combined EBS and ENA (Debian 12 ARM64, two boot/reboot runs): EBS/ENA PCI identities, EBS model and root, IMDS token metadata, persistence, host key, boot IDs, 32 jumbo echoes per boot during the concurrent disk loop (64 from the guest, 98 toward it).
- NetBSD 11.1 ARM64 (pre-expanded image, both mediated): DHCP on ENA, metadata. Five same-process reboot runs checked DHCP, gateway, root-mapping metadata and the persisted marker each boot, and three of them passed with 9,001-byte traffic (four jumbo frames each way). The fixture installs the metadata route manually. A four-vCPU NetBSD ARM64 run required all CPUs online on both boots.
- NetBSD 11.1 amd64 (both mediated, traced Nitro UEFI handoff): two online CPUs, DHCP, metadata, and recovery after two ENA down/up cycles (fixture reinstalls the route). See [nitro-lapic-handoff-and-uefi-chainloader.md](./nitro-lapic-handoff-and-uefi-chainloader.md).
- Device detail is in [nitro-ena-device.md](./nitro-ena-device.md) and [nitro-ebs-nvme-device.md](./nitro-ebs-nvme-device.md).

### Shared guard hardening

- Shared-writer failure holds every device's DMA lease until QEMU exits (`TestSharedMediatedWriterFailureFencesBothDevices`). Cleanup before QEMU starts is tested.
- Concurrent failure: a second write or unmap that meets an already-failed guard joins the in-progress stop-and-reap before returning `ErrMediatedDMAStopped`. Before this, it could return while QEMU was still being stopped.
- Unmap validation: frame shape and exact mapping presence are checked before the guard pauses DMA or stops the guest. Malformed and nonexistent ranges get EINVAL and ENOENT replies on ENA, gVNIC and NVMe, and the session continues (`RejectedDMAUnmapErrno`). Rejection classification cannot mask a joined fail-stop or a later unmap failure. A retained mapping still triggers fail-stop when DMA is active, including while draining. Posted requests stay fatal-on-error because no reply is possible.
- Regression evidence after these changes (Debian 12 ARM64, mediated storage and network, concurrent I/O and jumbo, reboot): EC2 98/64, 106/64 and 112/64 jumbo frames sent/received across reruns. GCE 42/8, 48/8 and 52/8. GCE also passed two gVNIC reopen cycles with mediated devices.

### Azure x64 private worker mode

- The Azure diagnostic interrupt bridge holds an exclusive lease on its single qtest stream, so memory writes and interrupts never interleave within a multi-part write. Interrupt commands accept only an exact successful acknowledgment. Malformed responses, I/O errors and in-flight cancellation close (poison) the stream, and malformed register reads do too.
- The worker memory service validates sequential bounded requests against the 2 GiB x86 RAM layout, acknowledges only completed writes, rejects replay, and on failure calls a synchronous stop-and-reap. Runner shutdown ordering: parent cancellation does not close an accepted worker connection while QEMU is alive. On a write error the service asks the runner to stop QEMU and waits for exit before returning. EOF or reset during guest restart is expected only after a reset event or QEMU exit.
- Plugin `worker-memory=on`: writes from the independent pump thread's general guest-memory callback go over a bounded Unix stream (`POUF_MSVM_X64_MEMORY_SOCKET`, `worker-memory.sock`). vCPU callbacks, overlay replacement and atomics keep their direct paths.
- Overlay reservation: the worker reserves its target range under the overlay lock, releases the lock before waiting for qtest, and clears the reservation afterward. SynIC, hypercall and VP-assist transitions intersecting a reserved range fail the diagnostic, while disjoint ones proceed. An ambiguous write marks memory state unusable.
- QEMU's qtest trace is disabled for the bridge, because mediated payloads otherwise flood diagnostics.
- Results (TCG, 2 GiB, source preserved): Debian 12 to Azure cloud-init with one vCPU (about 31,000 mediated writes and 3,860 to 3,880 interrupt writes per run). NetBSD 11.1 with the serial-enabled image to login with gateway, metadata and host-to-guest checks (about 41,400 writes, 9,860 interrupts). NetBSD continuation through two resets with persisted state and the same metadata VM ID, before and after the shutdown-ordering and rebuilt-bundle (QEMU 11.1.3) changes. Private two-vCPU Debian 12 runs with concurrent CPU-pinned disk and metadata traffic: 68,315 and later 76,520 mediated writes. SMP context is in [azure-x64-smp-investigation.md](./azure-x64-smp-investigation.md) and [azure-x64-msvm-firmware-and-runner.md](./azure-x64-msvm-firmware-and-runner.md).
- NetBSD timeouts in private mode (60,212 and 61,101 mediated writes, no login) used the unmodified `pouf-netbsd-11.1-amd64-live.raw` instead of `pouf-netbsd-11.1-serial-live.raw`. Matched direct controls also stopped after the loader's module warnings, so these are a fixture mismatch, not a mediated-memory regression.

## Files

- `internal/vfiouser/dma_linux.go` - `DMASpace`, `WriteSharedGuestWith`.
- `internal/vfiouser/qtest_memory_linux.go` - `QTestMemoryWriter`, `qtestWriteTimeout`.
- `internal/vfiouser/mediated_dma_linux.go` - `MediatedDMAGuard`, `ErrMediatedDMAStopped`, `RejectedDMAUnmapErrno`.
- `internal/qemu/process_fence.go` - QEMU process fence.
- `internal/qemu/run.go`, `internal/qemu/config.go` - coherent-DMA options, validation and report checks.
- `internal/nitro/nvme/register_worker.go` - ordered NVMe register worker.
- `internal/nitro/ebsvfio/mediated_linux.go` - `ServeMediated` (EBS and GCE NVMe).
- `internal/gce/gvnicvfio/register_worker_linux.go`, `internal/gce/gvnicvfio/server_linux.go` (`ServeNetworkMediated`) - gVNIC mediation.
- `internal/gce/gvnic/rx.go` - reverse-order RX chain publication.
- `internal/nitro/enavfio/register_worker_linux.go`, `internal/nitro/enavfio/server_linux.go` (`ServeNetworkMediated`) - ENA mediation.
- `internal/msvmx64/external_msi_linux.go` - Azure qtest broker, worker memory service and bridge. `internal/msvmx64/run.go` - `worker-memory=on` wiring, `shared_ram_coherency_warning`.
- `internal/qemu/testdata/tcg_plugin_vmbus_probe.c` - plugin side of `worker-memory=on` and the overlay reservation.
- `internal/vfiouser/testdata/tcg_dma_cache_aarch64.s`, `internal/nitro/ebsvfio/testdata/tcg_nvme_dma_arm64.s`, `internal/nitro/ebsvfio/testdata/tcg_vfio_nvme_arm64.s` - bare-metal guest fixtures.

## Test Coverage

- `POUF_TEST_TCG_DMA_QEMU=/path/to/qemu-system-aarch64 go test ./internal/vfiouser -run '^TestTCGExternalDMACodeCoherency$' -v` (needs GNU cross-binutils). `TestTCGMediatedDMAUnmapStopsQEMU` is in the same file.
- x86 control: `TestTCGX86ExternalDMACodeCoherency` (`POUF_TEST_TCG_X86_DMA_QEMU`, `POUF_TEST_TCG_X86_DMA_FIRMWARE`). Azure broker control: `TestExternalQtestBrokerTCGCodeCoherency`.
- `TestTCGVFIOQTestReentry` (`internal/qemu`, `POUF_TEST_TCG_VFIO_QEMU`). `TestTCGMediatedNVMeReadCode` (`POUF_TEST_TCG_DMA_QEMU`). `TestTCGVFIOUserMediatedNVMeRead` and `TestTCGNetBSDMediatedNVMeReboot` (`POUF_TEST_TCG_VFIO_QEMU`).
- Guard and writer unit tests: `TestMediatedDMAUnmapStopsGuestBeforeReleasingLease`, `TestMediatedDMAFailureKeepsLeaseUntilGuestExit`, `TestMediatedDMAFailedOperationsWaitForGuestExit`, `TestMediatedDMAInvalidUnmapDoesNotStopActiveWrite`, `TestMediatedDMAUnmapFencesDrainingMapping`, `TestRejectedDMAUnmapErrnoNeverMasksFailStop`, `TestQTestMemoryWriterBoundsSharedWait`, `TestQTestMemoryWriterSerializesConcurrentDevices`, `TestProcessFenceStopsAndWaitsForProcess`.
- Endpoint tests: `TestServeMediatedResetAndDisconnect`, `TestMediatedWorkerIdentifyAndRegisterHandler`, `TestMediatedEndpointDisconnectAndAsyncFailure`, `TestMediatedControlUnmapStopsBeforeDMARelease`, `TestRegisterWorkerBlockedDMAAndReset`.
- Azure: `TestWorkerMemoryServiceStopsBeforeReturningOnFailure`, `TestWorkerMemoryBridgeKeepsConnectionUntilGuestReaped`, `TestWorkerMemoryBridgeStopsRealQEMUOnTransportFailure`, `TestExternalQtestBrokerBoundsLeaseWait`, `TestExternalQtestCanceledCommandPoisonsStream`, `TestExternalQtestMalformedReadPoisonsStream`.
- GCE guest: `TestGCEVFIOARM64RebootIntegration` with `POUF_TEST_GCE_REBOOT=1`, `POUF_TEST_GCE_VFIO_REBOOT=1`, `POUF_TEST_GCE_COHERENT_NVME`, `POUF_TEST_GCE_COHERENT_GVNIC`, `POUF_TEST_GCE_MEDIATED_JUMBO`, `POUF_TEST_GCE_MEDIATED_JUMBO_PACKETS`, `POUF_TEST_GCE_MEDIATED_STRESS_IO`. EC2 guest: `TestEC2VFIOARM64Reboot` and the NetBSD runner tests in `internal/qemu/ebs_vfio_runner_integration_test.go` (`POUF_EC2_MEDIATED_EBS`, `POUF_EC2_MEDIATED_ENA`, `POUF_EC2_MEDIATED_JUMBO`, `POUF_EC2_MEDIATED_STRESS`).

## Pitfalls

- A successful guest boot does not establish DMA coherency, including on first boot. Keep the `tcg-shared-dma-coherency` check for any non-mediated independent device.
- Never wait synchronously for qtest DMA inside the vfio-user request handler, because pending non-posted BAR accesses deadlock it. A QEMU-initiated unmap that waits synchronously for an outstanding mediated write could also block qtest.
- Mediated DMA requires identity-mapped guest DMA. IOVA-to-physical translation under an IOMMU is not supported.
- Snapshot register reads do not give read-after-write visibility (CC is the only exception), and write validation can fail asynchronously. Both must stay fatal.
- The 4096-entry register queue is bounded capacity. Exhaustion stops the guest instead of applying backpressure.
- Race-enabled runner attempts with the network stack timed out in first boot from race-runtime CPU cost (see [gce-storage-identity-and-nvme.md](./gce-storage-identity-and-nvme.md)). Use `GOMAXPROCS=4` without the race detector for guest runs, and race-test the components separately.
- Azure: the native partition wrapper and partition tick hold mutexes while device callbacks can wait for mediated I/O. The lease deadline bounds that failure but does not remove every lock cycle. Overlapping overlay transitions fail rather than retry. Two-vCPU passes are single runs and do not support SMP claims, and the public runner stays single-vCPU.
- Check the NetBSD image variant (serial-enabled vs live) before reading a timeout as a regression.

## Sources

- `### Experimental GCE NVMe persistent disk` (coherency, qtest, guard, worker and composition parts)
- `### gVNIC mediated-DMA prerequisite`
- `### ENA mediated-DMA prerequisite`
- `### Mediated EC2 EBS and ENA`
- `### x86 TCG shared-memory code coherency control`
- `### Azure qtest transport prerequisite`
- `### Private Azure worker mediated writes`
- `### Azure mediated-write overlay reservation`
- `### Azure worker channel shutdown ordering` (mediated-write channel parts)
- `### Azure qtest stream failure handling and bundle rebuild` (protocol and guest-check parts)
- `### EC2/GCE shared DMA writer deadline`
- `### Concurrent mediated DMA failure fence`
- `### Mediated unmap request validation`
- `### Azure mediated two-vCPU recheck` (mediated-write parts)
