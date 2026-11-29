# vfio-user Transport and External MSI

## Summary

Pouf hosts PCI device models (ENA, EBS NVMe, gVNIC) outside QEMU through QEMU's `vfio-user-pci` client and a project-written Linux Go vfio-user server stack in `internal/vfiouser`. The stack covers framing, version negotiation, DMA, eventfd interrupts, MSI-X state and pending bits. The same stack supplies an external programmable MSI endpoint. The private Azure x64 two-vCPU worker uses that endpoint (or direct qtest MSI writes) to deliver Hyper-V SynIC interrupts from a host thread, which made repeatable two-vCPU Debian boots possible. These are test-scope transports: qtest-programmed PCI routes and qtest MSI writes are diagnostics, not production interrupt delivery.

## Key Facts

- The bundled x86-64 and ARM64 TCG QEMU binaries expose `vfio-user-pci`. The Go server negotiates version 0.0. It requires the client to offer `max_dma_maps`, because the implicit protocol default of 65535 exceeds the supported mapping table.
- There are two DMA modes. Message-based DMA goes over the socket and pauses the VM in the TCG control. Shared-memory DMA uses descriptors that QEMU supplies only when guest RAM is a shared memfd. Synchronous message DMA on the same socket during an MMIO callback is unsafe. The EBS control peer forbids outbound calls and needs shared DMA or a separate DMA peer.
- The optional twin-socket handshake is implemented and unit-tested. Neither bundled TCG client offered it, so they use the single-socket fallback.
- On masks, QEMU (tested client 11.1.3) handles MSI-X table writes locally. Once a vector has an assigned eventfd, QEMU masks it client-side. It sends neither the remasked table write nor a vfio-user `MASK` action to the backend. Pending-bit fidelity is therefore partial: PBA bits are correct only for interrupts the backend relay retains.
- The external MSI endpoint returns `ENXIO` for a signal before eventfd assignment, rather than queuing against a future route. The dispatcher holds one route until the matching acknowledgement and rejects stale or reused IDs.
- The private worker became the sole VMBus tick owner after handoff. With it plus external MSI, Debian 12 amd64 and NetBSD 11.1 amd64 two-vCPU TCG guests passed boot, metadata and network checks many times. The PCI route programming is not synchronized with guest PCI configuration, and RAM overlays still do not quiesce vCPUs or DMA.
- `POUF_TEST_MSVM_X64_DIRECT_MSI=1` injects each VP's MSI through qtest with no PCI MSI-X device, which avoids the guest PCI configuration race. It remains private, and the public Azure x64 runner stays single-vCPU.

## Details

### Transport feasibility under TCG

- **Identity and DMA control.** An original Go fixture negotiated the protocol, supplied an inert PCI configuration space, and checked device identity through QMP on x86-64 and ARM64. A qtest control enabled bus mastering. The external fixture then wrote and read guest RAM via protocol messages, with independent qtest verification in both directions.
- **MSI control.** A second control exposed one MSI vector and received its eventfd over the Unix socket. It signaled after an x86 two-vCPU synthetic guest enabled its local APIC and halted the BSP. PCI configuration, including bus mastering, was programmed after firmware startup, and the guest's interrupt counter advanced. It does not establish ARM64 MSI, Hyper-V SINT injection or guest-driver I/O.
- **Reference.** The [vfio-user specification](https://www.qemu.org/docs/master/interop/vfio-user.html) defines separately hosted PCI devices, memory access and event-based interrupts. That gives a route for the Go ENA and gVNIC models without embedding them in QEMU. It provides no Hyper-V synthetic interrupt path by itself.

### Connection (`Peer`)

- **Framing.** Bounded framing and concurrent request/reply multiplexing in both directions, matched by message ID. Unix descriptor passing uses close-on-exec. Remote errno is propagated.
- **Cancellation.** A canceled call keeps its ID until the late reply arrives. Canceling during a possibly partial write closes the connection. Closing the peer closes queued descriptors and unblocks pending calls.
- **Owner duty.** The owner must keep servicing incoming commands while waiting for DMA replies or unmaps.
- **Request backpressure.** The EBS control peer applies bounded socket backpressure instead of closing on a full queue, after a four-core race run exhausted the request queue. On that socket it forbids outbound calls, so their replies cannot block, and message DMA on it fails explicitly.

### DMA space

- **Mapped-range tracking.** Mapped ranges are tracked with permissions. Overlaps and out-of-range accesses are rejected.
- **Drain and unmap.** In-flight transfers drain before an exact unmap or shutdown. Canceling an in-flight operation closes the peer before the mapping lease is released.
- **Shared descriptors.** Client-supplied shared-memory descriptors are mapped and accessed directly, and unmap waits for active accesses. The client must keep the backing file size until unmap completes.
- **Verified by TCG controls.** On x86-64 and ARM64, QEMU supplies a descriptor when RAM uses a shared memfd.
- **Elsewhere.** Mediated (qtest-written) DMA and the TCG code-coherency limit of direct shared writes are in [tcg-dma-coherency-and-mediated-dma](./tcg-dma-coherency-and-mediated-dma.md).

### Interrupts, MSI-X and pending bits

- **`IRQSet`.** An eventfd set for one MSI or MSI-X index. It duplicates and owns nonblocking descriptors and handles replacement, deassignment, software trigger and disable-all. Signaling is serialized with teardown.
- **`MSIX` model.** Per-vector and function masks, PBA reporting, and a retry when an eventfd becomes available.
- **`IRQRelay`.** Retains and coalesces events while no eventfd is assigned. It supports the `DATA_NONE` and `DATA_BOOL` `MASK`/`UNMASK` actions of [`VFIO_USER_DEVICE_SET_IRQS`](https://www.qemu.org/docs/master/interop/vfio-user.html#vfio-user-device-set-irqs). A masked vector keeps and coalesces interrupts even with an assigned eventfd, and its pending bit stays visible until unmask delivers it. Software-trigger actions respect masks.
- **PBA in endpoint BARs.** The independent ENA, EBS and gVNIC endpoints expose relay-retained interrupts in their MSI-X PBA when no eventfd is assigned. Partial reads and reads spanning the PBA boundary are supported. Reads do not acknowledge.

Observed PBA behavior (x64 TCG, three race-enabled repetitions each):

| Sequence | Guest-visible PBA | Delivery |
|----------|-------------------|----------|
| Vector masked before eventfd assignment, then an ENA admin completion | Bit set | Unmask assigns the eventfd, clears the bit, and wakes the halted guest |
| Eventfd assigned, then the vector masked | Zero, because QEMU keeps the eventfd and the backend never sees the mask | Deferred until unmask |
| Same with the endpoint advertising maskability | Zero; no table write or `MASK` action reaches the backend | Deferred until unmask |

**Ubuntu ENA observation.** With non-shared RAM, an Ubuntu Azure cloud image obtained a DHCP lease over `ena-vfio`. QEMU then logged a vfio-user MSI-X eventfd setup timeout, and the guest never reached login. With shared-memfd RAM, no timeout appeared in the 5 s before the test stopped. Neither run proves the cause; same-socket bidirectional DMA blocking IRQ setup is a candidate. The ENA, EBS and gVNIC endpoint details are in [nitro-ena-device](./nitro-ena-device.md), [nitro-ebs-nvme-device](./nitro-ebs-nvme-device.md) and [gce-gvnic-device](./gce-gvnic-device.md).

### External programmable MSI endpoint and dispatcher

- **Interrupt endpoint.** `InterruptEndpoint` exposes one MSI eventfd. `NewMSIXInterruptEndpoint` exposes up to 512 MSI-X entries with independent eventfds and read-only capability fields. Reset releases the old descriptor and does not replay across routes. Signal, reconfiguration and close are serialized, but the VM owner must synchronize PCI route changes against in-flight interrupts. The endpoint provides no SynIC acknowledgement or scheduling.
- **Route-change control.** A two-vCPU x86-64 TCG control programmed vector `0x51` through qtest and signaled after the BSP halted. It then reprogrammed the MSI data to `0xf3` and signaled again. The guest handled `0xf3` while `0x51` was still in service; the higher priority is the evidence of the changed route.
- **`InterruptDispatcher`.** A bounded asynchronous queue. It holds a single route until the active request's acknowledgement and serializes completion with the next route change. It rejects early, duplicate, stale or reused IDs, enforces queue limits, and reports delivery failure to the owner. In the synthetic control, the test supplies the acknowledgement after observing guest memory.

### Private Azure x64 worker bridge

**Wiring.**

- The plugin sends AutoEOI requests to the dispatcher over a nonblocking Unix packet channel (`interrupt_channel_linux.go`).
- After the guest kernel starts, a host worker ticks VMBus independently of vCPU idle callbacks (plugin marker `pouf experimental independent VMBus pump enabled`), and the endpoint injects each MSI.
- The plugin acknowledges after its AutoEOI callback.
- A protocol failure or malformed packet cancels the guest.

**Fixes found while bringing it up.**

1. **Backward timestamps.** A hypercall still invoked the old vCPU-owned pump concurrently, which made VMBus timestamps go backward. The worker is now the sole tick owner after handoff.
2. **57-bit high half.** After the first Debian login (30,227 external MSIs), a repeat hit an invalid opcode at a VMBus hypercall on a 57-bit high-half address. That address was below the former 48-bit cutoff. Alias and hypercall checks now cover the 57-bit high half. Executable hypercall-overlay writes use the vCPU-context memory API instead of the shared-file path. One subsequent pass does not prove the exact cause of the fault.
3. **Kernel-fault markers.** Linux boot controls now reject kernel invalid-opcode, panic, BUG, protection-fault and oops markers seen before completion.
4. **Message-page address.** SynIC diagnostic readers use an atomically published message-page address. A failed transition keeps the prior address.

**Route variants.** All of these are private, gated by the env vars below, and Q35-only where stated.

- **Single MSI route.** One route is rewritten through qtest for every interrupt.
- **Fixed MSI-X routes.** With `POUF_TEST_MSVM_X64_FIXED_MSIX=1`, one entry per VP/vector is programmed once and reused. Initial BAR placement and first-time table programming still go through uncoordinated qtest at a fixed MMIO address.
- **Q35 ECAM programming.** With `POUF_TEST_MSVM_X64_Q35_MSI=1`, a single ECAM write programs the endpoint, avoiding the shared CF8/CFC selector. This mode requires 2 GiB, synthetic storage, fixed MSI-X and the worker.
  - The Q35 firmware configuration includes a project-authored motherboard-resource table reserving ECAM `0xb0000000..0xbfffffff` (`q35_ecam_reservation.asl`). Before it existed, Linux reported it could not use extended configuration. With it, Linux reports the window reserved and extended configuration supported. The public Q35 NVMe guest read four bytes at offset `0x100` of its 4096-byte config file.
  - A private motherboard resource reserves the bridge's MSI-X BAR `0xf0000000..0xf0003fff` (`q35_msi_reservation.asl`). Linux shows it as `pnp 00:03` in `/proc/iomem`. It keeps the range out of guest allocation and does not stop reprogramming.
- **Readback and rechecks.** Endpoint identity is checked before any configuration write. BAR, command and MSI-X enable are read back after setup, and each new route is read back before first signaling. Each active route is rechecked every 1,024 deliveries (identity, BAR, command, enable, table entry), and a change fails the run. This detects reconfiguration and does not prevent it.
- **PCIe expander (rejected).** Synthetic controls worked, but Debian scanned the expander as a peer bus despite an ACPI root bus range of 0 to 127. It enumerated the endpoint on bus `0x81` and reported resource conflicts, so the expander was removed from the runner.
- **Direct MSI.** With `POUF_TEST_MSVM_X64_DIRECT_MSI=1`, the selected VP's MSI goes through qtest with the same request/acknowledgement dispatcher and no PCI device. It requires external MSI and the worker, without fixed MSI-X or Q35.

### Acknowledgement and shutdown ordering

- **Deferred acknowledgement.** The plugin's acknowledgement send is nonblocking and can return `EAGAIN` while the delivered interrupt still owns the VP slot. A deterministic saturation test showed this. With the worker, the token is marked awaiting acknowledgement and the worker retries. The slot stays occupied, and repeated callbacks issue no second EOI. Without the worker, backpressure fails explicitly. Channel errors, token changes and backpressure have distinct diagnostics.
- **Request publication.** A request used to publish its pending VP token before taking the channel lock. A callback could see the token before its ID existed, take it for a firmware-path interrupt, and free the slot. The token reservation, the ID and the nonblocking send now happen under the callback's lock. A failed send rolls back both.
- **Bridge lifetime.** The bridge used to inherit runner cancellation, which closed the socket while QEMU could still run guest callbacks. It now lives until QEMU is reaped and is closed explicitly before collecting results. Failures reported before the stop remain fatal. A blocked qtest request is interrupted on shutdown without reporting failure.
- **Generic acknowledgement error.** Debian failed twice with a generic "external MSI acknowledgement" error: once in a concurrent run (38,361 deliveries) and once before the lifetime fix (44,299). The generic message predates the specific diagnostics, so the cause cannot be determined retrospectively. The shutdown ordering is a possible contributor, not a proven one.

### Two-vCPU guest outcomes with the bridge

All runs are Azure x64 TCG with MSVM firmware and StorVSP/NetVSP, and every source image was unchanged.

| Variant | Debian 12 amd64 | NetBSD 11.1 amd64 |
|---------|-----------------|-------------------|
| Worker plus single MSI route | Login (30,227), then cloud-init passes after the 57-bit fix (three runs) | Gateway, VM ID, host-to-guest probe |
| Fixed MSI-X | Cloud-init and network, 2 routes, 39,745 deliveries | Metadata and network, 1 route, 9,852 |
| Q35 ECAM | 39,139 and 38,276 deliveries; passes with reservations reported | — |
| MSI-X BAR reservation | 48,318 | 10,473, including `hvn0` restart |
| Readback | 44,540 (alone); one concurrent run failed with an acknowledgement error | 10,190 |
| Deferred acknowledgement | 38,335 | 10,289 |
| Request publication | 48,373 | One 10-minute timeout during `hvn0` restart (unmarked). Later runs passed, including 5 restarts (12,292 deliveries) and 20 restarts (19,463 deliveries, 21 metadata requests) |
| Route rechecks plus lifetime fix | 40,158, 41,637 and 38,514 | 10,286 |
| Direct MSI | Cloud-init and network; `POUF_TEST_MSVM_X64_SMP_IO=1` CPU-pinned I/O passed twice | Login and network |

These are individual boot checks. They do not prove general SMP safety, safe concurrent guest PCI configuration, overlay quiescence, or full MSI-X PBA fidelity. The NetBSD `hvn0` hang was intermittent and its cause is not identified. The broader SMP history is in [azure-x64-smp-investigation](./azure-x64-smp-investigation.md).

### Specification and reference sources

- Intel's [Quark UEFI firmware writer's guide](https://cdrdv2-public.intel.com/841300/quark_uefi_firmwarewg_330236_003.pdf): motherboard-resource reporting followed by the ECAM reservation table.

## Files

- `internal/vfiouser/` (Linux-only):
  - [`peer_linux.go`](../../../internal/vfiouser/peer_linux.go): connection, multiplexing, descriptor passing, backpressure.
  - [`version_linux.go`](../../../internal/vfiouser/version_linux.go): `NegotiateServer` and `NegotiateServerWithDMA` (twin socket).
  - [`dma_linux.go`](../../../internal/vfiouser/dma_linux.go): `DMASpace`, message and shared DMA.
  - [`irq_linux.go`](../../../internal/vfiouser/irq_linux.go): `IRQSet`.
  - [`msix_linux.go`](../../../internal/vfiouser/msix_linux.go): MSI-X table, masks, PBA.
  - [`irq_relay_linux.go`](../../../internal/vfiouser/irq_relay_linux.go): retention, coalescing, `MASK`/`UNMASK`.
  - [`interrupt_endpoint_linux.go`](../../../internal/vfiouser/interrupt_endpoint_linux.go): external MSI and MSI-X (512) endpoint.
  - [`interrupt_dispatch_linux.go`](../../../internal/vfiouser/interrupt_dispatch_linux.go): acknowledged route dispatcher.
  - [`interrupt_channel_linux.go`](../../../internal/vfiouser/interrupt_channel_linux.go): plugin request/acknowledgement packet channel.
- [`internal/msvmx64/external_msi_linux.go`](../../../internal/msvmx64/external_msi_linux.go): private bridge (fixed MSI-X, Q35 ECAM, direct MSI, readback and 1,024-delivery recheck, lifetime). [`internal/msvmx64/external_msi_other.go`](../../../internal/msvmx64/external_msi_other.go): non-Linux stub.
- [`internal/msvmx64/testdata/q35_ecam_reservation.asl`](../../../internal/msvmx64/testdata/q35_ecam_reservation.asl) and [`internal/msvmx64/testdata/q35_msi_reservation.asl`](../../../internal/msvmx64/testdata/q35_msi_reservation.asl), with the compiled `internal/msvmx64/q35_ecam_reservation.aml` and `q35_msi_reservation.aml`.
- [`internal/qemu/testdata/tcg_plugin_vmbus_probe.c`](../../../internal/qemu/testdata/tcg_plugin_vmbus_probe.c): plugin side (external MSI socket, worker pump thread, deferred acknowledgement, token publication).
- Endpoint users: [`internal/nitro/enavfio/`](../../../internal/nitro/enavfio/), [`internal/nitro/ebsvfio/`](../../../internal/nitro/ebsvfio/), [`internal/gce/gvnicvfio/`](../../../internal/gce/gvnicvfio/), and runner glue in [`internal/qemu/ena_vfio_linux.go`](../../../internal/qemu/ena_vfio_linux.go), [`internal/qemu/ebs_vfio_linux.go`](../../../internal/qemu/ebs_vfio_linux.go) and [`internal/qemu/gvnic_vfio_linux.go`](../../../internal/qemu/gvnic_vfio_linux.go).

## Test Coverage

- **Unit tests** in `internal/vfiouser`:
  - `TestConcurrentCallsAndDescriptorOwnership`, `TestCanceledCallDiscardsLateReply`, `TestRequestBackpressurePreservesBurstAndDisablesCalls`
  - `TestNegotiateServer`, `TestNegotiateTwinSocketCarriesIndependentDMA`, `TestNegotiateTwinFallback`
  - `TestDMAMappingPermissionsAndUnmapWait`, `TestDMASharedUnmapWaitsForActiveAccess`
  - `TestIRQSetLifecycle`, `TestMSIXMaskPendingAndRetry`
  - `TestIRQRelayExplicitMaskActions`, `TestIRQRelayPendingBARReads`, `TestIRQRelayRetainsAndCoalescesUntilAssignment`
  - `TestInterruptEndpointDoesNotReplayAcrossRoutes`, `TestMSIXInterruptEndpointIndependentRoutes`, `TestMSIXInterruptEndpointCapabilityReadOnlyFields`
  - `TestInterruptDispatcherSerializesUntilAcknowledged`, `TestInterruptChannelOrdersAndAcknowledges`
- **TCG DMA controls:** `TestTCGVFIOUserPCIDMA` in `internal/qemu/vfio_user_integration_test.go`, plus `internal/vfiouser/tcg_dma_integration_test.go` and `tcg_dma_x86_linux_test.go`.
- **TCG interrupt controls:**
  - `TestTCGVFIOUserMSIWakesHaltedBSP`, `TestTCGVFIOUserMSIXWakesHaltedBSP`, `TestTCGVFIOUserMSIXRemaskWakesHaltedBSP`, `TestTCGVFIOUserMSIXMaskableDiagnostic`, `TestTCGVFIOUserENAAdminMSIX`
  - `TestTCGVFIOUserMSIReprogrammedVector`, `TestTCGVFIOUserIndependentMSIXVectors`, `TestTCGVFIOUserMSIXWakesHaltedAP`
  - `TestTCGVFIOUserQ35ECAMMSIX`, `TestTCGVFIOUserQ35ECAMMSIXWakesAP`, `TestTCGVFIOUserQ35ExpanderMSIX`, `TestTCGVFIOUserQ35ExpanderMSIXWakesAP`
  - The journal reports three to five race-enabled repetitions for each.
- **Bridge tests** in `internal/msvmx64/external_msi_linux_test.go`: `TestExternalMSIDirectDelivery`, `TestExternalMSIQ35UsesECAM`, `TestVerifyQ35MSIXRoute`, `TestExternalMSIBridgeRejectsMalformedPacket`, `TestExternalMSIBridgeRemainsLiveWhileRunnerStops` and `TestExternalMSIBridgeCloseInterruptsBlockedQtest`. The acknowledgement saturation and publication-window tests are native plugin tests (`tcg_plugin_device_backends_test.c`, Bazel device-backend test).
- **Private guest tests** (`TestAzureCloudInit` and `TestGuestBoot` in `internal/msvmx64/run_integration_test.go`). Base switches: `POUF_TEST_MSVM_X64_SMP_PROBE=1`, `POUF_TEST_MSVM_X64_SMP_SHARED_RAM=1`, `POUF_TEST_MSVM_X64_SHARED_RAM_IO=1`, `POUF_TEST_MSVM_X64_EXTERNAL_MSI=1` and `POUF_TEST_MSVM_X64_WORKER_PUMP=1`. Then exactly one of:
  - `POUF_TEST_MSVM_X64_FIXED_MSIX=1` (optionally with `POUF_TEST_MSVM_X64_Q35_MSI=1`)
  - `POUF_TEST_MSVM_X64_DIRECT_MSI=1` (optionally with `POUF_TEST_MSVM_X64_SMP_IO=1`)

  Other switches: `POUF_TEST_MSVM_X64_VERIFY_ECAM=1`, `POUF_TEST_MSVM_X64_VERIFY_MSI_RESERVATION=1`, `POUF_TEST_MSVM_X64_VERIFY_GUEST_NETWORK=1`. For NetBSD: `POUF_TEST_MSVM_X64_NETBSD_NETWORK_RESTART=1` with `POUF_TEST_MSVM_X64_NETBSD_RESTART_COUNT=1..20`.

## Pitfalls

- **Advertising maskability does not make QEMU forward masks.** Do not claim PBA fidelity for vectors masked after eventfd assignment.
- **The client must offer `max_dma_maps`.** The server rejects a handshake that omits it.
- **Shared-DMA prerequisites.** Shared DMA needs shared-memfd guest RAM and a stable backing file size. Message DMA must not be issued synchronously on the control socket from inside an MMIO callback.
- **Signals before assignment.** A signal before eventfd assignment fails with `ENXIO` on the external endpoint, while the device relays retain and coalesce it. Do not assume replay after reset.
- **Route ownership.** qtest PCI programming races guest PCI configuration. The ACPI reservations and periodic rechecks reduce and detect that race without removing it. Linux may scan a PCIe expander as a peer bus regardless of the ACPI root bus range.
- **Asynchronous failures must reach the runner.** An earlier deferred-MSI helper timed out silently. Keep bridges alive until QEMU is reaped.
- **Serial-log paths.** A fixed `POUF_TEST_MSVM_X64_SERIAL_LOG` path blocks a repeated test iteration, because the file must not already exist.

## Sources

- `## External PCI transport feasibility under TCG`
- `## Go vfio-user connection` (transport, DMA, handshake, interrupt and backpressure parts)
- `## External programmable MSI endpoint`
- `## Private x64 worker and external MSI experiment` (bridge and worker parts)
- `## Fixed MSI-X routes for the private worker`
- `## Independent endpoint MSI-X retained pending bits`
- `## Explicit vfio-user interrupt masks`
- `## Private Q35 ECAM interrupt experiment`
- `## Q35 ECAM motherboard reservation`
- `## Private MSI-X BAR reservation`
- `## Private MSI-X readback and expander experiment`
- `## Deferred external MSI acknowledgement`
- `## External MSI request publication`
- `## Private MSI-X route rechecks and shutdown ordering`
- `### Azure x64 direct MSI diagnostic`
