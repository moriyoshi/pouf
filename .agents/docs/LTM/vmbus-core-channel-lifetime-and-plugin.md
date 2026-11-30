# VMBus Core, Channel Lifetime and Plugin

## Summary

Pouf's independent Go VMBus engine (`internal/hyperv/vmbus`) implements the host side of contact/offer negotiation, GPADL buffer mappings, channel open/close/reopen, the heartbeat service and the adapter that schedules device services against a bounded control-message queue. It is linked into the QEMU TCG diagnostic plugin and the ARM64 KVM runner through the `cmd/pouf-vmbus-qemu` C archive. Most of its durable knowledge concerns lifetimes and ordering under backpressure (blocked control replies, open-reply receipt, close/release with a full queue, lost heartbeats, overlay aliasing), where each fix is proven by a controlled test and the guest runs serve only as regressions.

## Key Facts

- Supported protocol is VMBus 3.0 (`Version = 3 << 16`, Windows 8.1 protocol) in `internal/hyperv/vmbus/protocol.go`. A version-6 contact, even with the newer client-ID extension, is rejected so the guest retries at 3.0 (`TestExtendedContactFallsBackWithoutConnecting`).
- Non-ring GPADLs may be partial-page and multi-range. Channel rings must be a single, page-aligned range.
- The heartbeat service retries a timed-out negotiation or probe with a new transaction and keeps up to 32 expired requests (`heartbeatExpiredLimit = 32`). Only a timely reply to the current probe restores liveness.
- The adapter keeps stepping already-open services while a control reply is blocked. It gates a new service only on its own channel and open ID. On SynIC-backed adapters it waits until the open reply has left the guest message slot.
- Control-queue reservations: one immediate reply slot for ordinary control requests, none for channel close or release (they produce no reply), and offer requests reserve room for their actual batch under the bus lock.
- An opt-in GPADL/overlay alias guard rejects GPADL or GPA-direct pages that overlap active SynIC, hypercall or VP-assist overlays, in both registration orders. It tracks up to 4,096 guarded direct buffers.
- The x64 runner cancels QEMU as soon as its bounded output contains the plugin fatal marker `pouf VMBus probe failed:`. The marker and its reason (bounded to 1024 bytes) are emitted in one plugin-output call.
- Guest runs listed below are regressions. Unless noted, none of them forced the edge condition. The controlled Go/native tests establish the ordering behavior.

## Details

### Contact and version negotiation

The engine accepts only VMBus 3.0. A guest that offers version 6 with the client-ID extension gets a version-not-supported response and can retry 3.0. A synthetic Hyper-V hypercall/SynIC test checks both responses and the resulting connection. Earlier recovered notes record a firmware probe (private firmware image instrumented with debug breakpoints) in which the firmware negotiated VMBus 3.0, opened StorVSP and read an empty in-memory disk with explicit enabled SynIC state and zeroed overlays. That is not an OS boot or a general interception method.

### GPADL mappings

Partial-page (single-range) GPADLs:
- A non-ring GPADL may hold one bounded byte range that starts and ends within a guest page. It may span noncontiguous PFNs and multiple control messages.
- Pin size and I/O bounds use the advertised byte count, and I/O translates through the first-page offset.
- Channel ring mappings still require whole pages.
- Microsoft documents GPADLs as client-side buffer mappings with offset and length parameters ([`FN_VMB_CHANNEL_CREATE_GPADL_FROM_MDL`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/vmbuskernelmodeclientlibapi/nc-vmbuskernelmodeclientlibapi-fn_vmb_channel_create_gpadl_from_mdl)).

Multi-range GPADLs (`gpadl_multi.go`):
- A declared multi-range GPADL is assembled across header and body messages. The declared PFN count is reserved before fragments are accepted.
- Every range and guest page is validated before the mapping is published. A rejected body leaves the previous state intact.
- A range may begin or end within a page, and distinct ranges may refer to the same page. Repeated pages *within* a single range are rejected.
- Pins expose one range at a time, and the single-buffer pin rejects multi-range mappings. Rings remain restricted to one aligned range.
- NetVSP uses the single-buffer API and does not consume multi-range buffers.

Teardown of a pinned GPADL is deferred until delivery capacity exists (`TestAdapterDefersPinnedGPADLTeardownUntilDeliveryCapacity`). This is referenced by the ARM64 rebind entry as "the GPADL deferred-teardown change".

Guest evidence is limited:
- NetBSD 10.2 Azure TCG regressions (StorVSP root, NetVSP DHCP/metadata, heartbeats, source image unchanged) passed with both the partial-page and the earlier multi-range builds.
- The guest was never observed sending an unaligned or multi-range GPADL.
- The final shared-page refinement is covered by unit tests and TCG contact checks only.

### Channel open, close and the control queue

The adapter (`adapter.go`) multiplexes device services over a bounded control-reply queue. The current behavior is the result of several layered fixes:

1. **Service progress while control delivery is blocked.** The adapter used to stop every service whenever any control reply was queued. It now keeps stepping already-open services when queue capacity exists, and delays creation of new services until their replies are accepted. The heartbeat transport-stall deadline remains in force.
2. **Heartbeat during blocked control delivery.** An established heartbeat channel processes replies and sends probes while an unrelated control reply is blocked, provided the delivery queue has room for its event. A full queue still reports the existing delivery-stall failure at the heartbeat deadline.
3. **Per-channel open gate.** The open gate checks the particular channel and open ID rather than every queued control reply. A newly opened heartbeat or device service can start once its own reply is accepted, even if a later unrelated reply is blocked. Restoring the global gate makes the new tests fail.
4. **Open-reply receipt ordering.** On a SynIC-backed adapter, a newly opened service starts only after its matching open reply has left the guest message slot. A page generation token keeps a remap from looking like receipt: a page change with an unconsumed open reply is rejected, and a consumed receipt is retired before a page change. Sinks without receipt observation keep the acceptance-based behavior. Slot clearance does not prove that the guest finished its open callback. Bypassing the receipt check makes the end-to-end test start the service prematurely.
5. **Close under backpressure.** One immediate reply slot is reserved for ordinary control requests, and none for close or release. A two-slot test fills the queue, checks that a reply-producing request stays unaccepted, closes the channel without dropping queued responses, tears down the GPADL, refills the queue, releases the channel and drains the retained replies. A malformed close is still rejected.
6. **Offer batches.** A repeated offer request fits in one remaining slot when all offers were already sent, and FIFO order is preserved. A larger batch with insufficient room changes neither offer state nor queued responses. The former maximum-batch reservation fails the small-queue test.

Guest regressions for this group, none of which forced a blocked or full control queue:

| Guest | Platform | Outcome |
|---|---|---|
| NetBSD 11.1 | two-vCPU Azure x64 TCG, StorVSP boot | Gateway and metadata over NetVSP |
| NetBSD 11.1 | x64 TCG | Network and metadata recovered after one or two `hvn0` restarts; one run recorded two opens, one close and one reopen |
| NetBSD 11.1 | x64 TCG | Seven metadata requests and 54 heartbeat replies over 106 seconds |
| Ubuntu ARM64 | KVM | Provisioning, storage, optical and network checks; network rebinds with lease counts 2→3→4 |
| Debian 12 | x64 TCG, two vCPUs | Storage and metadata workload |

One Debian 12 single-vCPU attempt timed out before Linux output and did not exercise the change. None of these changes resolves the Azure SMP wakeup problem (see [azure-x64-smp-investigation](./azure-x64-smp-investigation.md)).

### Heartbeat service

`heartbeat.go` handles lost, late and duplicated replies:
- It retries a timed-out negotiation or heartbeat with a new transaction instead of waiting indefinitely for the old reply.
- It keeps up to 32 expired requests so late responses can be validated and retired. Replays are rejected.
- Only a timely response to the *current* heartbeat restores liveness.
- At the history limit, retries pause until an old response arrives or the channel reopens.

Unit tests cover lost and out-of-order replies, replay rejection and the history bound. NetBSD 11.1 under Azure x64 TCG, with the rebuilt plugin and a test-only guest reply delay, recovered, completed seven metadata requests and produced 79 heartbeat replies over 162 seconds. The guest test *delays* a reply. Actual reply loss is covered only by simulated-ring tests. The idle-wakeup limitation is not resolved by this.

### GPADL / overlay alias guard (opt-in)

The content-swapping x64 runner opts into a conservative guard enforced by the partition and the VMBus core:
- A GPADL page cannot be registered over an active SynIC, hypercall or VP-assist overlay, and an overlay cannot be installed on a page already accepted by a GPADL.
- Single-range fragments reserve accepted pages immediately. Multi-range descriptors validate their pages when fully assembled. Teardown releases the reservation.
- The VMBus page predicate is limited to GPADL registration and does not alter contact-page validation. An earlier run applied it to contact pages too.
- Ordinary SynIC pages without an overlay backend are not treated as overlays.
- The guard is opt-in for native clients because real mapping implementations can have different alias semantics.

Direct-buffer extension:
- GPA-direct descriptors are checked before the guest ring is consumed. Their pages are tracked until the buffer closes or its channel is closed, rescinded or reset.
- Installing an overlay over a live direct buffer is rejected, and a direct descriptor targeting an active overlay is rejected without advancing the ring.
- At most 4,096 guarded direct buffers may be outstanding. Reaching the limit returns an error before the packet is consumed.
- Page zero is included for direct buffers and VP-assist overlays.
- Ordinary backends are unchanged when the guard is disabled.

Guest regressions on x64 TCG with two vCPUs:

| Guest | Build | Result | Interrupt deliveries |
|---|---|---|---|
| Debian 12 | final GPADL guard | Cloud-init, network and metadata | 46,982 |
| Debian 12 | direct-buffer guard | Cloud-init, network and metadata | 40,215 |
| NetBSD 11.1 | final GPADL guard | Boot, metadata and network restart | 10,231 |
| NetBSD 11.1 | direct-buffer guard | Network and metadata after an `hvn0` restart | 10,280 |

What the guard does not do: the first, GPADL-only version did not track temporary direct buffers (the direct-buffer extension added that). Neither version tracks external device DMA, guest vCPU access or page writes during a content swap. It does not replace real overlay mappings or quiescence. See [tcg-hyperv-cpu-synic-and-timers](./tcg-hyperv-cpu-synic-and-timers.md) for the overlays themselves.

### Plugin failure handling and fatal marker

- The x64 runner (`internal/msvmx64/run.go`) cancels QEMU promptly when its bounded log contains the plugin's fatal marker `pouf VMBus probe failed:`. It reports that failure ahead of connection errors caused by the shutdown.
- Split and repeated markers, bounded output (16 KiB log, 1024-byte failure line), and a process that never emits the expected serial marker are tested.
- The plugin submits the marker and its bounded reason in **one** plugin-output call. Before that, the runner could cancel QEMU before the separate call carrying the reason. Native callback tests check complete, long and absent reasons, and fake-QEMU tests check that the reason survives cancellation. One output call does not guarantee that every transport delivers the whole message in one read.
- A disposable qtest helper reports its timeout separately, so the fatal marker would not catch that failure. Any asynchronous helper must report through the fatal marker or another owned error channel.
- A two-vCPU NetBSD 11.1 Azure boot with guest networking passed after the change. These changes improve diagnostics only.

### Experimental shared-memory bulk I/O (x64 two-vCPU diagnostic)

The private x64 two-vCPU shared-RAM diagnostic has an opt-in path (`shared-ram-io=on`, enabled in tests by `POUF_TEST_MSVM_X64_SHARED_RAM_IO=1`):
- VMBus bulk reads and writes go through the plugin's existing 2 GiB linear RAM mapping instead of the vCPU-context plugin memory API.
- It validates guest range and mapping bounds. The runner checks prerequisites and retains the activation marker `pouf experimental shared RAM bulk I/O enabled`.
- A native control performs reads and writes from a separate host thread while the plugin API stubs fail, and checks bounds and fallback.
- It does not quiesce other vCPUs or DMA, make page overlays safe, schedule device work independently, or provide interrupts.

In one four-minute Debian 12 x86-64 TCG Azure control with this mode, both CPUs came online and the guest discovered VMBus, NetVSP, StorVSP, the synthetic disk and the CD-ROM, but it did not reach login. The source image was unchanged. The AP wake pipe was observed, which does not establish delivery of the interrupt needed at the stall.

### Network channel lifetime across reopen (VMBus side)

Channel close/reopen is exercised mainly through NetVSP leases (details in [netvsp-rndis-synthetic-nic](./netvsp-rndis-synthetic-nic.md)):
- The ARM64 Ubuntu integration test accepts `POUF_TEST_MSVM_NETWORK_REBIND_COUNT=1..5` with `POUF_TEST_MSVM_NETWORK_REBIND=1`. Each `hv_netvsc` unbind/bind must open a new host VMBus network lease and is followed by a metadata query.
- With four vCPUs and the source-built standard-SMCCC firmware, Ubuntu 22.04 Azure under KVM passed three rebinds after the GPADL deferred-teardown change. Lease counts went 2→3→4→5, the guest checked all four CPUs, and the source disk was unchanged.
- ARM64 vCPUs are scheduled serially. This is not evidence of parallel execution or general SMP safety.
- An ARM64 race-detector run that unbound and rebound the NIC opened a new lease and passed provisioning, metadata, storage and KVP. It also passed with two vCPUs. Stale-frame filtering across that boundary is established by stream tests, not by the guest.

### NetBSD restart echo diagnosis (bus-side evidence)

A twenty-cycle NetBSD network-restart run failed at cycle twelve: the interface was up, the routes and gateway ARP entry existed, but a single ICMP echo timed out. Heartbeats continued throughout, so the VMBus control path stayed live. Three later traced twenty-cycle runs passed (21 metadata requests each and 19,492 / 19,475 / 19,431 qtest MSI writes), and the loss did not recur. The cause and its relation to an earlier `No route to host` event are unexplained. The ICMP observer is described in the NetVSP topic.

### Recovered NetBSD plugin probe (history)

The opt-in experimental TCG plugin intercepts Hyper-V discovery, MSRs and hypercalls with a constrained 1 GiB RAM range and a test-only `VMBUS` ACPI node. With one vCPU, the unchanged NetBSD 10.2_STABLE amd64 live image reached a root shell, identified Hyper-V 10.0.17763, attached `vmbus0` protocol 3.0 and `hvheartbeat0`, and a partition snapshot observed a real heartbeat reply. Enable it with `POUF_BOOT_NETBSD_VMBUS_PLUGIN_PROBE=1` plus the NetBSD live, Azure, Hyper-V discovery and root-shell flags, QEMU firmware and VMBus archive paths. In that probe the root disk and network were virtio, and the ACPI table and plugin are never part of the normal Azure profile. CPU, SynIC and overlay detail is in [tcg-hyperv-cpu-synic-and-timers](./tcg-hyperv-cpu-synic-and-timers.md).

## Files

- `internal/hyperv/vmbus/protocol.go`: wire constants and the supported version (3.0).
- `internal/hyperv/vmbus/bus.go`: contact, offers, GPADL control messages, open/close/release.
- `internal/hyperv/vmbus/gpadl.go`, `internal/hyperv/vmbus/gpadl_multi.go`, `internal/hyperv/vmbus/mapping.go`: single, partial-page and multi-range GPADL assembly, pins and bounds.
- `internal/hyperv/vmbus/direct_buffer.go`: GPA-direct buffers and guarded page tracking.
- `internal/hyperv/vmbus/adapter.go`: service scheduling, control-queue reservations, open gating and receipt.
- `internal/hyperv/vmbus/heartbeat.go`: heartbeat negotiation, probes and retry history.
- `internal/hyperv/vmbus/ring.go`, `internal/hyperv/vmbus/service.go`: ring buffers and the device-service contract.
- `internal/hyperv/synic/partition.go`, `internal/hyperv/synic/gpadl_overlay_test.go`: partition side of the alias guard.
- `cmd/pouf-vmbus-qemu/`: C archive (`pouf_vmbus.h`, `partition*.go`) linking the engine into QEMU plugins.
- `internal/qemu/testdata/tcg_plugin_vmbus_probe.c`: x64 TCG diagnostic plugin (fatal marker, `idle-pump`, `shared-ram-io`).
- `internal/msvmx64/run.go`: x64 runner with fatal-marker cancellation and plugin option wiring.
- `internal/hyperv/msvm/run_linux_arm64_test.go`: ARM64 rebind test.
- [`docs/hardware/vmbus.md`](../../../docs/hardware/vmbus.md): design and remaining work.

## Test Coverage

- Contact/version: `TestExtendedContactFallsBackWithoutConnecting`, `TestLinuxWireNegotiationAndOffers`, `TestContactWithoutMonitorPages` (`vmbus/bus_test.go`).
- GPADL: `TestUnalignedGPADLBoundsAndFragmentation`, `TestUnalignedGPADLCannotBackChannelRing`, `TestMultiRangeGPADLFragmentedAndPinnedSeparately`, `TestMultiRangeGPADLCannotBackChannelRing`, `TestMultiRangeGPADLAllowsSharedPageAcrossRanges`, `TestMultiRangeGPADLRejectsRepeatedPageWithinRange`, `TestMultiRangeGPADLHeaderEndsAtRangeBoundary` (`vmbus/mapping_test.go`). Also `TestGPADLRejectsBadPFNsAndPreservesPartialState` and `TestPartialGPADLQuotasAndReset` (`vmbus/bus_test.go`).
- Adapter ordering in `vmbus/adapter_test.go`:
  - `TestBlockedControlReplyDoesNotStarveEstablishedHeartbeat`
  - `TestBlockedControlReplyDoesNotDelayDeliveredHeartbeatOpen`
  - `TestBlockedHeartbeatOpenDoesNotStartHeartbeat`
  - `TestServicesWaitForOpenReceipt`
  - `TestBlockedOpenReplyDoesNotStarveEstablishedDevice`
  - `TestBlockedControlReplyDoesNotDelayDeliveredDeviceOpen`
  - `TestCloseAndReleaseProgressWithFullControlQueue`
  - `TestRepeatedOffersFitRemainingControlSlot`
  - `TestAdapterDefersPinnedGPADLTeardownUntilDeliveryCapacity`
- Heartbeat (`vmbus/adapter_test.go`): `TestHeartbeatRecoversWhenReplyIsLost`, `TestHeartbeatRetryHistoryIsBounded`, `TestHeartbeatRejectsReplayAfterRecoveryStarts`, `TestHeartbeatRecoversOnlyAfterFreshReply`, `TestHeartbeatTimeoutDoesNotStopOtherDevices`.
- Alias guard: `TestPartitionRejectsGPADLOverlayAliases`, `TestPartitionGPADLOverlayGuardIsOptIn`, `TestPartitionGuardRecognizesZeroPageAssistOverlay`, `TestPartitionDirectBufferOverlayGuard` (`synic/gpadl_overlay_test.go`). Also `TestGuardedDirectBufferChecksAndReleasesPages`, `TestGuardedDirectBufferInvalidationReleasesPages`, `TestGuardedDirectBufferLimitDoesNotConsumePacket`, `TestGuardedDirectBufferTracksPageZero` (`vmbus/direct_test.go`).
- Fatal marker: `TestPluginFailureEvidenceSurvivesSplitAndTruncation` and `TestPluginFailureLineIsBoundedWithoutNewline` (`internal/msvmx64/run_test.go`).
- Opt-in guest env vars: `POUF_TEST_MSVM_NETWORK_REBIND=1` with `POUF_TEST_MSVM_NETWORK_REBIND_COUNT=1..5` (ARM64), `POUF_TEST_MSVM_X64_SHARED_RAM_IO=1`, `POUF_BOOT_NETBSD_VMBUS_PLUGIN_PROBE=1`.
- Bazel: `//:vmbus_tests` aggregates the VMBus suite. Each change above was also run under the VMBus race tests and the full Go suite.

## Pitfalls

- A guest regression passing after an ordering fix is not evidence that the guest hit the ordering. Every blocked-control, full-queue, receipt-remap and multi-range case here is proven only by controlled tests.
- Slot clearance of an open reply means the guest consumed the message, not that its open callback finished.
- The alias guard is opt-in and conservative. It does not protect against vCPU writes, external DMA or unguarded buffers, and it is not a substitute for quiescence.
- Multi-range GPADLs are accepted by the core, but NetVSP's single-buffer pin rejects them. Do not assume a device can consume one.
- The heartbeat history bound (32) can pause retries. Liveness returns only with a timely current reply or a reopen.
- Asynchronous helpers outside the plugin (for example qtest workers) must report through an owned error channel, or their failure looks like a timeout.
- ARM64 KVM multi-vCPU rebind results are serialized vCPU execution.

## Sources

- `## Recovered later progress notes` (VMBus-core and plugin-probe parts)
- `## Additional recovered historical excerpts` (firmware VMBus probe and version-6 contact parts)
- `## Partial-page VMBus GPADL buffers`
- `## Multi-range VMBus GPADLs`
- `## Heartbeat retry after a lost response`
- `## VMBus service progress with blocked control delivery`
- `## VMBus plugin failure handling`
- `## Complete plugin fatal messages`
- `## Experimental shared-memory VMBus bulk I/O`
- `## Azure network reads spanning channel reopen` (lease/reopen parts)
- `## GPADL and overlay alias guard`
- `## Direct-buffer overlay alias guard`
- `### NetBSD VMBus restart echo diagnosis` (bus-side parts)
- `### Azure ARM64 repeated network-channel rebind` (lease/rebind parts)
- `### VMBus heartbeat during blocked control delivery`
- `### VMBus open reply receipt ordering`
- `### VMBus close under control-queue backpressure`
