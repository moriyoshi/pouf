# NetVSP / RNDIS Synthetic NIC

## Summary

NetVSP (`internal/hyperv/netvsp`) is Pouf's independent Hyper-V synthetic network device. It is an NVSP service over VMBus carrying RNDIS 1.0 control and data, bridged as a bounded, length-prefixed Ethernet stream into Pouf's isolated network (DHCP, metadata, gateway). It serves the Azure x64 TCG plugin (`hvn0` / `hv_netvsc`) and the Azure ARM64 KVM and TCG paths. Most durable knowledge concerns lifecycle correctness: channel close/reopen and lease epochs, receive-slot and queue limits, oversized frames, teardown retry and peer disconnect. Each fix is established by a controlled test, and guest runs are regressions.

## Key Facts

- RNDIS version: the device always answers 1.0. A newer requested version is accepted and answered with 1.0. An older unsupported version, or an insufficient receive transfer size, gets an RNDIS failure completion without faulting the channel, so the guest can retry.
- Receive-buffer ID: the device retains the guest-chosen ID and returns it in transfer-page indications (NetBSD uses `0x2409`, other guests `0xcafe`, the package default `ReceiveBufferID`). Revocation checks the same ID.
- Offloads: NDIS offload-capability queries for revisions 1 to 3 are answered with a revision-1 description with all offloads disabled.
- Frame size: the native partition network ABI v2 allows 1,518 bytes (full 802.1Q). v1 callback structures remain accepted with a 1,514-byte limit (`POUF_PARTITION_MAX_FRAME_V1` / `POUF_PARTITION_MAX_FRAME`).
- Stream: big-endian `uint32` length plus Ethernet frame. Oversized frames are consumed and dropped rather than closing the connection. Lengths outside Ethernet bounds remain fatal.
- Lease epochs: a receive whose header was first observed in an older lease epoch is dropped. The boundary is not atomic for the first-byte window, already-started writes, or bytes buffered before a header is observed.
- A zero RNDIS receive packet filter blocks only receive indications, never guest transmit.
- Statistics: 64-bit `OID_GEN_XMIT_OK` (`0x00020101`) and `OID_GEN_RCV_OK` (`0x00020102`). TX counts on backend acceptance, RX on ring publication. They reset with the RNDIS channel and saturate. Other statistics OIDs are unsupported.
- The x64 plugin's network wait treats socket error, hangup or invalid descriptor as fatal (VM stopped via the fatal marker).

## Details

### NVSP / RNDIS protocol behavior

- **NDIS-version announcement completion.** A payload-free VMBus completion is returned only when the guest requests one. Ring tests cover the completion, bounded retry on a full ring and continued NetBSD-format initialization. NetBSD 10's driver appears to inspect bytes retained in its reused receive buffer for this empty completion. The fixture reproduces that buffer behavior.
- **NetBSD-format fixtures (recovered history).** Simulated packet fixtures drove the complete Go network adapter:
  - SynIC message/event pages, the requested empty NDIS completion, receive ID `0x2409`, the NDIS 6.1 capability query, split-page transmit, ARP and a DHCP offer/ack.
  - Two fragmented 15 MiB network GPADLs.
  - These fixtures do not execute a NetBSD driver. The integration fixture is a Bazel test in `//:vmbus_tests`.
- **RNDIS INITIALIZE negotiation.** Per [REMOTE_NDIS_INITIALIZE_CMPLT](https://learn.microsoft.com/en-us/windows-hardware/drivers/network/remote-ndis-initialize-cmplt). Malformed messages and initialize-while-initialized remain errors. A VMBus service test sends a failed version, acknowledges, retries with a newer version, negotiates 1.0 and exchanges frames. Real guests (NetBSD 11.1, Debian 12, Azure x64 TCG) sent their normal 1.0 requests, so the newer-version path is test-only evidence.
- **HALT with occupied receive slots.** RNDIS HALT produces no RNDIS response ([HALT](https://learn.microsoft.com/en-us/windows-hardware/drivers/network/remote-ndis-halt-msg)). HALT used to require a free receive-indication slot. It is now processed without reserving one and returns its NVSP transport completion. Published indications stay reserved until acknowledged or channel reset, and guest-visible memory is never reused early. A test fills all four receive slots, completes HALT, and checks that a new INITIALIZE waits for an acknowledgment. A malformed HALT is an error and leaves state unchanged.
- **Receive filter and transmit.** Previously a valid TX while the filter was zero (during initialization or after clearing) returned a device-state error that could fault NVSP. Transmit still requires RNDIS initialization ([OID_GEN_CURRENT_PACKET_FILTER](https://learn.microsoft.com/en-us/windows-hardware/drivers/network/oid-gen-current-packet-filter)). Tests cover zero → directed → zero transitions, channel reset, TX under backend backpressure with exactly-once completion, and reception after enabling. No guest was shown transmitting with a zero filter (Ubuntu ARM64 KVM rebind, Debian 12 and NetBSD 11.1 x64 TCG were normal-traffic regressions).
- **Success counters.** Per Microsoft's [64-bit statistics guidance](https://learn.microsoft.com/en-us/windows-hardware/drivers/network/querying-64-bit-statistics-oids). Tests cover queries, advertised OIDs, reset, saturation and backpressure without double counting. The counters do not prove external delivery or guest processing, and no guest was shown querying them.

### Service queue and work-pass limits

- **Request-queue limit.** With its bounded request queue full, the service keeps reading guest completions instead of faulting immediately. It previously faulted even with an empty ring or when the next packet was the receive completion that would free a slot. A further request still triggers the bounded-queue failure, and an over-limit direct packet releases its pin.
- **Work-pass limit.** One request may take two of the 64 work iterations. A request handled on the 64th iteration could leave its frame, completion or indication staged until the next tick. Staged output is now published before return. Backend or ring backpressure retains only undelivered work, so accepted frames are never resent. Test: 32 packets publish in one pass, with exactly-once retries under a blocked sender or full completion ring.
- Single-vCPU Debian 12 and NetBSD 11.1 Azure regressions passed, without evidence that either limit was reached.

### Session teardown

- Network-session reset records which service and backend resources closed successfully. A retry repeats only the failed operation, so a failed mapping release can be retried without a second backend close.
- Native tests cover failures in either order and a backend that rejects a duplicate close.
- An adapter-level regression registers a real guest GPADL, injects one mapping-close failure, retries reset after generation invalidation, and reconnects a fresh service that completes an NVSP request. Reverting the bookkeeping fails on the second reset. This drives guest rings directly and is not an OS boot.
- A single-vCPU Debian Azure TCG guest reopened NetVSP twice with three metadata requests, with no injected failure.

### Frame stream and bridge

The shared Go frame stream (`stream.go`) and the x64 plugin bridge implement the same rules:
- **Bounded queue.** The x64 socket bridge has a 32-frame transmit queue and retains partial reads and writes. It keeps the queue across a VMBus channel close. Previously a full socket could make close fail and block the next open. A socketpair test fills the queue, closes and reopens the lease, and drains every accepted byte after the peer resumes.
- **Oversized frames.** A frame above the NIC MTU is consumed and discarded and the stream continues. Valid 1,518-byte VLAN frames are accepted. The x64 plugin drains jumbo frames in bounded chunks across nonblocking callbacks, at most one dropped frame per callback.
- **ABI v1 receive capacity.** The x64 bridge discards a complete frame that exceeds the selected ABI's receive buffer (for example a 1,518-byte VLAN frame into a v1 1,514-byte buffer) without writing to the guest buffer. An unexpected capacity *reduction* after a partial frame is accepted remains a fatal callback-contract error.
- **Version-2 frame ABI.** The native harness verifies both versions, rejects unknown ones, never calls a v1 backend with a larger frame, and exercises v2 tagged TX, RNDIS VLAN metadata conversion and tagged RX at full size.
- **Partial frames across close.** In the x64 bridge, a receive whose header was partly consumed at close is drained and dropped on the next open, and a fresh frame can then be delivered. Bytes still in the socket before a header is observed, and in-progress outgoing writes, can cross the boundary.

### Lease boundaries and reopen (ARM64 shared stream)

- On lease close and again before a new lease opens, the ARM64 Azure runner's shared stream discards queued incoming and outgoing frames. Draining is bounded and never waits on a blocked stream. Other backend types get this only if they implement the optional discard operation.
- **Receive epoch.** After the first byte of a frame header is read, the stream records an epoch. Close or open advances it, and frames from an older epoch are dropped even if their remaining bytes arrive, or the incoming queue becomes writable, after the boundary. An idle read that started before the open can still accept a new frame. Because the epoch is sampled after the first byte, that interval is not atomic. Ten race-enabled repetitions passed.
- **Host-side lease observer.** The ARM64 test records the lease count immediately before and after the `hv_netvsc` unbind/bind assertion, so boot-time reopens cannot satisfy it. A verifier test covers observer ordering and confirms no assertion event when provisioning is cancelled first.
- Guest evidence (Ubuntu Azure ARM64 KVM, released MSVM firmware): lease count 2 → 3 in two runs, one of them under the Go race detector, with authenticated reconnection, metadata, provisioning, KVP and storage passing. With `POUF_TEST_MSVM_NETWORK_REBIND_COUNT`, three rebinds with four vCPUs (2→3→4→5). An interface restart alone does not prove a VMBus close/reopen. No guest run injected a stale frame across the boundary; that is established by stream tests.

### x64 TCG guest network tests

- **Interface restart.** `POUF_TEST_MSVM_X64_NETBSD_NETWORK_RESTART=1` boots a serial-configured NetBSD 11.1 image from StorVSP through MSVM firmware, mounts the Azure OVF media, and checks the VM ID and gateway. It cycles `hvn0`, repeats both checks and requires a second metadata request. `POUF_TEST_MSVM_X64_NETBSD_RESTART_COUNT=1..20` repeats the cycle. `POUF_TEST_MSVM_X64_LINUX_NETWORK_RESTART=1` does the same for Debian 12. That run had KVP present but not negotiated.
- **Channel reopen.** `POUF_TEST_MSVM_X64_LINUX_CHANNEL_REOPEN=1` unbinds and rebinds `hv_netvsc`. The runner counts NetVSP opens, closes and ordered close-to-open transitions from the plugin diagnostic stream, robust to split writes and log truncation. One TCG run had three opens, two closes, two reopens and three metadata requests. The counters cover the whole run and are not timestamp-correlated to the unbind. `POUF_TEST_MSVM_X64_LINUX_REOPEN_COUNT` sets repetitions.
- **Concurrent reopen.** `POUF_TEST_MSVM_X64_REOPEN_CONCURRENT_IO=1` adds a disk worker pinned to CPU 1 that must complete a synchronized, verified write in every detached interval while CPU 0 unbinds and rebinds `hv_netvsc`. It requires the private two-vCPU direct-MSI worker and the guest-network check. With the amd64 Debian 12 fixture, it passed three reopens. This does not establish simultaneous host execution, overlay quiescence, production interrupt transport or SMP safety.
- **Post-serial verification.** `--verify-guest-network` (ARM64 KVM and x64 TCG Azure runners, with a serial marker) waits for an ICMP echo reply carrying a fresh token before completing or requesting shutdown, and reports requested/passed separately. The probe is shared with the QEMU EC2/GCE runner (`internal/network/reachability.go`). It passed through NetVSP on Ubuntu Azure ARM64 (KVM) and NetBSD 11.1 / Debian 12 (x64 TCG). A fake guest that never echoed timed out. An ICMP-blocking guest, or one at another address, may time out.
- **ICMP echo observer.** `POUF_TEST_MSVM_X64_TRACE_ICMP=1` enables a nonblocking observer of complete, unfragmented IPv4 echo headers (`ObserveICMPEcho` / `ICMPEchoEvent` in `internal/network/network.go`) with a bounded event list and drop count. `POUF_TEST_MSVM_X64_TRACE_ARP=1` is the ARP equivalent. Both report the host stream boundary, not guest delivery.

### NetBSD twenty-restart echo loss (unexplained)

One twenty-cycle run failed at cycle twelve. Interface, routes and gateway ARP were all present, and the ARP trace showed requests and replies with no drops, but a single ICMP echo timed out. Three later traced runs passed all twenty restarts (21 metadata requests each, about 19,400 to 19,500 qtest MSI writes, no trace drops). The loss and an earlier `No route to host` event remain unexplained and are not shown to share a cause. A separate race-instrumented metadata-over-Ethernet test was intermittent (two initial timeouts, then two passes and one timeout in three runs), later passed fifteen traced repetitions, and its earlier timeout remains unexplained.

### Idle readiness and wakeup

- **x64 TCG idle callback.** The single-vCPU x64 diagnostic waits on its network socket in the bounded idle callback (100 ms bound) and forces a partition pump when the socket is readable or queued output can proceed. It polls for writability only while output is queued and limits repeated attempts under backpressure. This is not general asynchronous vCPU wakeup.
- **Synthetic delayed ARP.** The delayed synthetic ARP probe used to run whenever the idle pump was on, including normal `msvm-x64` sessions. It now requires the separate plugin option `idle-arp-probe=on`, which needs `idle-pump=on` and NetVSP and is set only by the explicit test wrapper (`internal/qemu/testdata/hyperv_boot_qemu.py`).
- **Disconnect.** A disconnected peer could stay readable while the guest had no receive capacity, causing endless partition ticks. Error, hangup or invalid descriptor is now fatal and propagated through the idle pump's fatal marker. Readable data accompanying a hangup is not drained.
- **Failure propagation.** The Azure x64 runner monitors isolated-network errors and cancels QEMU on failure. Network and process share a run context, so the intentional stop is not reported as a fault. After exit, network workers are joined and a racing error is still checked. Errors not reported before cancellation, such as in-flight unprocessed bytes, are outside that guarantee. Runner detail is in [runner-lifecycle-images-and-reporting](./runner-lifecycle-images-and-reporting.md).

### ARM64 TCG diagnostic NetVSP

These results are single-vCPU Debian 12 TCG, with the synthetic root from the ARM64 HVC diagnostic. See [azure-arm64-kvm-and-tcg](./azure-arm64-kvm-and-tcg.md).
- **Baseline.** The diagnostic optionally offers a NetVSP NIC bridged by a bounded, length-prefixed stream, and the wrapper removes the virtio NIC. The guest loaded `hv_netvsc`, got DHCP and metadata and reached login. Its 100 ms idle callback cannot wake a sleeping guest for later packets and delays other VM events.
- **Asynchronous wake experiment** (`POUF_ARM64_HVC_ASYNC_NET=1`). A worker watches the socket and requests a GIC PPI through a private QEMU qtest socket. A translated-block callback consumes the request and ticks the partition, and the worker never touches guest memory or the partition.
  - `POUF_ARM64_HVC_DELAYED_PROBE=1` schedules an ARP one second after guest IPv4 traffic starts. The trace recorded wake, delivery and guest reply.
  - A controlled halted-vCPU test arms no timer. The guest reports that it is about to execute WFI, and the test waits for QEMU's idle callback plus 300 ms before making the socket readable. The guest observes PPI 18 and the pending tick runs. This passed three times with the Bazel-built plugin and once with a Go-built plugin.
  - The worker reports socket poll errors.
- **Transmit backpressure.** The vCPU-owned TX queue publishes its blocked state, and writability is watched only while output is pending. The next wake flushes output even without guest receive buffers. Socket-pair (`internal/qemu/testdata/arm64_net_backpressure_test.c`) and halted-guest tests verify ordered, intact drain across close/reopen.
- **Shutdown and lifecycle.** Controlled tests request QEMU shutdown via QMP and require the worker to join. A qtest-close race was fixed by having the worker record failures for a running vCPU to report, and ten repetitions then passed. A paused guest (beyond the two-second worker I/O deadline) receives the interrupt only after QMP resume. On network-peer close while halted, the worker requests a PPI so the vCPU reports the error and stops.
- **Limits.** A broken qtest channel itself has no independent supervision. qtest grants powerful guest access, the wake PPI can be spurious, and every translated block has a callback. Reset, migration, multi-vCPU, DMA concurrency and sustained idle delivery are not established, and the firmware boot disk is virtio.

### Early milestone (history)

`POUF_BOOT_NETBSD_VMBUS_NET_PROBE=1`, used with the VMBus plugin probe, offered NetVSP to unchanged NetBSD 10.2_STABLE amd64 with the virtio NIC removed. `hvn0` obtained DHCP, exchanged 1,400-byte ICMP and fetched the Azure VM ID over HTTP, then cycled the interface and repeated the ping. The host saw two DHCP ACKs and one metadata request. Interface cycling does not prove channel teardown. The root was virtio, on one vCPU with unsafe overlays.

### Specification and reference sources

- Microsoft [REMOTE_NDIS_INITIALIZE_CMPLT](https://learn.microsoft.com/en-us/windows-hardware/drivers/network/remote-ndis-initialize-cmplt): response and version selection.

## Files

- `internal/hyperv/netvsp/nvsp.go`: NVSP negotiation, receive/send buffers, receive-buffer ID, slots.
- `internal/hyperv/netvsp/rndis.go`: RNDIS state machine, OIDs, filter, counters, offload capabilities.
- `internal/hyperv/netvsp/service.go`: VMBus service, request queue, 64-iteration work pass.
- `internal/hyperv/netvsp/device.go`: device and session reset bookkeeping.
- `internal/hyperv/netvsp/stream.go`: length-prefixed frame stream, epochs, oversize drop.
- `internal/hyperv/netvsp/lease.go`: shared backend leases and boundary discard.
- `internal/hyperv/netvsp/vmbus_mapper.go`: GPADL mapping for network buffers.
- `cmd/pouf-vmbus-qemu/partition_net.go`, `cmd/pouf-vmbus-qemu/pouf_vmbus.h`: native network callback ABI v1/v2.
- `internal/qemu/testdata/tcg_plugin_vmbus_probe.c`: x64 TCG bridge (32-frame queue, idle wait, `idle-arp-probe`).
- `internal/qemu/testdata/arm64_hvc_tcg_probe.c`, `internal/qemu/testdata/arm64_net_backpressure_test.c`: ARM64 diagnostic bridge and wake worker.
- `internal/network/network.go`, `internal/network/reachability.go`: ICMP observer and post-serial guest probe.
- `internal/msvmx64/run.go`, `internal/msvmcli/cli.go`: runners, `--verify-guest-network`, lifecycle counters.

## Test Coverage

- RNDIS (`rndis_test.go`): `TestRNDISInitializeNegotiatesAndAllowsRetry`, `TestRNDISReceiveFilterDoesNotBlockTransmit`, `TestRNDISOffloadCapabilitiesRevisions`, `TestRNDISFrameCountersAdvertisedAndReset`, `TestAdvertisedOIDsAreQueryable`. Also `TestRNDISFullSizedVLAN` (`rndis_pktinfo_test.go`).
- NVSP (`nvsp_test.go`): `TestNVSPGuestReceiveBufferID`, `TestNVSPTransmitWithReceiveFilterDisabled`, `TestNVSPRejectsMalformedHaltWithFullReceiveBuffer`.
- Service (`service_test.go`): `TestServiceHaltWithAllReceiveSlotsOutstanding`, `TestServiceTransmitsWithReceiveFilterDisabled`, `TestServiceNetBSDReceiveBufferID`, `TestServiceNDISVersionRequestedCompletion`, `TestServiceNDISVersionCompletionRetriesFullRing`, `TestServiceFullQueueAcceptsReceiveCompletion`, `TestServiceFullQueueRejectsAnotherRequest`, `TestServiceFlushesOutputAtWorkBudget`, `TestReceiveStatisticWaitsForRingPublication`.
- Teardown (`device_test.go`): `TestDeviceSessionResetRetriesOnlyFailedCleanup`, `TestDeviceSessionResetRetriesFailedBackend`, `TestAdapterRecoversNetworkAfterPartialReset`.
- Stream and lease: `TestFrameStreamDropsOversizedFramesAndContinues`, `TestFrameStreamAcceptsFullSizedVLANFrame`, `TestFrameStreamRejectsInvalidIncomingLength` (`stream_test.go`). Also `TestSharedStreamDropsReceiveSpanningLeaseBoundary`, `TestSharedStreamDropsQueuedFramesAcrossChannelReopen`, `TestSharedStreamIdleReaderAcceptsFirstFrameAfterOpen` (`lease_test.go`).
- NetBSD buffers: `TestNetBSDLargeNetworkBuffers` (`vmbus_mapper_test.go`). The network integration fixture is `stream_network_integration_test.go`.
- ICMP observer: `TestICMPEchoObservationParsing`, `TestICMPEchoObserverSeesNetworkExchange` (`internal/network/network_test.go`).
- Native: `cmd/pouf-vmbus-qemu` `TestCArchiveABI` (v1/v2 frame ABI). The Bazel `cc_test` targets are `tcg_plugin_device_backends_test` (x64 bridge socketpair, idle ARP) and `arm64_net_backpressure_test`. `TestQEMUBuildTools` declares `plugin_build.py` as a runfile.
- Opt-in guest env vars:
  - Diagnostic probes: `POUF_BOOT_NETBSD_VMBUS_NET_PROBE`.
  - x64 restart and reopen: `POUF_TEST_MSVM_X64_NETBSD_NETWORK_RESTART`, `POUF_TEST_MSVM_X64_NETBSD_RESTART_COUNT`, `POUF_TEST_MSVM_X64_LINUX_NETWORK_RESTART`, `POUF_TEST_MSVM_X64_LINUX_CHANNEL_REOPEN`, `POUF_TEST_MSVM_X64_LINUX_REOPEN_COUNT`, `POUF_TEST_MSVM_X64_REOPEN_CONCURRENT_IO`.
  - x64 traces: `POUF_TEST_MSVM_X64_TRACE_ICMP`, `POUF_TEST_MSVM_X64_TRACE_ARP`.
  - ARM64 KVM rebind: `POUF_TEST_MSVM_NETWORK_REBIND`, `POUF_TEST_MSVM_NETWORK_REBIND_COUNT`.
  - ARM64 TCG diagnostic: `POUF_ARM64_HVC_NET`, `POUF_ARM64_HVC_ASYNC_NET`, `POUF_ARM64_HVC_DELAYED_PROBE`.

## Pitfalls

- An interface down/up is not a VMBus channel reopen. Use the driver unbind/bind tests with host lease counters.
- Lease epochs are not atomic: the first-byte sampling window, buffered-but-unobserved bytes and in-progress writes can cross a boundary.
- Host-side DHCP, ICMP or ARP counters and success OIDs are boundary observations, not proof of guest receipt.
- Normal-traffic guest regressions do not prove that edge cases (zero-filter TX, full receive slots, 64th-iteration output, oversized or VLAN frames, newer RNDIS version) were exercised.
- A Debian fixture carrying only an ARM64 EFI loader times out on x64 before Linux boots. Verify fixture architecture before treating a timeout as a firmware or SMP stall.
- The x64 idle callback (100 ms) and ARM64 qtest wake worker are diagnostics, not production asynchronous NICs.
- Never enable `idle-arp-probe` outside its explicit test wrapper. It injects synthetic traffic.

## Sources

- `## Recovered later progress notes` (NetVSP/RNDIS parts)
- `## NetBSD x86 TCG NetVSP experiment`
- `## TCG diagnostic network readiness`
- `## Isolate the delayed idle ARP probe`
- `## Azure x64 network failure propagation` (network parts)
- `## Azure x64 synthetic NIC interface restart`
- `## Azure post-serial guest network verification` (NetVSP parts)
- `## RNDIS initialization version negotiation`
- `## NetVSP completion at the request-queue limit`
- `## NetVSP output at the work-pass limit` (NetVSP parts)
- `## Versioned native NetVSP frame limit`
- `## NetVSP HALT with occupied receive slots`
- `## NetVSP retryable session teardown`
- `## NetVSP idle-wait disconnect handling`
- `## Azure ARM64 shared network lease boundaries`
- `## Azure network reads spanning channel reopen` (stream/epoch parts)
- `## Azure receive filters and guest transmission`
- `## NetVSP oversized receive frames`
- `## x64 NetVSP version-1 receive capacity`
- `### NetBSD VMBus restart echo diagnosis` (network trace parts)
- `### Azure ARM64 repeated network-channel rebind` (NetVSP lease parts)
- `### Azure synthetic network success counters`
- `### Azure x64 concurrent network reopen diagnostic`
- `### ARM64 Azure diagnostic NetVSP` (NetVSP parts)
- `### ARM64 diagnostic asynchronous network wake experiment` (NetVSP parts)
- `### ARM64 diagnostic transmit backpressure and shutdown` (NetVSP parts)
- `### ARM64 diagnostic pause and network-peer failure` (NetVSP parts)
