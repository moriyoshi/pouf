# Nitro ENA Device

## Summary

Pouf emulates the AWS Elastic Network Adapter (ENA) for its EC2 profile in two independently written forms that share the Go queue model in `internal/nitro/ena`: an in-QEMU PCI device (`--network-device ena`, C archive plus `contrib/qemu/pouf-ena.c`) and an out-of-process vfio-user endpoint (`--network-device ena-vfio`). Both connect to Pouf's isolated network. Evidence covers specific Debian 12 and NetBSD 11.1 guests under TCG on x86-64 and ARM64; none of it establishes complete Nitro or ENA hardware fidelity.

## Key Facts

- Two transports: the native QEMU ENA PCI model (in `qemu_nitro_tcg`, selected with `--network-device ena --profile ec2 --qemu-binary PATH`) and the Linux-host-only vfio-user server (`--network-device ena-vfio`, shared memfd guest RAM, supervised endpoint). The vfio-user PCI identity is `1d0f:ec20`.
- Ring placement: admin rings must be 64-byte aligned and non-overlapping (may cross pages); I/O submission queues must be page-aligned; I/O completion queues must be physically contiguous and entry-aligned (may cross pages). 48-bit DMA bounds and full-ring overlap checks apply throughout.
- Queues: sixteen shared submission/completion queue IDs (eight balanced TX/RX pairs). The vfio-user endpoint and the native adapter both expose nine MSI-X vectors (admin + eight I/O).
- MTU: ENA advertises and accepts IP MTU 9001 (the AWS EC2 jumbo limit). The isolated network accepts 9001 but keeps a 9000 default; gVNIC stays capped at 9000; virtio keeps 1500. `--network-mtu` selects the isolated link and DHCP MTU explicitly but does not force a guest to adopt it.
- Offloads: TX/RX checksum, IPv4 TSO, IPv6 TSO with a Hop-by-Hop header, ECN-capable TCP segmentation (IP ECN bits and ECE kept on every segment, CWR on the first segment only), RSS key/indirection programming.
- Transmit retry: a rejected network send (distinguished in the C ABI) and a failed completion DMA are both retried by a shared 1 ms virtual-clock I/O timer; reset and teardown cancel it; accepted packets are never replayed.
- Reset: guest device reset and vfio-user transport reset drop host-queued frames and pending relay interrupts and clear the TX scheduling cursor; a receive epoch snapshot on both sides of the first-byte read marks racing frames stale.
- Debian 12 ARM64 at MTU 9000 loses its default and metadata routes after an ENA down/up cycle. A virtio NIC at 9000 reproduces the same loss, so this is not established as an ENA-specific defect. The tested workarounds are `--network-mtu 1500` or an explicit guest DHCP renewal.
- Wire references: BSD-licensed DPDK ENA admin definitions (`ena_admin_defs.h`), RFC 3168 for CWR, AWS EC2 MTU documentation.

## Details

### Acceptance bar

The original ENA milestone required the model to negotiate only implemented capabilities, to be tested against malformed guest descriptors, interrupt masking, reset with outstanding DMA and migration rejection, and then to boot an unmodified Linux ENA driver under TCG with DHCP, metadata, SSH, packet transfer and source-image preservation verified. Virtio networking does not establish ENA compatibility. (Most of the original milestone text is missing from the journal; see Pitfalls.)

### Native QEMU ENA PCI model

The `qemu_nitro_tcg` bundle's QEMU device probe (`contrib/qemu/test-pouf-ena.py`) checks admin DMA, MSI-X message delivery, TX/RX through a stream backend, checksum offloads, IPv4 TSO, IPv6 TSO with Hop-by-Hop, jumbo TX/RX, RSS key and table programming (full-table and single-entry), queue selection, backpressure, a synthetic 10 Gbit/s full-duplex link, descriptor-limit hints, extended discovery, link-change and periodic keepalive events, and reset. The keepalive timer uses guest virtual time and reports the emulator's RX drop counter.

### Admin and completion-ring alignment

- The supplied smokedegg SMP diagnostic image allocated 32-entry admin rings on 64-byte boundaries while Pouf required 4 KiB; its admin requests timed out. The model now accepts 64-byte-aligned admin ranges, including page crossings. The same image needed 2 GiB RAM (its early stack is above 1 GiB). After the fix it reached its listener with two CPUs, ENA I/O queues, DHCP and IMDSv2 user-data; `TestSmokedeggNitroENA` reproduces this.
- Completion queues are accepted at entry alignment. The DPDK definitions describe page alignment for submission queues and physical contiguity for completion queues; entry alignment is a conservative limit of this implementation. The qtest harness places both ring kinds across page boundaries. The Debian guest run after this change does not establish that the guest itself chose non-page-aligned completion queues.

### Transmit scheduling across queues

The deferred TX pump previously restarted at queue zero on every backend wakeup, so with the QEMU transport's one-frame pending buffer a busy low queue could starve later ones. The pump now starts after the last queue that actually sent a frame; a queue that hits backpressure without sending keeps its turn; the cursor resets on device reset. The Bazel PCI probe submits two TX doorbells in one qtest operation and checks frame order, payloads and completions under one-frame backpressure. Negative control: restoring queue-zero-first pumping made all six queue-zero frames arrive before the queue-one frame. This is a PCI/qtest transport test, not an OS-driven simultaneous workload.

### Send rejection and completion retry

- The C ABI distinguishes a rejected send from other failures. When a send is rejected with no frame already queued, the QEMU transport retries on a 1 ms virtual-clock timer; later doorbells do not postpone an existing deadline.
- Accepted packets whose completion DMA fails are retried on the same timer. The pump scans current queues, skips destroyed queues, tries all pending completions even if one stays blocked, and keeps pumping TX while an unrelated RX completion is blocked.
- Debian 12 (EC2 TCG) survived three injected rejections of a marked metadata request (same frame accepted once, by SHA-256) and, separately, three injected TX completion-write failures; both completed the request and a 9,000-byte echo. RX completion errors are covered only by the ABI fixture. Persistent DMA faults stay pending and keep retrying while virtual time advances; the tests do not distinguish permanent backend failures or prove timer cancellation under every lifecycle event.

### vfio-user ENA endpoint

- Built incrementally: register-region adapter (serializes MMIO, packet, link and timer entry points with reset), control-only server (PCI discovery, version negotiation, BAR access, message DMA, reset; advertises no interrupts or queues by default), an experimental admin-vector interrupt mode through the vfio-user relay, then a network endpoint using the isolated network's length-prefixed Ethernet framing with a bounded transmit queue so the stream writer never blocks the device lock.
- On an ambiguous DMA failure the server must terminate instead of retrying a write.
- The runner permits `--provider-hardware --network-device ena-vfio` only when QEMU advertises both `vfio-user-pci` and the Nitro EBS identity option; the individual x86 bundles each advertise only one, so that combination was not boot-tested in this form. The tested combined path is `--root-device nitro-ebs-vfio --network-device ena-vfio` (see [nitro-ebs-nvme-device](./nitro-ebs-nvme-device.md)).
- Early evidence: NetBSD 11.1 x86-64 reached a root shell through the runner with a virtio boot disk, got DHCP and exchanged 1400-byte pings before and after restarting `ena0`. A Debian 12 x86-64 guest attached the ENA driver but its prepared image did not request DHCP. An Ubuntu Azure cloud image got a DHCP lease but hit a QEMU vfio-user MSI-X eventfd setup timeout without shared-memfd RAM; with shared memfd no timeout appeared in a 5-second window. Neither Ubuntu run is a Linux network-boot pass and the timeout's root cause is unproven.
- The guest-visible MSI-X PBA read stayed zero in the x86 TCG relay experiment, so pending-bit fidelity is unresolved (see [vfio-user-transport-and-external-msi](./vfio-user-transport-and-external-msi.md)).

### Reset and receive epochs

- Reset drops host-queued frames and pending relay interrupts. A frame already taken by the stream worker may still complete, already-signalled interrupts cannot be recalled, and reset does not wait for a blocked stream write.
- Each incoming frame is tagged with the reset generation. Current design (shared with gVNIC): the epoch is snapshotted on both sides of the first-byte read; a reset racing that read marks the frame stale; reset wakes an idle reader; timeout handling preserves a partially received frame. A frame whose arrival races reset may be dropped conservatively. History: the earlier version sampled the generation only after the first header byte, leaving a window between the byte read and the sample.
- Receive-drop accounting records frames discarded because the device cannot accept them (buffer exhaustion, unpublished completion), under the same lock as receive and reset; stale-epoch frames are not charged to the new device and retryable model calls are not counted. Oversized-frame accounting is separate and unchanged. The counter is read through the admin basic-statistics command.

### Queue scaling, RSS and TSO evidence

| Scope | Result | Does not establish |
|---|---|---|
| Debian 12 amd64, EC2 TCG, eight-worker TCP to IMDSv2 | TSO descriptors with the workload marker on queues 0 and 1, all requests done, 9000-byte echo | fairness under simultaneous backpressure |
| Debian 12, EC2 TCG, four vCPUs, Nitro EBS identity (four-vCPU workload in the Azure x64 idle-injection entry) | four RX/TX queues, TSO on all four TX queues; combined RSS/TSO repeats delivered 128 probes across four NAPI IDs | complete fidelity; one earlier attempt ended with an unexplained QMP connection reset |
| Debian 12 ARM64, eight vCPUs, independent EBS+ENA | all eight TX/RX queues exposed; 256 metadata TCP connections hit eight distinct RX NAPI IDs | traffic on every TX queue, RSS configuration fidelity |
| NetBSD 11.1 ARM64, four vCPUs | EBS boot, ENA, metadata after the queue-limit change | per-queue traffic |
| Debian 12 amd64, ECN | ethtool enabled and read back the ECN TSO feature; two-queue TSO and 9000-byte echo | that the workload negotiated ECN |
| Debian 12 amd64, ECN with test proxy (two runs) | ECN-marked ENA TSO descriptor seen on both TX queues | end-to-end ECN congestion control |

The ECN proxy (`internal/qemu/testdata/rx_packet_proxy.py`) adds ECN negotiation to matching metadata SYN-ACKs because the isolated TCP stack does not implement ECN; it updates the TCP checksum, clears stale tuple state on a fresh SYN, and does not simulate congestion.

### Jumbo frames and sustained traffic

- NetBSD 11.1 amd64 (TCG, provider-hardware EC2, Nitro EBS identity, two vCPUs) exchanged unfragmented 9000-byte IPv4 and verified the SHA-256 of 16,161 bytes of user-data over TCP in one run.
- MTU 9001: Debian 12 and NetBSD 11.1 ARM64 (independent EBS+ENA) and Debian 12 x64 (native ENA adapter) exchanged unfragmented 9001-byte traffic.
- Keepalives: with the opt-in `POUF_ENA_TRACE_KEEPALIVE` trace, NetBSD 11.1 and Debian 12 completed metadata requests spanning more than 65 seconds; NetBSD published 142 keepalives (event head 17 to 158), Debian 122 (16 to 138). Counts cover the whole run and do not prove uninterrupted delivery or absence of guest resets.

### Interface restart and route recovery

- NetBSD 10.2 and 11.1 x86-64 passed 1400-byte pings before and after `ena0` restart. Restart tests must wait (up to 20 s) for a tentative IPv4 address to become usable and must not reassign an existing DHCP address: reassignment triggered duplicate-address probes and lost ARP state in one diagnostic.
- `POUF_EBS_NETBSD_ENA_CYCLES=1..10` (x86-64 independent EBS) restarts `ena0` repeatedly; a NetBSD 11.1 run completed three cycles with four DHCP ACKs and seven metadata requests. The fixture reinstalls the metadata route, so it does not verify automatic route recovery.
- Debian 12 ARM64 (systemd-networkd), ENA at MTU 9000: after the first restart the link and DHCP address remain but the default and metadata routes vanish (network unreachable). networkd retains the lease at 9000 but discards and reacquires it at 1500. Controls: virtio at 1500 passes; virtio at 9000 fails identically; ENA at 1500 passes automatically; ENA at 9000 passes with `networkctl renew`. Cause not identified; the mediated-DMA recheck reached the same conclusion.

### Combined EBS and ENA

`POUF_TEST_ENA_EBS=1` in the ENA guest test checks from an authenticated Debian 12 amd64 guest that the root is on the experimental EBS NVMe disk (model, serial, PCI identity) and that the NIC uses the ENA driver, plus cloud-init identity checks, a 9,000-byte echo and source preservation (passed in 69.49 s). `TestEC2VFIOReboot` covers one graceful same-instance reboot of Debian 12 x64 with both independent endpoints. Storage details are in [nitro-ebs-nvme-device](./nitro-ebs-nvme-device.md).

### Specification and reference sources

- BSD-licensed [ENA admin definitions](https://raw.githubusercontent.com/DPDK/dpdk/main/drivers/net/ena/base/ena_defs/ena_admin_defs.h): completion-ring alignment and the ECN TSO feature bit.
- [AWS network MTU](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/network_mtu.html): EC2 jumbo limit 9001.
- [RFC 3168](https://www.rfc-editor.org/rfc/rfc3168.html): CWR kept on the first TSO segment only.

## Files

- `internal/nitro/ena/` - shared ENA model: registers, admin queue, I/O queues, rings, queue manager, RSS, RX/TX checksum, TSO (`tso.go`), stats, host attributes; `POUF_ENA_TRACE_TSO`/`POUF_ENA_TRACE_KEEPALIVE` diagnostics live in `io_queue.go` and `registers.go`.
- `internal/nitro/enavfio/` - vfio-user ENA endpoint: register region, register worker, network stream (`network_linux.go`), server.
- `cmd/pouf-ena-qemu/` - C archive exposing the ENA model (and gVNIC, LAPIC policy) to QEMU; `pouf_ena.h` is the ABI.
- `contrib/qemu/pouf-ena.c` - experimental QEMU ENA PCI transport; `contrib/qemu/test-pouf-ena.py` - qtest PCI probe.
- `internal/qemu/ena_vfio_linux.go`, `internal/qemu/ena_vfio_other.go` - runner supervision of the ENA vfio-user endpoint.
- `internal/qemu/provider_capabilities.go` - QEMU capability checks gating `ena-vfio` and Nitro EBS selections.
- `internal/network/network.go`, `internal/network/dhcp.go` - isolated network, framing and DHCP MTU.
- `internal/qemu/testdata/rx_packet_proxy.py` - test-only ECN SYN-ACK proxy.

## Test Coverage

- `TestENAJumboGuestIntegration` (`internal/qemu/jumbo_integration_test.go`): flags include `POUF_TEST_ENA_EBS`, `POUF_TEST_ENA_TSO`, `POUF_TEST_ENA_FOUR`, `POUF_TEST_ENA_RSS_PROBES`, `POUF_TEST_ENA_KEEPALIVE`, `POUF_TEST_ENA_TX_RETRY`, `POUF_TEST_ENA_COMPLETION_RETRY`, `POUF_TEST_ENA_ECN_TSO`, `POUF_TEST_ENA_ECN_PROXY`, `POUF_TEST_ENA_MTU_9001`.
- `TestProviderBootMatrix` NetBSD ENA probes: `POUF_BOOT_NETBSD_ENA_CYCLE`, `POUF_BOOT_NETBSD_ENA_JUMBO`, `POUF_BOOT_NETBSD_ENA_TCP` (the last two can run together), `POUF_BOOT_NETBSD_ENA_KEEPALIVE`.
- `TestSmokedeggNitroENA` (`POUF_TEST_SMOKEDEGG_IMAGE`, `POUF_TEST_SMOKEDEGG_QEMU`, optional `POUF_TEST_SMOKEDEGG_HANDOFF=1`).
- `TestTCGVFIOUserENANetBSDBoot`, `TestTCGVFIOUserENALinuxBoot` (`internal/qemu/ena_vfio_boot_integration_test.go`).
- `internal/qemu/ebs_vfio_runner_integration_test.go`: `TestEC2VFIONetBSDRunnerBoot` (`POUF_EBS_NETBSD_ENA_CYCLES`), ARM64 runner boots with `POUF_EBS_ARM64_EIGHT`, `POUF_EBS_ARM64_ENA_DISTRIBUTION`, `POUF_EBS_ARM64_ENA_REOPEN`, `POUF_EBS_ARM64_ENA_RENEW`, `POUF_EBS_ARM64_MTU_1500`, `POUF_EBS_ARM64_MTU_9001`, `POUF_EBS_NETBSD_ARM64_MTU_9001`; `TestEC2VFIOARM64VirtioRecoveryControl` (virtio MTU control); `TestEC2VFIOReboot`.
- Unit/race: `internal/nitro/enavfio` (`TestResetDropsQueuedFramesWhileWriteIsBlocked`, `TestReceiveFirstByteConcurrentResetIsStale`, `TestReceiveDropStatsRespectResetEpoch`, `TestAdminCompletionMSIXPendingUntilUnmasked`), `internal/nitro/ena`; Bazel ENA ABI/controller tests and the `qemu_nitro_tcg` device probes.
- `POUF_BOOT_NETBSD_ENA_JUMBO=1` and `POUF_BOOT_NETBSD_ENA_TCP=1` can run together: NetBSD 11.1 amd64 TCG, two vCPUs, EC2 provider hardware, unfragmented 9000-byte IPv4 and a SHA-256-checked 16,161-byte user-data fetch over TCP.

## Pitfalls

- Selecting a QEMU binary that does not advertise `vfio-user-pci` stops the run before guest boot; use the Bazel plugin QEMU build.
- Restart tests that redundantly reassign the DHCP address cause duplicate-address probes and apparent route/ARP loss.
- Do not read ENA restart failures on Debian ARM64 at MTU 9000 as a device defect; the virtio control fails the same way.
- Passing guest runs after a change (completion-ring placement, receive-epoch, drop accounting) do not prove the guest exercised that path; forced buffer exhaustion and precise reset races are covered only by unit tests.
- ethtool output is indented; a parser assuming unindented lines produced a false failure.
- The vfio-user transport cannot safely do synchronous message DMA on the same socket during an MMIO callback; message-DMA ENA queues need shared memory or a separate DMA peer.
- An Ubuntu Azure image used as an ENA guest also waits for absent Hyper-V services; not a valid Linux ENA network pass.

## Sources

- `## Nitro ENA and GCE device milestones` (ENA fragment only)
- `## ENA admin queue alignment and smokedegg guest`
- `## ENA transmit scheduling across queues`
- `## QEMU ENA multi-queue scheduling regression`
- `## NetBSD 11.1 combined EC2 ENA jumbo and TCP workload`
- `## Linux ENA concurrent TCP and TSO`
- `## Sustained EC2 ENA keepalives`
- `## ENA rejected-send retry`
- `## ENA completion retry`
- `## Combined Nitro EBS and ENA provisioning`
- `## ENA completion-ring placement`
- `## Go vfio-user connection` (ENA endpoint parts)
- `## Independent ENA reset and queued packets`
- `## EC2 ENA eight-queue support`
- `## Independent ENA receive across reset`
- `## EC2 ENA jumbo MTU`
- `## Independent EBS and ENA same-instance reboot`
- `## Independent ENA receive-drop accounting`
- `### NetBSD independent EBS/ENA restart coverage`
- `### ENA ECN TCP segmentation`
- `### Provider receive reset boundary`
- `## Azure x64 idle-injection correlation` (four-vCPU EC2 ENA RSS/TSO portion only)
