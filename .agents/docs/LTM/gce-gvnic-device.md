# GCE gVNIC Device

## Summary

Pouf models Google's gVNIC (Google Ethernet, PCI vendor `1ae0`, product `0042`) as its own PCI protocol, with GQI queues, an admin queue, MSI-X and statistics, rather than substituting an ENA or virtio identity. Two transports share the Go model in `internal/gce/gvnic`: the original QEMU-integrated PCI device (`--network-device gvnic`) and an independent vfio-user endpoint outside QEMU (`--network-device gvnic-vfio`). Unmodified Debian 12 guests pass provisioning and networking under TCG with both. The tested NetBSD kernels do not bind gVNIC.

## Key Facts

- Wire references are DPDK's MIT-licensed gVNIC interface (`drivers/net/gve/base/gve_adminq.h`) and FreeBSD's BSD-3-Clause driver. Do not consult GPL drivers.
- `--profile gce --provider-hardware` defaults to the Google-identified SCSI Persistent Disk (`gce-pd`) plus gVNIC. `--network-device virtio` explicitly selects the legacy virtio-net for compatible first- and second-generation GCE machines and makes no gVNIC claim. `--network-device gvnic-vfio` selects the independent endpoint.
- Maximum MTU is 9000. The isolated network advertises 9000 for gVNIC and ENA and 1500 for virtio.
- Queue formats are GQI with queue page lists (QPL, format 2) and GQI raw DMA addressing. Up to eight TX/RX queue pairs. The independent endpoint advertises one pair per configured vCPU, capped at eight, and scales MSI-X vectors with that count.
- Guest evidence is TCG-only: Debian 12 amd64 (QEMU-integrated and independent) and Debian 12 ARM64 (independent). No KVM gVNIC guest result is recorded here.
- NetBSD 11.1 amd64 reports `1ae0`/`0042` as "not configured" and its `config -x /netbsd` has no `gve` attachment. The runner records an advisory `gce-gvnic-binding` unsupported check for this case. Passing GCE NetBSD cells use virtio-net.
- Guest TSO across two queues, RX distribution across four or eight NAPI IDs, TX use of every queue, link down/up, interface reopen, reboot and reprovisioning have individual guest results. None of them is an endurance or fairness-under-backpressure test.
- Mediated (qtest) DMA for the independent endpoint (`--gce-gvnic-coherent-dma`) is covered in [tcg-dma-coherency-and-mediated-dma.md](./tcg-dma-coherency-and-mediated-dma.md).

## Details

### Model core (`internal/gce/gvnic`)

- Device discovery descriptor (opt-in). Snapshots bounded, big-endian queue page lists and translates logical ranges across validated page boundaries.
- Admin queue: page-list registration and removal. Status is published before the event counter advances. Registry changes roll back after DMA faults. Opt-in admin commands configure shared resources and create and destroy up to eight TX/RX queue pairs, with guest-range overlap checks and transactional status handling.
- Register core: PFN and address/length admin queue setup, link status, doorbells, event counters and reset, including DMA-failure retry.
- GQI TX/RX with QPL-backed buffers, bounded producer counters, completion publication and page-list references. Raw DMA ranges are checked against live control structures. Pending RX buffers stay reserved until completion. The PCI probe switches formats after reset.
- RX frames can span multiple posted buffers, with retryable payload and descriptor DMA before the final interrupt.
- RX checksum: for verified unfragmented IPv4 and IPv6 TCP/UDP (up to two VLAN tags, supported IPv6 extension headers), the first RX descriptor carries a folded partial checksum. IPv4 source-route options, active IPv6 routing, Mobile IPv6 home-address options, fragments, jumbograms and unsupported or malformed headers stay unchecked. A Debian guest received VLAN IPv4 and IPv6 Hop-by-Hop UDP without checksum failures and rejected corrupted UDP checksums.
- TX segmentation: IPv4 TCP TSO, and IPv6 TSO with bounded Hop-by-Hop, Destination Options and completed routing headers. Fragments, authentication headers, active routing and jumbogram options are rejected. Other TX offloads are not implemented.
- RSS: before guest configuration, flows are steered across active RX queues by a stable hash. Guest-programmed Toeplitz keys, hash types and 128-entry indirection tables route packets and populate RX completion hashes.
- Interrupts: GQI masking, rearming, coalescing and delivery after completion DMA, with a transport-provided MSI-X sink.
- Frames over the 65,535-byte ABI copy limit are consumed as drops so they cannot stall the stream. They are not copied for RSS classification, so the drop is attributed to the first active RX queue.

### Page budget and queue discovery

Advertised queue pairs are limited by both MSI-X capacity and the registered-page budget. GQI requires at least three pages per advertised pair (at least one TX page and a minimum two-page RX ring). Enablement rejects a budget under three pages. The RX descriptor count is a power of two that matches the RX QPL page count. An earlier version could advertise 256 RX descriptors with fewer RX pages, and an unsigned subtraction could inflate the count. Jumbo support is exposed only when the per-queue budget holds three TX pages and eight RX pages, which fits a maximum-size frame in 2048-byte RX buffers. Small budgets are verified only by core tests. Real guests and the QEMU transport use the normal 4096-page budget.

### TX scheduling, partial chains and retry

- Partial TSO: a TX call can send some TSO segments before backend backpressure and report the packet incomplete. The deferred pump advances its starting queue when the backend accepts any segment, not on packet completion. The old completion-based rotation starved TX1 behind a segmented TX0 packet. The Bazel qtest probe posts a segmented TX0 packet and a TX1 frame in one doorbell operation and requires TX1 between TX0 segments. Restoring the old scheduler made that probe fail.
- Partially published chains: if a valid descriptor chain is not yet fully exposed by the producer doorbell, the TX queue waits. It leaves head and completion counter unchanged and sends nothing until a later doorbell completes the chain. Zero-length, unsupported and impossible chains (ones that cannot fit the reserved-slot ring) remain errors.
- Rejected-send retry (QEMU transport): the transport has a single-frame send slot. A send arriving while the slot is occupied is rejected and retried when the queued frame is handed off. If a send is rejected, or a completion is pending while the slot is empty, a 1 ms virtual-time retry timer fires and repeats if necessary. Reset and teardown cancel it. An existing deadline is preserved when another doorbell or pump reports backpressure, so repeated requests cannot push the retry out indefinitely.
- The opt-in trace distinguishes a rejected TX frame from later acceptance of the same frame by digest, without logging packet data.

### Link-state notification

After the guest configures notification resources, a backend link change raises a management MSI-X interrupt. The vector is adjacent to the configured data-vector range. Repeated reports of the same state do not interrupt. Before resources are configured, the status register holds the current state without interrupting, and link-up after configuration interrupts.

### Statistics

- QEMU-integrated device: the statistics timer preserves driver-owned report entries, uses virtual time (no guest-memory writes while paused), and is revoked on final queue or resource teardown and on reset.
- Independent endpoint: the timer is tied to the specific active report registration, including a replacement with the same interval. Identity is rechecked under the device lock before DMA, so a revoked timer cannot write to its replacement. A new registration starts a fresh interval. The timer uses host time and polls at 100 ms.
- No-buffer accounting (independent endpoint): frames that cannot fit the selected live RX queue because too few buffers are posted increment that queue's `RX_NO_BUFFERS_POSTED` entry (66, per DPDK `gve_adminq.h`). Retryable model calls do not count. Stale post-reset frames and frames with no live queue are not attributed. Queue teardown resets the counter.

### Independent vfio-user endpoint (`internal/gce/gvnicvfio`)

- Control endpoint: negotiates DMA mappings, Google Ethernet PCI identity, bounded PCI config, big-endian BAR0 registers, admin discovery and reset. Invalid region requests are rejected. Ambiguous DMA failures terminate the endpoint. Handles cancellation during negotiation.
- Network endpoint: GQI TX/RX pairs, a bounded Ethernet stream backend, and vfio-user MSI-X. Queue operations and guest register resets are serialized, and resets discard retained backend interrupts. The runner supplies shared guest RAM, isolated networking and endpoint supervision.
- Reset and queued packets: guest or transport reset discards frames still queued in the host network worker. A frame already taken by the stream worker is in flight and may still complete. Reset does not wait for a blocked stream.
- Error classification: TX and RX workers distinguish a temporarily absent queue (tolerated during setup and teardown, RX frames dropped) from an invalid active queue (device failure, endpoint terminates). Oversized frames check queue validity before being counted as drops. The RX no-queue error still matches the generic queue error via `errors.Is`.
- Receive reset boundary: the receive epoch (generation) is sampled on both sides of the first-byte read. A guest PFN or driver-status reset, or a transport reset, advances it even with no active queue manager. A reset racing that read marks the frame stale. Reset wakes an idle reader so it takes a fresh snapshot. Timeout handling preserves a partially received frame. A frame whose arrival races reset may be dropped conservatively. Bytes still buffered in the stream get no generation until read, so this is not a precise wire-time boundary. ENA uses the same mechanism (see [nitro-ena-device.md](./nitro-ena-device.md)).

### Guest results (all TCG, source-image digest unchanged in each)

| Configuration | Result |
|---------------|--------|
| QEMU-integrated, Debian 12 amd64, raw DMA | Provisioning and unfragmented 9000-byte echo in both directions |
| QEMU-integrated, Debian 12 amd64, 4 vCPU | Four TX/RX queues, GCE metadata, cloud-init, SSH, jumbo echo. Interface down/up twice with metadata after each (`POUF_TEST_GVNIC_REOPEN=1`). This is driver queue teardown and reopen, not a PCI function reset |
| QEMU-integrated, two vCPUs, opt-in TSO workload | Eight concurrent TCP metadata requests. Workload-matching TSO descriptors on queues 0 and 1, all requests completed, 9000-byte echo. Establishes TSO use across both queues, not fairness under joint backpressure |
| QEMU-integrated, sustained | Six metadata requests 13 s apart, at least one minute between successes in the host trace. Interface RX/TX 358/379 to 561/583 packets, plus jumbo echo. Counters do not prove per-queue progress or rule out a device reset |
| QEMU-integrated, QPL-only (`POUF_TEST_GVNIC_QPL_ONLY=1`) | Guest selected queue format 2, cloud-init, 9000-byte echo. A further run: six requests over 110 s, counters 410/431 to 613/634, TSO on both TX queues. Rejected sends were traced while the workload continued |
| QEMU-integrated, forced rejection | Marked metadata frame rejected once, then three consecutive times, with the slot empty. Retry timer fired, identical frame accepted, request completed, 9000-byte echo. An identical no-fault control passed |
| QEMU-integrated, link change | QMP link-down/up: guest saw both carrier transitions, then metadata and bidirectional jumbo echo (two queues, one cycle). One and four queue pairs: three successive cycles each, with metadata after every cycle. Link down before resource setup: guest recovered after restoration |
| QEMU-integrated, partial chains | Debian 12 amd64 provisioning with a 63-character device name and 9000-byte echo. Does not show the guest used partial doorbells |
| Independent, Debian 12 x86-64 and ARM64 | Authenticated cloud-init, DHCP, GCE metadata, host-to-guest ICMP. ARM64 also passed under the Go race detector |
| Independent, reopen | Two interface restarts with metadata after each, on both architectures |
| Independent, lifecycle | Authenticated reboot (new boot ID, stable host key and instance identity, persistent data, matching device-name metadata) on both architectures. x86-64 reprovisioning under a new identity with replacement user data |
| Independent, queue scaling | Four vCPUs, four pairs (x86-64 and ARM64). Eight-vCPU ARM64: eight pairs, eighth queue confirmed after each restart |
| Independent, RX distribution | 128 TCP connections to metadata, Linux `SO_INCOMING_NAPI_ID`: four IDs with four vCPUs (both architectures), eight with eight vCPUs (ARM64) |
| Independent, TX distribution | Per-CPU pinned workloads used all four TX queues (both architectures) and all eight (ARM64). Counts cover the whole run including boot and do not attribute individual frames |
| Independent, jumbo | Full 9000-byte DF echo with length and payload check, bidirectional jumbo frames in the network report, x64 and ARM64 |
| Independent, mediated DMA, Debian 12 ARM64 | Two gVNIC reopen cycles with mediated disk and network. Reboot with concurrent disk I/O and jumbo traffic (for example 52 jumbo frames sent, 8 received). See [tcg-dma-coherency-and-mediated-dma.md](./tcg-dma-coherency-and-mediated-dma.md) |

The guest boots after the statistics-identity, no-buffer and reset-boundary changes were ordinary regressions. They did not force timer replacement, buffer exhaustion or the partial-frame race.

### NetBSD

NetBSD 11.1 amd64 (live image, TCG) with the GCE SCSI disk and gVNIC reached a root shell, reported vendor `1ae0` product `0042` as not configured, and had no `gve` in its embedded kernel configuration. That run had no DHCP or metadata traffic. The runner scans the bounded serial log (64 MiB cap, NetBSD timestamp format accepted, echoed shell commands and other devices or profiles rejected) and adds the optional `gce-gvnic-binding` unsupported check, naming `--network-device virtio` as the compatible legacy option. This does not change required checks or claim that a custom or loadable driver cannot bind. Unreadable or truncated output is not evidence of binding. NetBSD 10.2 and 11.1 GCE results with virtio-net (DHCP, 1400-byte ICMP, metadata hostname, timed metadata) do not establish gVNIC support.

### Specification and reference sources

- MIT-licensed [DPDK gVNIC admin queue definitions](https://github.com/DPDK/dpdk/blob/main/drivers/net/gve/base/gve_adminq.h): statistic IDs such as `RX_NO_BUFFERS_POSTED` (66).

## Files

- `internal/gce/gvnic/` - Go model: `admin.go`, `pages.go`, `queues.go`, `registers.go`, `tx.go`, `tso.go`, `rx.go`, `rx_checksum.go`, `rss.go`, `interrupts.go`, `stats.go`.
- `internal/gce/gvnicvfio/` - independent vfio-user endpoint: `server_linux.go` (`ServeControl`, `ServeNetwork`, `ServeNetworkObserved`, `ServeNetworkMediated`), `registers_linux.go`, `network_linux.go` (stream worker, epochs, statistics timer), `register_worker_linux.go` (ordered worker for mediated DMA).
- `cmd/pouf-ena-qemu/gvnic.go` - C-archive bridge for the QEMU-integrated device (honors `POUF_TEST_GVNIC_QPL_ONLY`).
- `contrib/qemu/pouf-gve.c` - experimental QEMU gVNIC PCI transport.
- `contrib/qemu/test-pouf-gve.py` - qtest probe for PCI, admin, packet and MSI-X paths.
- `internal/qemu/gvnic_vfio_linux.go`, `internal/qemu/gvnic_vfio_other.go` - runner wiring for `gvnic-vfio`.
- `internal/qemu/config.go` - provider-hardware selection (`gce-pd` + `gvnic`, explicit `virtio` or `gvnic-vfio`).
- `internal/qemu/guest_diagnostics.go` - `gce-gvnic-binding` advisory.

## Test Coverage

- Bazel: gVNIC model, transport and native ABI tests, plus the QEMU bundle's gVNIC PCI/qtest probe (`contrib/qemu/test-pouf-gve.py`). The probe covers PCI discovery, admin DMA, MSI-X writes, four and eight queues, MTU and jumbo, four-buffer RX, link speed, TSO under backpressure, partial-TSO scheduling, partially published TSO chains, RX drop counters, statistics pause/resume and reset.
- Go unit and race tests in `internal/gce/gvnicvfio`, including `TestReceiveFrameResetBoundary`, `TestReceiveFirstByteConcurrentResetIsStale`, `TestResetDropsQueuedFramesWithoutWaitingForInFlightWrite`, `TestReceiveWorkerStopsOnInvalidQueue`, `TestTXObserverOnlyReportsAcceptedFrames`, `TestControlDiscoveryAndReset`, `TestDMAFailureTerminatesControl`, `TestPCIConfigurationAndHandshakeCancellation`.
- QEMU-integrated guest test: `TestGVEJumboGuestIntegration` in `internal/qemu/jumbo_integration_test.go`, gated by `POUF_TEST_GVNIC_JUMBO` with `POUF_GVE_QEMU`. Opt-in variants from source: `POUF_TEST_GVNIC_REOPEN`, `_QPL_ONLY`, `_TX_RETRY`, `_TX_RETRY_CONTROL`, `_TSO`, `_SUSTAINED`, `_LINK_CHANGE`, `_START_DOWN`, `_ONE`, `_FOUR`, `_RAW`, `_RSS`, `_ETHTOOL`, `_RX_PROBES`.
- Independent endpoint guest tests: `TestGCEVFIOGuestBoot`, `TestGCEVFIOARM64GuestBoot` in `internal/qemu/gvnic_vfio_runner_integration_test.go` (`POUF_GVNIC_VFIO_IMAGE` or `POUF_GVNIC_VFIO_ARM64_IMAGE`, `POUF_PLUGIN_QEMU` or `POUF_PLUGIN_QEMU_ARM64`, `POUF_CLOUD_INIT_USER`). Options: `POUF_GVNIC_VFIO_CPUS`, `_FOUR`, `_REOPEN`, `_JUMBO`, `_DISTRIBUTION`, `_TX_DISTRIBUTION`. Reboot: `TestGCEVFIORebootIntegration`, `TestGCEVFIOARM64RebootIntegration`.
- NetBSD binding probe: boot-matrix variables `POUF_BOOT_NETBSD_GVNIC_PROBE` and `POUF_BOOT_NETBSD_KERNEL_CONFIG` in `internal/qemu/boot_matrix_integration_test.go`.

## Pitfalls

- A Debian 12 guest's ethtool reports its RX ring-count operation as unsupported before any RSS command is sent, so guest-driven RSS configuration is unverified. The integration test can supply a guest-compatible tool through disposable metadata for newer images.
- Guest workloads must disable proxy use explicitly. Earlier attempts followed the guest's proxy settings and never reached the local metadata service.
- The QEMU-integrated retry callback cannot distinguish a temporary rejection from a persistent failure. The retry tests do not prove loss-free traffic under every backend failure or lifecycle event, and the guest test does not flood doorbells to measure deadline preservation.
- `POUF_TEST_GVNIC_QPL_ONLY` is a diagnostic. It is not a GCE machine-generation selector. It rejects raw-format resource configuration and persists across reset.
- Link-change results cover one, two and four queue-pair vector layouts. Arbitrary MSI-X allocation is not established.
- Independent endpoint: MSI-X pending-bit fidelity was recorded as incomplete, and periodic statistics use host time. Do not assume virtual-time behavior there.
- Interface packet counters and whole-run TX queue counts are not per-frame delivery evidence.
- Direct shared-memory DMA from the independent endpoint is subject to the TCG stale-code hazard. Runs without `--gce-gvnic-coherent-dma` report `tcg-shared-dma-coherency`.
- An earlier amd64 independent gVNIC run with the GCE NVMe disk hit an intermittent posted-write error. Its cause was not established.

## Sources

- `## Nitro ENA and GCE device milestones` (gVNIC parts only)
- `## gVNIC scheduling after partial TSO`
- `## QEMU gVNIC partial-TSO scheduling regression`
- `## gVNIC queue discovery with limited page budgets`
- `## gVNIC receive-ring page-budget follow-up`
- `## Explicit legacy GCE networking with provider hardware` (gVNIC parts)
- `## Linux gVNIC concurrent TCP and TSO`
- `## Sustained GCE guest networking`
- `## GCE gVNIC page-list guest coverage`
- `## gVNIC rejected-send retry`
- `## Repeated gVNIC send rejection`
- `## gVNIC link change notification`
- `## gVNIC partially published transmit chains`
- `## Independent gVNIC control endpoint`
- `## Independent gVNIC network endpoint`
- `## Independent gVNIC reset and queued packets`
- `## Independent gVNIC reboot and reprovisioning`
- `## Independent gVNIC receive error handling`
- `## CPU-scaled independent gVNIC queues`
- `## Independent gVNIC receive-queue traffic`
- `## Independent gVNIC transmit-queue traffic`
- `## NetBSD gVNIC attachment diagnostic`
- `## Independent gVNIC jumbo guest traffic`
- `## Independent gVNIC receive reset boundary`
- `## Independent gVNIC statistics registration identity`
- `## Independent gVNIC no-buffer accounting`
- `### GCE guest gVNIC binding diagnostic`
- `### Provider receive reset boundary` (gVNIC parts)
