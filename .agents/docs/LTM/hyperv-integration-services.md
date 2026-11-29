# Hyper-V Integration Services (Heartbeat, KVP, Time Sync, Shutdown)

## Summary

Pouf offers the Hyper-V integration services that Azure guests expect over VMBus: heartbeat, key-value pair (KVP) exchange, time synchronization and guest shutdown, plus an emulated ACPI PM S5 power-off path for the x64 MSVM runner. Each service is opt-in or evidence-gated, and the runners report "offered", "negotiated", "acknowledged" and "observed effect" as separate facts. Most evidence is from the experimental single-vCPU Azure x64 TCG runner (`pouf msvm-x64`) and the ARM64 KVM/TCG `msvm` runners; none of it establishes long-running or pause/resume behavior.

## Key Facts

- Separate claims: a service offer, guest negotiation, host-request acknowledgement, guest-side readback and an observed side effect (power-off, clock agreement) are reported independently. Acknowledgement alone is never a shutdown test; negotiation alone is never a KVP exchange.
- KVP is a version-3 optional offer in the native VMBus device ABI (version-1 and version-2 layouts remain accepted). The native partition ABI has an asynchronous, token-based host interface for KVP set and delete.
- `msvm-x64 --verify-kvp` requests a set and delete of a unique per-VM key and waits for both guest acknowledgements; it does not establish guest-side readback.
- Ubuntu's KVP daemon (`hv_kvp_daemon`) starts only when `systemd-detect-virt` reports `microsoft`. systemd detects this from the SMBIOS product version `Hyper-V UEFI Release v4.1`, which Azure's QEMU provider identity now supplies (EC2 and GCE keep their previous default).
- Debian 12's available cloud image has no KVP daemon, so it never negotiates KVP. Extracting the Debian daemon was rejected because of the project's no-GPL-reference rule.
- `--time-sync` (x64 and ARM64) negotiates framework versions 1/3 and message versions 3/4, sends an initial UTC sync then five-second samples, and pairs version-4 samples with the partition reference counter. Wire definitions come from MIT-licensed OpenVMM; guest behavior checks used NetBSD's BSD-licensed driver.
- `--shutdown-service` offers the shutdown service; `--verify-shutdown` issues one host request after the serial/KVP checks and requires acknowledgement plus either a QMP guest-shutdown event or an emulated Hyper-V PM S5 request (`hyperv-pm-s5`).
- The x64 PM1 control port is `0x404` (from the BSD-2-Clause-Patent MSVM firmware); S5 is requested with its sleep-enable bit. Only 8- and 16-bit access in shutdown verification mode is modeled; hibernation, reset and the other PM registers are not.
- A heartbeat timeout marks the heartbeat unhealthy without faulting the whole VMBus adapter. A late reply only retires the expired transaction; only a fresh valid reply restores liveness. Malformed heartbeat protocol remains an adapter error.

## Details

### Heartbeat liveness and sustained activity

- Early NetBSD amd64 TCG experiment (single vCPU, virtio boot devices): the probe sampled translated-block execution and advanced the independent partition with the host monotonic clock. One run passed 29 heartbeat replies at the two-second interval; the boot-matrix probe requires at least three replies and no reported plugin failure. This sampling only runs while guest blocks execute: it does not wake a halted vCPU, does not freeze during VM pause, and is not a production virtual clock.
- Shutdown testing exposed a heartbeat timeout that faulted the entire adapter during guest teardown. The adapter now validates and retires overdue responses, reports unhealthy without stopping other devices, and renegotiates on channel reopen.
- The x64 TCG plugin timestamps heartbeat reply observations with host-monotonic time; the runner records count and span independently of its bounded log. Opt-in sustained runs (StorVSP boot, NetVSP metadata, source disks preserved):

| Guest | Metadata requests | Heartbeat replies | Span | Notes |
|---|---|---|---|---|
| NetBSD 11.1 | 7 | 83 | 164 s | |
| Debian 12 | 7 | 71 | 140 s | time sync enabled |

- `POUF_TEST_MSVM_X64_HEARTBEAT_RECOVERY=1` pauses the x64 fixture for six seconds with a heartbeat outstanding. NetBSD 11.1 (78 replies / 160 s) and Debian 12 (69 / 142 s, time sync on) both showed timeout then recovery and continued their workloads. The delay is test-only; it does not establish pause/resume or independent host wakeups.
- These counts cover whole runs; they do not establish uninterrupted delivery, per-request timing correlation, or independent wakeups after the bounded idle callback returns (see [tcg-hyperv-cpu-synic-and-timers](./tcg-hyperv-cpu-synic-and-timers.md)).

### KVP

- x64 offer: the plugin attaches the independent KVP service and exposes negotiation state through a partition snapshot. Debian 12 cloud-init selected Azure and ran custom data only after confirming `/dev/vmbus/hv_kvp` exists, but did not negotiate KVP. NetBSD 11.1 kept its storage, network, metadata and OVF workflow with KVP offered.
- Host request ABI: copies and validates UTF-8 input, lets the owner keep pumping VMBus while a request is pending, reports guest errors, and cancels outstanding work on reset or close. A controlled guest exercised set and delete through real VMBus rings, including successful and rejected responses, buffer ownership, cancellation and generation changes.
- `--verify-kvp` on Debian 12: with the probe disabled the cloud-init regression passed; with it enabled the guest reached the cloud-init marker but timed out without negotiation, as expected without a daemon.
- Ubuntu x64: the Ubuntu 22.04 Azure amd64 cloud image negotiated KVP under the x64 MSVM TCG runner, and in the experimental PCI-root diagnostic it also completed a host-initiated set/delete exchange (see [azure-x64-msvm-firmware-and-runner](./azure-x64-msvm-firmware-and-runner.md)).
- Ubuntu on the generic QEMU Azure profile (NVMe accelerator model, no VMBus) fails cloud-init with a missing `/var/lib/hyperv/.kvp_pool_1`; that profile does not provide KVP.
- ARM64 TCG diagnostic (disposable Ubuntu 22.04 Azure ARM64 copy, EFI-only virtio boot volume, `console=ttyAMA0`, `systemd.mask=snapd.apparmor.service`):
  - Before the SMBIOS fix, the guest opened the KVP channel and reported the device, but negotiation was not observed and cloud-init reported a missing KVP pool file. A periodic partition-tick control did not help and was removed.
  - Root cause: `systemd-detect-virt` returned `none`, so the daemon's virtualization condition failed. Starting the daemon manually created the pool files and negotiation followed. ARM64 KVM (original image, digest verified) reported `microsoft` via the product version. A TCG control changing only BIOS and board fields still reported `none`; changing the product version reported `microsoft`.
  - With the regular provider SMBIOS argument (no override), Ubuntu reported `microsoft`, the daemon ran normally, KVP negotiated, and StorVSP root, DHCP, metadata and delayed-ARP checks passed, also without the guest diagnostic.
  - One asynchronous host KVP set after negotiation: the private worker requests bounded wakeups so the vCPU ticks the partition and polls the response; a guest boot-command probe read the external KVP pool and found the requested key and value. This is one set/readback check, not delete, enumeration or reset; the qtest-based wake mechanism is experimental.

### Time synchronization

- Service behavior: bounds outstanding requests, retains a staged ID when retrying full rings, never reuses an ID for a later transaction, checks response framing and deadlines, and renegotiates after channel reopen. The x64 result distinguishes configuration from an observed reply.
- x64 TCG: NetBSD 11.1 attached `hvtimesync0` and replied; Debian 12 replied while completing Azure cloud-init. Version 3 has protocol-unit coverage only.
- ARM64 KVM: the `msvm` runner accepts `--time-sync` and exposes the service snapshot in JSON; UTC comes from the host wall clock paired with the guest-visible VM reference counter. Ubuntu 22.04 Azure (source-built MSVM firmware) replied to three version-4 requests while completing provisioning, disk I/O, network reopen and KVP. `pouf msvm --time-sync --verify-provisioning` passed end to end with four replies. An earlier attempt with a different firmware build timed out before the boot disk opened and did not exercise the service.
- Bounded clock checks:
  - `POUF_TEST_MSVM_TIME_SYNC_PTP=1` (Ubuntu ARM64 KVM) reads the Hyper-V PTP clock, compares it with the host-generated HTTP `Date` from the local Azure metadata service (two-second tolerance plus request latency and one-second header resolution), moves the guest clock forward 60 s, verifies PTP still matches and advances over 6.2 s, then restores the clock. Five replies recorded. Without the offer, `/dev/ptp_hyperv` is absent.
  - `POUF_TEST_MSVM_X64_TIME_SYNC_PTP=1` runs the same comparison on Debian x64 TCG; the disabled-service control had no Hyper-V PTP clock.
  - Neither establishes long-term drift, pause/resume, high-precision timing or independent wakeups while halted.

### Shutdown and PM S5

- x64: the JSON report distinguishes an enabled offer from guest negotiation. NetBSD 11.1 attached its shutdown driver and negotiated; Debian 12 negotiated while completing cloud-init (both with time sync enabled).
- Before PM S5 was modeled, a repeated Debian run acknowledged shutdown and detached the synthetic NIC, but timed out after its power-down attempt and kernel panic.
- With PM1 control at `0x404` modeled, the runner stops QEMU when the guest requests S5 and records `hyperv-pm-s5`, distinct from native QMP shutdown. Debian 12 and NetBSD 11.1 both acknowledged a VMBus shutdown request and reached S5.
- Later x64 lifecycle work combines verified shutdown with reboot continuation, the independent worker and reprovisioning (see [azure-x64-msvm-firmware-and-runner](./azure-x64-msvm-firmware-and-runner.md)).
- ARM64 KVM: the runner can offer shutdown and request power-off after successful provisioning; it separates the VMBus acknowledgement from the KVM terminal event and rejects reboot, crash and hibernation as evidence of normal power-off. `POUF_TEST_MSVM_SHUTDOWN=1` on Ubuntu Azure completed provisioning, negotiated, acknowledged one request and powered off (time sync also enabled).

## Files

- `internal/hyperv/kvp/device.go`: independent KVP VMBus service.
- `internal/hyperv/timesync/device.go`: Hyper-V time-synchronization service.
- `internal/hyperv/shutdown/device.go`: Hyper-V shutdown service.
- `internal/hyperv/vmbus/heartbeat.go`, `internal/hyperv/vmbus/adapter.go`: heartbeat service and adapter liveness handling.
- `cmd/pouf-vmbus-qemu/partition_kvp.go`, `cmd/pouf-vmbus-qemu/pouf_vmbus.h`: native partition KVP request ABI.
- `internal/qemu/testdata/tcg_plugin_vmbus_probe.c`: x64 TCG VMBus plugin, including the PM1 `0x404` S5 model.
- `internal/msvmx64/run.go`, `internal/msvmx64/shutdown.go`: x64 runner evidence gates and QMP/S5 shutdown classification.
- `internal/hyperv/msvm/run_linux_arm64.go`: ARM64 KVM `msvm` runner (time sync, shutdown, KVP).
- `internal/provider/azure/identity.go`: Azure SMBIOS identity including `Hyper-V UEFI Release v4.1`.
- `cmd/pouf/main.go`, `internal/msvmcli/cli.go`: `--verify-kvp`, `--time-sync`, `--shutdown-service`, `--verify-shutdown`.

## Test Coverage

- Opt-in guest tests: `POUF_TEST_MSVM_X64_HEARTBEAT_RECOVERY=1`, `POUF_TEST_MSVM_X64_TIME_SYNC_PTP=1` (`internal/msvmx64/run_integration_test.go`); `POUF_TEST_MSVM_TIME_SYNC_PTP=1`, `POUF_TEST_MSVM_SHUTDOWN=1`, `POUF_TEST_MSVM_KVP_GET=1` (`internal/hyperv/msvm/run_linux_arm64_test.go`); `POUF_AZURE_TCG_REQUIRE_KVP=1` (`internal/qemu/azure_arm64_tcg_test.go`).
- Unit/race: `TestHeartbeatTimeoutDoesNotStopOtherDevices`, `TestHeartbeatRecoversOnlyAfterFreshReply` and related `TestHeartbeat*` in `internal/hyperv/vmbus/adapter_test.go`; `TestKVPProbeLogAcrossWrites`, `TestKVPLogEvidenceSurvivesTruncation`, `TestCompletionGateWaitsForNetworkAndKVP`, `TestShutdownNegotiationEvidenceSurvivesSplitAndTruncation`, `TestHeartbeatEvidenceAcrossWrites` (`internal/msvmx64/run_test.go`); `TestShutdownQMPEventClassification`; `TestRunnerShutdownEvidenceAndNetworkEOF` (fake monitor).
- The C ABI harness `cmd/pouf-vmbus-qemu/testdata/partition_harness.c` checks KVP ABI layouts and set/delete requests; Bazel `//:vmbus_tests` cover the VMBus services.

## Pitfalls

- A Debian guest without a KVP daemon will never negotiate; do not read a `--verify-kvp` timeout on that image as a device failure.
- If Ubuntu's KVP pool file is missing, check `systemd-detect-virt` first: a wrong SMBIOS product version silently disables the daemon even with the channel open.
- Do not use GPL guest daemons or drivers as references when implementing or debugging these services.
- Shutdown acknowledgement is not power-off; require `hyperv-pm-s5` or the QMP/KVM terminal event. A reset is never accepted as the final shutdown.
- Heartbeat counts and PTP checks are bounded local observations, not evidence of continuous delivery, drift bounds or idle wakeup.

## Sources

- `## NetBSD TCG heartbeat polling experiment`
- `## Azure x64 KVP offer`
- `## Azure x64 KVP acknowledgement probe`
- `## Azure x64 time synchronization`
- `## Azure ARM64 KVM time synchronization`
- `## ARM64 Azure graceful shutdown`
- `## Sustained Azure x64 VMBus activity`
- `### Ubuntu ARM64 Azure diagnostic and KVP`
- `### Azure SMBIOS product version and KVP service`
- `### ARM64 TCG KVP set and guest readback`
