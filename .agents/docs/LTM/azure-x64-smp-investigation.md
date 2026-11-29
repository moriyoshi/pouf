# Azure x64 Two-vCPU (SMP) Investigation

## Summary

The Azure x64 TCG runner (MSVM firmware, Hyper-V TCG plugin, StorVSP/NetVSP over VMBus) is single-vCPU in the public runner. A long, gated investigation added a private two-vCPU probe and gave the application processor (AP) its own per-VP Hyper-V state. With that probe, NetBSD 11.1 boots routinely. Debian 12 amd64 with the ordinary vCPU-owned idle pump stalls repeatedly, most often with SynIC vector `0xf3` pending in a halted BSP's local APIC. Debian completed boot only under intrusive diagnostics or with the private independent worker and external MSI path. This document groups that evidence by mechanism and keeps the line between correlation and causation explicit: no single root cause is established.

## Key Facts

- The public x64 runner and `--independent-worker` stay single-vCPU. Two vCPUs need the private `smpProbe` config (plugin option `smp-probe=on`), enabled in tests by `POUF_TEST_MSVM_X64_SMP_PROBE=1`. It selects a two-VP partition, a matching MSVM processor record, a generated x64 MADT and `-accel tcg,thread=multi`.
- In the sense used here, "SMP-safe" has never been achieved. RAM/page overlays are content-swapping and do not quiesce vCPUs or DMA. Plugin state is only partly synchronized. Go race tests do not validate the C plugin's concurrency.
- NetBSD 11.1 amd64 two-vCPU interactive boot, DHCP, gateway ping and Azure metadata pass from the `smp-probe` change onward. Each later plugin change was rechecked against it.
- Debian 12 amd64 two-vCPU runs with the vCPU-owned pump time out at varying stages: firmware, initramfs without root PARTUUID, VMBus/disk discovery, partitions, root mount, systemd. The progress varies from run to run, so a single run never shows a cause or an improvement.
- Recurring stalled state: both vCPUs halted, BSP `IF=1`, APIC enabled, no ISR entry, TPR/PPR `0x10`, `0xf3` in IRR, AP with nothing pending. Linux programs SINT2 to `0xf3` on both VPs. Some stalled runs show no pending vector at all (both IRR/ISR empty, local timers masked), so the pending-`0xf3` state is not the only failure state.
- Several things released progress from that state: QMP `stop`/`cont`, external qtest MSI reassertion, kernel-HLT bypass and serial SysRq input. None of them is a fix. A monitor-injected NMI and a TPR rewrite did not release it.
- Every project-owned clean-room interrupt control passes and does not reproduce the stall: AP-to-BSP MSI, halted or active AP, AutoEOI, held, delayed or Go-bridged idle callbacks, local-timer mixes, 200-interrupt bursts and instruction-boundary injection.
- A two-vCPU stall also occurs with an NVMe root and no NetVSP. So StorVSP root and NetVSP are not required for it.
- Debian two-vCPU cloud-init passed reliably only with the private independent worker pump plus external MSI. That covers fixed MSI-X routes, Q35 ECAM, and direct qtest MSI. See [vfio-user-transport-and-external-msi](./vfio-user-transport-and-external-msi.md). qtest is a test interface, not a production interrupt transport.
- Image identity mistakes invalidated several "Debian SMP failures". Always check SHA-256 and the EFI fallback architecture. The verified Debian 12 amd64 cloud image is SHA-256 `d8533680bab71d55bb181c95d60a1f394614aac761b73f1a6930938ecc0f9f54`.

## Details

### Harness and controls

- **Firmware topology.** `MSVMX64PCConfig.ProcessorCount` encodes one socket with single-threaded cores, 1 to 64 processors. It sets a matching max count and socket size. Zero keeps the one-vCPU record. The layout was checked against MIT-licensed OpenVMM UEFI definitions. Exact-byte tests cover 1, 2, 4 and 64 processors and reject more than 64.
- **MADT.** `BuildMSVMX64PCMADT` builds a checksum-validated xAPIC PC MADT with these records:
  - an IOAPIC
  - PIT/SCI overrides
  - one local APIC per processor
  - a local NMI

  Bounded ACPI replacement tables carry it to firmware, and the caller must match the real machine. With only the firmware and partition counts set to two (no MADT), NetBSD saw only `cpu0`. With the MADT it reported `cpu0` and `cpu1`. In every run, the guest-reported package topology differed from the requested single socket.
- **Runner gating (`internal/msvmx64/run.go`).**
  - `smpProbe` → `-smp` 2 and `tcg,thread=multi`.
  - `smpProbeSingleThread` keeps two vCPUs on `tcg,thread=single` (`POUF_TEST_MSVM_X64_SMP_SINGLE_THREAD=1`).
  - `smpSharedRAM` creates a mode-0600 2 GiB sparse `shared-ram` file in the private run dir and passes `memory-backend-file,...,share=on`. It requires multi-thread TCG and exactly 2048 MiB, and the file is removed after the run.
  - `smpNVMeProbe` and `smpNoNetProbe` are the NVMe root controls.
  - The external MSI, worker, direct MSI and Q35 options are described in the vfio-user/external MSI document.
- **Bounded diagnostics.** Timeouts and network-worker failures retain a bounded QEMU diagnostic tail (first 4 KiB plus last 16 KiB). `POUF_TEST_MSVM_X64_SERIAL_LOG` streams live serial to an exclusive mode-0600 file. Plugin markers such as `pouf experimental AP wake pipe consumed` are retained even when the log is truncated.
- **Read-only QMP snapshots** of CPU and APIC state were the main observation tool. They are not atomic with vCPU execution, and two snapshots are never simultaneous.

### Image identity and verification mistakes

- **NetBSD stall misread.** The first NetBSD two-vCPU "UART failure" was a kernel debugger stop, identified with the release-matched GENERIC kernel's symbols. CPU 1 had taken a privileged-instruction fault in the Hyper-V hypercall page during a StorVSC request, because the plugin intercepted that page only on CPU 0. Fixing this produced `smp-probe`.
- **ARM64 image used as an x64 fixture.** The "Debian x64 SMP firmware failure" image had SHA-256 `aa086029a9526bdb9d3ed3f9aa6aca7cfb8375107bb9a0bb7c478b8c0f5c72f3`, the ARM64 image used by the ARM64 KVM tests. One- and two-vCPU x64 controls both timed out with it, so those runs show nothing about amd64 SMP.
- **Prepared amd64 fixture.** The fixture with SHA-256 `5c271b027c5e905897953edea285b153d63682538cfdb7ca768f853be4770158` passed one-vCPU Azure cloud-init. It is the source of most mid-investigation Debian two-vCPU results.
- **ARM64 ESP behind an amd64 filename.** A locally modified "amd64" disk's ESP held only `BOOTAA64.EFI` (no `BOOTX64.EFI`). This invalidated two Debian boot-control firmware timeouts: the two-vCPU AP wake-pipe control and an unrelated one-vCPU attempt. The x64 runner now records an advisory in `guest_diagnostics` when the inspected ESPs hold an ARM64 fallback loader and no x64 one. It never rejects a run. See [runner-lifecycle-images-and-reporting](./runner-lifecycle-images-and-reporting.md).
- **Verified rerun.** A rerun with the verified `d8533680...` image (both CPUs online, VMBus 3.0, NetVSP/StorVSP drivers, disk and CD-ROM detected, timeout before login) is the reference "valid Linux SMP failure".
- **Unrecorded image identity.** Earlier Debian firmware-stage timeouts under single-thread TCG do not record an image identity in the journal.

### Per-AP Hyper-V state (hypercalls, MSRs, CPUID, SynIC, VP assist)

The plugin first intercepted almost everything only on CPU 0. AP coverage was added piece by piece. Each step was verified by native callback tests (`tcg_plugin_device_backends_test.c`) and, where noted, by clean-room two-vCPU guests.

| Area | AP behavior |
|------|-------------|
| Hypercall marker | Ignores other CPUs before touching the in-flight marker. The earlier bug let an AP instruction clear the BSP's marker. Each VP tracks its own marker. AP hypercalls dispatch with VP index 1. |
| Hypercall-page epoch | An atomic transition epoch is checked under the overlay lock both when publishing and when consuming a mode marker. This prevents a stale translation from republishing after a move, including a move away and back to the same GPA. The marker-valid flags and the cached trampoline address are atomic. The check ends before the hypercall executes. |
| Reference counter, VP index | CPU 1 reads route to the partition. The host clock callback serializes its sample and monotonic state (4-thread, 16,000-read test). |
| SynIC | Separate per-VP message/event page shadows and AutoEOI pending state. MSI to the requested APIC ID. CPU 1 page, control, EOM and SINT MSRs. Linux opened VMBus channel 3 (optical) with target VP 1, which the injector previously rejected. |
| Synthetic timers | CPU 1 timer MSRs reach partition timer state. A write sets an atomic refresh flag that the BSP pump consumes. |
| VP assist | Routed through the partition on both CPUs, using per-VP RAM-swapped shadows. EOI assist is not advertised. |
| CPUID | Hyper-V leaves on CPU 1 use that CPU's register handles. The translation-site list is locked. |
| Partition-wide MSRs | AP reads of Guest OS ID `0x40000000` and hypercall `0x40000001` go to the serialized backend. Privileged AP writes in page mode are forwarded too. Hypercall-page transitions invalidate both VPs' markers. |
| Real-mode continuation | AP RDMSR, CPUID, WRMSR, GPE byte I/O and unprefixed `IN AX,DX`/`OUT DX,AX` use a segment-relative continuation only when TB, RIP and `CS << 4` agree and the result fits in 16 bits. Found with a CS `0x900` fixture: TB at `0x902c`, RIP `0x2c`, RDMSR at `0x9032`. Operand-size-prefixed 32-bit I/O passes through. |
| Publication | The partition handle is published with release semantics only after synthetic control and timer-pump init. AP callbacks acquire it. The hypercall-page address is atomic. |

**Not covered:**

- AP real-mode hypercalls
- AP real-mode PM-timer accesses
- other operand modes
- arbitrary segmented guests

**Linux evidence.** A temporary trace confirmed that Linux on CPU 1 reads the reference counter and writes the SynIC, timer and VP-assist MSRs. Each addition was followed by NetBSD passes and Debian timeouts. The guest logs never showed whether Debian exercised the newly covered path, except for the reference-counter trace.

### Timers, reference clock and ACPI PM/GPE

- **Backward clock sample.** One NetBSD failure (`synthetic timer tick: VMBus adapter requires reset`, QEMU exit status 91) came from a backward VMBus service-clock sample. Experimental AP pumping sampled host time outside the serialized partition API. The timer ABI now requires sampling inside the owner's serialization boundary. This explains that failure only.
- **PM timer.** The read-only 32-bit PM timer is at I/O `0x408`, at 3,579,545 Hz from a monotonic host clock, for privileged reads on either VP. The layout comes from BSD-licensed `mu_msvm`, and the frequency from ACPI 6.5. It has no overflow status, SCI, pause/resume or migration. Debian registered `acpi_pm` without its earlier consistency warning, and still stalled with two vCPUs.
- **GPE0.** Status and enable registers are at `0x40c` to `0x40f`. Reads start at zero, status writes clear bits, and partial enable writes preserve the other bytes. It supports 8- and 16-bit privileged accesses and generates no GPE or SCI. One-vCPU Debian no longer logs repeated unhandled-GPE errors; the check is `POUF_TEST_MSVM_X64_CHECK_GPE=1`.
- **Synthetic-timer capability.** A diagnostic hid the synthetic-timer CPUID feature from high-half kernel queries while keeping it for firmware. Debian (NVMe, no NetVSP) reached systemd without login. The variant changes advertised features mid-boot and was not adopted, and it does not show a causal improvement.
- **Local timer.** A local timer vector `236` (`0xec`) is sometimes the pending vector instead of `0xf3`.

### Pumps, idle callbacks and wakeups

**Baseline.** The VMBus partition is pumped from vCPU callbacks: the BSP idle callback (bounded at 100 ms) and BSP hypercalls. Once the BSP's idle callback returns and the vCPU halts, no project mechanism can wake it. This known limitation recurs as a candidate explanation throughout and is not proven to be the cause.

**AP-to-BSP notification (adopted in the probe).** These help only while the BSP is inside its idle poll:

- An AutoEOI acknowledgement on either CPU requests a pump refresh. The x2APIC trampoline path was later aligned the same way, single-vCPU only.
- A successful AP hypercall (VMBus `SignalEvent` queues work for `Tick`) sets an atomic flag consumed by the BSP.
- The idle pump no longer skips work just because the BSP slot is pending.
- A nonblocking **AP wake pipe** is polled by the BSP idle callback alongside the network socket. It coalesces when full. Successful AP synthetic MSR writes and AutoEOI completion also write it, including with the timer probe disabled.

Debian runs consumed wake-pipe notifications and still stalled.

**AP pumping experiments (not adopted).**

| Variant | Result |
|---------|--------|
| AP pumps after its hypercalls, no lock | Debian reached initramfs without root. NetBSD hit an early EOF and the backward-clock failure. |
| Same, with a pump-only mutex and time sampled inside it | NetBSD passed. Debian timed out after VMBus 3.0. The variant was repeated after the per-VP SynIC/timer/VP-assist/CPUID work with the same result. |
| Pump moved to the AP once it runs kernel code (mutex) | Debian reached VMBus 3.0 and no cloud-init. Removing the BSP pump before the AP started stalled in firmware. |
| AP idle callback pumps under a nonblocking mutex (100 ms) | One `0xf3` MSI was written from the AP. Debian began mounting root and did not reach cloud-init. |
| AP tick right after a successful AP hypercall (with guest-gated deferred MSI) | The qtest helper timed out after 227 writes, and the failure was not propagated to the runner. Inconclusive. |

**Idle-bound changes.** A 1 ms idle bound still produced a Debian timeout at disk and partitions. A 5 s bound (with the AP handoff) gave only early kernel progress, and holding a vCPU callback longer can delay other VM events. A 480 s deadline with the existing plugin still timed out after disk and CD-ROM identification.

**HLT changes (diagnostic only).**

- **Bypassing kernel `HLT` on the BSP.** Two of three Debian runs completed cloud-init and the both-CPU marker; one of them verified that the bypass executed. The third reached initramfs without VMBus. This supports a role for the idle path without excluding other failures.
- **HLT polling.** The plugin intercepted BSP `HLT`, pumped while polling, and advanced on a pending plugin interrupt or eligible APIC request. One run reached the cloud-init markers and then failed on a network receive error, which was the separate runner shutdown race. A repeat confirmed polling and did not find root.
- **Reasserting pending interrupts at high-half `HLT`.** This changed the NMI saved return address seen by a guest, so it alters guest-visible semantics. `TestTCGNMIReturnAfterHLT` guards that boundary.

**QEMU plugin API constraints.** These observations apply to the bundled binary:

- Calling the PC-setting API from the BSP idle callback aborted QEMU.
- `qemu_plugin_vcpu_for_each` from a host thread ran callbacks on the calling thread, not in vCPU context.
- Hardware-address read/write APIs act in the current vCPU's address space with no consistency or ordering promise.

So a helper thread cannot safely pump or inject through the plugin API. The [plugin docs](https://www.qemu.org/docs/master/devel/tcg-plugins.html) do not establish such a path. A production backend needs a VM-owned, independently scheduled wakeup and device path with defined memory synchronization.

**Intrusive releases (not mechanisms).**

- **QMP `stop`/`cont`.** Two cycles released a pending `0xf3` and allowed further disk progress; `cont` while QEMU was already running did nothing. Next, 208 guarded cycles (each requiring a halted BSP with `0xf3` pending) got Debian through partitions, ext4, systemd, cloud-init, DHCP, metadata, WireServer, ready and heartbeats. It still missed the final markers in 300 s, and the guest logged an RCU stall. A fresh guest guarded from startup received 138 cycles and timed out in initramfs after no `0xf3` was outstanding.
- **Single stop/resume** with the verified amd64 image: further disk/CD-ROM progress, then `0xf3` pending again.
- **NMI.** The guest NMI handler ran on CPU 0, but `0xf3` stayed pending and CPU 0 stayed halted.

### Interrupt delivery: the pending-`0xf3` symptom

**Correlated observations.** These narrow the problem and do not prove it:

- **Idle-callback injection.** A correlated storage/SynIC trace (gated shared RAM) showed a storage completion published right before the BSP injected `0xf3` from its own idle callback. That callback returned with the injection pending, and no further BSP interrupt-entry or idle callback followed. The snapshot showed the BSP halted, `IF=1`, and `0xf3` in the APIC.
- **Ticketed trace, no NetVSP.** Per-VP MSI tickets in an NVMe run without NetVSP showed BSP ticket 554 matched. The last BSP `0xf3` (ticket 555) returned success inside the idle pump and never got an entry callback. AP ticket 121 matched after it. Two snapshots 10 s apart showed the same BSP IP, `II=0`, PPR `0x10`, `0xf3` in IRR, no ISR entry, and an unchanged serial byte count.
- **Ticketed trace, AP delivery.** With BSP `0xf3` deferred to AP delivery, all 317 recorded writes matched entries. The later snapshot had no ISR or IRR entries and both local-timer LVTs masked, yet the guest still stopped. This is a different quiet state.

**Interventions on the pending state.**

- An external qtest MSI reasserting pending vector 236 moved it to in-service, and Debian registered VMBus and found its disk.
- A loop reasserting 243 (`0xf3`) on 91 guarded observations reached systemd without cloud-init. The QMP check and qtest write are not atomic, so duplicates are possible.
- In the wake-only comparison, the host wake could not reserve the occupied slot. One qtest reassertion freed the slot and produced more disk output, and then `0xf3` was pending again.
- Rewriting the BSP TPR after an idle-callback MSI succeeded at least once and did not prevent a stall. It was not shown to run at the stalled interrupt.
- qtest returned all-ones for local-APIC SVR/TPR/IRR reads outside a vCPU callback on this binary. It therefore cannot supply the state needed to decide safely whether to reassert.

**Clean-room controls that do not reproduce the stall.** These are retained and run on the bundled multi-threaded TCG unless noted:

- CPU 1 to halted CPU 0 MSI. Both interrupts arrive with EOI; without EOI only the first handler runs.
- Halted-BSP MSI with the BSP idle callback held for 250 ms. No AP injection was observed during the hold in three runs, which is not a scheduler guarantee.
- `0xf3` with TPR `0x10`, self-injection from the idle callback, and a halted AP.
- An idle callback routed through Go (C to Go to C, 10 ms sleep): 20 runs delivered. `TestTCGPluginIdleBSPInterrupt` with `POUF_TEST_CGO_IDLE_BRIDGE=1`.
- Local APIC timer, periodic or rearmed one-shot, plus AutoEOI `0xf3`. This covers real-mode and high-half 64-bit guests (timer vector `0xec`), the AP halted or active, and the Go bridge (`TestTCGMixedTimerAndSyntheticInterrupts`).
- 200 sustained `0xf3` interrupts. Injection just before `HLT` without skipping it, and from an interrupt-handler callback.
- A 10 ms `poll` inside the idle callback before each MSI.
- A timer masked after three expirations, then 200 MSIs.
- 200 interleaved MSIs on each VP, including Go-bridged.
- An attempt to force AP MSIs inside the Go-bridged BSP callback with atomic gating. It timed out with 57 wait timeouts; the AP MSI tended to land right after a wait expired. Which QEMU lock or ordering rule causes this is unknown, and the variant was removed.

### MSI deferral and external delivery experiments (not adopted)

| Variant | Observation |
|---------|-------------|
| All synthetic MSIs queued to a qtest helper | 1,618 VP 0 writes. Debian never initialized VMBus, so the later stall was not tested. |
| BSP MSIs deferred to AP callbacks, early gate | Debian and NetBSD stopped in firmware. |
| Same, gated on AP high-half Hyper-V CPUID | NetBSD booted (vector `0x90` delivered by the AP). Debian never hit the gate. |
| Same, gated on AP kernel execution | A `0xf3` was written from the AP. Debian reached VMBus and disk and no cloud-init. |
| External qtest injector for all MSIs | 4,730/2,182 (VP 0/1) writes, systemd, no cloud-init. A repeat (2,333/542) went quiet at root mount with no pending vector. |
| Guest-gated: firmware inline, `0xf3` to helper after the kernel Hyper-V query | 584 writes, root mount, no login. A repeat (227 writes) went quiet with no pending or in-service vector. |
| Guest-gated plus host idle wake (extra `0xf3` when the BSP left idle, gated on unmasked AutoEOI SINT2) | Run 1: 39 wakes and 17,356 writes reached systemd, DHCP, metadata, WireServer Ready and 45 heartbeats, then timed out at 4 min. Run 2 (8-min limit): passed in 419 s with the cloud-init and two-CPU markers (17 wakes, 37,551 writes). KVP was present but not negotiated. |
| BSP idle writes deferred until an AP TB callback saw the BSP callback return | 47 deferrals and 46 deliveries, quiet at root mount. A repeat had 350/350, quiet with empty IRR/ISR and masked timers. |

**Pitfalls of these variants.**

- Helpers treated enqueue as success before the qtest write was acknowledged.
- They lacked lifecycle, reset and failure contracts.
- They could produce extra guest-visible interrupts.

The one external-idle-wake pass combines several changes, so success cannot be attributed to any one mechanism. These experiments led to the private independent worker with acknowledged external MSI, which is where repeatable Debian passes come from.

### Shared RAM and atomics

- **`or32` is not atomic.** The plugin's `or32` is a read followed by a write, which violates the SynIC atomic-memory contract when another vCPU or DMA touches the word.
- **File-backed mapping.** A clean-room probe confirmed that two low RAM addresses map to the corresponding offsets in QEMU's file-backed `share=on` RAM (`TestTCGFileBackedRAMMapping`). Memory above 4 GiB, ordering and overlay safety are not covered.
- **Counter probe (`TestTCGFileBackedRAMAtomic`).** Host and guest locked increments were compared:
  - Two vCPUs with `tcg,thread=multi`: 10 runs preserved all 400,000 increments, and a guest-only control gave 200,000.
  - One-vCPU controls: 5 runs lost updates.
  - Two vCPUs with `thread=single`: 3 runs lost updates.

  This is a property of the tested binary and configuration only, and a shared mapping is not a general atomic solution for the single-vCPU path.
- **Gated shared-RAM atomics.** `POUF_TEST_MSVM_X64_SMP_PROBE=1`, `POUF_TEST_MSVM_X64_SMP_SHARED_RAM=1`, 2048 MiB. The plugin uses aligned lock-free 32-bit load/store/OR for SynIC words and logs `pouf experimental shared RAM atomics enabled`. NetBSD passed. Debian reached initramfs without VMBus.
- **Publication races.** SynIC diagnostic readers read an atomically published message-page address. This does not pin pages, quiesce accesses, or make overlay transitions safe. See [tcg-dma-coherency-and-mediated-dma](./tcg-dma-coherency-and-mediated-dma.md) for shared-write code-coherency limits.

### Storage and network ring observations

**Backend and ring evidence.** All of it is perturbed by logging and SysRq, and none of it is atomic.

- **AP hypercall trace.** 213 AP hypercalls were recorded, all successful: 160 message posts and 53 fast `SignalEvent`s to connections `0x1002`, `0x1003` and `0x1004`. This does not show that every message was consumed.
- **Storage service trace.** 1,478 requests across the disk and optical channels (including firmware) each had a matching processed and published completion. Guest task dumps (SysRq via a disposable disk with `sysrq_always_enabled`) showed an async SCSI scan waiting for a completion, then a capacity request, and later a udev worker waiting on a block read. A request that never reached the backend would not appear in this trace.
- **Unread completion.** Ring snapshots (read-only reads of the 2 GiB shared-RAM file) showed an unread host-to-guest completion for transaction `0x10128` that the backend had published. Both CPUs were halted with `0xf3` pending. After SysRq the completion was consumed. A new guest request `0x1012a` then sat undrained in the guest-to-host ring for about 90 s with no backend trace. After another serial diagnostic the backend processed it. Transaction IDs are reused, so they are meaningful only within that run's timestamps.
- **Optical requests.** Optical request `0x10050` (later `0x10052`) sat in the ring across snapshots, and its last channel notifications were successful AP hypercalls. A 45 s poll saw no index change.
- **Stuck completion.** An AP `SignalEvent`, then within the same millisecond receive, process and publish of `0x10084`. That completion stayed at the ring head for more than 100 s with `0xf3` pending on the BSP.

So the observations establish an unread completion and a separately undrained request in those runs. They do not establish which signal or scheduling event was missing.

**Work-pass fixes (general bugs, not SMP fixes).**

- StorVSP processes at most 64 requests per pass. It now publishes the 64th completion before returning, and keeps an executed result for retry when the ring is full.
- NetVSP likewise flushes staged output at its 64-iteration limit.

Debian two-vCPU runs still stalled after both fixes. See [storvsp-synthetic-scsi-and-optical](./storvsp-synthetic-scsi-and-optical.md) and [netvsp-rndis-synthetic-nic](./netvsp-rndis-synthetic-nic.md).

**Device-set controls with the verified amd64 image.**

| Control | Devices | Result |
|---------|---------|--------|
| Generic Q35/OVMF | virtio disk and network, 2 vCPUs | Serial login, DHCP, `2 CPUs`, metadata. No VMBus or MSVM, so it does not isolate the Azure failure. |
| `smp-no-optical`, `smp-ovf` | StorVSP, with and without optical media | Both stalled after disk identification. Removing optical alone did not help. |
| `smp-nvme` | MSVM firmware, generic NVMe root, NetVSP | Quiet after VMBus 3.0 and the network driver registered. |
| `smp-nvme-no-net` | NVMe root, no NetVSP offer | Quiet in the root-mount scripts with `0xf3` pending (TPR `0x10`, both local timers masked). One stop/resume produced an RCU stall, root mount and systemd, with no login. |

These are `TestLinuxSMPBootControl` modes via `POUF_TEST_MSVM_X64_LINUX_BOOT_CONTROL`. The single-vCPU control reaches login.

### Linux initramfs and module-loading observations

`TestLinuxSMPInitramfsDiagnostic` and `TestAzureLinuxInitramfsDiagnostic` run commands if an initramfs shell appears. They stop as inconclusive when cloud-init completes without a shell. In two-vCPU Debian failures that reached the shell:

- Only `crc32c_intel` was loaded. ACPI enumerated `MSFT1000:00` with the `acpi:MSFT1000:VMBUS:` modalias, and `hv_vmbus.ko` and the dependency indexes were present.
- `/proc/sys/kernel/modules_disabled` was `0`, and the kernel log had no VMBus message before a retry.
- `systemd-udevd` was waiting in `do_epoll_wait` with no visible worker.
- Plain `modprobe hv_vmbus` returned 1 in some runs. In others it returned 0 and negotiated VMBus 3.0.
- Requesting ACPI add events and waiting for udev recovered disk discovery in one capture.
- With shared RAM, a manual load printed the MMIO-range message and then hung.

These are observations for those runs. They do not explain why autoloading failed, and many other runs progressed past VMBus automatically.

### Outcomes with two vCPUs

| Guest | Path | Outcome |
|-------|------|---------|
| NetBSD 11.1 amd64 | `smp-probe` and later variants, with or without shared RAM, 2 GiB, OVF | Interactive boot, `hw.ncpu=2`/`hw.ncpuonline=2`, DHCP, gateway and metadata pass routinely. |
| Debian 12 amd64 | vCPU-owned pump (all plugin revisions) | Timeouts at varying stages. |
| Debian 12 amd64 | kernel HLT bypass | 2 of 3 completed cloud-init. |
| Debian 12 amd64 | guest-gated deferred MSI plus host idle wake | 1 of 2 passed (419 s, 8-min limit). |
| Debian 12 amd64 | private worker plus external MSI, fixed MSI-X, Q35 ECAM, direct MSI | Repeated cloud-init, metadata, WireServer and network passes. `POUF_TEST_MSVM_X64_SMP_IO=1` (two CPU-pinned processes, four rendezvous iterations of a 256 KiB write/sync/readback plus metadata fetch) passed twice. |
| Debian 12 amd64 | direct MSI, independent pump, mediated worker writes | One pass with 76,520 mediated writes. See [tcg-dma-coherency-and-mediated-dma](./tcg-dma-coherency-and-mediated-dma.md). |

### Current conclusion and limits

- **Established.** These results are for x64 TCG, two vCPUs, MSVM firmware and the tested Debian 12 and NetBSD 11.1 images:
  - The AP needed its own hypercall, MSR, CPUID, SynIC, timer and VP-assist handling.
  - Unsynchronized AP pumping corrupts VMBus clock ordering.
  - A vCPU-owned pump cannot wake a BSP halted after its idle callback returns.
  - A host-owned worker pump with acknowledged external MSI delivery lets the tested Debian and NetBSD workloads complete.
- **Correlated, not causal.**
  - The pending-`0xf3`-on-halted-BSP state is correlated with a successful MSI write from the BSP idle callback that never reached an interrupt-entry callback, and with unread or undrained ring entries.
  - Stop/resume, reassertion, HLT bypass and SysRq each released progress.
  - Why the APIC request was not accepted is unknown.
  - Other runs stalled with no pending vector, and one stalled before VMBus with a module-autoload failure. So several conditions may exist.
- **Not established.**
  - General SMP safety: overlays, DMA quiescence, lock ordering, lifecycle.
  - A production interrupt transport (qtest is a test interface).
  - Reliability beyond the counted runs.
  - Behavior on KVM or for other images.

### Specification and reference sources

- [ACPI 6.5 hardware specification](https://uefi.org/specs/ACPI/6.5/04_ACPI_Hardware_Specification.html): PM timer counter frequency.
- BSD-licensed MSVM firmware [PowerManagementInterface.h](https://github.com/microsoft/mu_msvm/blob/main/MsvmPkg/Include/PowerManagementInterface.h): PM timer and GPE register layout and 32-bit timer width.
- Linux [SysRq interface](https://docs.kernel.org/admin-guide/sysrq.html) and [kernel parameters](https://kernel.org/doc/html/v5.9/admin-guide/kernel-parameters.html): documentation for the guest task-dump diagnostic (documentation only; no GPL code consulted).

## Files

- [`internal/msvmx64/run.go`](../../../internal/msvmx64/run.go): private SMP config gating (`smpProbe`, `smpSharedRAM`, `smpNVMeProbe`, `smpNoNetProbe`, `smpProbeSingleThread`, external MSI/worker options), QEMU `-smp`/`-accel`/shared memory backend arguments, marker collection.
- [`internal/msvmx64/efi_arch.go`](../../../internal/msvmx64/efi_arch.go): bounded GPT/FAT16 ESP fallback-loader architecture advisory.
- [`internal/qemu/testdata/tcg_plugin_vmbus_probe.c`](../../../internal/qemu/testdata/tcg_plugin_vmbus_probe.c): x64 TCG Hyper-V/VMBus plugin with `smp-probe`, per-VP interception, PM timer/GPE, AP wake pipe, shared-RAM atomics, hypercall epoch.
- [`internal/qemu/testdata/tcg_plugin_device_backends_test.c`](../../../internal/qemu/testdata/tcg_plugin_device_backends_test.c): native callback tests (AP routing, refresh notifications, continuations, epoch).
- [`internal/hyperv/synic/msvm_x64_config.go`](../../../internal/hyperv/synic/msvm_x64_config.go): processor-count record. [`internal/hyperv/synic/msvm_acpi.go`](../../../internal/hyperv/synic/msvm_acpi.go): `BuildMSVMX64PCMADT`.
- [`internal/hyperv/synic/partition.go`](../../../internal/hyperv/synic/partition.go), [`internal/hyperv/synic/vp_assist.go`](../../../internal/hyperv/synic/vp_assist.go), [`internal/hyperv/synic/timer_pump.go`](../../../internal/hyperv/synic/timer_pump.go): partition, per-VP VP-assist and timer state.
- Clean-room interrupt fixtures in `internal/qemu/testdata/`: `tcg_plugin_smp_bsp_irq_probe.c`/`.asm`, `tcg_plugin_smp_long_timer_irq_probe.asm`, `tcg_plugin_smp_timer_irq_probe.asm`, `tcg_plugin_smp_nmi_return.asm`, `tcg_plugin_idle_bridge.go`, `tcg_plugin_ap_global_msr.asm` and its segmented/long `.bin` images.
- [`internal/qemu/tcg_plugin_integration_test.go`](../../../internal/qemu/tcg_plugin_integration_test.go), [`internal/qemu/tcg_ap_msr_integration_test.go`](../../../internal/qemu/tcg_ap_msr_integration_test.go), [`internal/qemu/tcg_nmi_return_integration_test.go`](../../../internal/qemu/tcg_nmi_return_integration_test.go), [`internal/qemu/shared_ram_integration_test.go`](../../../internal/qemu/shared_ram_integration_test.go), [`internal/qemu/shared_ram_atomic_linux_test.go`](../../../internal/qemu/shared_ram_atomic_linux_test.go).
- [`internal/msvmx64/run_integration_test.go`](../../../internal/msvmx64/run_integration_test.go), [`internal/msvmx64/smp_boot_control_integration_test.go`](../../../internal/msvmx64/smp_boot_control_integration_test.go), [`internal/msvmx64/smp_initramfs_integration_test.go`](../../../internal/msvmx64/smp_initramfs_integration_test.go): guest-level SMP tests.

## Test Coverage

- **Guest tests (opt-in)**, using the usual `POUF_TEST_MSVM_X64_FIRMWARE`, `POUF_TEST_MSVM_X64_CLOUD_IMAGE`, `POUF_PLUGIN_QEMU`, `POUF_PLUGIN_FIRMWARE` and `POUF_PLUGIN_VMBUS_LIBRARY` variables:
  - `TestGuestBoot` (NetBSD interactive) and `TestAzureCloudInit` (Debian) with `POUF_TEST_MSVM_X64_SMP_PROBE=1`, plus optional `POUF_TEST_MSVM_X64_SMP_SHARED_RAM=1` (2048 MiB), `POUF_TEST_MSVM_X64_SMP_SINGLE_THREAD=1`, `POUF_TEST_MSVM_X64_SERIAL_LOG=<path>` and `POUF_TEST_MSVM_X64_CHECK_GPE=1`.
  - `POUF_TEST_MSVM_X64_SMP_IO=1` with direct MSI and the guest-network check.
- **Marker assertions** for diagnostic plugins: `POUF_TEST_MSVM_X64_EXPECT_HLT_POLL=1`, `POUF_TEST_MSVM_X64_EXPECT_HLT_BYPASS=1`, `POUF_TEST_MSVM_X64_EXPECT_AP_PUMP=1`.
- **`TestLinuxSMPBootControl`** with `POUF_TEST_MSVM_X64_LINUX_BOOT_CONTROL=single|smp-no-optical|smp-ovf|smp-nvme|smp-nvme-no-net`.
- **Initramfs diagnostics:** `TestLinuxSMPInitramfsDiagnostic` (`POUF_TEST_MSVM_X64_INITRAMFS_DIAGNOSTIC=1`) and `TestAzureLinuxInitramfsDiagnostic` (`POUF_TEST_MSVM_X64_INITRAMFS_IMAGE`).
- **Clean-room TCG controls** (need `POUF_PLUGIN_QEMU` and `POUF_PLUGIN_FIRMWARE`):
  - `TestTCGPluginIdleBSPInterrupt`, optionally with `POUF_TEST_CGO_IDLE_BRIDGE=1`
  - `TestTCGMixedTimerAndSyntheticInterrupts`
  - `TestTCGExternalMSIWakesBSP` (qtest MSIs to a halted BSP; the second vector has higher priority)
  - `TestTCGNMIReturnAfterHLT`
  - `TestTCGAPPartitionMSRReads` (AP flat, segmented and long-mode MSR, CPUID, WRMSR and GPE I/O guests; assembled images are checked against their NASM source)
  - `TestTCGFileBackedRAMMapping`, `TestTCGFileBackedRAMAtomic`
- **Native plugin tests** through `TestTCGPluginDeviceBackends` and the Bazel VMBus suite. Run guest tests one at a time with an explicit `-timeout`.

## Pitfalls

- **Verify the image first.** Check the SHA-256 and the ESP fallback loader architecture before calling a Debian timeout an SMP result. Firmware-stage timeouts have repeatedly been image mistakes.
- **Treat every observation as perturbed and non-atomic.** QMP snapshots, trace logging, SysRq, serial input and helper logging all change scheduling. A later pending `0xf3` need not be the same interrupt.
- **Exercising a path is not proven by a pass or a stall.** A NetBSD pass or a Debian stall after a change does not show the new path ran. Several AP fixes (real-mode continuations, partition MSRs) were never shown to execute in a real guest.
- **Shared-RAM preconditions.** Shared-RAM mode requires exactly 2048 MiB and multi-thread TCG. Single-thread TCG loses host/guest atomic updates even with two vCPUs.
- **No helper-thread injection path.** Do not call plugin PC-setting or physical-memory APIs from helper threads or idle callbacks as a wakeup path: the former aborted, and the latter has no consistency guarantee.
- **Helper failures must reach the VM owner.** An asynchronous helper must report failures through the plugin fatal marker or another owned channel. One AP-tick run was inconclusive because a qtest timeout was not propagated.
- **Runner shutdown race.** It once appeared as a two-vCPU "network receive error". The runner now keeps the network alive until QEMU exits and classifies EOF by observation order; see [runner-lifecycle-images-and-reporting](./runner-lifecycle-images-and-reporting.md).
- **Idle-callback bounds.** Lengthening or shortening the idle callback bound changes event timing without providing an independent wakeup.

## Sources

- `## Azure x64 firmware processor topology prerequisite`
- `## Azure x64 two-vCPU firmware exploration`
- `## Azure x64 timeout trace and two-vCPU follow-up`
- `## Azure x64 two-vCPU ACPI discovery experiment`
- `## Azure x64 secondary-processor hypercall probe`
- `## Azure x64 Linux SMP fixture correction and controls`
- `## Azure x64 secondary-CPU interrupt and pumping controls`
- `## Azure x64 secondary-CPU reference-clock handling`
- `## Azure x64 Linux secondary SynIC trace`
- `## Azure x64 secondary synthetic-timer forwarding`
- `## Azure x64 Linux initramfs diagnostic`
- `## Azure x64 diagnostic VP-assist pages` (SMP parts)
- `## Azure x64 secondary CPUID handling`
- `## Azure x64 secondary pump recheck`
- `## Azure x64 live boot correlation`
- `## Azure x64 secondary interrupt retry notification`
- `## Azure x64 ACPI power-management timer`
- `## Azure x64 AP hypercall pump request`
- `## Azure x64 GPE register subset and storage trace`
- `## Azure x64 interrupt and shared-memory investigation`
- `## Azure x64 gated shared-RAM atomics`
- `## Azure x64 idle-injection correlation` (SMP parts)
- `## Azure idle pump with a pending BSP interrupt`
- `## Azure x64 pending-interrupt wakeup follow-up`
- `## External MSI reassertion diagnostic`
- `## Deferred synthetic-MSI experiment`
- `## Mixed local-timer and synthetic-interrupt control`
- `## HLT polling and interrupt-return diagnostic`
- `## Current Azure guest recheck`
- `## Active AP during idle injection`
- `## Shared-RAM initramfs capture`
- `## Secondary-vCPU partition-wide MSR reads`
- `## AP real-mode RDMSR continuation`
- `## AP real-mode CPUID and WRMSR continuations`
- `## AP real-mode GPE byte I/O continuation`
- `## AP real-mode GPE word I/O dispatch`
- `## Linux SMP boot without optical media`
- `## AP-deferred BSP interrupt experiment`
- `## Correlated AP-deferred interrupt trace`
- `## Experimental AP-side idle pump`
- `## Guest task dump during the Azure x64 SMP stall`
- `## Azure SMP storage ring observations`
- `## AP storage-notification observation`
- `## Sustained synthetic interrupt control`
- `## Interrupt instruction-boundary controls`
- `## Single-thread TCG idle comparison`
- `## Bounded AP-to-BSP idle wakeup`
- `## EFI architecture diagnosis for Azure x64` (SMP-relevant parts)
- `## Azure x64 SMP control with verified amd64 image`
- `## Verified-amd64 SMP interrupt snapshot`
- `## External interrupt delivery with verified amd64 guest`
- `## StorVSP completion at the work-pass limit` (SMP outcome)
- `## NetVSP output at the work-pass limit` (SMP relevance)
- `## Two-vCPU Azure boot after work-pass fixes`
- `## Generic-device two-vCPU control`
- `## Azure SMP control with an NVMe root`
- `## Azure SMP NVMe control without NetVSP`
- `## No-NetVSP SMP interrupt snapshot`
- `## Guest synthetic-timer capability diagnostic`
- `## Correlated no-device SMP interrupt trace`
- `## Idle poll before synthetic interrupt control`
- `## Masked local-timer interrupt control`
- `## Interleaved BSP and AP interrupt control`
- `## Go-bridged interleaved interrupt control`
- `## Synchronized Go-bridge overlap experiment`
- `## AP timer and interrupt refresh wakeups`
- `## Secondary VP partition-wide MSR writes`
- `## Guest-gated deferred MSI diagnostic`
- `## External idle-wake experiment`
- `## Wake-only comparison`
- `## AP-hypercall-triggered pump diagnostic`
- `## x2APIC AutoEOI retry` (SMP relevance)
- `## AP-delivered BSP MSI diagnostic`
- `## AP-delivery quiet-state observation`
- `## Longer idle-pump comparison`
- `## Azure x64 hypercall marker publication` (SMP parts)
- `### Azure x64 direct MSI diagnostic` (SMP outcome)
- `### Azure mediated two-vCPU recheck` (SMP outcome)
