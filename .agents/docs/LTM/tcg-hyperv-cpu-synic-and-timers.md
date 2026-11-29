# TCG Hyper-V CPU, SynIC and Synthetic Timers

## Summary

Azure guests need a Hyper-V CPU interface (CPUID discovery, synthetic MSRs, hypercalls), a SynIC (message/event pages, SINTs, AutoEOI) and synthetic timers. Under QEMU TCG Pouf provides these in two ways: a patched-QEMU CPU target (`//:qemu_hyperv_tcg`) and, for the Azure x64 runner, a public-plugin diagnostic bridge that intercepts instructions and forwards them to the independent Go Hyper-V partition through a C archive. This document covers the CPU/SynIC/timer layer, the controlled fixtures that validate it, the idle-wakeup and AutoEOI workarounds, and the instruction-alias and overlay-safety fixes. None of it is a production TCG frontend.

## Key Facts

- Two separate implementations exist; do not conflate them:
  - `//:qemu_hyperv_tcg` (patched QEMU, `contrib/qemu/tcg/pouf-hyperv.c`): single-vCPU Hyper-V CPU interface and software SynIC routed through QEMU's native machinery. AutoEOI, polling, synthetic timers, multiple VPs and migration are unsupported there.
  - Public-plugin diagnostic (`//:vmbus_tcg_probe`, `internal/qemu/testdata/tcg_plugin_vmbus_probe.c`): intercepts Hyper-V discovery, MSRs, hypercalls and selected port I/O across an unmodified guest and uses the independent partition (`internal/hyperv/synic`) via the VMBus C archive. This is what `pouf msvm-x64` uses, with AutoEOI, synthetic timers and a bounded idle pump.
- The independent partition advertises only reference counter, SynIC, hypercall, VP-index and message/event interfaces through capability-gated CPUID; it deliberately omits synthetic-timer privileges and assist optimizations. The MSVM firmware diagnostics force the timer CPUID bit as a fixture input.
- `MSR_TIME_REF_COUNT` is `0x40000020`. VP assist page MSR is `0x40000073`. SINT2 is `0x40000092`. NetBSD uses SynIC vector `0x90` for SINT2 and SINT4 (value `0x20090` sets AutoEOI); Debian 12 selected `0xf3`.
- The x86 hypercall ABI uses EDX:EAX control and EBX:ECX input with the result in EDX:EAX; x64 uses RCX/RDX. Mode selection requires EFER.LMA and CS.L; the plugin cannot read the cached CS descriptor, so mode detection is a bounded inference, not general.
- TCG has no independent plugin interrupt-injection or timer API. The plugin relies on QEMU's synchronous vCPU-idle callback (bounded to 100 ms per callback) and on sampled block execution; wakeup while halted is not guaranteed after the window expires.
- Pinned x64 MSVM firmware waits for VMBus with SCONTROL at its TLFS reset value of zero and never enables it; the diagnostic pre-enables SynIC as a fixture input. The general partition default stays zero.
- The public x64 runner launches QEMU with `-cpu max,hypervisor=on,x2apic=off`; the x2APIC AutoEOI trampoline is an opt-in diagnostic only.

## Details

### Independent x86 partition and C ABI

- Read-only `MSR_TIME_REF_COUNT` is exposed when a reference-clock callback is supplied; the same shared-clock and monotonicity checks used by ARM64 apply across x86 vCPUs and reset. A constructor accepts that callback with optional AutoEOI; older constructors reject the clock MSR. NetBSD's x86 driver uses this counter for timekeeping and delay.
- Opt-in SynIC page overlay callback alongside CPU overlays, AutoEOI and clock/timers; fixtures cover zero-initialization, guest-mapping restoration, invalid mappings and retry after failed reset.
- Capability-gated Hyper-V CPUID leaves require the clock, SynIC/CPU overlay and AutoEOI callbacks; Go and C fixtures check feature values, capability rejection, VP bounds and reset.
- A mode-aware hypercall register entry point takes whether EFER.LMA and CS.L are both set, marshals x86 and x64 conventions, and leaves inputs unchanged on failure.
- A native C ABI fixture follows the NetBSD AutoEOI setup (SINT2 and SINT4 at `0x90`), enables hypercall and SynIC pages, posts the NetBSD-format VMBus 3.0 contact and offer, and checks queued-message/EOM delivery, interrupt backpressure and repeated AutoEOI callbacks.
- The Go VMBus engine rejects version-6 contact even with the client-ID extension, so a guest retries 3.0.

### `//:qemu_hyperv_tcg` CPU and SynIC milestone

- Implements CPUID discovery, OS ID/hypercall control, VP index/reference count, a RAM-only hypercall page and x64 VMCALL; SynIC control, version, message/event pages and sixteen SINTs with software APIC delivery, masking, pending-slot/EOM handling and PostMessage/SignalEvent routing. Pages must be writable, bounded and nonoverlapping.
- A BIOS-booted x86 probe passed under TCG on the ARM64 host: message/event calls, payload delivery, interrupts and coalescing, masked delivery, full-slot retry, repeated EOM, event bounds, RAM validation and #GP/#UD faults; a QMP reset probe and a feature-off negative control. Reset generations and coalesced completion callbacks keep stale work off fresh pages.
- The pinned QEMU patch ignores an extra GPADL body after all PFNs are received instead of asserting.
- This is instruction/transport coverage only.

### Controlled hypercall-page fixtures (plugin)

- The fixture intercepts hypervisor CPUID leaves and obtains Hv#1 discovery from the Go partition; a protected-mode guest verifies the hypervisor-present bit, vendor/interface, privileges, VP count and a zero unsupported leaf, and reads the reference counter twice via intercepted RDMSR.
- 32-bit guest uses the documented x86 EDX:EAX / EBX:ECX convention; reserved upper control bits and a fast-event parameter with upper bits set return errors without advancing VMBus.
- 64-bit guest enters long mode, installs a hypercall page, checks x64 register preservation and an error result, configures SynIC and exchanges VMBus contact and heartbeat offer through two AutoEOI interrupts. A forced-32-bit negative control fails before contact.
- Compatibility-mode switch: an x86-format fast hypercall from a 32-bit compatibility segment with EFER.LMA set. Selector-based detection was replaced by a mode marker: the stub saves flags and accumulator, executes `40 90`, restores, then VMCALLs. QEMU decodes `40 90` as one two-byte instruction in 64-bit code and as one byte plus NOP in legacy/compatibility code, which a per-execution callback records. The marker uses the guest stack, has one outstanding slot per vCPU and is not reentrant.

### Unmodified-guest diagnostics

- NetBSD 10.2_STABLE amd64 attached `vmt0` instead of `hyperv0` because the Azure x86 profile's VMware port was on; Azure x86 machine arguments now set `vmport=off`, and the boot-matrix probe checks `machdep.hyperv.version` and CPU device attachment. Checked raw image SHA-256 `f496a93346c06e41bb1f3c4e661fd06a08024adc8ad6fc5f899f08fd8da4942c`.
- With a test-only ACPI SSDT advertising `VMBUS` on the patched TCG CPU, NetBSD entered `vmbus0` and faulted in `vmbus_init_synic_md`: `WRMSR` to `0x40000092` with `0x20090` (AutoEOI), which that CPU does not support. A debugger-assisted expected-fault test checks the register and bit.
- With the plugin, a 1 GiB RAM range, test-only VMBUS ACPI node and one vCPU, NetBSD 10.2_STABLE reached a root shell, identified Hyper-V 10.0.17763, attached `vmbus0` protocol 3.0 and `hvheartbeat0`, used post-message, signal-event and AutoEOI, and the partition observed a heartbeat reply. Root disk and network were virtio.
- Linux: `POUF_BOOT_LINUX_VMBUS_PLUGIN_PROBE=1` offered a scratch StorVSP disk and NetVSP NIC to unchanged Debian 12 amd64; with x2APIC disabled it attached `hv_storvsc` and `hv_netvsc`, read the disk, got DHCP and metadata and returned heartbeats. The injector was fixed to track the configured vector (Linux `0xf3`) instead of hardcoded `0x90`.
- CPUID continuation fix: the pinned QEMU reused a translation at another virtual address, so the translation-time instruction address redirected into the wrong mapping, and runtime RIP is the start of the executing block. The diagnostic adds the stored in-block instruction offset to the runtime block-start RIP for flat protected-mode userspace CPUID. A two-alias user guest passes; a static-address negative control fails.

### Bounded idle callback

- The pinned public-plugin QEMU provides a synchronous vCPU-idle callback. A one-vCPU guest halted with PIC masked handled two interrupts written as MSIs from inside the callback; without injection it stayed halted.
- `POUF_BOOT_HYPERV_IDLE_PUMP=1` pumps the partition in the idle callback for at most 100 ms; the Linux test requires a queued test ARP request, a VMBus MSI issued in the callback and the guest's ARP reply. Debian 12 passed with StorVSP root, DHCP, metadata and heartbeats.
- The pinned PC machine repeatedly calls the idle callback while a single vCPU stays halted (one `HLT`, multiple callbacks for at least 500 ms). The Linux test holds its ARP request for at least 500 ms and three callbacks. This is observed behavior of the pinned machine, not a documented guarantee.
- Timer-aware idle wait: the callback waits for socket readiness or the next synthetic-timer deadline instead of polling every millisecond, capped at 10 ms, bounded by the 100 ms window, rounded up to the poller's millisecond resolution. Pending timer refreshes and due deadlines return immediately; socket readiness forces a tick. NetBSD 11.1 and Debian 12 passed the 4 GiB Azure workflows; the delayed-idle Linux test still passed.
- An earlier version tied the network request to idle pumping and enabled it in the ordinary x64 CLI; a later isolation fix corrected that.

### x2APIC AutoEOI trampoline

- `POUF_BOOT_HYPERV_X2APIC=1` keeps x2APIC enabled and places an x86-64 helper in the hypercall-page overlay. At a pending synthetic interrupt the plugin checks that the helper's virtual address still maps to the overlay, saves QEMU's interrupt destination, and redirects. The helper saves registers and flags, scans x2APIC ISR banks highest to lowest, issues EOI only if the highest in-service vector matches the pending VMBus vector, restores state and jumps to the original destination.
- Controlled guest: register and carry-flag preservation, two successive interrupts, a higher-priority vector still in service; a no-EOI negative control leaves the second interrupt pending. Assembly, binary and C header are checked for consistency. Debian 12 passed StorVSP root, NetVSP DHCP/metadata and heartbeats with x2APIC on.
- Nested NMI: the in-progress flag used to clear before the epilogue, so an NMI there could overwrite the saved destination. The flag is now held until a translated-block callback reaches the original destination, checking both translation-time address and runtime RIP; a reused translation at a different address stalls rather than falsely releasing. The guest injects two NMIs in the epilogue; disabling the guard hangs it.
- Retry: when its acknowledgement frees the BSP injection slot, the trampoline requests an immediate partition refresh, matching the xAPIC path with firmware continuation. The bundled TCG control does not exercise the changed callback, and this does not address the two-vCPU pending-interrupt stall.
- Limits: runs on the guest interrupt stack, assumes the hypercall mapping is present at interrupt entry, 64-bit single vCPU; RAM-content overlays do not provide hypervisor memory protection or DMA isolation.

### Synthetic timers

- Deadlines use unsigned comparisons (distant one-shots cannot fire early); periodic timers keep their phase after delayed delivery and skip missed signals; deadlines beyond the non-wrapping reference-clock range stay pending. Direct-injection failure is sticky (`ErrFault`).
- Scheduling boundary: the partition and C archive expose the earliest representable armed deadline in partition-relative 100 ns ticks. Owners must recompute after timer writes, ticks, reset or clock changes and drive `Tick` even while halted; a due timer can stay pending due to a masked SINT or backpressure, so owners must retry without spinning.
- Lazy timers: with a per-vCPU availability callback (`PoufPartitionCreateWithX64LazyTimers`), unavailable vCPUs retain due expirations; deferred periodic expirations coalesce near the next period; halted but wakeable vCPUs must be reported available.
- One-shot expiry clears the guest-visible enable bit while retaining a blocked expiration internally; the host deadline API still reports it, and a guest rearm replaces it (per TLFS timers).
- `NextSyntheticTimerWake` / `PoufPartitionTimerNextWake` sample the reference clock and combine the earliest deadline with bounded polling and retry intervals; owners tick first and use a pausable VM clock.
- `SyntheticTimerPump` (Go) attaches to a host-supplied pausable-clock timer; callback tokens reject events superseded by reprogramming, pause, reset or close; callback failure stops the VM. The C archive exposes the same pump with arm/cancel callbacks; tokens stay unique across pump recreation, and the owner closes the pump before partition reset or close.
- `WallTimerHost` supplies a real host timer for wall-rate VM clocks: the timer goroutine queues a token and kicks the owner; kick errors are sticky and fatal.
- `KVMARM64SyntheticTimerPump` connects the wall-rate host and pump to one KVM vCPU's latched kick; a host-programmed one-shot woke a real WFI-blocked `KVM_RUN` and left the configured interrupt pending in the vGIC, including across pause, partition reset and resume. It is not wired into the Azure runner; a failed kick cannot guarantee an active `KVM_RUN` returns.
- ARM64 message-mode timer registers are reachable through memory and fast register hypercalls (x86 direct mode rejected). The Azure ARM64 runner enables them via its periodic stopped-vCPU poll, so precision is bounded by the poll interval; the deadline-driven pump is not integrated there. Timer privileges remain unadvertised. See [azure-arm64-kvm-and-tcg](./azure-arm64-kvm-and-tcg.md).
- x64 TCG firmware diagnostic pump: queries the deadline after each tick and uses the reference clock to choose its next poll; a still-due timer retries after 1 ms, other VMBus work is polled at least every 10 ms, and timer writes and AutoEOI release the throttle. It uses the native pump bridge with sampled execution and idle callbacks, which are not an independent host timer.

### SynIC reset control

- `POUF_TEST_MSVM_X64_NO_PREINIT_SYNIC=1` (with the timer-expiration flags) leaves SCONTROL at zero: the firmware armed STIMER0, the deadline passed, and no timer message was delivered. The pre-enabled control delivered it. This identifies a firmware bootstrap requirement in the emulated environment; it does not explain how real Azure supplies the state.

### VP-assist pages and guest-memory reads

- The plugin routes VP-assist-page MSR reads and writes through the partition on both CPUs, with per-VP RAM-swapped shadows initialized on enable and restored on disable or relocation; the partition checks collisions with SynIC and hypercall pages. EOI assist is not advertised. One-vCPU Debian cloud-init and two-vCPU NetBSD boot passed; the two-vCPU Debian control still timed out in initramfs without its root PARTUUID, so VP-assist mapping alone does not fix Linux SMP.
- Incomplete physical-memory reads are rejected before copying to a caller or interpreting a local APIC ISR bank; an incomplete ISR read leaves the AutoEOI slot pending. Read/write callbacks reject invalid nonempty buffers and unrepresentable sizes; atomic-word callbacks reject null outputs.

### Instruction-alias continuation (high-half supervisor)

- Problem: with the translation-time PC, an intercepted instruction reached through a second virtual alias of the same physical page resumes through the first alias.
- Fix pattern: for high canonical supervisor addresses, use the runtime translated-block base only when paging and EFER.LMA are set and both instruction addresses translate to the same physical address; real mode, low supervisor, unavailable EFER and unmatched translations keep the old behavior. Applied on BSP and AP to CPUID, Hyper-V RDMSR/WRMSR, ACPI PM timer and GPE byte/word I/O (continuation computed before changing PM state), and hypercall/marker callbacks (validated against the active hypercall-page GPA). The shared site limit is 262,144; sites are released on translation flush.
- The high-half range includes 57-bit addresses: a Debian two-vCPU run hit an invalid opcode at a VMBus hypercall on a 57-bit high-half address below the former 48-bit cutoff.
- Mode recovery: if the per-vCPU marker is absent (a nested call may consume it), the plugin infers 64-bit mode for the bounded high-half supervisor case when paging and EFER.LMA are set and the instruction translates to the active hypercall-page GPA.
- Marker publication: a hypercall-page transition epoch is recorded; a vCPU translates its marker outside the overlay lock and checks page and epoch under the lock before publishing and again when consuming. The high-half fallback and x2APIC helper address use the same check. Page changes during hypercall execution remain outside the guarantee.
- Each fix has a retained TCG guest that passes with the change and fails with a static-PC negative control. In the two-vCPU runs, none of these fixes was shown to be the cause of the Debian SMP failure (see [azure-x64-smp-investigation](./azure-x64-smp-investigation.md)).

### Specification and reference sources

- Hyper-V TLFS, [VP properties](https://learn.microsoft.com/en-us/virtualization/hyper-v-on-windows/tlfs/vp-properties): VP assist page.
- Hyper-V TLFS, [hypercall interface](https://learn.microsoft.com/en-us/virtualization/hyper-v-on-windows/tlfs/hypercall-interface): hypercall ABI used by the partition and the controlled fixtures.
- Hyper-V TLFS, [SCONTROL register](https://learn.microsoft.com/en-us/virtualization/hyper-v-on-windows/tlfs/inter-partition-communication#scontrol-register): zero reset value, which is why the general partition default stays zero and only the MSVM path pre-enables SynIC.
- Hyper-V TLFS, [timers](https://learn.microsoft.com/en-us/virtualization/hyper-v-on-windows/tlfs/timers): one-shot expiration and delayed signals.
- [Intel SDM, volumes 1-4](https://cdrdv2-public.intel.com/868137/325462-089-sdm-vol-1-2abcd-3abcd-4.pdf): architectural x2APIC MSR interface followed by the AutoEOI trampoline.

## Files

- `contrib/qemu/tcg/pouf-hyperv.c`, `contrib/qemu/tcg/pouf-hyperv.h`, `contrib/qemu/tcg/pouf-synic-test.c`, `contrib/qemu/tcg/probe.S`: patched-QEMU Hyper-V CPU and SynIC (`//:qemu_hyperv_tcg`) and its probe.
- `internal/qemu/testdata/tcg_plugin_vmbus_probe.c`: public-plugin diagnostic bridge (`//:vmbus_tcg_probe`).
- `internal/qemu/testdata/tcg_plugin_x2apic_trampoline.S`, `internal/qemu/testdata/tcg_plugin_x2apic_trampoline.h`, `internal/qemu/testdata/tcg_plugin_x2apic_probe.S`: x2APIC AutoEOI helper and fixture.
- `internal/qemu/testdata/tcg_plugin_hypercall_*_probe.S`, `internal/qemu/testdata/tcg_plugin_cpuid_*alias_probe.S`, `internal/qemu/testdata/tcg_plugin_pm_kernel_alias_probe.S`: retained alias and hypercall fixtures.
- `internal/qemu/testdata/tcg_plugin_device_backends_test.c`: native plugin backend tests.
- `internal/hyperv/synic/x64.go`, `internal/hyperv/synic/x64_cpuid.go`, `internal/hyperv/synic/hypercall.go`, `internal/hyperv/synic/synic.go`, `internal/hyperv/synic/vp_assist.go`, `internal/hyperv/synic/msr.go`: independent partition.
- `internal/hyperv/synic/stimer.go`, `internal/hyperv/synic/timer_pump.go`, `internal/hyperv/synic/timer_host.go`, `internal/hyperv/synic/vm_clock.go`, `internal/hyperv/synic/kvm_timer_pump_linux_arm64.go`: synthetic timers and pumps.
- `cmd/pouf-vmbus-qemu/partition_x64.go`, `cmd/pouf-vmbus-qemu/pouf_vmbus.h`, `cmd/pouf-vmbus-qemu/testdata/partition_harness.c`: C archive ABI and harness.

## Test Coverage

- `internal/qemu/tcg_plugin_integration_test.go`: `TestTCGPluginHypercallPage`, `TestTCGPluginVMBusContactAndOffer`, `TestTCGPluginX2APICInterrupt`, `TestTCGPluginIdleCallbackInterrupt`, `TestTCGPluginIdleVCPUInterrupt`, `TestTCGPluginCPUIDAlias`, `TestTCGHypercallGuestImagesMatchSources`, `TestTCGX2APICTrampolineMatchesSource`, `TestTCGPluginDeviceBackends`.
- `internal/qemu/boot_matrix_integration_test.go` (`TestProviderBootMatrix`): `POUF_BOOT_NETBSD_VMBUS_PLUGIN_PROBE=1`, `POUF_BOOT_LINUX_VMBUS_PLUGIN_PROBE=1`, `POUF_BOOT_HYPERV_IDLE_PUMP=1`, `POUF_BOOT_HYPERV_X2APIC=1`.
- `POUF_TEST_MSVM_X64_NO_PREINIT_SYNIC=1` with the MSVM timer-expiration flags (`TestTCGPluginMSVMX64SECEntry`).
- Go unit and race tests in `internal/hyperv/synic` (`stimer_test.go`, `timer_pump_test.go`, `timer_host_test.go`, `kvm_timer_pump_linux_arm64_test.go`, `arm64_timer_test.go`, `auto_eoi_test.go`, `vp_assist_test.go`).
- `POUF_TEST_NASM` enables fixture/assembly byte comparisons.
- `TestSyntheticTimerDirectInjectionFailure` (`internal/hyperv/synic/stimer_test.go`): a direct-mode STIMER0 (vector `0x61`) whose injection fails.

## Pitfalls

- The idle callback blocks QEMU's vCPU thread (up to 100 ms) and can delay other VM events; an event arriving after the window while still halted may not be serviced.
- Translation reuse across virtual aliases breaks any continuation based on translation-time PC; runtime RIP alone is the block start, not the instruction.
- Mode markers use the guest stack and can fault or have side effects; arbitrary selectors, LDTs or descriptor changes after loading CS defeat selector-based detection.
- RAM-content overlays (hypercall, SynIC, VP-assist) are not protected mappings: guest writes and concurrent DMA are not isolated.
- Do not advertise synthetic-timer CPUID privileges in normal operation until a real scheduler exists; the forced bit is a fixture input only.
- A regression guest pass after a fix does not show the fixed case occurred in that guest run.

## Sources

- `## Recovered later progress notes`
- `## Additional recovered historical excerpts`
- `## TCG CPU and SynIC milestone`
- `## Linux x86 TCG VMBus diagnostic`
- `## Bounded TCG idle-callback experiment`
- `## x86 TCG x2APIC AutoEOI experiment`
- `## Nested NMI during x2APIC diagnostic redirection`
- `## Synthetic timer scheduling boundary`
- `## Lazy synthetic timers`
- `## Deadline-aware TCG diagnostic pump`
- `## Reusable synthetic timer wake calculation`
- `## Host-driven synthetic timer pump`
- `## Native synthetic timer pump bridge`
- `## Wall-clock timer host for Go frontends`
- `## KVM ARM64 host-timer vCPU adapter`
- `## ARM64 synthetic timer register calls`
- `## ARM64 Azure frontend timer polling`
- `## MSVM architectural SynIC reset control`
- `## One-shot synthetic timer expiration state`
- `## Timer-aware Azure TCG idle wait`
- `## Azure x64 diagnostic VP-assist pages`
- `## Azure guest-memory short-read handling`
- `## Azure high-half supervisor CPUID aliases`
- `## Azure high-half supervisor MSR aliases`
- `## Azure high-half supervisor PM I/O aliases`
- `## Azure high-half hypercall-page aliases`
- `## Azure high-half hypercall mode recovery`
- `## x2APIC AutoEOI retry`
- `## Azure x64 hypercall marker publication`
