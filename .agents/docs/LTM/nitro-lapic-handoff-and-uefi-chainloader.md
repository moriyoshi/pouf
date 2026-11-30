# Nitro LAPIC Handoff and UEFI Chainloader

## Summary

A real EC2 m6a instance was observed (from the smokedegg project) handing the guest a software-disabled BSP xAPIC (SVR `0xff`), in which state it mostly dropped outgoing INIT/SIPI, rejected fixed interrupts and masked local vectors. Pouf has a deterministic policy for that state (`internal/nitro/lapic`), BIOS and UEFI probes that measure what QEMU/SeaBIOS/OVMF actually do, test-only TCG plugins that apply the policy to controlled fixtures, and an unsigned x86-64 UEFI chainloader that the runner can stage to reproduce the SVR/LVT handoff state for real Debian 12 and NetBSD 11.1 guests. None of this is a general Nitro LAPIC emulator: stock QEMU still delivers disabled-BSP INIT/SIPI to real guests.

## Key Facts

- Observed m6a state: BSP SVR `0xff` (software disabled) at handoff; SeaBIOS leaves `0x1ff`; OVMF (QEMU 8.2.2 TCG, Ubuntu OVMF `2024.02-2ubuntu0.10`) leaves `0x10f` at loader entry and after `ExitBootServices`. The m6a observation is not assumed to apply to every Nitro instance.
- Policy (`internal/nitro/lapic/policy.go`, exported through the `ena_archive` C ABI as `PoufNitroLAPICHandoff`, `PoufNitroLAPICWrite`, `PoufNitroLAPICAcceptFixed`, `PoufNitroLAPICStore`, `PoufNitroLAPICLoad`): `Handoff()` sets SVR `0xff` and masks every implemented LVT; on the disabled BSP, LVT writes are forced masked, INIT (mode 5) and STARTUP (mode 6) ICR writes are suppressed and latched as an idle ICR (delivery-busy cleared, no ESR error), and fixed interrupts to the BSP are rejected rather than queued. AP writes pass through; NMI and other delivery modes are outside the subset.
- Probe value: the suppressed-INIT/SIPI readback in the 32-bit fixture is ICR `0x609` with ESR `0`.
- The policy is not wired into the normal QEMU runner. What reaches real guests is only the UEFI chainloader's SVR/LVT handoff state (`--nitro-uefi-chainloader`), and the report marks that handoff inconclusive.
- Real guests observed through the chainloader (Debian 12 under QEMU 11, NetBSD 11.1) re-enable the BSP APIC before sending INIT/SIPI, so their successful SMP boots say nothing about behavior with the BSP still disabled at IPI time.
- Chainloader: unsigned x86-64 UEFI application, requires writable firmware boot-services tables (true for OVMF), no Secure Boot, built by `contrib/qemu/build-nitro-uefi-chain.py` (add `--trace` for a post-handoff marker on debug port `0xe9`) or `bazel build //contrib/qemu:nitro_uefi_chainloader` (needs x86-64 GNU binutils on the action PATH).

## Details

### BIOS handoff fixture (test-only)

- `contrib/qemu/nitro-bios-handoff.S` with `internal/qemu/testdata/nitro_handoff_qemu.py` sets the observed BSP SVR at the boot sector and checks LINT1 readback on the actual TCG VM before resuming an unchanged image, then restores boot memory, registers, segment caches and descriptor tables. Enabled in the boot matrix with `POUF_BOOT_PROFILE=ec2` and `POUF_BOOT_NITRO_HANDOFF=1`.
- Debian 12 booted to serial login under EC2 with Nitro EBS and ENA, DHCP and metadata after the handoff.
- NetBSD 10.2_STABLE live image reached its BIOS boot menu but keyboard selection did not advance; the control without the handoff reached login. A timer probe (`contrib/qemu/nitro-bios-irq-probe.S`) showed that masking LINT0 (`0x8700` to `0x18700`) stops the BIOS tick counter, while preserving LINT0 lets it advance even with SVR `0xff`. With `POUF_BOOT_NITRO_KEEP_LINT0=1` the same image reached login with DHCP and metadata. Conclusion: injecting the masked LINT0 state at the boot sector is not a general substitute for a real firmware-to-OS handoff, and preserving LINT0 is not equivalent to the Nitro state.
- NetBSD 11.1 with `POUF_BOOT_NETBSD_NITRO_SMP=1`, `POUF_BOOT_NITRO_KEEP_LINT0=1` and the ENA cycle reported two CPUs, reached a root shell from Nitro EBS, got DHCP and metadata and exchanged 1400-byte pings before and after an ENA restart. The helper set SVR `0xff` and masked LINT1 but kept LINT0 and does not suppress INIT/SIPI. The serial steps (login, CPU check, network workload) must be sent as separate output-triggered steps; a single burst lost the network command.
- The smokedegg image with the handoff (`POUF_TEST_SMOKEDEGG_HANDOFF=1`) still reports two CPUs: the read-only xAPIC trace (`POUF_TEST_SMOKEDEGG_APIC_TRACE`, stock plugin QEMU, generic NVMe) shows the guest writes SVR `0x1ff` before its startup IPIs.

### BIOS and UEFI measurement probes (unmodified QEMU behavior)

| Probe | Observation (bundled QEMU/TCG) |
|---|---|
| `nitro-lapic-probe.S` (BIOS, SeaBIOS) | SVR `0x1ff`; with the APIC software-disabled an unmasked NMI LINT1 write reads back `0x400` (not forced masked) |
| `nitro-ipi-probe.S` (BIOS, two vCPUs) | INIT/SIPI starts the AP with BSP disabled and enabled, idle ICR, ESR 0; AP-to-BSP fixed IPI delivered when enabled; when disabled the AP sees completion and ESR 0 but the handler runs only after re-enabling |
| `nitro-uefi-lapic.S` (QEMU 8.2.2, OVMF `2024.02-2ubuntu0.10`, code SHA-256 `ad23261d43116abc3747d59a7837fbf578c9586a8993f4eeba064cd07eccb083`) | SVR `0x10f` at entry and after `ExitBootServices`; LINT1 retains unmasked NMI when disabled; after exit, a low-memory trampoline INIT/SIPI starts AP (APIC ID 1, AP SVR `0xff`) in both BSP states; fixed IPI deferred until re-enable; AP-originated NMI IPI delivered in both states and not redelivered after re-enable; all repeat after QMP reset |

These describe the probe loaders, not another kernel's entry state. No probe drives an external LINT1 input.

### Test-only ICR instruction plugins

- `internal/qemu/testdata/tcg_plugin_nitro_icr_probe.c` decodes plain 32-bit MOV stores in the controlled flat-segment two-vCPU BIOS guest and applies the policy. With the plugin, the indexed ICR store leaves the AP stopped while the BSP is disabled; the unmodified QEMU control starts it.
- ICR readback: originally the plugin matched one `MOV EAX,[EBP+0x300]` read and returned the latched `0x609`. The decoders (`x86store.go`, `x86load.go`) now handle a bounded set of plain 32-bit MOV stores and memory-to-register loads in 32- and 64-bit modes and return the effective linear address and register index; the caller must validate mode, flat segments, translation, permissions and 32-bit register-write semantics. Other operations and prefixes are rejected.
- Direct-offset accumulator MOV encodings are also handled in both modes. A 64-bit direct offset is an absolute 64-bit address and must not be sign-extended like a ModRM displacement (Intel SDM vol. 2). Address-size overrides are handled; segment overrides, non-32-bit operands, truncated instructions and unknown segment state are rejected.
- 64-bit UEFI variant: a unique no-op marks entry after `ExitBootServices`; the plugin instruments only the fixture's known R14-based ICR load and store and checks the translated LAPIC address.
- Readback lifetime: a saved suppressed-ICR readback (`0x69f`) survived a later forwarded fixed self-IPI write (`0x40040`). The interceptor now invalidates the saved readback on any observed forwarded BSP ICR write; all seven UEFI policy cases passed. Limited to writes the interceptor observes.
- Disabled-BSP fixed interrupt: the two-vCPU BIOS experiment applies `AcceptFixed` to its AP-to-BSP vector `0x40` send. With the BSP disabled the event is dropped, not retained; the enabled control still receives it. It shadows only the BSP SVR writes and that specific send. A general implementation needs destination-aware interrupt interception synchronized with LAPIC state, LVT masking and firmware handoff.

### UEFI handoff policy at the fixture marker

The UEFI TCG plugin applies `PoufNitroLAPICHandoff` at the fixture marker after `ExitBootServices`: SVR `0xff` and every implemented LVT masked. The controlled probe saw that state, suppressed disabled-BSP INIT/SIPI and a successful enabled-BSP AP start, also after QMP reset; without the option the firmware's `0x10f` remained. The probe checks the APIC version before reading optional LVTs (reading an unimplemented CMCI register sets ESR). The fixture still lets QEMU deliver a deferred fixed interrupt after re-enable and lets a disabled-BSP LVT write become unmasked.

### ExitBootServices wrapper and chainloader

- `contrib/qemu/nitro-uefi-handoff.S` replaces the Boot Services `ExitBootServices` pointer, recomputes the table CRC, and forwards arguments and status. Only a successful return triggers the handoff (implemented LVTs masked, SVR `0xff`); a failed call leaves the LAPIC unchanged so the loader can refresh its memory map and retry. Installation rejects unsupported xAPIC modes. Before any exit attempt a parent whose child returns can uninstall and restore the table.
- `contrib/qemu/nitro-uefi-chain.S` loads the backup loader from its own device with `LoadImage` (default `\EFI\BOOT\POUFORG.EFI`), forwards the parent load options, installs the hook and calls `StartImage`. If the child returns before an exit attempt, the hook is removed. If an exit attempt failed and the child then returns, the chainloader halts: firmware may be partially shut down so CRC services are unsafe, and leaving a dangling pointer is worse.
- The project probe covers install, uninstall, reinstall, CRC, invalid map key, successful exit and QMP reset on QEMU 11.1.3 TCG/OVMF, plus a returning child (`contrib/qemu/nitro-uefi-return.S`).

### Runner staging (`--nitro-uefi-chainloader`)

- `pouf check` and `pouf run` accept `--nitro-uefi-chainloader PATH` for x86-64 EC2/UEFI/TCG. The runner creates its private overlay, converts it to a private sparse raw disk, finds exactly one EFI system partition at most 1 GiB, and stages through `mdir`/`mcopy` on a bounded temporary copy of that partition. The original loader is preserved as `POUFORG.EFI` in the same directory; an existing `POUFORG.EFI` is rejected without modifying the disk. Both files are read back and compared before the partition is written into the private raw disk.
- Partition tables: GPT (header and partition-table checksums validated, non-overlapping) or legacy MBR with one primary `0xEF` ESP, 512-byte sectors, all nonempty primary extents bounds- and overlap-checked, multiple ESPs rejected, protective or hybrid MBR refused as a fallback for a damaged GPT. Extended containers are checked as primary extents; logical partitions are not searched.
- Backends: the ordinary QEMU backend layers a new qcow2 overlay on the staged raw disk; the vfio-user EBS backend uses the staged raw disk directly. Reprovisioning is rejected with this option.
- `--nitro-uefi-loader-path` wraps another EFI application on the ESP (default `/EFI/BOOT/BOOTX64.EFI`): restricted absolute ASCII path, backup `POUFORG.EFI` in the same directory, private chainloader copy at the selected path. A versioned configuration inside the chainloader (UTF-16 path patched by `patchNitroChainPath`) supplies the backup path; legacy chainloaders are rejected before staging when a different backup directory is needed. The child sees the backup filename, which some loaders may not accept. The runner never rewrites firmware boot entries.
- The report marks the handoff inconclusive because an NVRAM boot option may select a different loader.

### Real-guest results through the chainloader (all x86-64 TCG, EC2 profile)

| Guest and devices | Result | Not established |
|---|---|---|
| Debian 12 amd64, loader renamed by hand, Nitro-identity NVMe + experimental ENA | marker, two CPUs, login, fresh ICMP reply via ENA, metadata accessed | cloud provisioning |
| NetBSD 11.1 amd64 serial-live, same devices | both CPUs, FFS root, ENA, login, ICMP reply | cloud provisioning |
| Debian 12 and NetBSD 11.1 via automatic staging | marker, login, ICMP echo, source digest | dropped-IPI behavior |
| Debian 12, independent EBS + ENA vfio-user | marker, login, echo, source digest | |
| Debian 12, BootOrder entry for `/EFI/debian/grubx64.efi` (private varstore copy, fallback replaced by a sentinel) | vendor path wrapped, marker, sentinel did not run, login, echo | runner changing boot order (it does not) |
| NetBSD 11.1, independent EBS/ENA, `POUF_EBS_NETBSD_NITRO_CHAIN` | exactly one marker, two ENA down/up cycles, metadata, three DHCP ACKs, six metadata requests, firmware templates unchanged | automatic route recovery (fixture reinstalls the route), later APIC state |
| Debian 12 on a disposable MBR fixture, independent EBS + ENA | one marker, login, networking | that all MBR images have a bootable configured loader |

### Read-only APIC traces of real guests

These use the read-only trace plugin (`internal/qemu/testdata/tcg_plugin_nitro_trace.c`), which observes completed writes and cannot suppress them.

- Debian 12, QEMU 11 TCG, staged chainloader, independent EBS/ENA, two vCPUs: the BSP set SVR disabled then enabled it before issuing AP INIT/SIPI. The trace hit its translation-site limit later in boot.
- NetBSD 11.1 amd64 (`POUF_EBS_NETBSD_APIC_TRACE=1`): sampled SVR `0x1ef`, then INIT `0x8500` and SIPI `0x4602`, two CPUs online. The test requires an SVR enable followed by INIT and SIPI before the site-limit warning. Samples are post-write, in a bounded high-address range, not atomic or exhaustive.

### Chain-activated interceptor limits

`internal/qemu/testdata/tcg_plugin_nitro_icr_probe.c` can activate on the real chainloader's post-exit marker and examine newly translated supported 64-bit MOV loads/stores; with a separate UEFI child using register-addressed ICR it shows idle ICR readback and no AP start while disabled, AP start after enabling, and disabled LVT writes kept masked. Translated-site allocations are released on code-cache flush and exit. It assumes 64-bit flat segments, instruments only blocks translated after the marker, misses previously translated blocks, unsupported forms and x2APIC/MSR operations, does not synchronize with all vCPUs or interrupt routing, and cannot reliably detect guest reset. It must not be enabled for arbitrary guest boots.

### Specification and reference sources

- [Intel SDM, volume 2](https://cdrdv2-public.intel.com/671110/325383-sdm-vol-2abcd.pdf): MOV and addressing forms decoded by the direct-offset APIC fixture.
- [UEFI 2.10 GPT format](https://uefi.org/specs/UEFI/2.10/05_GUID_Partition_Table_Format.html): partition type and validation rules for staging on legacy MBR disks.

## Files

- `internal/nitro/lapic/policy.go` - observation-based xAPIC policy (`Handoff`, `Write`, `AcceptFixed`); `x86store.go`, `x86load.go` - bounded MOV decoders.
- `cmd/pouf-ena-qemu/lapic.go` - C ABI exports of the policy and decoders in the `ena_archive`.
- `contrib/qemu/nitro-bios-handoff.S`, `nitro-bios-irq-probe.S`, `nitro-lapic-probe.S`, `nitro-ipi-probe.S`, `nitro-uefi-lapic.S` - BIOS/UEFI probes and handoff trampoline; `test-nitro-*.py` - their QEMU drivers.
- `contrib/qemu/nitro-uefi-handoff.S`, `nitro-uefi-chain.S`, `nitro-uefi-return.S`, `build-nitro-uefi-chain.py` - wrapper, chainloader, returning child, builder.
- `internal/qemu/nitro_uefi_stage.go` - ESP discovery (GPT/MBR), staging, loader path and chain path patching.
- `internal/qemu/testdata/tcg_plugin_nitro_icr_probe.c`, `tcg_plugin_nitro_trace.c`, `nitro_handoff_qemu.py`, `nitro_boot_entry_fixture.S`, `build_nitro_boot_entry.py` - test plugins, BIOS handoff helper, UEFI fixture and boot-entry builder.

## Test Coverage

- `internal/qemu/tcg_plugin_integration_test.go`: `TestTCGPluginNitroICRPolicy`, `TestTCGPluginNitroUEFIICRPolicy`, `TestNitroUEFIExitHook`, `TestNitroUEFIConfigurableBackupBoot` (`POUF_NITRO_QEMU`, `POUF_NITRO_PLUGIN`, `POUF_NITRO_FIRMWARE`, `POUF_NITRO_PROBE`, `POUF_NITRO_HANDOFF`, `POUF_NITRO_CHAIN`, `POUF_TEST_NITRO_CHAIN_BINARY`, `POUF_TEST_NITRO_VENDOR_CHILD`).
- `internal/qemu/nitro_uefi_vendor_integration_test.go`: `TestNitroUEFIVendorBoot` (`POUF_NITRO_VENDOR_IMAGE`, `POUF_NITRO_VENDOR_CHAIN`, `POUF_PLUGIN_QEMU`, `POUF_PLUGIN_FIRMWARE`, `POUF_PLUGIN_UEFI_CODE`, `POUF_PLUGIN_UEFI_VARS`; needs x86-64 binutils and mtools; checks source image, firmware templates and the prepared varstore template), `TestNitroUEFIMBRGuestBoot` (`POUF_NITRO_MBR_IMAGE`).
- `internal/qemu/nitro_uefi_stage_test.go`: `TestNitroUEFIStaging`, `TestNitroUEFIInvalidGPT`, `TestNitroUEFIMBRPartitionValidation`, `TestNitroUEFIStagesMBR`, `TestNitroUEFIStagesVendorLoader`, `TestNitroLoaderPath`, `TestPatchNitroChainPath`, `TestNitroUEFIConfig`.
- `internal/qemu/ebs_vfio_runner_integration_test.go`: `TestEC2VFIONetBSDRunnerBoot` with `POUF_EBS_NETBSD_NITRO_CHAIN` and `POUF_EBS_NETBSD_APIC_TRACE=1`; `internal/qemu/nitro_apic_trace_test.go`: `TestNitroAPICStartupEvidence` (trace parser rejects incomplete or truncated evidence).
- `TestProviderBootMatrix` with `POUF_BOOT_NITRO_HANDOFF`, `POUF_BOOT_NITRO_KEEP_LINT0`, `POUF_BOOT_NETBSD_NITRO_SMP`; `TestSmokedeggNitroENA`, `TestSmokedeggNitroAPICTrace`.
- Unit: `internal/nitro/lapic` (`TestObservedHandoffAndSMPRegression`, `TestPolicyScopeAndReadback`, decoder tests); Nitro policy and C ABI Bazel tests; `python3 contrib/qemu/test-nitro-uefi-lapic.py <qemu-system-x86_64> ...` ([UEFI loader LAPIC probe](../../../docs/hardware/nitro-x86-experiments.md#uefi-loader-lapic-probe)).

## Pitfalls

- A guest boot that succeeds with the handoff state is not evidence of Nitro's dropped-IPI behavior: real guests re-enable the BSP APIC before INIT/SIPI, and stock QEMU delivers IPIs anyway.
- Do not assume a reset-time SVR change survives firmware initialization; the policy must be reapplied at each handoff.
- Masking LINT0 at a BIOS boot sector stops the BIOS timer and can hang BIOS boot menus (NetBSD 10.2).
- The chainloader build fails if it picks the host (ARM) assembler; use x86-64 cross binutils. Staging fixtures need mtools (`mmd`, `mdir`, `mcopy`) on PATH.
- UEFI does not guarantee writable boot-services tables; only OVMF was tested. Secure Boot will reject the unsigned image.
- Converting a GPT image to an MBR fixture requires changing GRUB and fstab root references from GPT PARTUUIDs to filesystem UUIDs, or Linux stops in initramfs.
- Read optional LVTs only after checking the APIC version; reading unimplemented CMCI sets ESR.

## Sources

- `## Nitro ENA and GCE device milestones` (LAPIC handoff and probe parts)
- `## Nitro BSP LAPIC trace and controlled ICR experiment`
- `## NetBSD 11.1 Nitro-like handoff SMP control`
- `## Azure x64 idle-injection correlation` (NetBSD handoff control and ICR readback/decoder parts)
- `## Bounded 64-bit Nitro ICR experiment`
- `## Nitro disabled-BSP fixed interrupt fixture`
- `## Controlled Nitro UEFI handoff policy`
- `### Experimental UEFI ExitBootServices wrapper`
- `### Separate UEFI loader handoff and real Linux guest`
- `### Automatic private Nitro UEFI staging`
- `### Chainloader-triggered Nitro APIC interception experiment`
- `### Nitro UEFI vendor loader paths`
- `### Nitro direct-offset APIC instruction fixture`
- `### Nitro fixture ICR readback lifetime`
- `### NetBSD boot through the Nitro UEFI handoff`
- `### NetBSD Nitro APIC startup observation`
- `### Nitro UEFI staging on legacy MBR disks`
