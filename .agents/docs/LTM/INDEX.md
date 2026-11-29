# Long-Term Memory Index

## Synthesis Documents

| Document | Summary | Consolidates |
|----------|---------|--------------|
| [development-history-synthesis.md](development-history-synthesis.md) | Topic-ordered history from project scope through the six-cell provider/OS boot matrix, with the durable lesson of each phase. Start here for orientation, then open the topic documents below. | The journal history removed on 2026-11-29 (coarsely; see the `## LTM Consolidation Record` in [../JOURNAL.md](../JOURNAL.md)); overlaps every source topic document below |

## Source Topic Documents

### Runner, provider profiles and boot evidence

| Document | Summary |
|----------|---------|
| [runner-lifecycle-images-and-reporting.md](runner-lifecycle-images-and-reporting.md) | Runner-side lifecycle shared by the QEMU, Azure ARM64 and Azure x64 runners: VHDX/raw/qcow2 staging, CoW clone, `--disk-size-mib`, ordered serial steps, `--verify-guest-network`, failure/EOF-ordering classification, QMP exit diagnostics, `guest_diagnostics` advisories, automatic Azure ARM64 TCG EFI volume, and the Bazel `//:pouf` CLI. |
| [provider-metadata-dns-and-provisioning.md](provider-metadata-dns-and-provisioning.md) | EC2/GCE/Azure metadata fixtures and fixture DNS endpoints, Azure IMDS versions and discovery, EBS/GCE disk identity in metadata (`--ebs-volume-id`, `--gce-disk-device-name`), Azure SMBIOS/KVP, and the reboot, reprovisioning, startup-script and guest-agent verification scenarios, including the Ubuntu x64/ARM64 slow-provisioning investigations. |
| [provider-hardware-selection-and-boot-matrix.md](provider-hardware-selection-and-boot-matrix.md) | `--provider-hardware` pairing and conflict rules, capability preflight, offline and legacy-virtio GCE variants, `//:qemu_provider_arm64_tcg`, per-cell NetBSD/Debian x64 and ARM64 TCG evidence, and the latest six-cell TCG guest boot matrix. |

### EC2 / Nitro

| Document | Summary |
|----------|---------|
| [nitro-ena-device.md](nitro-ena-device.md) | ENA on both transports (native QEMU PCI device and `ena-vfio` endpoint): ring alignment, queue/MSI-X limits, MTU 9001, TSO/ECN offloads, send and completion retry, multi-queue TX scheduling, reset and receive epochs, drop accounting, and scoped Debian/NetBSD evidence including the MTU-9000 route-loss controls. |
| [nitro-ebs-nvme-device.md](nitro-ebs-nvme-device.md) | The `nitro-ebs` QEMU identity patch and the independent `nitro-ebs-vfio` NVMe controller: volume ID and `/dev/sda1` mapping, PRP, queue negotiation and nine MSI-X vectors, shutdown/reprovision/reboot, Write Zeroes/DSM/DEAC, write-cache semantics, firmware-slot log and vendor log `0xd0`. |
| [nitro-lapic-handoff-and-uefi-chainloader.md](nitro-lapic-handoff-and-uefi-chainloader.md) | The observed m6a disabled-BSP xAPIC state, the `internal/nitro/lapic` policy and C ABI, BIOS/UEFI measurement probes, BIOS handoff/LINT0 fixture, test-only ICR plugins and decoders, the ExitBootServices wrapper and unsigned chainloader, runner staging (GPT/MBR, vendor loader path), real-guest results and read-only APIC traces. |

### GCE

| Document | Summary |
|----------|---------|
| [gce-gvnic-device.md](gce-gvnic-device.md) | GCE gVNIC model (GQI QPL and raw DMA, admin queue, RSS, TSO, checksum, MSI-X link notification, statistics, page budgets) on the QEMU-integrated device and the independent vfio-user `gvnic-vfio` endpoint: TX scheduling and retry rules, receive reset epoch, per-configuration Debian 12 TCG results, and NetBSD non-binding with its `gce-gvnic-binding` advisory. |
| [gce-storage-identity-and-nvme.md](gce-storage-identity-and-nvme.md) | GCE root-disk identities: `gce-pd` SCSI Persistent Disk name history (36 to 63 characters, by-id link, 36-byte serial page) and the independent single-namespace `gce-nvme-vfio` endpoint (Google PCI/NVMe identity, name in namespace JSON, reboot rejection unless `--gce-nvme-coherent-dma`), with NetBSD and Debian results. |

### Azure / Hyper-V

| Document | Summary |
|----------|---------|
| [vmbus-core-channel-lifetime-and-plugin.md](vmbus-core-channel-lifetime-and-plugin.md) | Go VMBus engine: VMBus 3.0 contact and version-6 fallback, partial-page and multi-range GPADLs, adapter control-queue reservations, open gating, open-reply receipt and close/release under backpressure, heartbeat retry, opt-in GPADL/direct-buffer overlay alias guard, plugin fatal marker, shared-RAM bulk I/O, channel rebind evidence, and what each guest regression does and does not prove. |
| [storvsp-synthetic-scsi-and-optical.md](storvsp-synthetic-scsi-and-optical.md) | StorVSP SCSI engine and fixed CD-ROM: opcode table, `Msft` inquiry identity, WRITE(12)/FUA, zero-length I/O, mode pages and page controls, probe-gated UNMAP (64 descriptors / 64 MiB), resource disks across topologies, 4 KiB-sector foundation, 64-request work pass, MMC optical subset, root/installer milestones, and the Linux discovery-command error-status discrepancy. |
| [netvsp-rndis-synthetic-nic.md](netvsp-rndis-synthetic-nic.md) | NetVSP/RNDIS: RNDIS 1.0 negotiation and retry, guest-selected receive-buffer IDs, HALT with full slots, receive filters vs. TX, 64-bit XMIT/RCV_OK counters, queue and work-pass limits, teardown retry, frame-stream ABI v1/v2 and oversize drop, lease epochs and boundary discard, x64 restart/reopen tests, `--verify-guest-network`, idle readiness and the ARM64 TCG qtest wake worker. |
| [hyperv-integration-services.md](hyperv-integration-services.md) | Hyper-V heartbeat liveness and recovery, KVP (offer, set/delete ABI, `--verify-kvp`, the SMBIOS `Hyper-V UEFI Release v4.1` daemon-detection fix, ARM64 TCG set and readback), time sync (`--time-sync`, PTP clock checks) and shutdown/PM S5 (`0x404`, `hyperv-pm-s5`) on the x64 TCG and ARM64 KVM/TCG runners. |
| [tcg-hyperv-cpu-synic-and-timers.md](tcg-hyperv-cpu-synic-and-timers.md) | The TCG Hyper-V CPU/SynIC/timer layer: `//:qemu_hyperv_tcg` patched CPU vs the public-plugin bridge, the independent partition C ABI, hypercall mode detection (`40 90` marker), idle-callback pump, x2APIC AutoEOI trampoline and nested-NMI guard, synthetic timer pumps (`SyntheticTimerPump`, `WallTimerHost`, `KVMARM64SyntheticTimerPump`), the pre-enabled SynIC requirement, VP-assist pages, and high-half alias and marker-epoch fixes. |
| [azure-x64-msvm-firmware-and-runner.md](azure-x64-msvm-firmware-and-runner.md) | The experimental Azure x64 `pouf msvm-x64` runner: MSVM firmware bring-up from SEC to ExitBootServices, first NetBSD/Linux boots, memory sizing (PC 1–4 GiB, Q35 1–8 GiB), serial steps, OVF media, failure gating, provisioning, disk growth, reboot continuation, reprovisioning, bundle and build artifacts, the independent single-vCPU worker, overlay safety, and PCI root/Q35/NVMe boot (`--nvme-boot`). |
| [azure-x64-smp-investigation.md](azure-x64-smp-investigation.md) | The private two-vCPU Azure x64 TCG investigation by mechanism: harness and gating, image-identity mistakes, per-AP hypercall/MSR/CPUID/SynIC/VP-assist handling and real-mode continuations, timers and reference clock, idle pump and wake experiments, the pending-`0xf3` halted-BSP symptom, MSI deferral variants, shared-RAM atomics, ring and initramfs observations, and the established / correlated-only / not-established conclusions. |
| [azure-arm64-kvm-and-tcg.md](azure-arm64-kvm-and-tcg.md) | Azure ARM64 paths: `pouf msvm` KVM runner (1–8 serialized vCPUs, released vs source firmware, polling/missed kicks, PL011 receive timeout, synthetic timers, SynIC memfd remap, time sync, shutdown) and the single-vCPU TCG chain from HVC fixtures to the runner (EFI-only virtio boot volume, ACPI installer, SMCCC 1.1/FADT shims, qtest wake, automatic EFI preparation), plus NetBSD 11.1 ARM64 VMBus non-attachment and the generic NVMe fallback. |

### Transports and DMA

| Document | Summary |
|----------|---------|
| [vfio-user-transport-and-external-msi.md](vfio-user-transport-and-external-msi.md) | The Go vfio-user server stack (framing and backpressure, version 0.0 with `max_dma_maps`, twin socket, message vs shared-memfd DMA, IRQ relay, PBA fidelity and the QEMU 11.1.3 remask gap), the external programmable MSI endpoint, and the private Azure x64 worker bridge (fixed MSI-X, Q35 ECAM and ACPI reservations, deferred acknowledgement, token publication, shutdown ordering, direct qtest MSI). |
| [tcg-dma-coherency-and-mediated-dma.md](tcg-dma-coherency-and-mediated-dma.md) | The TCG stale-translated-code hazard from external shared-RAM DMA (ARM64 and x86 controls) and qtest-mediated DMA for EC2 EBS/ENA, GCE NVMe/gVNIC and the private Azure x64 worker: qtest writer, fail-stop guard, process fence, ordered register workers, unmap validation, deadlines, and report checks. |
