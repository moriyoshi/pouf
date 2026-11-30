# Provider Hardware Selection and Boot Matrix

## Summary

`--provider-hardware` makes the ordinary QEMU runner present a provider's storage and network devices as a pair (EC2 Nitro EBS + ENA, GCE Google-identified disk + gVNIC, and, in later work, an Azure ARM64 TCG VMBus front end), guarded by a capability preflight of the explicitly selected QEMU binary. This document records the selection rules, offline and legacy variants, the Bazel provider bundles, and the per-cell evidence that makes up the TCG guest boot matrix, each with its exact guest, architecture, accelerator, devices, firmware and vCPU scope.

## Key Facts

- `--provider-hardware` defaults: EC2 = `nitro-ebs` + `ena`; GCE = `gce-pd` + `gvnic`. Independent endpoint variants are accepted in place of the defaults: EC2 `nitro-ebs-vfio`/`ena-vfio`, GCE `gce-nvme-vfio`/`gvnic-vfio`; GCE also accepts explicit `--network-device virtio` (legacy configuration). Any other conflicting `--root-device`/`--network-device` fails validation (`internal/qemu/config.go`).
- Azure: early entries say the QEMU option rejected Azure; current code accepts Azure `--provider-hardware` only with the experimental ARM64 TCG plugin and an EFI boot volume or automatic EFI preparation, and otherwise points to `pouf msvm` (ARM64 KVM) and `pouf msvm-x64` (x64 TCG).
- Profile-only runs without `--provider-hardware` keep generic virtio devices. An explicit compatible QEMU binary is required for experimental devices.
- Preflight: before launching ENA, gVNIC or Nitro EBS, the runner queries the selected binary for the exact experimental NIC name and, for Nitro EBS, the NVMe `x-pouf-ebs=<bool>` option. A missing capability is a required unsupported check (overall inconclusive); query failures and oversized output are inconclusive; no VM launches, and the source digest is still checked. An advertisement only shows the option exists.
- `--network none` with `--provider-hardware` attaches only the provider disk; NIC checks are skipped, Nitro EBS capability is still required, and the report marks network compatibility untested. GCE's offline SCSI disk works with stock QEMU.
- Bazel: `//:qemu_provider_arm64_tcg` builds x86-64 and AArch64 QEMU executables with ENA, gVNIC and Nitro EBS.
- NetBSD has never been shown to bind gVNIC; every passing NetBSD GCE cell uses virtio-net.
- No cell claims full hardware fidelity; each cell checked source-image integrity.

## Details

### Status snapshot at the end of PLAN.md

At the last `PLAN.md` edit: Debian 12 and NetBSD 11.1 had reached userspace under amd64 TCG with EC2 Nitro EBS/ENA, GCE's Google-identified SCSI disk, and Azure StorVSP/NetVSP (Debian used gVNIC on GCE; NetBSD used virtio-net). Azure x64 used experimental MSVM firmware and VMBus with single-vCPU, SynIC, idle and lifecycle limits. Debian and NetBSD had also booted ARM64 EC2 and GCE TCG with DHCP and metadata checks (NetBSD again on GCE virtio-net). The official NetBSD ARM64 kernel did not attach VMBus in the Azure ARM64 KVM diagnostic, so that combination did not reach userspace from the synthetic disk. Device-level checklist items (EBS identity subset, generic NVMe and virtio-SCSI roots, StorVSP, NetVSP, VMBus, TCG Hyper-V CPU) are covered in the device topics, for example [nitro-ebs-nvme-device](./nitro-ebs-nvme-device.md), [storvsp-synthetic-scsi-and-optical](./storvsp-synthetic-scsi-and-optical.md) and [tcg-hyperv-cpu-synic-and-timers](./tcg-hyperv-cpu-synic-and-timers.md).

### Selection and preflight evidence (Debian 12 amd64 TCG)

With `POUF_BOOT_PROVIDER_HARDWARE=1`, the boot matrix reached serial login with the Bazel-built QEMU for both profiles: EC2 attached ENA and mounted an NVMe root; GCE attached gVNIC and mounted a Google-identified SCSI root; both observed DHCP and metadata. GCE storage is a generic virtio-SCSI backend with the selected identity. The actual `pouf check` CLI passed the GCE serial assertion, recorded the gVNIC and Google disk arguments and verified the digest. With the preflight enabled, the custom Bazel QEMU passed both device queries and a stock plugin-enabled QEMU was rejected; the CLI reported the stock binary's missing gVNIC as inconclusive before launch. Hardware report text keeps storage limitations when an ENA NIC is also selected.

### Legacy GCE virtio networking

`--profile gce --provider-hardware --network-device virtio` selects the Google-identified Persistent Disk with virtio-net for compatible older machine configurations. Google documents virtio on compatible first- and second-generation VMs, while newer and some second-generation configurations require gVNIC (https://docs.cloud.google.com/compute/docs/networking/network-overview). Networking remains required. NetBSD 11.1 amd64 TCG with this selection reached a root shell from the Google-identified SCSI disk, got DHCP over virtio-net and fetched its metadata hostname. It does not assert gVNIC compatibility or Google storage semantics.

### Offline provider disks

NetBSD 11.1 reached a root shell from both offline provider disks under TCG; Debian 12 reached serial login from the offline GCE disk. No DHCP or metadata traffic was observed. Offline boot depends on the guest's own network and metadata timeout policy: the same Debian 12 image did not reach login on the offline EC2 profile within five minutes (serial showed network-online waiting and EC2 metadata retries). That is a failed offline acceptance for that image, not evidence that its disk is unbootable with networking enabled.

### NetBSD x64 TCG (EC2 and GCE)

- NetBSD 11.1 amd64 live image (checked against the release SHA-512; decompressed raw SHA-256 `9ed856162f7e92f254ad4a73c552faa144d5b35bf43ffb450c2416a43a6dfba4`): EC2 reached a root shell from Nitro EBS, got DHCP and metadata through ENA and exchanged 1400-byte ICMP before and after restarting `ena0`; GCE reached a root shell from the Google-identified SCSI disk with virtio-net DHCP and fetched the metadata hostname.
- NetBSD 11.1 mounts its GPT root via wedge `dk1` on `sd0`. The boot-matrix assertion verifies the root wedge is on the Google-identified boot disk while keeping direct-disk-root support; tests reject a wedge on a different disk (`TestNetBSDGCERootEvidence`).
- NetBSD 10.2 live: see [provider-metadata-dns-and-provisioning](./provider-metadata-dns-and-provisioning.md) for the PD root, virtio-net, 1400-byte ICMP and hostname check.
- The NetBSD ENA restart boot test sends login, optional CPU check and network workload as separate output-triggered serial steps. NetBSD 11.1 passed the ordinary EC2 TCG ENA restart and the Nitro-like BIOS handoff control (two CPUs online, 1400-byte pings before and after restart, DHCP, metadata). That control preserves LINT0 and does not implement the observed m6a INIT/SIPI drop; see [nitro-lapic-handoff-and-uefi-chainloader](./nitro-lapic-handoff-and-uefi-chainloader.md).
- With the independent mediated EBS and ENA endpoints, the NetBSD 11.1 serial-live fixture passed two interface restarts, gateway and EC2 metadata checks; the fixture installs a metadata route, so this does not prove automatic route recovery.

### UEFI provider boots (x64)

The boot matrix accepts explicit x64 UEFI code and variable templates (`POUF_BOOT_UEFI`, `POUF_BOOT_UEFI_CODE`, `POUF_BOOT_UEFI_VARS`), checks that the runner attaches readonly code and a private variable-store copy, and digests both inputs before and after. The UEFI path expects an already serial-configured guest and does not use BIOS-only diagnostic wrappers. Under the bundled provider TCG QEMU and OVMF, Debian 12 reached login on EC2 (EBS-identified NVMe, ENA) and GCE (Google-identified SCSI, gVNIC) with DHCP and metadata; a prepared NetBSD 11.1 serial-console image passed EC2 (1400-byte packets around an ENA restart) and GCE (hostname via legacy virtio). This is provider-device and firmware boot coverage, not Nitro's BSP LAPIC handoff.

### ARM64 TCG provider bundle

With AArch64 UEFI, Debian 12 ARM64 reached serial login under TCG with EC2 Nitro EBS + ENA and with GCE PD + gVNIC, observing DHCP and metadata and preserving image and firmware templates. The PCI probes run on x86-64; the build separately checks ARM64 startup and device availability.

The official NetBSD 11.1 ARM64 image reached login under EC2 (EBS + ENA; DHCP and metadata) and GCE (disk + virtio-net; DHCP only) but reported a full filesystem, so those were boot and traffic checks only. Using a 4 GiB copy with the GPT backup relocated, NetBSD expanded its root on first boot and rebooted; subsequent EC2 and GCE runs (disposable overlays, DHCP and metadata required, full-disk error rejected) reached root shells: EC2 exchanged 1400-byte ICMP around an ENA restart; GCE exchanged ICMP over virtio-net and verified the hostname. Prepared image SHA-256 `77d55a499f702faea993f89f6a53de344aae5f1384e5cdc5cf11738c47e2bbde`. A fresh copy without pre-expansion grew itself, produced a guest-originated QMP reset and reached a root shell on the second boot under both profiles with `--allow-guest-reboot`. The GCE boot-disk evidence accepts NetBSD's ARM64 GPT wedge report as the boot device while requiring boot and root on the identified Google SCSI disk; its metadata probe does not write to the guest filesystem.

### Multi-vCPU workloads (TCG)

- GCE, Debian 12 amd64, Google-identified disk + gVNIC: two-vCPU page-list run passed provisioning and a 9000-byte unfragmented echo; four-vCPU page-list run passed the same, verified four RX/TX queues and observed guest TSO on TX queues 0 and 1 with concurrent metadata requests; a repeat passed with a required `source-unchanged` report assertion. A two-vCPU reboot recheck on the current bundled provider binary passed authenticated provisioning across reboot. Device details: [gce-gvnic-device](./gce-gvnic-device.md).
- EC2, Debian 12 amd64, Nitro EBS identity + ENA, four vCPUs: four RX/TX queues, 9000-byte echo, TSO on all four TX queues; combined receive-steering/TSO runs delivered 128 probes across four guest NAPI IDs and observed TSO on multiple TX queues (three further passes). One earlier attempt ended during boot with a QMP connection reset and a proxy socket reset, cause unknown. Device details: [nitro-ena-device](./nitro-ena-device.md).
- EC2 ARM64 independent EBS/ENA, four vCPUs: Debian 12 confirmed four CPUs, root on the EBS namespace partition (authenticated), provisioning, DHCP, metadata and host-to-guest ICMP; NetBSD 11.1 confirmed four CPUs, root wedge on the EBS namespace, four ENA queues, DHCP, gateway ping, metadata and ICMP. Individual boot checks, not endurance tests.

### Azure cells

Azure x64 TCG is single-vCPU in the public runner ([azure-x64-smp-investigation](./azure-x64-smp-investigation.md)). On the Linux/ARM64 host, the Bazel x86-64 TCG bundle booted NetBSD 11.1 serial-live with VMBus root and resource disks: it expanded its root and rebooted, wrote a resource-disk marker and rebooted again, saw the same Azure VM ID on the two checked boots, read the marker back, acknowledged the VMBus shutdown request and powered off through Hyper-V S5 (single vCPU, without the independent worker). Azure ARM64 TCG uses a separate EFI volume ([azure-arm64-kvm-and-tcg](./azure-arm64-kvm-and-tcg.md)).

### TCG guest boot matrix (latest consolidated cells)

| Provider | Guest | Exercised path | Evidence |
| --- | --- | --- | --- |
| EC2 | Debian 12 ARM64 | Independent EBS and ENA, mediated DMA | Authenticated provisioning, device identities, IMDSv2, disk persistence and reboot. |
| EC2 | NetBSD 11.1 x64 | Independent EBS and ENA, mediated DMA | Root shell, DHCP, metadata and two ENA interface restarts. |
| GCE | Debian 12 ARM64 | Independent NVMe and gVNIC, mediated DMA | Authenticated provisioning, disk identity and metadata on both sides of reboot. |
| GCE | NetBSD 11.1 ARM64 | Independent NVMe, mediated DMA, virtio-net | Root shell, metadata on both sides of reboot and persistent disk marker. |
| Azure | Debian 12 ARM64 | VMBus StorVSP and NetVSP, separate EFI volume | Authenticated Azure provisioning, root mount and guest networking. |
| Azure | NetBSD 11.1 x64 | VMBus StorVSP and NetVSP | Root and resource disks, metadata across reboots, resource persistence and shutdown. |

Boundaries: the NetBSD GCE cell uses virtio networking; the Azure ARM64 cell uses a separate EFI volume; Azure x64 is one vCPU; the experimental Nitro handoff does not implement the observed IPI drop. Mediated DMA is described in [tcg-dma-coherency-and-mediated-dma](./tcg-dma-coherency-and-mediated-dma.md). The canonical matrix lives in [OVERVIEW.md](../OVERVIEW.md) and the user docs ([README](../../../README.md), [provider devices](../../../docs/hardware/provider-devices.md) and the [provider guides](../../../docs/index.md#providers)).

## Files

- `internal/qemu/config.go` - `--provider-hardware` pairing, conflict rules, root/NIC validation.
- `internal/qemu/provider_capabilities.go` - binary capability preflight (`x-pouf-ebs`, NIC names).
- `internal/qemu/run.go` - runner launch, hardware report text, offline handling.
- `cmd/pouf/main.go` - `--provider-hardware`, `--root-device`, `--network-device`, `--network`, `--cpus`, `--firmware-code`, `--allow-guest-reboot`.
- `internal/qemu/boot_matrix_integration_test.go` - `TestProviderBootMatrix` and NetBSD root-evidence tests.
- `internal/qemu/ebs_vfio_runner_integration_test.go`, `internal/qemu/gvnic_vfio_runner_integration_test.go` - independent-endpoint runner tests.
- `BUILD.bazel` - `//:qemu_provider_arm64_tcg` bundle.

## Test Coverage

- Preflight: `internal/qemu/provider_capabilities_test.go` (exact names, unsupported options, query failure, no launch).
- `TestProviderBootMatrix` env vars: `POUF_BOOT_PROVIDER_HARDWARE`, `POUF_BOOT_PROFILE`, `POUF_BOOT_GUEST`, `POUF_BOOT_IMAGE`, `POUF_BOOT_QEMU`, `POUF_BOOT_ARCH`, `POUF_BOOT_ROOT_DEVICE`, `POUF_BOOT_NETWORK_DEVICE`, `POUF_BOOT_OFFLINE`, `POUF_BOOT_REQUIRE_DHCP`, `POUF_BOOT_REQUIRE_METADATA`, `POUF_BOOT_UEFI`, `POUF_BOOT_UEFI_CODE`, `POUF_BOOT_UEFI_VARS`, `POUF_BOOT_ALLOW_REBOOT`, `POUF_BOOT_REQUIRE_RESIZE_REBOOT`, `POUF_BOOT_NETBSD_ENA_CYCLE`, `POUF_BOOT_NETBSD_GCE_METADATA`, `POUF_BOOT_NITRO_HANDOFF`, `POUF_BOOT_NITRO_KEEP_LINT0`, `POUF_BOOT_TIMEOUT`.
- NetBSD root evidence: `TestNetBSDGCERootEvidence`, `TestNetBSDNVMERootEvidence`, `TestNetBSDGCENVMeRootEvidence`.
- Independent endpoints: `TestEC2VFIONetBSDRunnerBoot`, `TestEC2VFIOARM64FourCPURunnerBoot`, `TestEC2VFIONetBSDARM64FourCPURunnerBoot`, `TestGCEVFIOARM64GuestBoot`, `TestGCEVFIOARM64RebootIntegration`.
- Workloads: `TestGVEJumboGuestIntegration`, `TestENAJumboGuestIntegration` (`internal/qemu/jumbo_integration_test.go`); `TestGCERebootIntegration` for the two-vCPU recheck.
- Reproduction variables for the four-vCPU ARM64 Nitro cases are in [Tests](../../../docs/testing/tests.md#ebs-and-ena-endpoint-tests).

## Pitfalls

- A preflight pass does not prove device fidelity or guest driver binding; a preflight failure is inconclusive, never an image defect.
- Offline provider runs measure the guest's offline timeout policy; Debian 12 does not reach login on offline EC2 within five minutes.
- NetBSD gVNIC negative results (serial login, no echo) do not distinguish a missing driver from configuration.
- Sending a multi-command serial burst to NetBSD can lose later commands; use output-triggered steps.
- NetBSD ARM64 release images fill their filesystem unless the disk is enlarged and the guest is allowed to grow and reboot.
- Two- and four-vCPU successes on EC2/GCE do not transfer to Azure x64, which remains single-vCPU.
- One intermittent EC2 four-vCPU QMP/proxy reset was never explained; later passes do not rule out recurrence.

## Sources

- `## PLAN.md status snapshot`
- `### Implementation checklist` (status summary and provider items)
- `## Provider hardware selection in the QEMU runner`
- `## Provider-device capability preflight`
- `## ARM64 EC2 and GCE TCG provider bundle`
- `## NetBSD 11.1 EC2 and GCE TCG live-image checks`
- `## Explicit legacy GCE networking with provider hardware`
- `## Offline EC2 and GCE provider disk boots`
- `## EC2 and GCE UEFI provider boots`
- `## Azure x64 idle-injection correlation` (GCE/EC2 multi-vCPU workloads, NetBSD ENA restart and handoff control)
- `## Current GCE two-vCPU reboot recheck`
- `## Four-vCPU ARM64 Nitro guest checks`
- `### EC2 NetBSD serial-console test`
- `### NetBSD GCE metadata after reboot`
- `### NetBSD Azure VMBus reboot recheck`
- `### TCG guest boot matrix`
