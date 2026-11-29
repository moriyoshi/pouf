# StorVSP Synthetic SCSI and Optical

## Summary

StorVSP (`internal/hyperv/storvsp`) is Pouf's independent Hyper-V synthetic storage device: a VMBus VSTOR service with a bounded SCSI command engine for disks (OS, resource and secondary) and a read-only fixed CD-ROM for Azure provisioning media. It backs the Azure x64 TCG plugin path and the Azure ARM64 KVM runner. Its history runs from secondary-disk I/O diagnostics to root and installer boots, Azure-identical inquiry identity, conditional UNMAP, mode pages and an MMC optical subset. It also contains an unresolved Linux-specific mismatch in which some rejected discovery commands appear successful in the guest.

## Key Facts

- Inquiry identity is `Msft` / `Virtual Disk` / `1.0` for disks and `Msft` / `Virtual CD/ROM` / `1.0` for the optical device, matching Azure. The VPD `0x83` T10 vendor prefix is `Msft`, and the serial is locally supplied. This replaced an earlier `POUF` prefix and changed guest by-id paths.
- OS and resource disks use distinct Azure-style instance-ID prefixes. Changing them changes guest VMBus-derived paths.
- UNMAP is advertised only when a separate probe file on the backing filesystem proves that hole punching reads back zero and leaves adjacent bytes intact. The current limit is up to 64 descriptors per command, 64 MiB combined. Optical media and unsupported filesystems never advertise it.
- Logical block size is 512 bytes by default, with an explicit 4096-byte option at the controller level. Normal runners and VHDX inspection still reject 4 KiB-sector VHDX.
- The storage service processes at most 64 requests per pass and publishes the last completion before returning (or retains it, without re-executing, if the ring is full).
- MODE SENSE supports the caching, control (`0x0a`) and informational-exceptions (`0x1c`) pages, plus `0x3f`, with current, changeable and default page controls. Saved values return ILLEGAL REQUEST, ASC `0x39` (saving parameters not supported).
- Optical MMC subset: GET CONFIGURATION (profile list), READ TOC (session/legacy, LBA and MSF), READ DISC INFORMATION, READ TRACK INFORMATION, GET EVENT STATUS NOTIFICATION, START STOP UNIT (load/start only; eject returns MEDIA LOAD OR EJECT FAILED).
- Known open discrepancy: Linux guests (Debian 12 x64 TCG and Ubuntu ARM64 KVM, both Azure) see SG_IO success with a 64-byte residual for saved-values MODE SENSE and unsupported INQUIRY pages, although StorVSP returns CHECK CONDITION with valid sense. NetBSD 11.1 and the GCE path report the errors correctly.

## Details

### SCSI command set (`scsi.go`)

| Opcode | Command | Notes |
|---|---|---|
| `0x00` | TEST UNIT READY | |
| `0x03` | REQUEST SENSE | fixed format |
| `0x12` | INQUIRY | standard plus VPD `0x80`, `0x83`, `0xb0` (block limits), `0xb2` (LBP), the last two only when discard is enabled |
| `0x25`, `0x9e` | READ CAPACITY(10)/(16) | PMI=0 |
| `0x08`/`0x0a`, `0x28`/`0x2a`, `0xa8`/`0xaa`, `0x88`/`0x8a` | READ/WRITE 6, 10, 12, 16 | |
| `0x42` | UNMAP | conditional |
| `0xa0` | REPORT LUNS | one flat-space LUN 0 |
| `0x1a`, `0x5a` | MODE SENSE(6)/(10) | |
| `0x35`, `0x91` | SYNCHRONIZE CACHE | no IMMED |
| `0x1b` | START STOP UNIT | |
| `0x1e` | PREVENT ALLOW | nonremovable disk |
| `0x51`, `0x52`, `0x43`, `0x46`, `0x4a` | optical commands | see "Optical device" |

WRITE(12) has the same range, direction, read-only and transfer validation as the other write commands. FUA flushes the backend before completing, and a failed flush returns CHECK CONDITION. This was tested through the Bazel-linked C archive too.

Zero-length I/O: a no-data-direction SRB is accepted for zero-length READ/WRITE in the 10-, 12- and 16-byte forms. Status is success, zero bytes are transferred and there is no backend I/O. Inconsistent block counts are rejected. READ/WRITE(6) keeps the SCSI rule that a zero count means 256 blocks. An opt-in authenticated Debian 12 x64 Azure TCG check issued all six zero-length commands to its boot disk through `SG_IO` with no data direction, and all returned success. That check establishes the guest-visible result, not a per-request trace to the backend. Zero-allocation data-in commands (both MODE SENSE forms) also accept a no-data direction. A nonzero allocation with no-data direction is rejected.

Absent path/target/LUN INQUIRY returns a 36-byte response with the standard additional-length field retained, including under truncated allocations. It previously cleared that field, which Linux reported as a short INQUIRY. The one-vCPU Debian cloud-init test checks its serial log for the absence of the short-INQUIRY warning. A two-vCPU Debian run never reached SCSI discovery (initramfs shell, no root PARTUUID), so it cannot show whether the SMP INQUIRY warnings are gone.

### Mode pages

- The control page `0x0a` uses fixed-format sense and default task handling. `0x3f` returns all supported pages (caching, control, informational exceptions). The layout follows the Seagate SCSI command reference.
- Page controls: changeable masks are all zero (nothing is changeable). Default equals current because MODE SELECT is unsupported. Saved values return ILLEGAL REQUEST / SAVING PARAMETERS NOT SUPPORTED (ASC `0x39`).
- The informational-exceptions page `0x1c` disables reporting in both current and default values (DEXCPT), because the virtual disk has no failure-prediction source. The layout is per the NVMe SCSI Translation Reference.
- An Ubuntu Azure ARM64 guest queried current, changeable and default `0x1c` pages in both command forms. A later Debian 12 x64 Azure TCG guest queried current, changeable and default cache pages in both forms. Neither check covers the saved-values path.

### Linux guest-visible error-status discrepancy (unresolved)

Observed behavior:
- In Linux guests, saved-values MODE SENSE and an unsupported INQUIRY VPD page return SG_IO status zero, no sense bytes and residual 64.
- This happens through both the block device and `/dev/sg1`, on Debian 12 x64 TCG and on Ubuntu ARM64 KVM with released firmware. It is therefore not confined to the x64 TCG frontend.
- The Debian `scsi_dispatch_cmd_done` tracepoint showed `SAM_STAT_GOOD`.

What is established on the host side:
- The request reaches StorVSP unchanged. The completion carries SRB status `0x84`, SCSI status `0x02`, 18 bytes of fixed sense with key `0x05` and the expected ASC, and the DMA buffer stays unchanged.
- A fresh Ubuntu ARM64 KVM capture of the four VSTOR requests showed identical completions except for CDB length and ASC. `TestAdapterPublishesSavedModeSenseFailure` replays it byte for byte.

Controls:
- Error propagation works for some commands in the same Ubuntu guest. Out-of-range READ(10) (ASC `0x21`, residual 512) and rejected READ CAPACITY both reach the guest as CHECK CONDITION.
- A temporary guest trace saw the guest storage error handler run only for READ CAPACITY and READ(10), not for MODE SENSE or INQUIRY, even though each completion callback received the same error-status bits. This narrows the divergence to the guest completion path. It does not explain it.
- Removed experiments, none of which changed the guest result:
  - Suppressing autosense.
  - Changing the VSTOR status.
  - Reporting the requested transfer length (this changed only the residual).
  - Swapping ASCs between the read error and the discovery commands.
- Cross-guest: NetBSD 11.1 amd64 TCG (Azure) via `SCIOCCOMMAND` on the synthetic boot disk reported CHECK CONDITION, sense key 5, and ASC `39` (saved MODE SENSE), `24` (unsupported INQUIRY), `24` (invalid READ CAPACITY) and `21` (out-of-range READ), each with zero data bytes. The same Debian 12 x64 image under the GCE TCG profile (generic SCSI disk), and an ARM64 Debian GCE guest, also reported the errors correctly. GCE differs in both firmware and transport, so that comparison isolates neither factor.
- The cause remains unverified. An opt-in saved-values guest assertion exists and fails.

### Discard (UNMAP)

Capability probe (`discard_linux.go`, `rawdisk.go`):
- The probe uses a separate, populated temporary file on the same filesystem. It punches a range, verifies zero readback and intact surrounding bytes, then removes the file.
- A probe that reports success without zeroing, or alters adjacent bytes, does not enable discard.
- The probe never punches the source image or the converted disk.
- When the probe succeeds, writable disks report the block-limits and LBP VPD pages and read-zero behavior.

Limits:
- Initially at most one 64 MiB range per request.
- Currently up to 64 descriptors with a combined 64 MiB. The complete list, reserved fields, aggregate limit and bounds are validated before anything is discarded. Zero-length ranges have no effect.
- If a backend discard fails after earlier ranges completed, the command reports a write error. Completed discards are not rolled back.
- A failed backend operation is returned as a SCSI error. This is a bounded subset, not complete thin provisioning.

Per-path evidence:
- **ARM64 KVM resource disk:** Ubuntu 22.04 Azure ran `fstrim` on its ext4 resource filesystem. Host counters showed the discard and a file survived.
- **ARM64 KVM root disk:** Ubuntu 22.04 booted from a private copy and ran `fstrim` over a bounded root range. A live file was read afterward and source verification passed. This is not evidence for x86 TCG or other host filesystems.
- **x64 TCG:** the partition-disk callback ABI version 2 adds optional discard callbacks, and version 1 is still accepted without over-reading. The x64 runner advertises UNMAP for its private OS and resource copies only when the probe succeeds. Ubuntu 22.04 Azure amd64 mounted a 256 MiB resource disk, wrote and synced a file, ran `fstrim` and read it back, with a host-observed discard.
- **x64 synthetic OS disk:** the runner separately reports OS-disk UNMAP support and an observed OS discard. These fields are not set for the generic NVMe OS path or private split-root diagnostics. A Debian 12 x64 guest booted from a private StorVSP OS copy, completed authenticated provisioning and ran `fstrim` over 64 MiB starting at 1536 MiB. A synced file hash was unchanged. This holds on the tested host filesystem only, and requires ext4 plus host hole punching.
- **Multi-range:**
  - A VMBus adapter test sends ten descriptors split across two guest pages.
  - An Ubuntu x64 TCG `fstrim` run does not show that more than one descriptor was sent.
  - An opt-in Debian 12 amd64 test disables automatic ephemeral-disk handling, verifies the 256 MiB resource disk is distinct from root ancestors, unmounted, unpartitioned, signature-free and blank at both ends, then writes two guarded ranges. It submits one two-descriptor UNMAP via SCSI passthrough, invalidates the block cache and verifies zero ranges with intact neighbors. It then formats the disk, runs `fstrim` and checks a file and networking. This run passed.
  - Earlier attempts stopped at the disk guards because cloud-init had already mounted or partitioned the disk. One Debian cloud-image run failed its Azure OS disk-link assertion before `fstrim`, so its recorded backend discard is not evidence of a trim.

### Resource disks

- ARM64 KVM runner, `-resource-disk-mib`: a separate, initially zeroed, run-scoped StorVSP disk. Files are private, teardown waits for storage leases to close, and the report has independent resource-disk I/O counters. Unmodified Ubuntu 22.04 Azure ARM64 (source-built MSVM firmware) resolved `/dev/disk/azure/os` to root and `/dev/disk/azure/resource` to the 256 MiB disk, partitioned, formatted and mounted it at `/mnt` automatically, and wrote, synced and read back a file. An earlier last-sector raw marker test could corrupt the guest filesystem and was replaced. Swap, reboot persistence and other images are unverified here.
- x64 TCG runner, `--resource-disk-mib`: a sparse private disk that is removed on exit. The report records its size and whether the plugin saw an open and a write. Partition-device ABI version 4 adds the second disk and keeps versions 1 to 3 (including v3 KVP). The Bazel archive-header selection was fixed to choose the VMBus archive's generated header. Ubuntu 22.04 Azure amd64 under TCG completed cloud-init, matched the Azure OS symlink to the root, and used the resource disk on `/mnt`. NetBSD 11.1 attached a separate `sd1`.
- NVMe-root (Q35) topology: the firmware placeholder is itself a synthetic disk, and its instance ID must not make Azure utilities treat the blank disk as the OS disk. [Microsoft's disk-identification guide](https://github.com/Azure/azure-vm-utils/blob/main/doc/disk-identification.md) treats the remote accelerator's namespace 1 as an OS disk. The VMBus plugin can offer a resource disk without the OS placeholder.
  - Public NVMe mode with a resource disk: resource-only topology. A regression checks that inherited synthetic boot-disk environment variables are removed and the private disk is deleted.
  - Public NVMe-only default: no synthetic disk at all.
  - Evidence: NetBSD 11.1 (`ld0` NVMe plus `sd1` or no `sd0`), Debian 12 (authenticated provisioning, no 4 MiB placeholder, resource file write/flush/readback) and Ubuntu 22.04 (`/dev/disk/azure/os` → NVMe, `/dev/nvme0n1` when no synthetic disk is offered; resource link → 256 MiB disk) all passed. An uninterrupted NetBSD run of the final public default took 785 seconds. Firmware and topology detail is in [azure-x64-msvm-firmware-and-runner](./azure-x64-msvm-firmware-and-runner.md).

### 4 KiB logical-sector foundation

- The controller and VMBus device accept an explicit 4096-byte block size. Capacity, offsets and transfer validation follow it, and the advertised UNMAP count is scaled so the maximum stays 64 MiB.
- Tested: a 4 KiB block read and written across two guest pages, READ CAPACITY(16), and alignment.
- Normal runners and VHDX inspection reject 4 KiB-sector VHDX. System `qemu-img` 8.2.2 rejects a 4 KiB logical-sector VHDX, and the bundled `qemu-img` lacks a VHDX driver.
- Azure allows 4 KiB uploads only for Premium SSD v2 and Ultra disks, which cannot be OS disks. This is a data-disk concern, not an OS-boot blocker.

### Work-pass limit

`device.go` handles at most 64 requests per pass. If a pass executed exactly 64, the last completion used to stay staged until the next tick. It is now published before return, or retained without re-execution when the ring is full. Test: 64 synchronous flushes on an 8 KiB ring publish in one pass, and the full-ring retry happens without a 65th flush. The guest regressions (two-vCPU Debian, which timed out before cloud-init, and single-vCPU Debian, which passed) do not show the boundary was reached.

### Optical device (`optical.go`)

The read-only fixed CD-ROM carries the provisioning media (OVF/ISO). Ordinary disks reject the optical commands.
- **GET CONFIGURATION (`0x46`):** header plus profile-list subset, filtered by starting feature and bounded by allocation. Other feature descriptors are not implemented. This covers the NetBSD-observed 8-byte request.
- **READ TOC (`0x43`):** the NetBSD legacy session-information control byte (`0x40`) and the standard session format for a single-session image. It reports track and lead-out in LBA or MSF form and handles lead-out-only (`0xaa`) requests. The first NetBSD 11.1 TCG run exposed a follow-up MSF session request, which was then implemented. After that, NetBSD mounted and read the OVF media with no READ TOC or GET CONFIGURATION check conditions. That was a console check, not a CDB count.
- **READ DISC INFORMATION (`0x51`):** finalized single-session state. It handles short, zero and oversized allocations (34-byte full response). Debian 12 single-vCPU Azure issued it via SG_IO, verified the 2-byte length and the full response, then completed cloud-init.
- **READ TRACK INFORMATION (`0x52`):** one fixed Mode 1 track, selected by track number 1 or an LBA within it. It reports track/session numbers, start LBA and size, with an invalid next-writable address. Debian 12 single-vCPU issued short and full requests by number and LBA and matched the block count to capacity. A disposable trace plugin showed Debian naturally issuing track-1 requests with allocations of 8 and 28 bytes.
- **START STOP UNIT (`0x1b`):** load/start succeeds when the fixed disc is present. Eject returns CHECK CONDITION, ILLEGAL REQUEST, MEDIA LOAD OR EJECT FAILED, and the disc stays available. Other control bits and loading a fixed disk are invalid. Ubuntu Azure ARM64 KVM and Debian 12 x64 TCG passed load, rejected eject, TEST UNIT READY and descriptor readback.

Two-vCPU Debian runs reached disk and optical identification but timed out before cloud-init. One logged an unsupported `0x52` after `0x51` was fixed. The optical work does not address the SMP stall.

### Guest boot and I/O milestones (history)

- **NetBSD 10.2 x86 TCG secondary disk.** Enabled with `POUF_BOOT_NETBSD_VMBUS_DISK_PROBE=1` together with the VMBus plugin probe. `hvs0` attached with StorVSC protocol 6.2 and enumerated `sd0`. The guest read a seeded sector, wrote zeroes and read them back, and the host verified the write after exit. Disk callbacks validate regular-file type, capacity, bounds and exclusive lease, and reject symlinks. The root was still virtio.
- **NetBSD 10.2 kernel root on StorVSP.** Enabled with `POUF_BOOT_NETBSD_VMBUS_ROOT_PROBE=1`. A size- and SHA-256-verified private copy is exposed as StorVSP and the virtio NIC is removed. The bootloader and kernel come from the virtio boot disk, and `boot -a` selects `sd0a`. The guest reported `root on sd0a` and reached login with DHCP via `hvn0`.
- **Debian 12 x86 TCG secondary disk.** Enabled with `POUF_BOOT_LINUX_VMBUS_IO_PROBE=1`. The test seeds an 8 MiB private disk (`/dev/sda`), checks the read SHA-256, writes zeroes with flush and reads back with direct I/O. The host and backend confirm the write. xAPIC was forced.
- **Debian 12 userspace root on StorVSP.** Enabled with `POUF_BOOT_LINUX_VMBUS_ROOT_PROBE=1`. The test makes two private raw copies and changes partition 1's GPT identifier on the virtio boot copy only, so the existing PARTUUID command line selects the StorVSP partition. Cloud-init checks that `/` matches `/dev/sda1`. Firmware, bootloader and kernel still came from virtio. It requires `qemu-img`, `sfdisk`, `sgdisk` and a GPT image whose command line selects partition 1 by PARTUUID.
- **NetBSD 11.1 installer.** Enabled with `POUF_TEST_MSVM_X64_NETBSD_INSTALL=1`. The test copies and SHA-256-verifies the official amd64 install image and adds `/EFI/NETBSD/boot.cfg` (`consdev=com0,115200`, `timeout=0`, `menu=Install NetBSD:boot`) to the copy. With the 256 MiB MSVM TCG fixture, `hvs0` found `sd0` as the boot device, mounted FFS root on `dk1` and reached the terminal-type prompt. This used forced timer CPUID, pre-enabled SynIC and a bounded idle pump.
- **Debian 12 ARM64 TCG diagnostic.** The FADT hypervisor vendor was set to `MsHyperV`, with the VMBus SSDT and opt-in SMCCC 1.1 shim. `hv_vmbus` negotiated 3.0 and `hv_storvsc` detected a file-backed disposable disk. The guest read a seed sector and wrote another, which the host verified. Root and network were virtio, on a single vCPU. See [azure-arm64-kvm-and-tcg](./azure-arm64-kvm-and-tcg.md).

All of these preserved the source image. The TCG diagnostics carry the plugin's overlay, idle-wakeup, clock, DMA and single-vCPU limits.

### Specification and reference sources

- Microsoft [HLK WRITE(12)/FUA test reference](https://learn.microsoft.com/en-us/windows-hardware/test/hlk/testref/1f98eed5-478b-42bc-8c17-ee49a2c63202) and [Transactional NTFS deployment notes](https://learn.microsoft.com/en-us/windows/win32/fileio/deploying-transactional-ntfs): WRITE(12) vs. other write commands and force-unit-access behavior.
- Microsoft [Azure Linux device-name troubleshooting](https://learn.microsoft.com/en-us/troubleshoot/azure/virtual-machines/linux/troubleshoot-device-names-problems): the `Msft` / `Virtual Disk` / `1.0` and `Virtual CD/ROM` inquiry identity.
- Microsoft [4 KiB VHDX upload instructions](https://learn.microsoft.com/en-us/azure/virtual-machines/windows/disks-upload-vhd-to-managed-disk-powershell) and [disk-type comparison](https://learn.microsoft.com/en-us/azure/virtual-machines/disks-types): 4 KiB sectors apply to Premium SSD v2 and Ultra disks, which cannot be OS disks.
- Seagate SCSI Commands Reference Manual revisions: [100293068j](https://www.seagate.com/files/staticfiles/support/docs/manual/Interface%20manuals/100293068j.pdf) (caching and control mode pages), [100293068h](https://www.seagate.com/files/staticfiles/support/docs/manual/Interface%20manuals/100293068h.pdf) (zero-length, no-transfer commands), [100293068m](https://www.seagate.com/files/staticfiles/support/docs/manual/Interface%20manuals/100293068m.pdf) (mode page controls), [100293068a](https://www.seagate.com/staticfiles/support/disc/manuals/scsi/100293068a.pdf) (START STOP UNIT load/eject and start bits).
- [T10 ASC/ASCQ list](https://t10.org/lists/asc-num.htm): the MEDIA LOAD OR EJECT FAILED sense code returned (with ILLEGAL REQUEST) when the fixed disc is asked to eject.
- [MMC (X3.304-1997)](https://www.13thmonkey.org/documentation/SCSI/x3_304_1997.pdf): READ DISC INFORMATION and READ TRACK INFORMATION layouts.
- [NVMe SCSI Translation Reference 1.3](https://www.nvmexpress.org/wp-content/uploads/NVM_Express_-_SCSI_Translation_Reference-1_3_20140923_Gold.pdf): informational exceptions control page and DEXCPT behavior.

## Files

- `internal/hyperv/storvsp/scsi.go`: SCSI command engine (opcode table above).
- `internal/hyperv/storvsp/controller.go`: VSTOR/SRB handling, sense and residuals.
- `internal/hyperv/storvsp/device.go`: VMBus device, 64-request pass budget, block-size constructor `NewDeviceWithBlockSize`.
- `internal/hyperv/storvsp/optical.go`: read-only optical media backend.
- `internal/hyperv/storvsp/rawdisk.go`, `internal/hyperv/storvsp/clone_linux.go`, `internal/hyperv/storvsp/discard_linux.go`: private disk copies, leases, discard probe and hole punching.
- `cmd/pouf-vmbus-qemu/partition_disk.go`, `cmd/pouf-vmbus-qemu/storvsp.go`, `cmd/pouf-vmbus-qemu/pouf_vmbus.h`: disk callback ABI (v1/v2 discard) and partition-device ABI (v1 to v4).
- `internal/msvmx64/run.go`: x64 runner disk/resource/discard reporting. `internal/msvmcli/cli.go`: `-resource-disk-mib`.
- `internal/msvmx64/run_integration_test.go`, `internal/qemu/boot_matrix_integration_test.go`, `internal/qemu/tcg_plugin_integration_test.go`: opt-in guest tests.

## Test Coverage

- Controller (`controller_test.go`): `TestWrite12FUAAndValidation`, `TestZeroLengthReadWriteWithoutDataDirection`, `TestModeSensePageControls`, `TestModeSenseZeroAllocationWithoutDataDirection`, `TestModeSenseInformationalExceptionsPage`, `TestAbsentTargetInquiry`, `TestReadOnlyOpticalDiscoveryAndIO`, `TestDiscoveryAndResiduals`, `TestSCSIFailuresAndSense`, `TestSCSIUnmap`, `TestSCSIUnmapMultipleRanges`, `TestSCSI4KGeometryAndDiscardLimits`.
- Device (`device_test.go`): `TestAdapterMultiRangeUnmapAcrossGuestPages`, `TestAdapterPublishesSavedModeSenseFailure`, `TestAdapterStorage4KGeometryAndScatterIO`, `TestStoragePublishesCompletionAtWorkBudget`, `TestAdapterNetBSDStorageScatterIO`.
- Discard probe (`rawdisk_integration_test.go`): `TestDiscardProbeChecksReadbackAndCleansUp`, `TestEmptyRawDiskDiscard`, `TestPreparedRawDiskDiscardPreservesSource`.
- Native: `cmd/pouf-vmbus-qemu` `TestCArchiveABI`, `TestQEMUStoragePump`.
- Opt-in guest env vars:
  - Diagnostic probes: `POUF_BOOT_NETBSD_VMBUS_DISK_PROBE`, `POUF_BOOT_NETBSD_VMBUS_ROOT_PROBE`, `POUF_BOOT_LINUX_VMBUS_IO_PROBE`, `POUF_BOOT_LINUX_VMBUS_ROOT_PROBE`.
  - x64 TCG guests: `POUF_TEST_MSVM_X64_NETBSD_INSTALL`, `POUF_TEST_MSVM_X64_NETBSD_SCSI_PROBE` (needs a guest compiler and SCSI headers, interactive synthetic-disk boot, no restart, sustained workload or shutdown), `POUF_TEST_MSVM_X64_SYNTHETIC_ROOT_TRIM`, `POUF_TEST_MSVM_X64_SCSI_TRACE`.
  - x64 resource disk: `POUF_TEST_MSVM_X64_RESOURCE_DISK=1` with `POUF_TEST_MSVM_X64_RESOURCE_TRIM=1` and `POUF_TEST_MSVM_X64_RESOURCE_MANUAL_UNMAP=1` (raw operation confined to the disposable disk).
- The NetBSD SCSI probe also passed through the Bazel test target, confirming its C source is in runfiles.
- `POUF_TEST_MSVM_X64_NETBSD_SCSI_PROBE=1`, with the interactive NetBSD 11.1 amd64 TCG test: sends saved MODE SENSE, unsupported INQUIRY, invalid READ CAPACITY and out-of-range READ through `SCIOCCOMMAND` and expects CHECK CONDITION, sense key 5 and ASC `39`/`24`/`24`/`21` with zero data bytes. Requires a guest compiler and SCSI headers.

## Pitfalls

- A console without check conditions is not proof that a CDB was issued. Several optical results are console-only.
- Guest regressions after a work-pass, zero-length or WRITE(12) change usually do not show that the guest exercised it.
- Cloud-init may auto-partition and mount the resource disk before a raw test runs. Disable ephemeral-disk handling and guard (distinct, unmounted, blank) before any raw write.
- Changing inquiry vendor or instance-ID prefixes changes guest `/dev/disk/by-id` and VMBus paths.
- Never let the NVMe-mode firmware placeholder look like the OS disk to Azure utilities.
- Discard results are filesystem-specific. Partial multi-range failures cannot be rolled back.
- The Linux saved-values / unsupported-INQUIRY success is a guest-visible discrepancy with no known cause. Do not assume StorVSP returns success.
- Some two-vCPU Debian x64 TCG runs stop before SCSI discovery or cloud-init. Such a run cannot confirm or refute a storage fix.

## Sources

- `## NetBSD x86 TCG StorVSP experiment`
- `## NetBSD x86 TCG StorVSP root experiment`
- `## Linux x86 TCG StorVSP read/write experiment`
- `## Linux x86 TCG StorVSP root experiment`
- `## StorVSP WRITE(12)`
- `## Azure StorVSP SCSI inquiry identity`
- `## Azure ARM64 disposable resource disk`
- `## Azure resource-disk discard`
- `## Azure root-disk discard`
- `## NetBSD 11.1 installer through StorVSP` (StorVSP parts)
- `## StorVSP SCSI control mode page`
- `## StorVSP 4 KiB logical-sector foundation`
- `## Azure optical configuration query`
- `## Azure optical session table of contents`
- `## Azure x64 disposable resource disk`
- `## Azure x64 StorVSP discard`
- `## Azure StorVSP absent-LUN inquiry length`
- `## Azure optical READ DISC INFORMATION`
- `## Azure optical READ TRACK INFORMATION`
- `## Guest track-request trace`
- `## Azure synthetic disk zero-length I/O`
- `## NVMe boot with a synthetic resource disk` (StorVSP/resource-disk parts)
- `## Azure x64 synthetic OS-disk discard evidence`
- `## StorVSP completion at the work-pass limit` (StorVSP parts)
- `## Azure synthetic disk mode pages`
- `## Azure synthetic-disk informational exceptions`
- `### Azure synthetic storage multi-range UNMAP`
- `### Azure fixed optical media control`
- `### ARM64 Azure diagnostic VMBus and storage I/O` (storage parts)
