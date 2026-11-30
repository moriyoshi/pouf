# GCE Storage Identity and NVMe

## Summary

Pouf offers two GCE root-disk identities. `gce-pd` is QEMU's generic virtio-SCSI disk carrying the Google `PersistentDisk` identity. `gce-nvme-vfio` is an independent single-namespace vfio-user NVMe endpoint carrying the observed Google PCI identity. Both expose a configurable device name through the guest-visible identity and GCE metadata. They model identity, not Google storage semantics or performance. The NVMe disk allows same-process guest reboot only with the experimental mediated-DMA option.

## Key Facts

- `--root-device gce-pd` requires `--profile gce`. It is the default root for `--profile gce --provider-hardware`. `--root-device gce-nvme-vfio` requires Linux, `--profile gce`, and an explicit compatible `--qemu-binary`. It can be combined with `--provider-hardware` and `--network-device gvnic-vfio`.
- `--gce-disk-device-name NAME` applies only to `gce-pd` and `gce-nvme-vfio`. The default is `persistent-disk-0` (`gce.DefaultBootDiskName`). Accepted names are 1 to 63 lowercase RFC 1035 characters.
- `gce-pd`: the full name goes into the QEMU SCSI device identifier (VPD page 0x83) and GCE metadata. The serial-number page (VPD 0x80) holds at most 36 bytes (`maxGCESCSISerialBytes`). For longer names, the `cloud-hardware` report states the difference.
- Debian 12 creates the full `scsi-0Google_PersistentDisk_<name>` by-id link for names up to 63 characters and can boot with that full by-id partition path as `root=`.
- `gce-nvme-vfio` puts the complete name into the namespace identification JSON read by Google's Apache-licensed `google_nvme_id` (guest-configs), with `nvme_card-pd` model and serial. The same name is served by metadata. One namespace only: no multiple namespaces, hotplug or complete provider behavior.
- Without `--gce-nvme-coherent-dma`, `gce-nvme-vfio` rejects `--verify-reboot` and `--allow-guest-reboot` ("does not yet support guest reboot within the same QEMU process"). `--gce-nvme-coherent-dma` requires `gce-nvme-vfio` and `--accel tcg`.
- NetBSD GCE results with these disks use virtio-net. They do not establish gVNIC support (see [gce-gvnic-device.md](./gce-gvnic-device.md)).

## Details

### SCSI Persistent Disk name history

1. First version: `--gce-disk-device-name` set the SCSI serial, boot-disk metadata and report, and names were capped at 36 characters. In Debian 12 a 36-character serial appeared in VPD, but the `scsi-0Google_PersistentDisk_...` symlink kept only 20 characters. A longer diagnostic name showed the 36-byte VPD serial limit. Debian 12 amd64 under GCE gVNIC TCG passed with `boot-abcdefghijklmno` (20) and `boot-abcdefghijklmnopqrstuvwxyz01234` (36). The guest checked VPD serial, symlink (20-character prefix for the latter), metadata name, report and 9000-byte echo.
2. Explicit device identifier: the `gce-pd` runner supplies the name as both SCSI serial and explicit device identifier. Debian 12 saw the full 36-character name in VPD 0x80 and 0x83 and created the full by-id link, removing the 20-character truncation. It also passed authenticated provisioning and the 9000-byte gVNIC echo.
3. 63-character range: the identifier and metadata carry the full name, and the serial page is explicitly truncated to the first 36 characters. With a 63-character name, Debian 12 reported the 36-character serial, the complete identification page, metadata name and full by-id link. It passed provisioning and the jumbo echo, and the test checked the report's limitation.

The serial truncation is a limitation of the generic SCSI backend. It is not evidence that Google's device truncates that page. A guest reading VPD 0x80 directly sees an incomplete identity.

### By-id root reboot test

A Debian 12 TCG test edits GRUB only on a disposable overlay, reboots with the full by-id partition path (36 or 63 characters) as `root=`, and confirms it resolves to the mounted root. It observes two kernel boots, a QMP reset and an unchanged source image. An earlier assertion compared a resolved device to the unresolved by-id path. The retained test resolves both.

### NetBSD with the SCSI disk

NetBSD 10.2 live booted from the Google-identified SCSI root under TCG, got DHCP on virtio-net, exchanged a 1400-byte ICMP payload with the gateway, and fetched and checked its instance hostname with the required metadata header. NetBSD 11.1 passed the GCE SCSI root, virtio network and metadata check after the identifier change. A pre-expanded NetBSD 11.1 ARM64 image on the SCSI disk fetched metadata, wrote a marker, rebooted and read it from the second root shell. In one attempt the second-boot metadata request timed out, so second-boot networking was not claimed.

### Independent GCE NVMe endpoint

- Identity references: Google's disk documentation, the Apache-licensed guest-configs `google_nvme_id` utility, and a NetBSD hardware observation linked from the implementation (`internal/nitro/nvme/identify.go`).
- Uses a private raw root disk (`root.raw` in the run directory). Supports the two-process reprovisioning capture path. That path had no real-guest validation with this disk.
- Direct shared DMA results (TCG): Debian 12 amd64 and ARM64 with the independent gVNIC authenticated and checked PCI and NVMe identities and the full 63-character name against metadata. NetBSD 11.1 ARM64 booted a pre-expanded disk to a root shell and fetched metadata with virtio networking. After a same-process reboot, NetBSD ARM64 userspace crashed (also with the pre-expanded image) and an amd64 run stalled. These failures led to the reboot rejection and the coherency investigation in [tcg-dma-coherency-and-mediated-dma.md](./tcg-dma-coherency-and-mediated-dma.md).
- Mediated endpoint (`ServeMediated`) and NetBSD: a test-only composition booted NetBSD 11.1 ARM64 and completed a guest-initiated reboot. The guest detected the Google PCI identity, mounted root, and wrote and read back a marker across the reboot. Two vfio-user transport resets were observed. A stronger run tied the `netbsd-root` partition, boot device and mounted root to namespace 1 on both boots. With the extracted `ServeMediated`, race-enabled runs filled the original 128-entry register queue and correctly stopped QEMU. With 4096 entries, three race-enabled boot/reboot runs peaked at 128, 96 and 126 pending entries with no full-queue events. None of these attached networking.
- Runner with `--gce-nvme-coherent-dma` (`GOMAXPROCS=4`, no race detector): NetBSD 11.1 ARM64 twice booted on the mediated disk with virtio networking, fetched the metadata hostname, rebooted and read a pre-reboot marker. The QMP trace had a guest reset. The second run tied both boots' root partitions to the Google namespace. The user docs ([GCE NVMe through vfio-user](../../../docs/hardware/provider-devices.md#gce-nvme-through-vfio-user), formerly README) say metadata was fetched on both boots, but the journal says metadata was checked before reboot only.
- Debian 12 ARM64 + mediated NVMe + independent gVNIC + metadata (TCG): the Linux driver exposed an MMIO ordering bug. Reading CC after submitting configuration could return the previous snapshot, which caused an invalid enable write. The worker returns the latest accepted CC write while still applying writes in order. Afterwards, two consecutive runner reboot tests passed. They checked NVMe root, PCI and controller identity, metadata and persistent data on both boots, the same SSH host key, distinct boot IDs, the QMP reset and source preservation. With `--gce-gvnic-coherent-dma` as well, both devices share one qtest writer.

## Files

- `internal/qemu/config.go` - root-device validation, `gce-pd`/`gce-nvme-vfio` rules, `maxGCESCSISerialBytes`, `--gce-disk-device-name` validation, reboot rejection, `vfio-user-pci` device argument (`gce-nvme-vfio.sock`).
- `internal/qemu/run.go` - report checks (`cloud-hardware`, `tcg-shared-dma-coherency`, `tcg-mediated-dma`) and GCE disk wiring.
- `internal/qemu/ebs_vfio_linux.go` - runner side of the independent NVMe endpoint (EBS and GCE identities).
- `internal/nitro/nvme/identify.go` - NVMe identify data, including the GCE namespace identification JSON. `internal/nitro/nvme/gce_test.go` tests it.
- `internal/nitro/nvme/register_worker.go` - ordered register worker (CC readback rule).
- `internal/nitro/ebsvfio/mediated_linux.go` - `ServeMediated` (4096-entry register queue).
- `internal/provider/gce/metadata.go` - `DefaultBootDiskName` and boot-disk metadata.
- `internal/qemu/testdata/gce_long_disk_boot.yaml` - long-name boot fixture.

## Test Coverage

- `TestGCELongDiskNameBoot` (`internal/qemu/gce_disk_boot_integration_test.go`): `POUF_TEST_GCE_BYID_BOOT=1`, `POUF_CLOUD_INIT_IMAGE` (Debian 12), `POUF_GVE_QEMU`, optional `POUF_TEST_GCE_PD_63=1` for 63 characters (default 36). Run `go test ./internal/qemu -run '^TestGCELongDiskNameBoot$' -count=1 -timeout=9m`.
- Opt-in NetBSD GCE boot-matrix probes, including the metadata check and `POUF_BOOT_NETBSD_GCE_NVME_RESET` and `POUF_BOOT_NETBSD_GCE_RESET` (`internal/qemu/boot_matrix_integration_test.go`).
- `TestTCGNetBSDMediatedNVMeReboot` and `TestVerifyNetBSDNVMeRoots` (`internal/nitro/ebsvfio/tcg_netbsd_mediated_linux_test.go`): `POUF_TEST_NETBSD_NVME_IMAGE`, `POUF_TEST_NETBSD_UEFI_CODE`, `POUF_TEST_NETBSD_UEFI_VARS`, `POUF_TEST_TCG_VFIO_QEMU`. The unit test rejects missing second-boot or unrelated-root evidence.
- GCE reboot integration with mediated NVMe: `TestGCEVFIOARM64RebootIntegration` with `POUF_TEST_GCE_REBOOT=1`, `POUF_TEST_GCE_VFIO_REBOOT=1`, `POUF_TEST_GCE_COHERENT_NVME=1`, and `POUF_GCE_NVME_UEFI_CODE`/`_VARS`.
- Independent endpoint boot with NVMe: `TestGCEVFIOGuestBoot` and `TestGCEVFIOARM64GuestBoot` with `POUF_GCE_NVME_VFIO`.

## Pitfalls

- The SCSI serial page truncates names over 36 characters. Do not treat that as provider behavior. Pouf accepts 63 because the identifier and metadata carry the full name.
- The 20-character symlink truncation came from the guest deriving the link from the serial. It was fixed by supplying an explicit device identifier.
- Automatic first-boot resize-and-reboot is a same-process reboot. Without mediation, use a pre-expanded image with `gce-nvme-vfio`.
- Race-enabled runner attempts with the mediated NVMe and the network stack timed out during first boot. The CPU profile was dominated by race-runtime atomics and scheduling with the TCP sleeper in the call chain. This is not a guest or DMA failure. Race-enabled NetBSD reboots without the network stack passed.
- Unbounded qtest logging raised test-process memory use. NetBSD mediated tests disable the qtest log and bound serial and stderr buffers.
- Only CC gets read-after-write treatment. Other NVMe register reads return completed-write snapshots.
- Even with mediated NVMe, an independent gVNIC or ENA without its own coherent-DMA option still uses direct shared DMA, and the report says so.

## Sources

- `## NetBSD GCE disk and metadata check` (disk parts)
- `## Configurable GCE Persistent Disk name` (disk parts)
- `## Complete supported GCE SCSI device identifiers`
- `## GCE SCSI names through 63 characters`
- `### Experimental GCE NVMe persistent disk` (endpoint, identity, guest boot and runner parts)
