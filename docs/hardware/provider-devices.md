# Provider storage and network devices

This page describes the provider-specific root disks and network devices of
the QEMU runner (`--root-device`, `--network-device`, `--provider-hardware`)
and the experimental QEMU builds and vfio-user endpoints that implement them.
The opt-in guest tests for these devices are listed in
[Tests](../testing/tests.md). Azure's VMBus devices are described in
[Azure](../providers/azure.md), and the Nitro local-APIC experiments in
[Nitro x86 and Hyper-V CPU experiments](nitro-x86-experiments.md).

## Generic NVMe, Azure NVMe and virtio-SCSI roots

Use `--root-device nvme` to attach the disposable root overlay through QEMU's
generic NVMe controller instead of virtio-blk. This tests guest NVMe boot support
under TCG; it does not emulate or validate Nitro's EBS-specific identity and
commands. Networking defaults to virtio; experimental ENA and gVNIC devices are
available in the custom TCG build.
The Azure profile can also use this generic NVMe controller for an image boot
check; [some Azure generation 2 VMs support NVMe disks](https://learn.microsoft.com/en-us/azure/virtual-machines/nvme-overview).
This path does not reproduce Azure NVMe identity or storage semantics, and its
virtio network is not an Azure NetVSP or MANA device. Azure requires generation 2
UEFI firmware for NVMe; a BIOS boot is allowed as a local diagnostic but produces
an inconclusive Azure compatibility report.

For an Azure remote NVMe identity check, use `--profile azure`,
`--root-device azure-nvme` and a compatible `--qemu-binary` with UEFI. Pouf checks
that the selected QEMU supports the NVMe `model` option and sets the controller
model to `MSFT NVMe Accelerator v1.0`; its single namespace has ID 1. Microsoft
documents that model and namespace combination for an Azure OS disk in its
[disk identification guide](https://github.com/Azure/azure-vm-utils/blob/main/doc/disk-identification.md).
This remains a generic QEMU NVMe controller: Azure PCI identity, provider disk
management and storage semantics are not emulated. The network remains virtio
unless another supported device is selected, and is not Azure NetVSP or MANA.
An older QEMU lacking the model option is rejected before guest launch.
The Bazel `//:qemu_plugin_tcg` and `//:qemu_plugin_arm64_tcg` targets build
compatible x86-64 and ARM64 TCG binaries respectively, subject to their host
build prerequisites. These QEMU 11.1.3 builds require Meson 1.5 or newer;
an older Meson in `PYTHONPATH` can override the version installed in the build
environment. The bundle's `build-manifest.json` records `vfio_user_pci` from
the executable's device list. The independent ENA, EBS and gVNIC endpoints
require this capability; its presence alone does not establish guest support.
Use `--root-device virtio-scsi` to boot the disposable overlay as a SCSI disk
on a virtio-SCSI controller. This exercises the guest's SCSI boot path; it does
not establish provider-specific storage identity or complete device fidelity.

An opt-in NVMe provisioning check is listed in [Tests](../testing/tests.md#nvme-root).

## Provider hardware selection

For an explicit provider-hardware check, use `--provider-hardware` together
with `--profile ec2` or `--profile gce`. EC2 selects Nitro EBS and ENA; GCE
selects gVNIC and the GCE-identified virtio-SCSI disk described in
[GCE Persistent Disk identity](#gce-persistent-disk-identity). If guest
serial output reports that the gVNIC PCI device is not configured, the report
includes an advisory `gce-gvnic-binding` check. It describes the observed boot;
custom or separately loaded drivers may differ. The networked defaults require
the compatible experimental QEMU binary. For example:

```sh
pouf check --profile ec2 --provider-hardware --accel tcg \
  --qemu-binary "$PWD/bazel-bin/contrib/qemu/qemu_nitro_tcg/bin/qemu-system-x86_64" \
  --expect-serial 'login:' --verify-guest-network /path/to/disk.qcow2
```

`--verify-guest-network` sends an ICMP echo to `10.0.2.15` after the serial
expression matches and requires the guest to return a fresh reply over the
selected device. It requires isolated networking and a nonempty serial
assertion. A timeout is inconclusive: a guest may be unreachable, use another
address, or block ICMP. The check does not establish provisioning or full
provider-device compatibility.

## Device and provider agreement

Explicit device choices must agree with the selected provider. For a GCE
compatible first- or second-generation configuration, select the
Google-identified SCSI disk with virtio-net by adding `--network-device virtio`.
For an EC2 hardware check, `--network-device ena-vfio` selects the separate
ENA vfio-user server. With the original `nitro-ebs` root, QEMU must advertise
both `vfio-user-pci` and the EBS identity option. Alternatively, on Linux,
select `--root-device nitro-ebs-vfio --network-device ena-vfio` to use the
independent EBS and ENA endpoints with a QEMU that advertises `vfio-user-pci`.
The EBS endpoint uses a private sparse raw copy of the input image, requiring
additional disk space. The copy is kept in the run directory; the source is
not written. A NetBSD 11.1 x86-64 TCG guest has booted from this EBS root,
obtained DHCP, exchanged ICMP with the isolated gateway, and read the root
mapping from EC2 metadata through ENA. Debian 12 has also passed two-boot
cloud-init reprovisioning with this EBS root and ENA under x86-64 TCG.
Debian 12 and NetBSD 11.1 ARM64 guests have also booted through both endpoints
under TCG, obtained DHCP and accessed EC2 metadata. The device models remain
experimental.

For an offline disk boot, add `--network none`; no NIC or metadata service is
attached, and the report does not claim provider network compatibility. Images
that wait for network readiness or cloud metadata may take longer or fail to
reach the requested serial marker in this mode.
This does not test a gVNIC driver; some second-generation configurations and
all third-generation and newer GCE VMs require gVNIC. See [Google's
network interface documentation](https://docs.cloud.google.com/compute/docs/networking/network-overview).
Azure hardware is not available through this QEMU option; the experimental
`pouf msvm` and `pouf msvm-x64` commands provide separate Azure paths.
The option selects the devices
and does not by itself prove guest driver binding or full provider fidelity.
Before starting a VM with ENA, gVNIC or Nitro EBS, Pouf queries the selected
binary for the required device names and NVMe option. A missing capability is
reported as unsupported and makes the result inconclusive; advertising it does
not establish that the device or guest driver works.

The opt-in EBS and ENA endpoint guest tests are listed in
[Tests](../testing/tests.md#ebs-and-ena-endpoint-tests).

## Network MTU

For the QEMU runner, `--network-mtu 1500` selects a 1500-byte isolated link and advertises that MTU over DHCP. It does
not force a guest to apply the DHCP setting. The default remains device-specific.
ENA also accepts `--network-mtu 9001`, the EC2 jumbo-frame IP MTU; the
emulated gVNIC remains limited to 9000.

## ARM64 provider TCG build

For ARM64 EC2 and GCE experiments, `bazel build //:qemu_provider_arm64_tcg`
produces `bazel-bin/contrib/qemu/qemu_provider_arm64_tcg/bin/qemu-system-aarch64`.
The bundle also contains an x86-64 executable: its existing PCI device probes
run against that executable, while the ARM64 executable receives a startup and
device-availability check. These build checks do not establish ARM64 guest
driver compatibility.
An ARM64 Debian 12 guest has reached login under TCG with Nitro EBS and ENA,
and with the GCE disk and gVNIC; both runs observed DHCP and metadata requests.
NetBSD 11.1 ARM64 also reached login with Nitro EBS and ENA, and with the GCE
disk and virtio-net. Those NetBSD boot checks observed DHCP, plus EC2 metadata
traffic. On a separately enlarged copy whose filesystem was expanded by
NetBSD, EC2 also passed an ENA restart and packet exchange, while GCE fetched
its metadata hostname over virtio-net. The original release image filled its
filesystem during first startup; the enlarged-copy checks saw no full-disk
error. NetBSD gVNIC support is not established by these tests.

## GCE Persistent Disk identity

With `--profile gce --root-device gce-pd`, the root disk uses the stock
virtio-SCSI transport with the `Google` / `PersistentDisk` SCSI identity and
`persistent-disk-0` serial by default. Use `--gce-disk-device-name boot-disk`
to select a device name used by an image's persistent disk references. Pouf
accepts lowercase RFC 1035 names up to 63 characters. Pouf supplies the full
name in the SCSI device identifier and GCE metadata. The generic SCSI backend
limits the serial-number page to 36 characters, so for longer names that page
contains only the first 36 characters; the run report states this limitation.
Debian 12 created the full `scsi-0Google_PersistentDisk_` by-id symlink in
testing. Pouf records the selected name in the JSON report. When GCE metadata is
enabled, it exposes the same boot disk name, index, mode and type. This models the guest-visible identity and
metadata of one SCSI Persistent Disk; I/O still uses the local generic SCSI
backend and does not reproduce Google storage semantics or performance. See
[Google's disk naming documentation](https://docs.cloud.google.com/compute/docs/disks/disk-symlinks).

An opt-in by-id boot test with long disk names is listed in
[Tests](../testing/tests.md#gce-disk-names).

## GCE NVMe through vfio-user

On Linux, `--profile gce --root-device gce-nvme-vfio --qemu-binary PATH`
selects an experimental independent GCE NVMe boot disk through QEMU's
vfio-user transport. It can be combined with `--provider-hardware` and
`--network-device gvnic-vfio`. The guest sees the Google PCI identity,
`nvme_card-pd` model and serial, and the selected disk name in both namespace
identification data and GCE metadata. The device currently models one
namespace; multiple namespaces, hotplug, and complete Google storage behavior
are not implemented. Its private writable disk copy is `root.raw` in the run
directory. See [Google's disk interface documentation](https://docs.cloud.google.com/compute/docs/disks/persistent-disks)
and its [guest disk identification utility](https://github.com/GoogleCloudPlatform/guest-configs/blob/master/src/lib/udev/google_nvme_id).

Debian 12 has booted and provisioned with this disk and independent gVNIC on
both amd64 and ARM64 under TCG. NetBSD 11.1 ARM64 reached a root shell and
fetched metadata using a pre-expanded disk and virtio networking. NetBSD
userspace failed after an in-process reboot with direct shared DMA. By default,
`--allow-guest-reboot` and `--verify-reboot` are rejected with this disk.
On Linux with `--accel tcg`, the experimental `--gce-nvme-coherent-dma` option
routes this disk's guest-memory writes through QEMU and permits those reboot
options. The endpoint stops the VM if its bounded register queue fills, a reset
arrives during pending work, or a DMA operation fails ambiguously. NetBSD 11.1
ARM64 booted and rebooted through the runner with virtio networking; it fetched
GCE metadata on both boots and read a disk marker afterward. Other guest
images, network devices, and sustained I/O require further validation.
Reprovisioning uses separate QEMU processes and has not yet been validated with
this disk in a real guest.

## TCG DMA coherency

Under TCG, independent vfio-user devices using direct shared-memory DMA can
cause QEMU to continue executing
stale translated code after an external shared-memory write, even after guest
instruction-cache maintenance. This can affect execution during the first boot
as well as after reboot; a successful guest boot does not establish DMA
coherency. The relationship to the NetBSD reboot failure is still being
investigated. `--gce-nvme-coherent-dma` covers only the GCE NVMe disk.
On Linux TCG, `--network-device gvnic-vfio --gce-gvnic-coherent-dma`
experimentally routes the independent gVNIC's guest-memory writes through
QEMU. It can be combined with `--gce-nvme-coherent-dma`; both share a
serialized qtest connection and stop the VM on ambiguous DMA, unsafe reset, or
queue exhaustion. Debian 12 ARM64 booted and rebooted with both devices,
including 9000-byte ICMP traffic and concurrent verified disk I/O. These runs
do not establish long-duration reliability, complete gVNIC behavior, general
IOMMU support, or atomic DMA publication in every scenario. Other independent
devices still use direct shared-memory DMA. Affected runs include this
limitation in their report.

The diagnostic that reproduces this is listed in
[Tests](../testing/tests.md#tcg-dma-coherency-diagnostic).

## Nitro EBS and ENA in the TCG build

The experimental x86 TCG build `bazel build //:qemu_nitro_tcg` supports
`--root-device nitro-ebs --profile ec2 --qemu-binary PATH`, where PATH is
`bazel-bin/contrib/qemu/qemu_nitro_tcg/bin/qemu-system-x86_64`. It supplies
EBS PCI/Identify Controller identity and a synthetic volume ID and root mapping;
standard NVMe I/O uses QEMU's controller. EC2 metadata reports the matching
launch mapping `/dev/sda1` for both `ami` and `root`. Its build checks the PCI
and Identify response through qtest. An authenticated Debian guest has also
issued Identify Controller and checked its launch mapping against EC2 metadata.
Use `--ebs-volume-id vol-0123456789abcdef0` to select the emulated root volume
ID, for example when an image refers to that disk by its EBS identity. Both
8- and 17-digit lowercase hexadecimal IDs are accepted; the NVMe serial omits
the hyphen, and the report records the selected ID. Without the option, Pouf
uses `vol-00000000000000000`. This selects an emulated identity and does not
access or authenticate an AWS volume.
The same bundle includes an experimental ENA PCI model;
select it with `--network-device ena --profile ec2 --qemu-binary PATH`. Its
QEMU device probe checks admin DMA, MSI-X message delivery, TX/RX through a
stream backend, TX and RX checksum offload, IPv4 TCP segmentation, full-checksum
IPv6 UDP and TCP segmentation with a Hop-by-Hop header, jumbo TX/RX,
RSS key and input programming, full-table and single-entry updates, queue
selection, backpressure, a synthetic
10 Gbit/s full-duplex link configuration, descriptor-limit hardware hints,
extended queue-limit discovery advertising eight TX and eight RX queues,
two concurrent TX queues,
link-change and periodic keep-alive events, and reset. The model implements
16 shared queue IDs (eight balanced TX/RX pairs) and nine MSI-X vectors
(admin plus eight I/O); the probe creates at most three I/O queue IDs and
checks MSI-X delivery on the admin vector only. Submission rings must
be page-aligned; physically contiguous completion rings may start at an
entry-aligned address and span pages. The keep-alive timer
uses guest virtual time and reports the emulator's RX and TX drop counters; a
TX chain shorter than an Ethernet header is completed and counted as a TX drop
without reaching the network. ENA remains
incomplete, including other asynchronous events and offloads. An unmodified
Debian 12 amd64 guest under TCG has completed EC2 provisioning and a 9000-byte
unfragmented IPv4 echo through ENA. It also received valid VLAN IPv4 and IPv6
Hop-by-Hop UDP packets and rejected corrupted UDP checksums. Receive checksum
validation supports bounded IPv6 extension headers and leaves transport
checksums unchecked for source-routed, fragmented and malformed packets;
broader guest compatibility and EBS vendor commands remain unverified.

## Independent ENA and EBS endpoints

On Linux hosts, `--network-device ena-vfio --profile ec2 --qemu-binary PATH`
selects an experimental ENA model hosted outside QEMU. It uses shared memfd
guest RAM and connects to Pouf's isolated network. A NetBSD 11.1 x86-64 TCG
guest has acquired DHCP and exchanged packets before and after restarting
`ena0` through the normal runner, using a virtio boot disk. Guest-visible
MSI-X pending-bit behavior and broader guest compatibility remain unverified.
On Linux TCG, `--ec2-ena-coherent-dma` experimentally routes the ENA device's
guest-memory writes through QEMU. The endpoint stops the VM on ambiguous DMA,
unsafe reset, or queue exhaustion. Debian 12 ARM64 booted and rebooted with
this mode, checked ENA PCI identity and token-based EC2 metadata, and exchanged
unfragmented 9000-byte packets. These bounded tests do not establish full ENA
fidelity, long-duration reliability, or general IOMMU and DMA atomicity support.
This option covers ENA only. For the independent EBS disk, Linux TCG also
supports `--root-device nitro-ebs-vfio --ec2-ebs-coherent-dma`. When both
options are selected, the devices share a serialized qtest connection and stop
the VM on ambiguous DMA or unsafe reset. Debian 12 ARM64 booted and rebooted
with both modes while verifying PCI identities, EC2 metadata, concurrent disk
I/O, and unfragmented 9000-byte traffic. The checks are bounded and do not
establish complete device compatibility, general DMA atomicity, IOMMU support,
or long-duration reliability. NetBSD 11.1 ARM64 also booted and rebooted with
both mediated devices, checked DHCP and EC2 metadata, and exchanged 9001-byte
packets. NetBSD 11.1 amd64 booted through the traced Nitro UEFI handoff with
both mediated devices and recovered ENA networking after two interface restarts. That test used a pre-expanded image and installed a metadata route in
the guest; it does not establish automatic route configuration or IMDSv2.
The QEMU binary must advertise `vfio-user-pci`. When combined with
`--provider-hardware`, explicitly select `--root-device nitro-ebs-vfio` to use
the independent EBS endpoint; the default `nitro-ebs` root instead requires
QEMU's experimental EBS identity option. The independent endpoint currently
supports up to eight I/O queue pairs with separate MSI-X vectors, NVMe Write Zeroes, and Dataset Management
deallocation when a separate filesystem probe confirms hole punching works.
Discarded blocks read as zero; Write Zeroes also supports its deallocate flag
when that probe succeeds. MSI-X pending-bit fidelity is incomplete, and Write
Zeroes protection information is unsupported. The controller reports an
enabled, guest-controllable volatile write cache. Flush, FUA writes, normal
shutdown and disabling the cache synchronize the backing file; with the cache
disabled, each modifying command synchronizes before completion. Actual
persistence depends on the host filesystem and storage.

The independent EBS endpoint also supplies a read-only NVMe firmware-slot
information log and the EBS vendor performance-statistics page. Statistics
count successfully completed guest reads and writes across queues and include
local service-time histograms; they do not represent AWS-side performance or
include time spent waiting in an emulated submission queue. Pouf models no EBS
or EC2 throughput limits, so their exceeded-time counters are zero. Statistics
persist across controller reset during the attachment and start fresh for a new
endpoint. Backing-disk SMART health and error history are not exposed.

The opt-in discard, queue, statistics and reboot guest tests for these
endpoints are listed in [Tests](../testing/tests.md#ebs-and-ena-endpoint-tests).

## Independent gVNIC endpoint

On Linux, `--profile gce --provider-hardware --network-device gvnic-vfio`
selects an experimental independent gVNIC vfio-user endpoint with GCE SCSI
storage. It requires isolated networking and an explicit QEMU binary that
advertises `vfio-user-pci`. The endpoint uses shared memfd guest RAM and
offers one queue pair per configured vCPU, up to eight pairs. Debian 12
x86-64 and ARM64 guests have
booted and passed cloud-init provisioning, DHCP, GCE metadata and
host-to-guest ICMP under TCG. MSI-X pending-bit fidelity is incomplete, and
periodic statistics currently use host time rather than guest virtual time.
The independent gVNIC, ENA and EBS endpoints expose interrupts retained before
eventfd assignment or during explicit vfio-user masking in their MSI-X pending
arrays. Events already handed to QEMU are outside that backend pending state;
the tested QEMU does not forward MSI-X table remasking as a mask action.
This is the supported limit: QEMU 11.1.3 masks a vector with an assigned
eventfd on its own side and sends the backend neither the table write nor a
vfio-user `MASK` action. The backend therefore cannot report a pending bit
for such a vector. The interrupt is delivered once the guest unmasks it.
Broader guest and workload compatibility remain unverified.

The opt-in gVNIC endpoint guest tests are listed in
[Tests](../testing/tests.md#gvnic-endpoint-tests).

## gVNIC in the TCG build

The same bundle can be built as `bazel build //:qemu_gce_tcg` and selected
with `--network-device gvnic --profile gce --qemu-binary PATH`, using the
executable path given in
[Nitro EBS and ENA in the TCG build](#nitro-ebs-and-ena-in-the-tcg-build). Its qtest probe covers PCI discovery, admin DMA, TX/RX,
MSI-X message writes, up to eight TX/RX queue pairs, raw DMA addressing, RX partial
checksums, programmable RSS steering,
configurable MTU with jumbo TX/RX, transmit chains delivered across multiple
doorbell updates, synthetic link-speed reporting, periodic RX
drop statistics, IPv4 TCP segmentation, IPv6 TCP segmentation with an
extension header, and reset. The statistics timer uses guest virtual time and
does not write while paused. The isolated network advertises a 9000-byte MTU
for gVNIC and ENA, and 1500 for virtio.
An unmodified Debian 12 amd64 guest under TCG selected raw DMA, completed GCE
provisioning and exchanged a 9000-byte unfragmented IPv4 echo in both directions
through gVNIC. The device
remains experimental; guest-driven RSS configuration, broader guest compatibility
and offloads need further validation. Before RSS is configured, receive traffic
uses a stable emulator-selected flow hash. Pouf configures one queue pair per
vCPU, up to eight.

The opt-in jumbo, queue, RSS and retry guest tests for the gVNIC and ENA
QEMU devices are listed in [Tests](../testing/tests.md#gvnic-and-ena-device-tests).
