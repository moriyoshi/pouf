# Development History Synthesis

## Summary

A topic-ordered synthesis of Pouf's development history, from the project
scope through the six-cell provider/OS boot matrix, with the durable lesson of
each phase. It was written as `JOURNAL.md` on 29 November 2026 from the
progress history then kept in `PLAN.md`. That history was later distilled into
the source topic documents listed below and removed from the journal; the
`## LTM Consolidation Record` in [../JOURNAL.md](../JOURNAL.md) maps each
original section to its documents. The ordering is by recorded milestone, not a
claim that every experiment or its exact date is known. Earlier observations
are historical: later work sometimes replaced a diagnostic or narrowed its
conclusions. The [README](../../../README.md), the [user docs](../../../docs/index.md),
implementation, and tests are the source for current options and restrictions.

## Included Documents

| Document | Focus |
|----------|-------|
| [runner-lifecycle-images-and-reporting.md](./runner-lifecycle-images-and-reporting.md) | Runner lifecycle, image staging, serial steps and reports |
| [provider-metadata-dns-and-provisioning.md](./provider-metadata-dns-and-provisioning.md) | Metadata fixtures, DNS endpoints and provisioning scenarios |
| [provider-hardware-selection-and-boot-matrix.md](./provider-hardware-selection-and-boot-matrix.md) | Provider hardware selection, preflight and the boot matrix |
| [nitro-ena-device.md](./nitro-ena-device.md) | EC2 ENA on both transports |
| [nitro-ebs-nvme-device.md](./nitro-ebs-nvme-device.md) | EC2 EBS NVMe identity and independent controller |
| [nitro-lapic-handoff-and-uefi-chainloader.md](./nitro-lapic-handoff-and-uefi-chainloader.md) | Nitro disabled-BSP LAPIC policy, probes and UEFI chainloader |
| [gce-gvnic-device.md](./gce-gvnic-device.md) | GCE gVNIC on both transports |
| [gce-storage-identity-and-nvme.md](./gce-storage-identity-and-nvme.md) | GCE SCSI Persistent Disk identity and NVMe endpoint |
| [vmbus-core-channel-lifetime-and-plugin.md](./vmbus-core-channel-lifetime-and-plugin.md) | VMBus engine, GPADLs, channel lifetime and plugin |
| [storvsp-synthetic-scsi-and-optical.md](./storvsp-synthetic-scsi-and-optical.md) | StorVSP SCSI and optical media |
| [netvsp-rndis-synthetic-nic.md](./netvsp-rndis-synthetic-nic.md) | NetVSP/RNDIS synthetic NIC |
| [hyperv-integration-services.md](./hyperv-integration-services.md) | Heartbeat, KVP, time sync and shutdown |
| [tcg-hyperv-cpu-synic-and-timers.md](./tcg-hyperv-cpu-synic-and-timers.md) | TCG Hyper-V CPU, SynIC and synthetic timers |
| [azure-x64-msvm-firmware-and-runner.md](./azure-x64-msvm-firmware-and-runner.md) | Azure x64 MSVM firmware and `msvm-x64` runner |
| [azure-x64-smp-investigation.md](./azure-x64-smp-investigation.md) | Azure x64 two-vCPU investigation |
| [azure-arm64-kvm-and-tcg.md](./azure-arm64-kvm-and-tcg.md) | Azure ARM64 KVM and TCG paths |
| [vfio-user-transport-and-external-msi.md](./vfio-user-transport-and-external-msi.md) | vfio-user transport and external MSI |
| [tcg-dma-coherency-and-mediated-dma.md](./tcg-dma-coherency-and-mediated-dma.md) | TCG DMA coherency and mediated DMA |

## 1. Project scope and validation model

The project began as a local emulator for checking whether a cloud VM disk
image works under Amazon EC2, Google Compute Engine, or Azure Compute. The
implementation was written in Go and named **Pouf**. QEMU with KVM, HVF, or
TCG became the initial execution path; a native Virtualization.framework
backend remained future work. Linux and NetBSD guest boots on each provider
became the concrete milestone. The user also requested provider-specific
hardware, VMBus and ENA, TCG operation, a project-controlled QEMU build in
Bazel, and that development not refer to GPL code.

The validation model separates image inspection, firmware/kernel boot, root
mount, networking, metadata, cloud datasource, provisioning, workload checks,
and provider hardware. A serial login alone establishes only that the serial
assertion was reached. It does not prove the root device, network driver,
metadata, provisioning, or complete provider compatibility. Reports distinguish
passed, failed, unsupported, and inconclusive checks; an emulator limitation
must not be presented as a guest-image defect.

**Lesson:** define the exact observation behind a compatibility claim before
writing the test. A local image validator should report what was exercised and
what remains unknown, not imply certification by a cloud provider.

## 2. Core runner, image safety, and isolated networking

The first working layers were a Go CLI, image inspection, QEMU supervision,
QMP, serial assertions, structured reports, timeouts, and cleanup. Image
handling supports raw, qcow2, and standalone VHD/VHDX cases within the
documented restrictions. The runner uses disposable overlays or private raw
copies, copies UEFI variable stores, computes the source digest, and checks it
after a run. Disk enlargement affects a private disk; guest partition and
filesystem expansion remain guest responsibilities.

The isolated guest network gained DHCP, local DNS, provider metadata services,
optional loopback SSH forwarding, and bounded counters. Host and internet
egress are denied. Provider profiles add the identities and metadata needed for
cloud detection: EC2 IMDS and tokens, GCE metadata and local DNS, and Azure
OVF/IMDS and bounded WireServer behavior. Authenticated tests use temporary SSH
keys and verify cloud-init, user data, instance identity, reboot, or a new
instance as appropriate. These are synthetic services, not authentic cloud
identity or a full control plane.

**Lesson:** preserve the input and firmware templates by construction, then
verify their digests. Record guest evidence independently from host-side DHCP
or metadata counters: a packet emitted by the host is not proof the guest
received or used it.

## 3. Provider hardware and the first TCG controls

Generic virtio, virtio-SCSI, and NVMe paths provided useful boot controls but
were insufficient to test cloud-specific drivers. Work began on Nitro EBS and
ENA, GCE gVNIC and persistent-disk identity, and Azure VMBus. The QEMU runner
gained explicit provider-device selection and preflight checks for advertised
device capabilities. A capability advertisement is only a prerequisite; it
does not prove that a driver bound or that I/O worked.

For x86 TCG, a bounded Hyper-V CPU/SynIC control was built and exercised with
project-owned instruction fixtures: CPUID and hypercall discovery, synthetic
messages/events, interrupts, pending-message handling, and reset. These
controls made transport behavior observable before an unmodified guest was
used. The QEMU build, ABI boundaries, and test targets were brought under
Bazel, with explicit targets for different experimental capabilities.

**Lesson:** use small controls to isolate a hardware interface, then graduate
to an unchanged guest. Keep test-only interception and assumptions out of a
general-purpose device backend until their lifecycle and concurrency are
understood.

## 4. VMBus protocol, storage, and networking

The Azure work developed a bounded Go VMBus core and delivery adapter:
negotiation, channel offers, GPADLs, shared rings, event/message delivery,
reset handling, and heartbeat. StorVSP added a single-LUN SCSI-backed disk,
disposable raw storage, guest scatter/gather I/O, completion backpressure,
optical media, resource disks, and a growing set of SCSI responses. NetVSP
added synthetic Ethernet, RNDIS negotiation, bounded frame handling, and the
private network bridge.

Early NetBSD-format fixtures exposed details such as the guest-selected
receive-buffer ID, NDIS negotiation, an empty requested completion, and
fragmented or multi-range GPADLs. Those fixtures showed protocol compatibility
for their inputs, not an actual NetBSD driver boot. Later TCG guest runs moved
through heartbeat, network and storage discovery, secondary disk I/O, and
finally synthetic root mounts. Linux and NetBSD were checked separately.

Several failures were about ordering and ownership rather than the nominal
packet format. In one Linux synthetic-NIC rebind failure, GPADL teardown was
requested while the VSP still held pins; stale mappings retained the quota and
the next receive buffer could not be established. Teardown was changed to
prevent new pins and defer completion until existing pins close. Subsequent
bounded rebind runs passed. Other work addressed open-reply receipt ordering,
queue backpressure, close/reopen, and retryable session teardown.

**Lesson:** test full channel lifetimes, including outstanding memory pins,
bounded queues, guest reset, retries, and cancellation. A successful open or a
published completion does not establish safe close, delivery, or consumption.

## 5. Nitro handoff observation and bounded experiments

The user supplied a finding from an EC2 m6a investigation: at firmware
handoff the BSP local APIC was software-disabled (`SVR=0xff`, rather than the
QEMU/SeaBIOS state `0x1ff`). On the observed machine, disabled-BSP INIT/SIPI
and fixed-interrupt behavior differed from QEMU even when the ICR reported
delivery. This explained why a guest that only enabled the LAPIC on APs could
fail to start its secondary processors on EC2 but work locally.

The project developed policy and instruction fixtures, then an experimental
UEFI chainloader that modifies the private boot path and sets the observed
handoff state after successful `ExitBootServices`. Debian and NetBSD x64 TCG
guests booted through the traced handoff with Nitro-related devices and an
unchanged source image. A trace observed Debian enabling the BSP LAPIC before
AP startup. The fixture-specific interceptor could suppress selected INIT/SIPI
operations in controlled tests.

The result has an important boundary: the public experiment does **not**
implement Nitro's general dropped-IPI behavior. The interceptor has limited
instruction, translation, mode, reset, and concurrency coverage. The
chainloader is unsigned, depends on the documented EFI layout and writable
firmware tables, and its report cannot infer that every firmware boot option
used it.

**Lesson:** a register snapshot and a successful boot through a handoff do not
model the hardware's subsequent interrupt semantics. Preserve the original
observation and label any approximation and its activation conditions.

## 6. Azure firmware and first real synthetic-device boots

Azure x64 firmware work progressed through SEC entry, firmware configuration,
Hyper-V feature discovery, timer expiration and delivery, StorVSP reads, EFI
handoff, and then real NetBSD and Linux boots. The x64 path eventually booted
both guests with synthetic root storage and networking, metadata, and
heartbeat. It gained OVF media, KVP, resource disks, optical responses,
time-sync and shutdown work, and an experimental `pouf msvm-x64` runner.

The ARM64 KVM path similarly progressed from instrumented firmware and guest
driver discovery to Debian Azure datasource selection, OVF user data,
WireServer readiness, temporary-key SSH authentication, and root and network
operation over VMBus. Additional experiments covered resource disks, timers,
multi-vCPU operation, and firmware options. These results apply to the tested
host, firmware, image, and runner configuration, not every Azure image.

**Lesson:** build up from firmware and transport to driver binding, root
mount, network, and authenticated provisioning. A later stage should retain
the evidence and limitations of the earlier ones.

## 7. Azure x64 SMP investigation

Two-vCPU Azure x64 TCG was investigated extensively. The work covered AP
hypercalls, partition-wide MSRs, timers, shared-memory atomics, idle wakeups,
interrupt delivery, storage rings, NetVSP, and various QMP and guest
diagnostics. A mistaken control used an ARM64 EFI image in an amd64 test;
subsequent controls verified the image architecture before drawing conclusions.

With the verified Debian amd64 image, both CPUs and VMBus could initialize,
but some runs stalled before root mount or provisioning. One diagnostic saw a
storage completion published in the host-to-guest ring while a halted BSP had
an interrupt pending. Stop/resume and other intrusive experiments sometimes
advanced the guest, but did not establish a general fix; tracing and polling
also changed scheduling. Some NetBSD two-vCPU diagnostics booted and completed
bounded workloads, yet shared plugin state, memory overlays, wakeups, and
lifecycle were not proven safe for general SMP. The public x64 runner remains
single-vCPU.

**Lesson:** verify the guest architecture and test inputs first. Correlated
queue, ring, CPU, and interrupt observations narrow a problem but are not
automatically causal, especially when a diagnostic perturbs scheduling. Do not
promote a workaround to a supported backend without lifecycle and concurrency
evidence.

## 8. Independent PCI devices and guest coverage

The work next built a Go vfio-user transport and independent PCI endpoints for
ENA, EBS NVMe, gVNIC, and later GCE NVMe. The transport handles framing,
requests/replies, file descriptors, mappings, interrupts, cancellation, and
disconnect. Project-owned controls exercised x86 and ARM64 TCG transport,
guest memory access, and x86 interrupt delivery before real devices were
claimed to work.

ENA and gVNIC received queue scheduling, reset/reopen, receive and transmit,
retry, counters, and jumbo-traffic work. EBS gained provider identity,
queue-pair negotiation, per-queue I/O, selected NVMe commands, cache behavior,
and performance statistics. GCE storage gained both a Google-identified
SCSI path and an independent Google-identified NVMe path, with disk identity
matched to metadata. Bounded Debian and NetBSD guests exercised subsets of
these devices, including multi-queue, network restarts, DHCP, metadata,
reboot, and some concurrent or jumbo workloads.

NetBSD's tested GCE kernel did not bind the experimental gVNIC; its compatible
GCE test therefore used virtio-net. This is not evidence that a custom or
separately supplied driver cannot work. On EC2, one Debian ARM64 ENA restart
lost routes at a jumbo MTU; a virtio control reproduced the route behavior at
that MTU, while both passed at 1500. NetBSD restart tests explicitly restore
the metadata route, and therefore do not prove automatic route recovery.

**Lesson:** describe the exact provider hardware and guest driver tested.
Driver availability and guest networking policy are separate from PCI identity
and emulator packet handling. Reset and retry must be exercised with real
guest I/O as well as unit fixtures.

## 9. TCG shared-DMA coherency and mediated writes

GCE NVMe guest reboot tests exposed failures with direct external shared-memory
DMA. A project-authored ARM64 control demonstrated a general hazard: after
the guest executed code, an external shared-memory write changed its bytes,
yet TCG could execute stale translated code even after guest instruction-cache
maintenance. The corresponding QEMU-mediated memory write executed the new
bytes. This established a coherency hazard, not the sole cause of every guest
failure or all reboot failures.

Further controls showed why simply making synchronous qtest memory requests
from a PCI handler was unsafe: some non-posted operations or an immediate
guest read could deadlock. An asynchronous worker, bounded request queues,
serialized mediation, mapping validation, process fencing, and fail-stop
behavior were developed and tested. Explicit mediated-DMA options were added
for the independent GCE NVMe/gVNIC and EC2 EBS/ENA paths. Real Linux and
NetBSD boots and selected reboot or concurrent-I/O checks then passed with
these options. Unsafe reset, queue exhaustion, or ambiguous DMA terminates the
VM instead of pretending I/O succeeded.

These modes remain experimental: tests do not establish universal IOMMU
support, atomic publication in every case, safe reset under all loads, or
long-duration reliability. Direct shared DMA has a reported TCG coherency
limitation, including on first boot.

**Lesson:** guest-memory visibility, translated-code invalidation, and device
ordering are distinct. A successful boot is not proof of DMA coherency; use a
minimal reproducer and negative control, and fence the process on ambiguous
completion or mapping lifetime.

## 10. Bundles, lifecycle, and backend boundaries

The Bazel x64 Azure TCG bundle combines the project-selected QEMU, VMBus
plugin, firmware, and a manifest. The runner validates artifact digests and
rejects mixed bundle and explicit paths. The manifest detects accidental
mixing; it is not a signature authenticating an untrusted bundle. A separate
single-vCPU worker and mediated guest-memory experiments improved isolation
and failure handling, but did not remove the general SMP restriction.

Other lifecycle work covered resource-disk persistence, same-instance reboot,
reprovisioning under a new identity, synthetic shutdown, guest network
verification after a serial event, timeout diagnostics, and source/firmware
preservation. Source-image copies, generated EFI disks, temporary keys,
metadata and logs have distinct ownership and cleanup requirements.

**Lesson:** package compatible artifacts together and verify their identity,
but state what a digest does and does not authenticate. Device reset, channel
close, process exit, and guest shutdown are first-class correctness cases.

## 11. Azure ARM64 TCG: from instruction controls to a guest

The ARM64 TCG path began with controlled HVC, guest-memory, VMBus contact,
interrupt, translation, and PSCI tests. A Debian guest initially booted with
generic devices but did not discover Hyper-V. A disposable EFI application
then installed the VMBus ACPI table; further diagnostics supplied the tested
SMCCC discovery and hypervisor identity. With these in place Debian
negotiated VMBus, attached StorVSP, and read and wrote a synthetic disk.

The next steps established a synthetic root mount and then NetVSP DHCP,
metadata, and login. A separate EFI-only virtio boot volume removed the
duplicate-root ambiguity: firmware loads the kernel and initramfs from that
volume, while the guest mounts its disposable VMBus disk as root. The normal
runner gained an explicit experimental plugin path, private disk handling,
ACPI installer, network bridge, and authenticated provisioning. Debian 12
passed Azure datasource, user-data, root-mount, network, and SSH checks.

The supported TCG configuration is Linux/ARM64 host, one ARM64 guest vCPU,
1024 MiB, isolated networking, and the project-selected QEMU/plugin. Firmware
does not boot directly from StorVSP; reboot, migration, and multiple vCPUs are
not supported in this mode. The tested stock NetBSD ARM64 kernel did not
attach the VMBus path; a NetBSD ARM64 synthetic-root boot remains unverified.

**Lesson:** firmware discovery, CPU calling conventions, device attachment,
and actual root selection must be checked separately. A private EFI-only
volume can make the tested boot path reproducible, but its presence is a
material difference from native provider firmware.

## 12. Ubuntu ARM64 investigation and automatic EFI preparation

An Ubuntu 22.04 Azure ARM64 image reached login and SSH, selected the Azure
datasource, negotiated KVP, and used the synthetic disk and network. Its
cloud-init did not finish within a 12-minute deadline. Diagnostics observed
snap seeding and cloud-final waiting; a generic virtio control with the same
prepared EFI volume also remained incomplete at that deadline. The control
had other differences, including Azure identity and KVP availability, so the
cause was not isolated. The result is a provisioning timeout, not proof of an
emulator defect or proof of eventual completion.

The runner then gained automatic EFI-only volume preparation for supported
Debian-style GPT/ext4 guests. It uses a private raw disk, selects a unique
kernel/initramfs and Debian or Ubuntu loader, checks the generated EFI-only
GPT, and supplies the root PARTUUID and serial console. Extra kernel
arguments and an explicit root partition are supported. A unique Linux
filesystem or ARM64 Linux-root GPT type can be selected automatically;
ambiguous or other layouts need an explicit partition. Original guest
kernel arguments are not automatically preserved. The host utilities and
temporary-space requirements are listed in
[Azure ARM64 TCG mode](../../../docs/providers/azure.md#azure-arm64-tcg-mode).

Debian 12 passed authenticated provisioning with automatic preparation,
including a kernel-argument check from `/proc/cmdline`. A disposable Debian
fixture with its root GPT entry moved to partition 2 passed both explicit and
automatic root selection. Ubuntu passed automatic preparation, synthetic
root, login, DHCP, and a post-login network probe; that run did not assert
completed provisioning. The Bazel `//:pouf` CLI target and selected tests
were also added and checked, alongside the full Go suite and vet.

**Lesson:** test controls must match the relevant boot path before attributing
a slow guest service to a device. Automatically generated boot configuration
is a transformation: disclose the layout assumptions, argument changes,
temporary copies, and ambiguity behavior.

## 13. Final cross-provider boot checks

The EC2/NetBSD x64 test initially reported a canceled bootstrap helper even
though its serial-configured guest had booted and run the network checks. The
helper had waited for an interactive boot menu that this image did not show.
It was fixed to recognize an existing serial login and to retain useful serial
diagnostics on bootstrap failure. The corrected mediated EBS/ENA run passed
two interface restarts, gateway/metadata checks, and source integrity.

The NetBSD ARM64 GCE NVMe test was strengthened to fetch metadata after the
second boot as well as before reboot and verify its persistent disk marker.
An initial launch selected a QEMU build lacking `vfio-user-pci` and failed
preflight; the vfio-user-capable build passed. The guest used mediated NVMe
and virtio networking, with two DHCP acknowledgements and two metadata
requests. The source disk and firmware templates remained unchanged.

The NetBSD x64 Azure VMBus recheck used the Bazel TCG bundle on a Linux/ARM64
host. The guest expanded its private root, rebooted, wrote a resource-disk
marker, rebooted again, retrieved the same Azure VM ID, read the marker, and
completed acknowledged VMBus shutdown through Hyper-V S5. The source image
was unchanged. The full run took about seven minutes and used one vCPU.

Finally, Debian 12 ARM64 passed authenticated EC2 EBS/ENA and GCE
NVMe/gVNIC provisioning and same-instance reboot checks with mediated DMA.
Together with the Azure Debian result and the NetBSD results above, the
six provider/OS boot combinations were demonstrated. The milestone was
marked complete for these concrete configurations, not for all architectures,
images, or hardware behaviors. The tracked goal elapsed time was about three
days and 23 hours, including time between runs and continuation turns.

| Provider | Linux evidence | NetBSD evidence |
| --- | --- | --- |
| EC2 | ARM64 Debian, independent EBS/ENA, provisioning and reboot | x64 NetBSD, independent EBS/ENA, login, metadata and restarts |
| GCE | ARM64 Debian, independent NVMe/gVNIC, provisioning and reboot | ARM64 NetBSD, independent NVMe and virtio-net, metadata across reboot |
| Azure | ARM64 Debian, VMBus root/network and authenticated provisioning, separate EFI volume | x64 NetBSD, VMBus root/resource disks and network, reboot and shutdown |

**Lesson:** record the input, architecture, accelerator, actual devices,
assertions, and source integrity for each matrix cell. A failed preflight is
not a guest failure; a test-helper cancellation after a guest succeeds is not
evidence that the emulated hardware failed.

## 14. Durable priorities and remaining limits

- Keep the user's constraint against referring to GPL code when carrying out
  future implementation work; use appropriately permitted specifications and
  independently developed project code.
- Preserve the difference between a guest login, driver attachment, I/O,
  provider metadata, provisioning, and full cloud fidelity. Do not generalize
  the six successful cells to every distribution, architecture, or backend.
- Azure x64 TCG remains single-vCPU in the public runner. The SMP wakeup,
  memory, device-state and lifecycle questions need a properly synchronized
  backend and repeatable controls, not an intrusive stop/resume workaround.
- Azure ARM64 TCG still uses a separate firmware boot volume and has bounded
  lifecycle and configuration support. NetBSD ARM64 VMBus boot is unverified;
  Ubuntu ARM64 cloud-init completion remains unresolved for the tested image.
- NetBSD GCE gVNIC driver support has not been demonstrated. The passing GCE
  NetBSD configuration uses a supported virtio network path.
- Nitro's observed disabled-BSP IPI-drop behavior is not implemented as a
  general emulator feature. The UEFI chainloader and APIC interception have
  the explicit experimental boundaries described above.
- Mediated DMA is experimental and limited to the documented device and TCG
  configurations. Direct external shared-memory writes have a demonstrated
  translated-code coherency hazard. Maintain failure fences and mapping
  lifetimes when changing either transport.
- Real guest tests can take minutes, especially when a guest expands a disk,
  waits for services, or reboots. Reuse a live test process, capture bounded
  diagnostics, and distinguish guest progress from completed assertions.
  Avoid repeating an expensive test merely because output polling timed out.
- Prefer small, explicit milestones and surface blockers and test scope early.
  The earlier work accumulated long compatibility investigations without a
  clear enough progress view; the user explicitly asked why it was taking so
  long. Update the matrix as evidence changes and avoid treating additional
  experimental exploration as a prerequisite for a narrower completed goal.

For detailed commands, environment variables, individual diagnostic outcomes,
and implementation history, consult the source topic documents in [INDEX.md](./INDEX.md), [README.md](../../../README.md),
[docs/index.md](../../../docs/index.md), [docs/hardware/vmbus.md](../../../docs/hardware/vmbus.md), [docs/development/build.md](../../../docs/development/build.md), and the relevant
integration tests. Historical observations may be superseded: later work
sometimes narrowed an earlier "not yet demonstrated" statement.
