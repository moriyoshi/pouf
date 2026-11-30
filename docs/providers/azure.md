# Azure

This page covers the Azure profile of `pouf run` and `pouf check`, the native
VMBus heartbeat scope, and the separate `pouf msvm` (ARM64 KVM) and
`pouf msvm-x64` (x64 TCG) runners. The generic and Azure-identified NVMe root
disks of the QEMU runner are described in
[Provider devices](../hardware/provider-devices.md#generic-nvme-azure-nvme-and-virtio-scsi-roots),
VMBus internals in [VMBus](../hardware/vmbus.md), and the opt-in Azure
guest tests in [Tests](../testing/tests.md#azure-x64-msvm-tests).

## Verify Azure cloud-init provisioning

Azure currently supports a bounded Linux cloud-init profile:

```sh
bin/pouf check \
  --profile azure --verify-provisioning --ssh-user debian \
  --arch arm64 --boot uefi --accel tcg \
  --firmware-code /usr/share/AAVMF/AAVMF_CODE.fd \
  --firmware-vars /usr/share/AAVMF/AAVMF_VARS.fd \
  --user-data cloud-config.yaml \
  --assert-command 'systemctl is-active my-service' \
  --timeout 5m disk.qcow2
```

Install `xorriso` on the host to generate provisioning media. The profile supplies
Microsoft SMBIOS identity, a per-run VM UUID and the Azure chassis detection
tag. It attaches a read-only ISO with `ovf-env.xml` through a virtio SCSI CD-ROM.
The OVF has Azure's provisioning namespaces, hostname, admin username, disabled
password authentication, and base64 custom data. `--user-data` is limited to
64 KiB before encoding; it is delivered through the OVF and never served by
IMDS. `--azure-user-data FILE` (Azure metadata only, at most 64 KiB) sets
Azure's separate IMDS user data: `compute.userData` in the instance JSON and
`GET /metadata/instance/compute/userData?api-version=2021-01-01` or newer with
`format=text`, both base64-encoded. Without it the property is an empty string.
IMDS leaf queries require `format=text`, as on Azure. SSH public keys,
including the ephemeral verification key, are delivered through IMDS.
Cloud-init may create the `--ssh-user` account from the OVF; the guest must
provide Python 3, SSH, and root or passwordless sudo access for verification.
For observation-only runs the OVF admin user defaults to `pouf`.

The private network supplies DHCP option 245 and a host route for WireServer
at `168.63.129.16:80`, and advertises that address for the local DNS service.
It also serves Azure IMDS at `169.254.169.254:80`.
Neither address is assigned to a host interface. Egress remains denied.

The opt-in platform DNS check of `TestAzureCloudInit` is listed in
[Tests](../testing/tests.md#azure-x64-msvm-tests).

Implemented protocols:

- A static subset of instance and network IMDS, nested fields, JSON and text
  leaf values; API versions `2018-02-01`, `2019-06-01`, `2020-09-01`,
  `2021-02-01`, `2021-08-01`, and `2025-04-07`. Requires `Metadata: true` and
  rejects forwarded requests. The subset does not implement every field or
  endpoint of those versions, including IMDS user data. The unversioned
  `/metadata/versions` endpoint lists the versions available for this subset.
- WireServer version discovery and a minimal goal state using protocol
  `2012-11-30`, followed by matching `Ready` or `NotReady` health reports.
  Reports must match the container, VM and incarnation after a goal-state fetch.
- OVF-based cloud-init configuration and IMDS public-key delivery, without
  encrypted certificate transport.

An `azure-provisioning` pass requires the native Azure datasource to report
the attached optical seed (`/dev/sr0`), matching SMBIOS/instance identity, a
matching fabric Ready report, completed current-boot cloud-init without reported
errors, authenticated key delivery, and any supplied serial/workload assertions.
A fabric Ready report alone does not establish completed provisioning;
cloud-init can send it before its final stage. The latest fabric state must be
Ready; earlier NotReady reports remain visible as history. Missing fabric or
optical evidence prevents a pass.

This subset has passed on an unchanged Debian 12 ARM64 genericcloud image with
cloud-init 22.4.2 under QEMU TCG/AAVMF, including a deliberately failed workload.
It does not establish WALinuxAgent daemon or extension compatibility, Hyper-V
device support, resource-disk initialization, Windows provisioning, credentials,
attestation, or broader Azure fabric behavior. Those remain coverage gaps in
the report. Cached-image reprovisioning remains unsupported in this generic
Azure runner; the separate x64 MSVM TCG runner supports the check described in
[`pouf msvm` (ARM64 KVM) and runner lifecycle checks](#pouf-msvm-arm64-kvm-and-runner-lifecycle-checks). Azure is
available through integrated `run`/`check`; standalone metadata fixtures
currently support EC2 and GCE.

VMBus hardware is a separate milestone. The Go core implements protocol 3.0
negotiation, channel lifecycle, fragmented GPADLs and shared rings, with protocol
and fuzz tests. A bounded delivery adapter and heartbeat VSP also pass tests
with NetBSD-format responses in simulated rings. These components
now also have an optional [QEMU native VMBus bridge](../../contrib/qemu/README.md)
with C ABI and header compile checks. Guarded runner integration is available through
`--verify-vmbus-heartbeat`; native KVM acceptance remains pending. Ordinary
Azure provisioning runs retain `vmbus-transport: unsupported` and use virtio.
See [the VMBus design and adapter contract](../hardware/vmbus.md) for the transport,
native heartbeat validation and the remaining device acceptance gates.

An initial single-LUN StorVSP controller and `pouf-hv-scsi` QEMU shim are now
implemented for manual secondary-disk bring-up. They support bounded SCSI
discovery and disk I/O, write protection, FUA and cache flushes. Go, native C
archive/pump, NetBSD-format storage and QEMU header checks pass; **native
`hv_storvsc` guest acceptance remains pending**. See the
[storage setup and limits](../../contrib/qemu/README.md#synthetic-storage-bring-up)
before using this experimental device.

The Azure QEMU profile reports the observed Hyper-V UEFI product version in
SMBIOS so guests can recognize the synthetic machine identity. This identity
does not establish that VMBus storage, networking, or other Hyper-V services
are available in the QEMU profile.

## Verify native VMBus heartbeat (experimental)

The optional QEMU 8.2.2 extension can now be selected through the runner.
This scope requires **Linux/amd64 KVM**, an amd64 Linux image with native
`hv_vmbus`/`hv_utils`, and the explicitly built QEMU executable described in
[the bridge build guide](../../contrib/qemu/README.md). It also requires host
`xorriso` for Azure provisioning media.

```sh
bin/pouf check \
  --profile azure --arch amd64 --boot bios --accel kvm \
  --qemu-binary /path/to/qemu-build/qemu-system-x86_64 \
  --verify-vmbus-heartbeat --ssh-user debian \
  --timeout 5m disk.qcow2
```

`--verify-vmbus-heartbeat` implies Azure provisioning verification and selects
the `azure-vmbus-heartbeat` scope. The runner checks the pinned QEMU version and
both required device capabilities before creating an overlay, records the
executable's resolved path and SHA-256, enables Hyper-V CPU features, and attaches
the native bridge and Go heartbeat device. A stock or incompatible executable
cannot silently fall back to a virtio-only result.

A pass requires all ordinary Azure provisioning checks, plus:

- The native QOM heartbeat property and a running VM.
- The expected heartbeat interface/instance GUIDs reported through the
  authenticated guest's sysfs, bound to `hv_utils`.
- Advancing guest heartbeat reply counts, sequence and virtual timestamps
  observed through QMP within one channel generation.
- The same guest boot/device/driver after that progression, followed by a final
  running-state and heartbeat consistency check.

Host-created offers, open channels, negotiation-only states and static
`Alive: true` snapshots cannot satisfy this scope. Missing drivers, unsupported
hosts/builds, failed native services, stopped VMs, reopened channels, malformed
states and stale/regressing evidence prevent a pass. Failure evidence is retained.

This verifies the bus/heartbeat subset while storage and networking still use
virtio. StorVSP, NetVSP, resource disks, native reboot and complete Azure hardware
compatibility remain outside this scope. Reboot and reprovisioning verification
are unavailable for this Azure path. The new scope has protocol, QMP, probe and failure tests;
**a full native x86 KVM acceptance run remains pending** on this ARM64 host.

`--qemu-binary` is also available for other profiles. It selects one executable
path or command name, with normal argument handling; it does not accept a shell
command line. Relative executable paths are resolved before entering the private
run directory.

## VMBus QEMU builds

To build the QEMU extension for VMBus, use the new
[Bazel build targets](../development/build.md). On Linux/x86-64:

```sh
bazel test //:vmbus_tests
bazel build //:qemu
```

The bundle is in `bazel-bin/contrib/qemu/qemu` and includes `qemu-img` and
firmware. `bazel build //:qemu_tcg` also works on Linux/ARM64 for ordinary x86
TCG builds; that target does not provide VMBus guest support.
`bazel build //:qemu_api_check` checks both VMBus shims against QEMU
and the Bazel-built Go ABI on Linux/ARM64 as well as x86-64.
The experimental `//:qemu_hyperv_tcg` target implements a Hyper-V CPU interface
and software SynIC, with booted x86 message/event and reset probes. VMBus device
integration and Linux driver acceptance under TCG remain pending. See [its supported subset](../../contrib/qemu/tcg/README.md).

## Azure ARM64 TCG mode

The experimental Azure ARM64 TCG mode in `pouf check` offers a VMBus
StorVSP disk and NetVSP network device on Linux/ARM64. Firmware boots from a
separate virtio EFI-only volume, so this does not establish firmware boot from
StorVSP. It requires one vCPU, 1024 MiB RAM, isolated networking and the
project's plugin-capable ARM64 QEMU build. Guest reboot, migration and multiple
vCPUs are not supported in this mode. Device
discovery and a serial login alone do not prove that the guest mounted its
root through StorVSP; inspect the guest's mount and driver output as well.

For a Debian-style ARM64 image with an ext4 root in a GPT partition, a separate
EFI partition and the required boot files, the runner can prepare the boot
volume automatically. It needs `qemu-img`, `sfdisk`, `sgdisk`, `debugfs`,
`dd`, `mcopy` and `mmd`, plus temporary disk space for a private copy of the
root partition and boot files. The source image is not modified.

```sh
bazel build //:qemu_plugin_arm64_tcg //internal/qemu/testdata:arm64_hvc_tcg_probe.so
bin/pouf check --profile azure --provider-hardware --arch arm64 --accel tcg --cpus 1 --memory 1024 \
  --qemu-binary "$PWD/bazel-bin/contrib/qemu/qemu_plugin_arm64_tcg/bin/qemu-system-aarch64" \
  --azure-arm64-tcg-plugin "$PWD/bazel-bin/internal/qemu/testdata/arm64_hvc_tcg_probe.so" \
  --azure-arm64-tcg-auto-efi \
  --firmware-code /path/to/AAVMF_CODE.fd --firmware-vars /path/to/AAVMF_VARS.fd \
  --expect-serial 'login:' --verify-guest-network --timeout 5m guest.qcow2
```

The runner copies the guest disk before exposing it to StorVSP, writes firmware
variables and the boot volume to disposable files, and checks the source disk's
digest after the run. Automatic preparation requires a single matching kernel
and initramfs and one Debian or Ubuntu EFI loader; use
`--azure-arm64-tcg-kernel-version` or `--azure-arm64-tcg-efi-vendor` to select
among multiple candidates. It constructs a boot command line with the root
PARTUUID and `console=ttyAMA0`; original guest boot arguments are not preserved.
The root is selected automatically when exactly one GPT partition has a
Linux filesystem or ARM64 Linux root type. If there are multiple candidates
or the root uses another type, select it with, for example,
`--azure-arm64-tcg-root-partition 2`.
Use `--azure-arm64-tcg-kernel-args 'quiet systemd.log_level=info'` to append
additional unquoted kernel arguments. Values must be simple ASCII tokens;
quoting, shell-style expansions and control characters are not supported.
An appended argument may override an earlier kernel argument, including the
generated root or console settings.
Alternatively, use `--azure-arm64-tcg-efi-boot` with a separately prepared raw
EFI-only volume. Its GPT layout is checked, but the runner cannot infer which
filesystem the guest actually mounted. Debian 12 completed the authenticated
check with automatic preparation. An Ubuntu 22.04 Azure image also booted with
automatic preparation, mounted its VMBus root, reached login, and passed the
guest network check. A separate Ubuntu run with a manually prepared EFI volume
reached SSH, but cloud-init did not finish within 12 minutes. NetBSD is
unverified in this mode.
For a compatible cloud-init image, add `--verify-provisioning --ssh-user debian`
to verify Azure datasource selection, the instance identity, fabric readiness,
and authentication with a temporary key. Repeat `--assert-command` to check
guest behavior such as the root mount; for example,
`--assert-command 'test "$(findmnt -n -o SOURCE /)" = /dev/sda1'`. This
authenticated provisioning path passed with the tested Debian 12 image.

## `pouf msvm` (ARM64 KVM) and runner lifecycle checks

The experimental `pouf msvm` Linux/ARM64 KVM command can boot Azure guests with
native VMBus storage and networking using source-built firmware or the pinned
published MSVM release built with `//:msvm_arm64_firmware`. The ARM64 runner
reports an advisory `guest_diagnostics` entry when NetBSD reports an
unconfigured VMBus ACPI device and an unknown boot device. See
[pouf-msvm](../../cmd/pouf-msvm/README.md) for its checks, their limits, and the
tested unchanged Debian ARM64 image. Provisioning verification does not require
serial output; it checks cloud-init over the synthetic network. The
`--disk-size-mib` option grows its private OS disk before launch; guest partition
and filesystem growth remain separate. The x64 runner supports the same option.
With `pouf msvm-x64 --allow-guest-reboot`, serial and authenticated provisioning checks can continue through
up to three guest-requested reboots. Each reboot starts a fresh QEMU/VMBus
instance with the private OS and optional resource disks, Azure VM ID, fabric
state and provisioning SSH identity preserved; the result reports `guest_reboots`. Fabric counters include
reports across boots, while network counters describe the final boot. It can
also verify a graceful shutdown after the checks finish and can use the
independent worker. Without the flag, an x64 guest
reboot during a disk-growth run is reported as `guest_reboot_requested` and
the run stops.
Debian 12 and NetBSD 11.1 x64 guests have both completed reboot, resource-disk
persistence and verified shutdown checks under TCG.
For an Azure cloud-init image, `pouf msvm-x64 --verify-reprovisioning` first
verifies provisioning and a graceful shutdown, captures the private OS disk,
then boots it as a new VM with a new Azure identity and SSH key. For example:

```sh
pouf msvm-x64 --bundle /path/to/msvm_x64_tcg_bundle --image image.raw \
  --verify-reprovisioning --reprovision-user-data second-cloud-config.yaml \
  --assert-reprovision-command 'test -f /var/lib/my-second-boot-marker' \
  --timeout 20m
```

The second user-data file and assertion are optional; without replacement
user data, the original data is supplied again. The JSON result contains both
instance results and requires distinct VM, SMBIOS and kernel boot IDs. Pouf
does not clean provisioning caches or remove old guest SSH keys. A resource
disk is newly created for the second VM. This check has passed with a Debian
12 x64 TCG guest, including a run that used the independent worker, rebooted
the first instance and checked resource-disk isolation. It does not establish
compatibility with other images or Azure agents.
The optional `--time-sync` flag offers the Hyper-V time-synchronization service and reports
guest replies without claiming that the guest clock was adjusted. A bounded
Ubuntu guest test compared the Hyper-V PTP clock with host UTC from the local
metadata service; it does not establish long-term accuracy.
With `--verify-provisioning`, `--verify-shutdown` requests a graceful VMBus
shutdown and verifies both the guest acknowledgement and the KVM power-off.
If the guest does not answer the shutdown request within the service's
10-second request timeout, the ARM64 run fails at once with `shutdown_error`
set instead of waiting for `--timeout`; a reply that arrives later is counted
in `shutdown.late_replies` and is not an acknowledgement. `pouf msvm-x64`
still waits for its deadline.
When a serial marker is supplied, `--verify-guest-network` also requires a
subsequent ICMP echo reply from the isolated guest at `10.0.2.15`. A timeout
can mean that the guest blocks ICMP or uses a different address.

## Two-vCPU x64 diagnostic

A separate test-only two-vCPU Azure x64 diagnostic has booted NetBSD 11.1
with both CPUs online and reached gateway and metadata services. Its shared
plugin state is not yet safe for general SMP use. The public runner remains
single-vCPU.

The shared-RAM SMP probe variables are listed in
[Tests](../testing/tests.md#azure-x64-msvm-tests).

## `pouf msvm-x64` (x64 TCG)

The experimental `pouf msvm-x64` command checks a serial marker using x64
MSVM firmware, StorVSP and NetVSP under TCG on Linux. Build the combined
QEMU, diagnostic plugin and pinned Microsoft firmware bundle with
`bazel build //:msvm_x64_tcg_bundle`:

```sh
pouf msvm-x64 --image /path/to/disk.raw \
  --bundle "$PWD/bazel-bin/contrib/msvm/msvm_x64_tcg_bundle" \
  --expect-serial 'login:' --verify-guest-network --timeout 5m
```

The bundle includes the firmware notice and QEMU data. It also carries pouf's
`LICENSE-MIT` and `LICENSE-APACHE`, QEMU's `COPYING`, `COPYING.LIB` and
`LICENSE` (as `QEMU-*`) from the pinned source archive, and a `NOTICE` naming
each component's license and the QEMU source URL and SHA-256. Its manifest detects
accidental replacement of QEMU, the plugin or firmware; it does not
authenticate an untrusted bundle. The runner:
- compares the firmware bytes it loads with the manifest (`firmware_sha256`);
- copies the plugin, checks that copy against the manifest and records
  `plugin_sha256`. On Linux the copy is a sealed in-memory file that QEMU loads
  through an inherited descriptor (`plugin_copy: sealed-memfd`), so `TMPDIR`
  mount options do not matter. Otherwise it is a private run-directory copy,
  and a `noexec` directory is rejected before QEMU starts;
- digests the QEMU executable it opens, checks it against the manifest and, on
  Linux, starts QEMU from that descriptor (`qemu_sha256`, `qemu_executed_from`);
- records a canonical manifest digest of the `-L` data directory
  (`qemu_data_sha256`, `qemu_data_entries`: directories, regular files and
  symbolic-link targets, without following links);
- after QEMU exits, re-checks the executable and the data directory, and fails
  the run if either changed (`qemu_unchanged`).

QEMU still opens data files by path, so only changes that persist are
detected, and the manifest does not record a data-directory digest yet.

The QEMU executable is built for the local
host and can depend on system or SDK libraries. Build prerequisites and
nonstandard SDK paths are described in [contrib/qemu/README.md](../../contrib/qemu/README.md).
The existing `--firmware`, `--qemu`, `--qemu-data` and `--plugin` options remain
available as an alternative; they cannot be combined with `--bundle`.

### Independent worker

For an experimental alternative to the bounded idle callback, add
`--independent-worker`. It uses one vCPU, 2 GiB of shared RAM, synthetic
storage and a separate VMBus worker; `--nvme-boot` cannot be combined with it.
It injects interrupts through QEMU's qtest interface, which is intended for
testing, and does not make overlay transitions or other device DMA generally
safe. Shared guest-memory writes also bypass QEMU's code-cache invalidation:
an x86 TCG control reproduced execution of stale translated instructions after
such a write, including after the guest executed CPUID. This control does not
prove an Azure guest failure, but the worker uses the same kind of shared-memory
write and the risk applies even during the first boot. The JSON result includes
`shared_ram_coherency_warning` when the worker is selected. The result also
reports `independent_worker` and `external_interrupt_writes`;
the latter counts successful qtest writes, not guest interrupt acceptance.
The runner fails unless it observes the worker and at least one interrupt write. An
initial NetBSD run reported a plugin failure that did not recur in the logged
retries; its cause remains unresolved. With `--allow-guest-reboot`, each fresh
VM must show worker activity and an interrupt write before a reset can continue.
This does not provide in-process reset, pause, migration or general SMP support.

### Guest console, disks and memory

The guest must already use COM1 for its console. The x64 runner reports an
advisory in `guest_diagnostics` when a supported GPT/FAT16 or FAT32 EFI partition has
an ARM64 fallback loader but no x64 fallback loader. This is a bounded file
check: other boot paths and kernel architecture are not determined,
and the advisory does not change the run outcome. The CLI also prints the
advisory to standard error before starting QEMU. Pouf creates a private raw
disk copy, attaches a read-only Azure OVF CD-ROM using `xorriso`, supplies
isolated DHCP and Azure metadata, offers the Hyper-V KVP service, and checks that the source image remains
unchanged. Use `--user-data` for Azure custom data, `--ssh-key` for a public
key in metadata, and `--admin-user` to select the provisioning username.
Add `--nvme-boot` to use the experimental Q35 NVMe boot path while retaining
VMBus networking and services. It defaults to 2 GiB and supports 1, 2, 3, 4, 6
or 8 GiB with one vCPU. At 3, 4, 6 or 8 GiB, 2 GiB is below 4 GiB and the remainder
is above it; the bundled Q35 setup assigns the NVMe BAR below 4 GiB.
The serial-only Q35 machine disables QEMU's automatic devices and places the
NVMe controller at PCI address `00:02.0`.
It attaches the private image copy to a generic QEMU NVMe controller with the
model `MSFT NVMe Accelerator v1.0` and namespace 1. With
`--resource-disk-mib`, it also offers the disposable synthetic resource disk;
neither configuration offers a synthetic OS-disk placeholder. Rebuild the
VMBus plugin for the resource-disk combination and the 3/4/6/8 GiB layouts. This
reproduces neither the Azure NVMe PCI identity nor its complete storage or
interrupt behavior. The
path assumes the Q35 ECAM and BAR layout initialized by the bundled QEMU and
its firmware data; use the supplied QEMU build and MSVM firmware artifacts.
The Q35 ACPI configuration reserves the ECAM window as a motherboard resource.
Debian 12 completed Azure provisioning and NetBSD 11.1 reached login and
verified its NVMe root, gateway connectivity and metadata with this layout.
NetBSD's first font-cache initialization took over twelve minutes under TCG,
so allow a suitable `--timeout` for first boot.
On Linux, raw inputs use a filesystem copy-on-write clone when available;
otherwise Pouf converts them to a private sparse raw copy with `qemu-img`.
Other supported formats are converted. Preparation can require storage up to
the disk's full virtual size, and source integrity is checked either way.
Set `--provisioning-media=false` to omit the CD-ROM. A serial marker alone does not verify guest
provisioning. The experimental `--verify-provisioning` option generates a
one-run SSH key and checks current-boot cloud-init evidence, Azure identity,
fabric readiness, and private-network activity; repeat `--assert-command` to
add guest checks. It can be used without `--expect-serial` and requires
provisioning media. It has passed with an Ubuntu 22.04 Azure x64 image under
TCG, although first-boot snap seeding took several minutes and another run
timed out after 12 minutes. Choose a deadline appropriate for the image. This
path is limited to one vCPU and supports 1 GiB by default,
or 2, 3, or 4 GiB with `--memory-mib 2048`, `3072`, or `4096` respectively.
The NVMe boot path additionally supports 6 or 8 GiB with `--memory-mib 6144`
or `8192`.
Use `--resource-disk-mib 256` to attach a separate, initially empty and
disposable 256 MiB StorVSP resource disk. The report records whether the disk
was opened or written. Enabling it also selects Azure-style instance IDs for
both the OS and resource disks, which changes their VMBus-derived paths. The
x64 backend advertises bounded discard when the host filesystem passes a
separate hole-punch probe; the report records the capability and resource
discard activity. For a synthetic OS disk, the report also records whether
discard is supported and whether a discard was observed; those fields do not
describe the separate generic NVMe boot path.

Opt-in synthetic-disk trim and MODE SENSE guest tests are listed in
[Tests](../testing/tests.md#azure-x64-msvm-tests).

### Hyper-V services

The x64 runner uses experimental SynIC and idle
handling and does not implement pause, reset or migration. Add `--verify-kvp`
to require guest acknowledgements for a temporary KVP set and delete; this
requires a working guest KVP daemon and does not verify guest-side readback.
The optional `--verify-guest-network` waits for a fresh echo reply after the
serial marker; its JSON result separately records whether the check was
requested and verified. Guests with an ICMP firewall or a different address
may time out even when other network traffic works.
Add `--time-sync` to offer the experimental Hyper-V time synchronization
service. It sends an initial UTC synchronization request and periodic samples;
the guest decides whether to adjust its clock. The JSON result reports whether
the service was configured and whether a guest replied. A reply alone does not
verify the guest's clock or continued synchronization. The existing TCG idle
and lifecycle limits also apply to this service. With the service enabled,
NetBSD 11.1 and Debian 12 guests each replied during their Azure x64 TCG boot;
the NetBSD guest also reported the time-sync driver attached. A Debian guest
test compared its Hyper-V PTP clock with host UTC using the local metadata
service; it does not establish long-term accuracy.
The x64 JSON report also records the number of heartbeat reply observations and
the host-monotonic span between the first and last observation. These cover the
whole run and do not guarantee uninterrupted heartbeat delivery; they require a
current VMBus plugin build.

The sustained heartbeat test and the other `TestAzureCloudInit` variables
are listed in [Tests](../testing/tests.md#azure-x64-msvm-tests).

After a heartbeat timeout, the adapter retries with a fresh transaction and
requires a timely reply before reporting liveness again. It validates and
retires overdue replies without treating them as proof of current liveness.
Up to 32 overdue transactions are retained; at that bound retries pause until
an overdue reply arrives or the guest reopens the channel. Other VMBus devices
continue running.
`--shutdown-service` offers the experimental Hyper-V shutdown service and
reports whether the guest negotiated it. `--verify-shutdown` also requests
shutdown after the configured observations and requires both a VMBus reply and
a guest power-off indication. It accepts a guest-originated QMP shutdown event
or a write requesting S5 to the fixture's emulated Hyper-V PM1 control register.
For the latter, the runner stops QEMU and reports `power_off_source` as
`hyperv-pm-s5`; this is distinct from a native QMP event. Debian 12 and NetBSD
11.1 both acknowledged the request and reached S5 in this configuration.
The PM model covers the control register and S5, not hibernation or reset.

### Serial input and network lifecycle

For prepared guests, repeat `--serial-send-after` and `--serial-send` to send
ordered inputs after literal prompts; the final serial assertion is armed only
after all inputs have been sent. Choose a marker that cannot be produced by
the terminal echoing a command. A reported VMBus plugin failure, nonzero exit
code, or termination by a signal other than the runner's SIGKILL fails the
check even if the marker was observed. Reported isolated-network errors also
stop the run; normal network shutdown after the marker does not count as an
error.
NetBSD 11.1 and Debian 12 guests have also recovered gateway and metadata
traffic after cycling their synthetic network interface under this x64 TCG
runner. That checks interface down/up, not a VMBus channel reopen or VM reset.
The JSON result records NetVSP backend opens, closes and ordered reopens observed
in plugin output; these counters are evidence of backend lifecycle events,
not a standalone guest networking check.
An additional Debian guest test unbound and rebound `hv_netvsc`, observed a
backend reopen, and recovered gateway and metadata traffic. It does not test a
VM reset or remove the idle-wakeup limitation.
See [the x64 firmware build notes](../../contrib/msvm/README.md#x64-firmware-investigation).
