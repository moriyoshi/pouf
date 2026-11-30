# Pouf

Local cloud-image validation, written in Go.

Pouf inspects disk images, boots disposable QEMU overlays, and observes guest
behavior. Each run now has a private IPv4 network with DHCP, local DNS, optional
SSH forwarding, and synthetic EC2, GCE or Azure metadata at `169.254.169.254`.
For GCE with metadata enabled, DHCP advertises that address for DNS and includes
`google.internal` in the search list. The resolver also answers the unqualified
`metadata` name for guests that ignore the DHCP search list. It answers fixture
names only; it does not resolve public or project-specific names.

Several VMs can share one emulated provider VPC on the same host. `pouf
cluster` runs them together, and `pouf network` keeps an overlay running for
separately started runs to join. See [Overlay networks](#overlay-networks-multiple-vms).

For the ordinary QEMU runner, `--disk-size-mib` can grow the disposable disk
to a specified capacity. It cannot shrink the source and does not modify the
source image. The guest must resize its partition and filesystem itself; GPT
backup relocation may be needed before the partition can grow. The report's
`guest_disk_size_bytes` records the capacity presented to the guest.
Use `--allow-guest-reboot` if the guest's growth procedure reboots the VM.

**Host and internet egress are denied by default.** `--egress public` opts a run
or overlay into relayed TCP/UDP egress; see [Egress](#egress). EC2, GCE and Azure profiles supply synthetic
SMBIOS identity and can verify cloud-init completion over SSH. Experimental
provider-specific paths include Nitro EBS and ENA, GCE gVNIC, and Azure VMBus
storage and networking; their supported guests and limitations are described
below. GCE also has a separate direct guest-agent scope for account/key
delivery and service readiness. Provider hardware fidelity, Google's plugin/OS
Login environment, Azure WALinuxAgent behavior, and the native
Virtualization.framework backend remain unfinished. A passed serial assertion
establishes only the supplied expression; provisioning verification has its
own explicit scope.

See [ARCHITECTURE.md](.agents/docs/ARCHITECTURE.md) for the architecture,
[TODO.md](.agents/docs/TODO.md) for remaining work, and the
[long-term memory index](.agents/docs/LTM/INDEX.md) for detailed evidence.
VMBus hardware support is in development; the Go protocol core, delivery
adapter, heartbeat VSP and remaining guest transport/device work are described
in [docs/VMBUS.md](docs/VMBUS.md).

## Requirements and build

- Go 1.26 or newer (required by the pinned gVisor netstack dependency).
- `qemu-img` and QEMU 7.2 or newer with the `stream` network backend.
- `qemu-system-x86_64` or `qemu-system-aarch64` for the guest ISA.
- Compatible firmware code and variable-store templates for UEFI guests.
- `xorriso` for the Azure profile's optical provisioning media.

```sh
go build -o bin/pouf ./cmd/pouf
go test ./...
go vet ./...
```

The main CLI can also be built with `bazel build //:pouf`; its executable is
`bazel-bin/cmd/pouf/pouf_/pouf`. The emulator and guest firmware are built or
selected separately, as described in [Bazel build targets](docs/BUILD.md).

To build the QEMU extension for VMBus, use the new
[Bazel build targets](docs/BUILD.md). On Linux/x86-64:

```sh
bazel test //:vmbus_tests
bazel build //:qemu
```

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

The experimental `pouf msvm` Linux/ARM64 KVM command can boot Azure guests with
native VMBus storage and networking using source-built firmware or the pinned
published MSVM release built with `//:msvm_arm64_firmware`. The ARM64 runner
reports an advisory `guest_diagnostics` entry when NetBSD reports an
unconfigured VMBus ACPI device and an unknown boot device. See
[pouf-msvm](cmd/pouf-msvm/README.md) for its checks, their limits, and the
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

A separate test-only two-vCPU Azure x64 diagnostic has booted NetBSD 11.1
with both CPUs online and reached gateway and metadata services. Its shared
plugin state is not yet safe for general SMP use. The public runner remains
single-vCPU.
The opt-in guest tests can set `POUF_TEST_MSVM_X64_SMP_SHARED_RAM=1` with
`POUF_TEST_MSVM_X64_SMP_PROBE=1` and 2048 MiB to use shared-RAM atomics for
SynIC words under multi-threaded TCG. While the BSP is inside its bounded idle
callback, an AP hypercall can wake its poll through a coalescing nonblocking
pipe. This cannot wake a BSP after the callback has returned. The probe still
has unsynchronized page overlays, DMA and idle wakeups; it does not establish
general SMP safety. The plugin rejects page collisions between SynIC,
hypercall and VP-assist overlays, but this does not quiesce vCPUs or DMA.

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
nonstandard SDK paths are described in [contrib/qemu/README.md](contrib/qemu/README.md).
The existing `--firmware`, `--qemu`, `--qemu-data` and `--plugin` options remain
available as an alternative; they cannot be combined with `--bundle`.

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
An opt-in Debian 12 test trims a bounded range of the disposable synthetic
root filesystem and checks a file afterward. Set
`POUF_TEST_MSVM_X64_SYNTHETIC_ROOT_TRIM=1`,
`POUF_TEST_MSVM_X64_PROVISION_IMAGE` to the cloud image, and the firmware,
QEMU, data and plugin paths used above, then run
`go test ./internal/msvmx64 -run '^TestAzureAuthenticatedProvisioning$' -count=1 -timeout=14m`.
The test requires an ext4 root and host hole-punch support.
Set `POUF_TEST_MSVM_X64_MODE_SENSE=1` with the same image and artifact paths
to exercise current, changeable and default MODE SENSE page controls on the
synthetic boot disk using guest SG_IO. Add
`POUF_TEST_MSVM_X64_MODE_SENSE_SAVED=1` to test saved values; this currently
fails because SG_IO reports success for a command the model rejects.
Add `POUF_TEST_MSVM_X64_SCSI_TRACE=1` to capture guest SCSI completion
tracepoints during that diagnostic when tracefs is available.
It uses experimental SynIC and idle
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
current VMBus plugin build. The opt-in `POUF_TEST_MSVM_X64_SUSTAINED=1` guest
tests exercise repeated metadata requests and require observed heartbeat
replies spanning at least a minute.
The optional `TestAzureCloudInit` accepts `POUF_TEST_MSVM_X64_CLOUD_TIMEOUT`
for slower images. Set `POUF_TEST_MSVM_X64_DISCINFO_QUERY=1` to issue
READ DISC INFORMATION and READ TRACK INFORMATION from the Debian guest against
its synthetic optical device and verify short and full responses. The companion
`POUF_TEST_MSVM_X64_CHECK_DISCINFO=1` also rejects a logged command failure;
absence of that log alone does not prove the guest issued the command.
`TestAzureAgentIMDS` separately checks the Azure Linux
Agent's compute metadata request; set `POUF_TEST_MSVM_X64_AGENT_IMAGE` and the
same x64 firmware, QEMU and plugin paths used by the other guest tests.
With `TestAzureCloudInit`, set `POUF_TEST_MSVM_X64_RESOURCE_DISK=1` to verify
the resource disk and add `POUF_TEST_MSVM_X64_RESOURCE_TRIM=1` to require a
guest trim and host-observed discard.
Set `POUF_TEST_MSVM_X64_CHECK_GPE=1` to require clean initialization of the
MSVM GPE register block in the Debian serial log. The experimental register
subset does not generate GPE or SCI events.
Set `POUF_TEST_MSVM_X64_TRACE_IMDS_VERSION=1` to log sanitized API versions
and header classifications during the x64 boot and cloud-init tests.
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
See [the x64 firmware build notes](contrib/msvm/README.md#x64-firmware-investigation).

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

The Azure QEMU profile reports the observed Hyper-V UEFI product version in
SMBIOS so guests can recognize the synthetic machine identity. This identity
does not establish that VMBus storage, networking, or other Hyper-V services
are available in the QEMU profile.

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
Set `POUF_TEST_NVME=1` with the EC2 provisioning integration test to check
NVMe enumeration and guest provisioning on a prepared cloud-init image.

For an explicit provider-hardware check, use `--provider-hardware` together
with `--profile ec2` or `--profile gce`. EC2 selects Nitro EBS and ENA; GCE
selects gVNIC and the GCE-identified virtio-SCSI disk described below. If guest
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

The opt-in x86-64 NetBSD EBS/ENA test uses `POUF_EBS_NETBSD_IMAGE`,
`POUF_PLUGIN_QEMU`, `POUF_EBS_UEFI_CODE` and `POUF_EBS_UEFI_VARS`, and
runs with `go test ./internal/qemu -run '^TestEC2VFIONetBSDRunnerBoot$' -v`.
Set `POUF_EBS_NETBSD_LINKLOCAL_DNS=1` with the NetBSD test to check the
link-local resolver over UDP and TCP. The separate Debian test
`TestEC2VFIOLinkLocalDNS` uses `POUF_EBS_LINKLOCAL_DNS=1`,
`POUF_EBS_ROOT_IMAGE` and `POUF_CLOUD_INIT_USER`, together with the QEMU and
UEFI variables above.
Set `POUF_EBS_NETBSD_ENA_CYCLES` from 1 through 10 to restart ENA and check
both gateway and EC2 metadata access after each cycle. The fixture reinstalls
its metadata route after each restart, so this does not verify automatic route
recovery by the guest.
Set `POUF_EBS_NETBSD_NITRO_CHAIN` to a chainloader built with
`python3 contrib/qemu/build-nitro-uefi-chain.py --trace /path/to/chain.efi`
to require its post-handoff marker during the same boot. This experiment sets
the BSP LAPIC handoff state but does not implement Nitro's IPI-drop behavior.
For this NetBSD x86-64 guest, `POUF_EBS_NETBSD_APIC_TRACE=1` additionally
uses the read-only QEMU plugin to require a sampled BSP enable, INIT and SIPI
sequence and two online CPUs. The trace is bounded and may stop observing later
execution; its memory callbacks do not provide an atomic APIC snapshot.

The opt-in ARM64 runner tests use `POUF_EBS_ARM64_IMAGE` for a Debian
cloud image, `POUF_EBS_NETBSD_ARM64_IMAGE` for a NetBSD live image,
`POUF_PLUGIN_QEMU_ARM64` for the vfio-user-capable QEMU binary, and
`POUF_EBS_ARM64_UEFI_CODE` and `POUF_EBS_ARM64_UEFI_VARS` for AAVMF.
Set `POUF_CLOUD_INIT_USER` for the Debian image. Run
`go test ./internal/qemu -run 'TestEC2VFIO.*ARM64.*RunnerBoot' -v`; set
`POUF_EBS_ARM64_SMP=1` to include the additional four-vCPU cases, or
`POUF_EBS_ARM64_EIGHT=1` for the eight-vCPU Debian ENA queue check. These tests
make disposable disk copies and can require several minutes and substantial
free disk space.
Set `POUF_EBS_ARM64_ENA_DISTRIBUTION=1` with the eight-vCPU option to check
that metadata responses reach all eight ENA receive queues.
Set `POUF_EBS_ARM64_MTU_9001=1` for a 9001-byte unfragmented Debian echo, or
`POUF_EBS_NETBSD_ARM64_MTU_9001=1` for the corresponding NetBSD ENA check.
Set `POUF_EBS_ARM64_CONTROLLER_RESET=1` for the Debian test to reset the
guest NVMe controller and compare direct root-disk reads before and after it.
Set `POUF_EBS_ARM64_ENA_REOPEN=1` for the Debian test to restart the ENA
interface twice and fetch EC2 metadata after each restart. This check currently
fails on the tested Debian 12 ARM64 image: the interface retains its DHCP
address after the first restart but the default and metadata routes disappear.
The same failure occurs with virtio when DHCP sets MTU 9000; both NICs passed
the restart check at MTU 1500. For the QEMU runner, `--network-mtu 1500`
selects a 1500-byte isolated link and advertises that MTU over DHCP. It does
not force a guest to apply the DHCP setting. The default remains device-specific.
ENA also accepts `--network-mtu 9001`, the EC2 jumbo-frame IP MTU; the
emulated gVNIC remains limited to 9000.
For diagnosis, `POUF_EBS_ARM64_ENA_RENEW=1` requests a DHCP renewal after
each restart, and `POUF_EBS_ARM64_MTU_1500=1` runs the fixture at MTU 1500.
The separate `TestEC2VFIOARM64VirtioRecoveryControl` uses the same image and
EBS endpoint with a virtio NIC; enable it with
`POUF_EBS_ARM64_VIRTIO_CONTROL=1`. Add `POUF_EBS_ARM64_MTU_9000=1` to test
that control at MTU 9000. These are test-only overrides.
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

The opt-in provider boot matrix can also use UEFI: set `POUF_BOOT_UEFI=1`,
`POUF_BOOT_UEFI_CODE`, and `POUF_BOOT_UEFI_VARS` to compatible firmware files.
The guest must already use a serial console. The test checks that QEMU uses a
private variables copy and that both supplied firmware files remain unchanged.
Set `POUF_BOOT_ARCH=arm64` for an AArch64 guest; UEFI is required in that mode.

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
limitation in their report. To repeat
the diagnostic with an ARM64 QEMU binary and GNU cross-binutils, run
`POUF_TEST_TCG_DMA_QEMU=/path/to/qemu-system-aarch64 go test ./internal/vfiouser -run '^TestTCGExternalDMACodeCoherency$' -v`.

An opt-in Debian amd64 test boots a disposable overlay twice, setting the
second boot's root argument to the full by-id path. Set
`POUF_TEST_GCE_BYID_BOOT=1`, `POUF_CLOUD_INIT_IMAGE` to a Debian 12 cloud
image, and `POUF_GVE_QEMU` to the experimental QEMU binary. Set
`POUF_TEST_GCE_PD_63=1` to use a 63-character name instead of the default
36-character test name, then run
`go test ./internal/qemu -run '^TestGCELongDiskNameBoot$' -count=1 -timeout=9m`.
The test changes GRUB only on the overlay and checks source-image preservation.

The opt-in boot matrix checks that an amd64 image reaches a serial login under
TCG, while the original disk remains unchanged:

```sh
POUF_BOOT_IMAGE=/path/to/disk.raw \
POUF_BOOT_GUEST=netbsd \
POUF_BOOT_QEMU="$PWD/bazel-bin/contrib/qemu/qemu_nitro_tcg/bin/qemu-system-x86_64" \
go test ./internal/qemu -run '^TestProviderBootMatrix$' -count=1 -timeout=18m -v
```

Set `POUF_BOOT_GUEST=linux` for Linux. The image must have a serial login
enabled. For the NetBSD amd64 live image's default VGA boot menu, set
`POUF_BOOT_NETBSD_LIVE=1` to select its serial console through a test-only
keyboard helper; Python 3 is required. Set `POUF_BOOT_PROFILE` to `ec2`,
`gce`, or `azure` to run one profile. EC2 uses experimental Nitro EBS and ENA,
GCE uses gVNIC, and Azure currently uses generic virtio devices. A login does
not establish driver binding, working networking, or provider provisioning.
Set `POUF_BOOT_ROOT_DEVICE` or `POUF_BOOT_NETWORK_DEVICE` to select another
supported controller for a matrix run; the test logs the actual selections.
For the NetBSD live image, `POUF_BOOT_PROFILE=gce`,
`POUF_BOOT_ROOT_DEVICE=gce-pd`, `POUF_BOOT_NETWORK_DEVICE=virtio`, and
`POUF_BOOT_NETBSD_ROOT_SHELL=1` check that the guest identifies the Google
SCSI disk as its boot/root device and reaches a shell. NetBSD's gVNIC driver
support is a separate compatibility requirement.
For the amd64 NetBSD live image, set `POUF_BOOT_NETBSD_GVNIC_PROBE=1`
with the GCE profile, root shell and gVNIC network device to check whether the
guest reports the Google Ethernet PCI device as unconfigured and its embedded
kernel configuration lacks a `gve` attachment. This diagnostic expects that
specific result; it does not rule out separately loadable or custom drivers.
Add `POUF_BOOT_NETBSD_GCE_METADATA=1` to ping the local gateway and fetch the
GCE instance hostname from the guest over virtio-net; this also requires a
DHCP acknowledgement and a metadata request in the network report.
Add `POUF_BOOT_NETBSD_GCE_SUSTAINED=1` to repeat the metadata request over at
least one minute, checked against the host's request timestamps.
For guests that acquire DHCP and access metadata during startup, set
`POUF_BOOT_REQUIRE_DHCP=1` and `POUF_BOOT_REQUIRE_METADATA=1` to require
those network events before the login assertion completes. A DHCP acknowledgement
records a server response; a metadata request additionally shows guest traffic
after address configuration. For the NetBSD live image with the EC2 profile,
set `POUF_BOOT_NETBSD_ROOT_SHELL=1` and `POUF_BOOT_NETBSD_ENA_CYCLE=1` to
check 1400-byte ICMP payloads before and after restarting `ena0`. Alternatively,
`POUF_BOOT_NETBSD_ENA_JUMBO=1` checks an unfragmented 9000-byte IP echo and
requires jumbo frames in both directions on the isolated network.
`POUF_BOOT_NETBSD_ENA_TCP=1` downloads EC2 user data over TCP and checks its
SHA-256 digest in the guest. Select one ENA probe per run. Set
`POUF_BOOT_SERIAL_CONTAINS` to require an
additional literal string in the guest's serial output.
Set `POUF_BOOT_SERIAL_EXCLUDES` to reject a literal diagnostic in the serial
output.

The opt-in `TestSmokedeggNitroENA` regression accepts the separately supplied
smokedegg SMP diagnostic image using `POUF_TEST_SMOKEDEGG_IMAGE` and the
experimental QEMU binary using `POUF_TEST_SMOKEDEGG_QEMU`. It allocates 2 GiB,
supplies test user data, and checks ENA, DHCP, metadata and the service listener.
Set `POUF_TEST_SMOKEDEGG_HANDOFF=1` to also run the BIOS handoff diagnostic;
that run does not model Nitro's observed dropped IPIs.

For an image whose serial login allows the `root` account without a password,
set `POUF_BOOT_NETBSD_ROOT_SHELL=1` with the NetBSD live-image bootstrap to
send `root` at the login prompt and require a shell prompt. This proves an
interactive userspace login, not that an application or service is healthy.

The QEMU runner also accepts `--serial-send-after` and `--serial-send` to send
literal input once a literal output trigger appears. Repeat each option up to
16 times to pair triggers and inputs in order; each value is limited to 4096
bytes. A `serial-input` check records successful writes to QEMU's stdin pipe;
pair it with `--expect-serial` for evidence of the guest's response. When
input is configured, the assertion considers only output observed after the
last input write succeeds. For example, in Bash,
`--serial-send-after 'login:' --serial-send $'root\r'` sends a login name.
To answer a boot prompt before login, add a first pair such as
`--serial-send-after 'root device' --serial-send $'sd0a\r\r\r\r'` before
the login pair. The guest must actually emit each trigger.
Guest output, including echoed input, is retained in the serial log.

To exercise the experimental Nitro BIOS handoff against an EC2 image, set
`POUF_BOOT_PROFILE=ec2` and `POUF_BOOT_NITRO_HANDOFF=1`. This test helper
requires Python 3 and x86 GNU binutils. It checks the BSP's `SVR=0xff` and
masked LINT1, restores boot-sector memory and checks the exposed registers and
segment state before continuing the image boot. The helper does not change the
image; it does not emulate Nitro's disabled-APIC interrupt behavior, support
UEFI, or apply on reset.
It is only a test fixture, not a runtime profile option.
The NetBSD 10.2 live image stalled at its BIOS menu with this handoff. A
controlled TCG probe shows that masking LINT0 stops the BIOS timer, and keeping
the original unmasked LINT0 lets the same NetBSD image reach login with DHCP
and metadata. Set `POUF_BOOT_NITRO_KEEP_LINT0=1` alongside the handoff option
to reproduce this diagnostic. It intentionally does not reproduce the full
masked-LVT handoff state; it is not a compatibility workaround.

For an experimental Hyper-V CPU run, select the separate
`qemu_hyperv_tcg` binary and set `POUF_BOOT_HYPERV_TCG=1`; the test helper
enables its CPU property and uses one vCPU. This does not enable VMBus devices.
The Debian 12 guest has reported an unchecked write to Hyper-V VP assist MSR
`0x40000073` with this CPU, so a login on this configuration is not a clean
Hyper-V compatibility result. Set `POUF_BOOT_SERIAL_EXCLUDES` to
`unchecked MSR access error` to enforce that check.
On the NetBSD live-image fixture, set `POUF_BOOT_NETBSD_ROOT_SHELL=1` and
`POUF_BOOT_NETBSD_HYPERV_DISCOVERY=1` to check that its Hyper-V CPU driver
attaches and exposes its version. Azure x86 machine arguments disable QEMU's
VMware compatibility port, which otherwise causes this guest to attach a
VMware driver instead. This check uses generic disks and networking; it does
not establish native VMBus enumeration. For a diagnostic of the current TCG
CPU's AutoEOI limitation, use `POUF_BOOT_NETBSD_VMBUS_AUTOEOI_PROBE=1`
instead of the root-shell and discovery options. It adds a test-only VMBus
ACPI node, expects a guest protection fault during SynIC setup, and checks the
faulting MSR and AutoEOI bit. A passing diagnostic is not a successful boot.
One exercised fixture is the NetBSD 10.2_STABLE amd64 live image from the
2026-11-15 14:42:44 UTC daily build. The compressed image's SHA-512 is
`984cde04985477cf3570c1d3c9b871b26ff274c743be6ce9843033175618eca79fbd17894d0819e4134637c3dc9d5a23f40c34464fcb83ccfcfc35b73da81902`.
Use the decompressed raw image as `POUF_BOOT_IMAGE`.

To measure the BSP local-APIC state at UEFI loader entry and immediately after
`ExitBootServices`, run the separate probe below. It needs x86-64 GNU binutils,
`mkfs.vfat`, `mmd`, `mcopy`, and matching x86-64 UEFI code and variable-store
images. It works with TCG on a non-x86 host and copies the variable store.

```sh
python3 contrib/qemu/test-nitro-uefi-lapic.py \
  "$PWD/bazel-bin/contrib/qemu/qemu_nitro_tcg/bin/qemu-system-x86_64" \
  --code /path/to/OVMF_CODE_4M.fd --vars /path/to/OVMF_VARS_4M.fd
```

The probe measures its own loader handoff, tests LINT1 register readback,
BSP-to-AP INIT/SIPI, and AP-to-BSP fixed and NMI IPI delivery with the BSP
APIC disabled and enabled. The NMI IPI test does not drive LINT1. Add
`--verify-reset` to repeat it after a QMP system reset. It does not establish
another kernel's entry state or emulate Nitro's IPI behavior. The measured
firmware and results are recorded in
[LTM/nitro-lapic-handoff-and-uefi-chainloader.md](.agents/docs/LTM/nitro-lapic-handoff-and-uefi-chainloader.md).

An experimental x86-64 UEFI chainloader can apply that handoff to a separate
loader on the same EFI filesystem. Build it with x86-64 GNU binutils:

```sh
python3 contrib/qemu/build-nitro-uefi-chain.py /tmp/pouf-nitro-bootx64.efi
```

Alternatively, `bazel build //contrib/qemu:nitro_uefi_chainloader` produces
`bazel-bin/contrib/qemu/nitro-uefi-chain.efi`; Bazel's action environment must
include the x86-64 GNU binutils in `PATH`.

To stage it automatically in a private copy when checking an EC2 image, add
`--nitro-uefi-chainloader /path/to/nitro-uefi-chain.efi` together with
`--arch amd64 --boot uefi --accel tcg`. This requires `mdir` and `mcopy` from
mtools and a 512-byte-sector GPT or legacy MBR disk with exactly one
non-overlapping EFI system partition of at most 1 GiB. MBR staging supports
primary type `0xEF` partitions; logical partitions are not searched.
The default target is `\EFI\BOOT\BOOTX64.EFI`; select another existing loader
with `--nitro-uefi-loader-path /EFI/vendor/loader.efi`. The runner copies the
disk to sparse raw storage, saves the selected loader as `POUFORG.EFI` in the
same directory, and installs the chainloader at its original path. It rejects
an existing backup name. Paths use restricted ASCII components. A loader in a
different directory requires a chainloader built from the current source.
Allow disk space for the raw copy. Reprovisioning verification is not supported
with this option. Firmware configured to boot another path may bypass the
chainloader, so staging alone does not prove that the handoff occurred.

The chainloader uses the same device, forwards EFI load options, and stays
resident until the child exits boot services. It is unsigned and may be rejected
by Secure Boot. The child sees the backup filename, which some loaders may not
accept. Firmware boot entries are not rewritten. It does not emulate Nitro's
dropped IPIs or other disabled-LAPIC interrupt behavior. If a
child returns after an unsuccessful `ExitBootServices` attempt, firmware may
have partly shut down; the chainloader stops instead of returning with a dangling
boot-services hook. Add `--trace` when building to emit a post-handoff marker on
QEMU's debug port 0xe9. The opt-in integration test covers a separate child,
child return, and reset. See the
[Nitro handoff notes](.agents/docs/LTM/nitro-lapic-handoff-and-uefi-chainloader.md) for guest results and limits.

An opt-in m6a xAPIC compatibility policy is available to VM backends through
the `ena_archive` C ABI. It models the observed disabled BSP handoff and a
deterministic subset of its interrupt behavior. It is not connected to the
QEMU runner and does not yet reproduce the failure in a booted guest.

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
persistence depends on the host filesystem and storage. The opt-in
`TestEC2VFIOAMD64Discard` guest test uses the EBS x64 image, firmware, QEMU and
cloud-init variables above together with `POUF_EBS_DISCARD=1`.
Add `POUF_EBS_DISCARD_FOUR=1` or `POUF_EBS_DISCARD_EIGHT=1` to run that
check with four or eight vCPUs. A tested Debian guest attached the matching
number of NVMe I/O queues. Add `POUF_EBS_QUEUE_TRAFFIC=1` to run CPU-pinned
direct reads and require a published completion on every queue. Add
`POUF_EBS_QUEUE_MIXED=1` to run concurrent pinned writes and readback on
separate unpartitioned ranges of the disposable disk.
The independent EBS endpoint also supplies a read-only NVMe firmware-slot
information log and the EBS vendor performance-statistics page. Statistics
count successfully completed guest reads and writes across queues and include
local service-time histograms; they do not represent AWS-side performance or
include time spent waiting in an emulated submission queue. Pouf models no EBS
or EC2 throughput limits, so their exceeded-time counters are zero. Statistics
persist across controller reset during the attachment and start fresh for a new
endpoint. Backing-disk SMART health and error history are not exposed. Set
`POUF_EBS_STATS=1` with the EBS guest variables above and run
`go test ./internal/qemu -run '^TestEC2VFIOEBSStatistics$' -v` to check the
vendor page against guest I/O. The opt-in `TestEC2VFIOReboot` and
`TestEC2VFIOARM64Reboot` use their respective EBS image, firmware, QEMU and
cloud-init variables with `POUF_EBS_REBOOT=1`. They check a same-instance
reboot with independent EBS and ENA, including persistent guest data, root
device identity, the firmware log and a stable SSH host key. The source image
is unchanged. Add `POUF_EBS_CACHE_CHECK=1` to query, disable and re-enable
the NVMe volatile cache on each boot.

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
Broader guest and workload compatibility remain unverified. The opt-in tests
`TestGCEVFIOGuestBoot` and `TestGCEVFIOARM64GuestBoot` use
`POUF_GVNIC_VFIO_IMAGE` or `POUF_GVNIC_VFIO_ARM64_IMAGE`, respectively,
`POUF_PLUGIN_QEMU` or `POUF_PLUGIN_QEMU_ARM64`, and
`POUF_CLOUD_INIT_USER`. The ARM64 test also requires
`POUF_GVNIC_VFIO_ARM64_UEFI_CODE` and `POUF_GVNIC_VFIO_ARM64_UEFI_VARS`.
Set `POUF_GVNIC_VFIO_REOPEN=1` to restart the guest interface twice and
check metadata after each restart. Set `POUF_GVNIC_VFIO_CPUS` to exercise a
specific CPU and queue count; `POUF_GVNIC_VFIO_FOUR=1` selects four.
Set `POUF_GVNIC_VFIO_GCE_DNS=1` to check metadata DNS over UDP and TCP and
the short `metadata` name from the guest.
Set `POUF_GVNIC_VFIO_JUMBO=1` to check an unfragmented 9000-byte IP echo
through the independent endpoint; this requires Python 3 and passwordless sudo.
Set `POUF_GVNIC_VFIO_DISTRIBUTION=1` to issue distinct metadata connections
and check the guest-observed receive NAPI IDs across the configured queues.
Set `POUF_GVNIC_VFIO_TX_DISTRIBUTION=1` to run CPU-pinned metadata requests
and check that the endpoint accepted frames from each TX queue.
Set `POUF_GVNIC_VFIO_SCSI_ERRORS=1` to compare guest-visible error responses
from the GCE-profile SCSI disk.
For the independent endpoint, the opt-in `TestGCEVFIORebootIntegration` and
`TestGCEVFIOARM64RebootIntegration` reuse the guest images and QEMU paths above;
set `POUF_TEST_GCE_REBOOT=1` and `POUF_TEST_GCE_VFIO_REBOOT=1`. The x86-64
reboot test uses `POUF_CLOUD_INIT_IMAGE` for its image. The two-instance
`TestGCEVFIOReprovisioningIntegration` uses `POUF_CLOUD_INIT_IMAGE`,
`POUF_PLUGIN_QEMU`, `POUF_CLOUD_INIT_USER`,
`POUF_TEST_GCE_REPROVISION=1`, and `POUF_TEST_GCE_VFIO_REPROVISION=1`.

The same bundle can be built as `bazel build //:qemu_gce_tcg` and selected
with `--network-device gvnic --profile gce --qemu-binary PATH`, using the
executable path above. Its qtest probe covers PCI discovery, admin DMA, TX/RX,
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

To repeat the gVNIC jumbo guest test, set `POUF_TEST_GVNIC_JUMBO=1`,
`POUF_GVE_QEMU` to the bundled executable, `POUF_CLOUD_INIT_IMAGE` to an
amd64 cloud image, and `POUF_CLOUD_INIT_USER` to its login user, then run
`go test -v -timeout 6m ./internal/qemu -run TestGVEJumboGuestIntegration`.
Add `POUF_TEST_GVNIC_LINK_CHANGE=1` to have QMP take the link down and up
three times while the guest checks carrier changes and metadata recovery. Set
`POUF_TEST_GVNIC_ONE=1` or `POUF_TEST_GVNIC_FOUR=1` to select one or four
queue pairs instead of the default two. The experimental device signals a
management interrupt using its configured notification-vector range; the
Debian 12 driver has passed these queue configurations, but other guest vector
layouts remain unverified.
Set `POUF_TEST_GVNIC_START_DOWN=1` instead to start with the link down and
restore it after the guest configures its notification resources.
For ENA, set `POUF_TEST_ENA_JUMBO=1` and `POUF_ENA_QEMU` instead, and run
`TestENAJumboGuestIntegration`. Add `POUF_TEST_ENA_MTU_9001=1` to exercise
the 9001-byte EC2 MTU. These tests require Python 3 and passwordless
sudo in the guest. Setting `POUF_TEST_GVNIC_RSS=1` adds an `ethtool` RSS
configuration assertion to the gVNIC test; it requires a guest with `ethtool`
and driver support for changing RSS. If the guest lacks the tool, set
`POUF_TEST_GVNIC_ETHTOOL` to an executable built for the guest architecture;
the test supplies it through disposable instance metadata. The executable’s
shared libraries must already be installed in the image.

Set `POUF_TEST_ENA_TX_RETRY=1` with the ENA test to reject a marked metadata
request frame three times and check timer-driven retry and unchanged acceptance.
Set `POUF_TEST_ENA_COMPLETION_RETRY=1` instead to inject repeated completion
write failures after accepting the marked frame and verify recovery without
replaying it.
Set `POUF_TEST_ENA_KEEPALIVE=1` with the ENA test to exercise repeated metadata
requests over at least a minute and check keepalive event-ring progress. The
NetBSD provider boot test offers the corresponding opt-in
`POUF_BOOT_NETBSD_ENA_KEEPALIVE=1` check. The event counts cover the whole
run; they do not establish uninterrupted delivery or rule out guest resets.

Set `POUF_TEST_GVNIC_RAW=1` to require that the guest selects raw DMA addressing.
For a diagnostic of the separate queue-page-list path, set
`POUF_TEST_GVNIC_QPL_ONLY=1` instead. This test-only setting removes raw DMA
from the device's advertised formats; the test requires the guest to select
page lists. Debian 12 completed the jumbo echo and a sustained metadata and
multi-queue TCP segmentation workload in this mode. The device trace also
recorded rejected network-send callbacks during the workload; these tests do
not establish uninterrupted delivery or complete page-list compatibility.
Set `POUF_TEST_GVNIC_TX_RETRY=1` with that diagnostic to reject a marked
guest frame three times and require a timer retry after each rejection, the
same frame to be accepted, and the metadata request to complete. The QEMU
device retries rejected sends and pending completions at 1 ms virtual-clock
intervals when no send is already queued. `POUF_TEST_GVNIC_TX_RETRY_CONTROL=1` runs the same guest
request without injecting the rejection.
Set `POUF_TEST_GVNIC_SUSTAINED=1` to repeat metadata requests over at least a
minute and check that the guest's gVNIC interface RX and TX counters advance.
Set `POUF_TEST_GVNIC_FOUR=1` to boot four vCPUs and require four queue pairs.
Set `POUF_TEST_GVNIC_TSO=1` to send concurrent TCP metadata requests and
require workload-matching TSO descriptors on both transmit queues. This checks
guest traffic and descriptor use, not scheduler fairness under backpressure.
Set `POUF_TEST_ENA_TSO=1` with the ENA jumbo test for the corresponding
multi-queue EC2 IMDSv2 workload.
Add `POUF_TEST_ENA_ECN_TSO=1` to enable and verify the guest's TCP ECN
segmentation capability with `ethtool`; set `POUF_TEST_ENA_ETHTOOL` if the
guest image does not include it. This test uses a link proxy to negotiate ECN
for metadata connections and requires an ECN-marked TSO descriptor. The
isolated network's TCP stack does not itself negotiate ECN.
Set `POUF_TEST_ENA_FOUR=1` for the corresponding four-vCPU ENA queue check.
Set `POUF_TEST_GVNIC_RX_PROBES=1` to inject VLAN IPv4 and IPv6 Hop-by-Hop
UDP packets, including packets with corrupted checksums, into the guest. This
requires the guest's `ip` command and VLAN support. Use
`POUF_TEST_ENA_RX_PROBES=1` with the ENA jumbo test for the same probes.
With that test, `POUF_TEST_ENA_RSS_PROBES=1` sends 128 UDP flows to separate
guest sockets and requires at least two Linux NAPI receive IDs. It requires a
guest kernel supporting `SO_INCOMING_NAPI_ID` and at least two ENA receive
queues. It checks distribution, not the contents of the RSS indirection table.
`POUF_TEST_ENA_RSS_CONFIGURE=1` instead programs the table from inside the
guest with ethtool, checks its readback, and verifies one-queue and two-queue
packet delivery. If ethtool is absent in the guest, set
`POUF_TEST_ENA_ETHTOOL` to a guest-compatible executable; the test supplies
it in disposable EC2 user data. Its shared libraries must be in the image.
Set `POUF_TEST_ENA_LINK_PROBE=1` to check the synthetic speed, duplex and
link state with the same ethtool setup. The speed is emulated, not a host or
cloud throughput measurement.

To exercise the experimental device with an amd64 image, set
`POUF_TEST_ENA=1` and `POUF_ENA_QEMU` to the bundled executable when
running `e2e/scenarios/ec2-provisioning.star`. The image must contain an ENA driver;
the test is an acceptance check and may fail while the device is incomplete.

The bundle is in `bazel-bin/contrib/qemu/qemu` and includes `qemu-img` and
firmware. `bazel build //:qemu_tcg` also works on Linux/ARM64 for ordinary x86
TCG builds; that target does not provide VMBus guest support.
`bazel build //:qemu_api_check` checks both VMBus shims against QEMU
and the Bazel-built Go ABI on Linux/ARM64 as well as x86-64.
The experimental `//:qemu_hyperv_tcg` target implements a Hyper-V CPU interface
and software SynIC, with booted x86 message/event and reset probes. VMBus device
integration and Linux driver acceptance under TCG remain pending. See [its supported subset](contrib/qemu/tcg/README.md).

Linux uses KVM when the guest ISA matches and `/dev/kvm` is accessible.
Matching-ISA macOS uses HVF; other configurations default to TCG. Select
`--accel tcg` explicitly when needed. Virtualization.framework is a separate
planned backend.

Networking uses gVisor's Go TCP/IP stack, an existing DHCP parser, and local
DNS message handling. No TAP interface, host routes, privileged network helper,
or network daemon is required.

## Inspect an image

```sh
bin/pouf inspect disk.qcow2
bin/pouf inspect --timeout 10m large-disk.raw
```

JSON output includes canonical path, format, virtual/allocated sizes, and
SHA-256. Supports self-contained raw, qcow2, VHD (`vpc`), and standalone VHDX
containers; rejects backing chains, external qcow2 data files, and encrypted
images. VHDX must have 512-byte logical sectors and no active log or parent
locator. Fixed VHD footer checks select the VHD format even when automatic
probing reports raw, so the footer is not exposed as part of the guest disk.
Local VHDX support does not establish that a particular cloud service or disk
type accepts VHDX for upload.

Container inspection does not infer partitions, bootloader validity, kernel
drivers, or guest ISA. Override `--arch` for foreign images.

## Run or check an image

Command lines are parsed with [kong](https://github.com/alecthomas/kong):
- **Values:** both `--flag value` and `--flag=value` work.
- **Booleans:** they accept `--flag`, `--flag=true` and `--flag=false`, for
  example `--require-token=false`.
- **Repeatable options** such as `--assert-command` and `--serial-send` take
  each occurrence verbatim, commas included.
- **Order:** options may appear before or after the image filename.
- **Two dashes:** long options need them. The single-dash forms accepted by
  the earlier parser, such as `-timeout 5m`, are no longer recognized; use
  `--timeout 5m`.
- **Help:** `-h`, `--help` and `pouf help COMMAND` print help to standard
  output.

```sh
bin/pouf run --arch amd64 --boot bios --timeout 3m disk.qcow2

bin/pouf check \
  --arch amd64 --boot bios \
  --expect-serial 'POUF_WORKLOAD_READY' \
  --timeout 3m disk.qcow2
```

ARM64 UEFI example on Linux:

```sh
bin/pouf run \
  --arch arm64 --boot uefi \
  --firmware-code /usr/share/AAVMF/AAVMF_CODE.fd \
  --firmware-vars /usr/share/AAVMF/AAVMF_VARS.fd \
  --ssh --timeout 5m disk.qcow2
```

Firmware locations depend on the host. Pouf copies the variable template and
boots the installed bootloader. It supplies generic virtio block, entropy,
and network devices. Guest reboot is disabled by default. Use
`--allow-guest-reboot` for images that reboot during initial setup, such as
after expanding their root filesystem. The normal timeout still applies;
allowing reboot does not itself verify that a reboot occurred. Reboot is also
enabled during reboot verification and the initial reprovisioning capture,
which requires a graceful poweroff.
First-boot expansion may take longer than the default one-minute deadline, so
set a longer deadline such as `--timeout 5m` for those images.

`check` requires a serial expression or one of `--verify-provisioning`,
`--verify-reboot`, `--verify-reprovisioning`, `--verify-startup-script`, and
`--verify-guest-agent`, or `--verify-vmbus-heartbeat`. A serial
expression must not match empty output. The guest must already send the marker
to its serial console. Matching uses a rolling
64 KiB window, including markers split across writes. QMP startup alone never
counts as guest boot.

### Reproducible runs

pouf randomizes each run's instance identity. Four options pin what it would otherwise vary, from the command line or from config files and profiles (keys `seed`, `instance-id`, `clock`, `image-sha256`):

- `--seed STRING` derives the EC2 instance ID, GCE instance ID or Azure VM ID, and the SMBIOS identity that follows from it. STRING is 1 to 256 bytes of text, used verbatim (not hex-decoded). Without it, pouf draws a random seed and records it as `invocation.seed` with `seed_source: "random"`; passing that value back as `--seed` reproduces the identities. Guests on one overlay that share a seed still get distinct IDs, because the instance name is part of the derivation.
- `--instance-id VALUE` sets the ID explicitly and overrides `--seed`. The format depends on the provider: EC2 takes `i-` plus 8 or 17 lowercase hex digits, GCE a nonzero decimal integer, and Azure a lowercase UUID. With `--verify-reprovisioning` it applies to the first instance only; the second always derives a fresh ID from the seed.
- `--clock 2030-01-01T00:00:00Z` starts the guest RTC at that time, via QEMU `-rtc base=`. The value is RFC 3339 with whole seconds, converted to UTC. Guest time keeps advancing from there. The guest can still move it:
  - systemd advances a clock that is earlier than its own build time ("System time before build time, advancing clock"), so pin a time after the guest's systemd build;
  - on x86 KVM the paravirtual clock reports host time;
  - time synchronization can correct it.
- `--image-sha256 HEX` fails the run before QEMU starts, with a failed required `image-digest` check, if the source image's SHA-256 differs.

SSH verification keys, IMDS tokens and guest-side randomness are not pinned. `pouf msvm` and `pouf msvm-x64` take the same four options, also as keys of their `[msvm]` and `[msvm-x64]` sections. The seed derives the Azure VM ID as `pouf run` does for Azure (empty instance name), and the VM ID also sets the SMBIOS system serial and BIOS GUID. Their JSON result records:
- `invocation.seed`, `seed_source` and `reproduce`;
- `instance_id` (equal to `vm_id`) and `identity_source`;
- `clock`;
- with `--image-sha256`, a required `image-digest` entry in `checks`. A mismatch fails before the firmware is read.

`--clock` reaches different guest time sources in each runner:
- `msvm-x64` passes QEMU `-rtc base=`, the emulated CMOS RTC. EFI GetTime and the `--time-sync` service come from the VMBus plugin and still report host time. After a guest reboot under `--allow-guest-reboot`, QEMU restarts from the pinned time plus the whole seconds since the first launch.
- `msvm` (ARM64 KVM) starts its VM wall clock at the pinned time when the vCPUs first run, and advances it only while they run. That clock backs EFI GetTime/SetTime and, with `--time-sync`, the time-sync samples.

Neither runner's clock pin has been checked from inside a guest. `e2e/scenarios/reproducible.star` checks the pins from inside a guest.

## Configuration files and profiles

Any command's options can also come from TOML, YAML or JSON files, and
reusable option sets can be saved as profiles. The full reference is
[docs/CONFIG.md](docs/CONFIG.md).

```toml
# ~/.config/pouf/config.toml
[defaults]
accel = "tcg"

[check]
timeout = "10m"

[profiles.debian-ec2]
extends = "ec2"            # a preset (ec2, gce, azure, generic) or another profile
ssh-user = "debian"
verify-provisioning = true
assert-command = ["cloud-init status --wait"]

[profiles.debian-ec2-nitro]
extends = "debian-ec2"
provider-hardware = true
root-device = "nitro-ebs"
```

```sh
bin/pouf check --profile debian-ec2 disk.qcow2
bin/pouf config show --profile debian-ec2-nitro check   # effective options and their sources
```

- **Files.** pouf reads the user file `$XDG_CONFIG_HOME/pouf/config.{toml,yaml,yml,json}`
  (default `~/.config/pouf/`) if it exists, then each `--config FILE` in
  order, later files winning. No file is read from the current directory.
  `--no-user-config` skips the user file.
- **Keys.** Keys are long option names without the dashes. Repeatable options
  such as `assert-command` are lists, and durations are strings such as
  `"90s"`. Unknown keys and wrong types are errors that name the file and the
  key.
- **Precedence**, from lowest to highest:
  1. built-in defaults;
  2. `[defaults]`, ignored by commands that lack a key;
  3. the command's own section, such as `[check]`, `[msvm-x64]` or
     `[network.up]`;
  4. the profile chain;
  5. the command line.

  A repeatable option is replaced as a whole by the highest source that
  sets it, never merged. Validation runs on the merged result, so a
  combination that is invalid on the command line is invalid from a file
  too.
- **Profiles.** `--profile NAME` selects a preset, which is one of today's
  provider profiles, or a user profile. A user profile must `extends` a
  preset, directly or through other profiles. An unknown name fails first,
  with `unknown profile "NAME": not a preset (ec2, gce, azure, generic) or a
  profile in the configuration files`, followed by the defined profiles.
- **Relative paths** for path options in a file (`ssh-key`, `user-data`,
  `output`, the firmware options and so on) are resolved against that file's
  directory, and `~/` expands to your home directory. `qemu-binary` and
  `msvm-x64 --qemu` count as paths only when they contain a `/`. Paths on the
  command line stay relative to the current directory.
- **Cluster specs** can be TOML or YAML too. Each instance can name a
  `profile`, and its `args` apply on top of it.
- **Reproducibility.** Each run's `report.json` has an `invocation` record:
  - the files read, with their SHA-256;
  - the profile chain;
  - the options that differ from the defaults, with resolved paths.

  Key and user-data file contents are never recorded.

## Guest networking

The default `--network isolated` creates a separate userspace stack for each run:

| Setting | Value |
| --- | --- |
| Network | `10.0.2.0/24` |
| Guest lease | `10.0.2.15` |
| Guest MAC | `52:54:00:12:34:56` |
| Gateway | `10.0.2.2` |
| DNS | `10.0.2.2`; EC2 also serves `169.254.169.253`, GCE metadata uses `169.254.169.254`, Azure WireServer uses `168.63.129.16` |
| Provider metadata | `169.254.169.254:80` |
| Azure WireServer | `168.63.129.16:80`; DNS on TCP/UDP port 53 when configured |
| Host/internet egress | Denied by default; see [Egress](#egress) |
| IPv6 | Not provided |

DHCP supplies the address, subnet mask, gateway, DNS, MTU, and a metadata host
route. For EC2 it also supplies a host route for the link-local DNS endpoint. The same addresses can be reused across concurrent runs because the
stacks and QEMU sockets are separate.

DNS answers `gateway.pouf.internal`, `guest.pouf.internal`, `pouf.local`,
and, when enabled, `metadata.pouf.internal`. Selecting GCE metadata also
enables `metadata.google.internal` and `metadata`, pointing to the private
metadata address. Both UDP and TCP are supported. Unknown names in the local
fixture domains receive a negative answer; other unknown names are refused.
Unless egress is enabled, queries never reach the host resolver.

Without egress there is no NAT or guest-to-host forwarding, and package
downloads and external service calls are unavailable. The explicit SSH forward is the only host TCP
listener, and is bound to IPv4 loopback. GCE metadata control uses a private
Unix socket that the guest cannot reach.

Other modes:

```sh
# DHCP and local DNS, without provider metadata.
bin/pouf run --metadata none --arch amd64 disk.qcow2

# No network device, metadata service, or SSH forwarding.
bin/pouf run --network none --arch amd64 disk.qcow2
```

`--network none` defaults metadata to `none` and rejects explicit metadata or
SSH forwarding. `--user-data` and `--ssh-key` require EC2, GCE or Azure metadata.

`--capture-network` records every Ethernet frame that crosses the guest's
network port to `network.pcap` in the run directory, in classic pcap format
(`LINKTYPE_ETHERNET`), capped at 64 MiB. Frames are recorded before port
security, so dropped spoofed frames are visible too. The capture is diagnostic
only: the report adds a non-required `network-capture` check with the frame and
byte counts and any frames dropped at the cap. It works with `--network
isolated` and with overlays, and is rejected with `--network none`.

## Egress

By default a guest's network is hermetic: DHCP, local DNS and the metadata
services only, with no route off the host. Egress is opt-in. It relays the
guest's own TCP connections and UDP flows to real networks through host
sockets, and it makes the run non-hermetic.

```sh
bin/pouf check --egress public --verify-provisioning --ssh-user debian \
  --assert-command 'getent hosts deb.debian.org' disk.qcow2

# Also allow one private range, and choose the upstream resolvers.
bin/pouf check --egress public --egress-allow 192.168.10.0/24 \
  --egress-dns 192.168.10.1 --expect-serial 'login:' disk.qcow2
```

| Option | Meaning |
| --- | --- |
| `--egress denied\|public` | `denied` (the default) or `public`. Not available with `--network none`. |
| `--egress-allow CIDR` | Repeatable. Also permits an IPv4 private range. Requires `--egress public`. |
| `--egress-dns ADDR[:PORT]` | Repeatable. Upstream resolvers for names outside the local fixtures, port 53 by default. Requires `--egress public`. Without it, the host's `/etc/resolv.conf` nameservers are used. |

What `public` allows:

| Destination | With `--egress public` |
| --- | --- |
| Public IPv4 addresses | Allowed |
| Private ranges (`10/8`, `172.16/12`, `192.168/16`), CGNAT `100.64/10`, `198.18/15`, `192.0.0/24` | Only inside an `--egress-allow` CIDR |
| Loopback, `0/8`, link-local `169.254/16` (cloud metadata, including the host's own), the Azure WireServer `168.63.129.16`, multicast, reserved, broadcast | Never; an allow CIDR cannot override this |
| Any address of a host interface | Never |
| The guest network `10.0.2.0/24` | Never relayed; served locally |

- **Protocols.** Only IPv4 TCP and UDP are relayed. ICMP to outside
  addresses is not relayed, so `ping` to the internet fails even when TCP
  works. A denied TCP connection is reset, and a denied UDP datagram is
  dropped.
- **Limits.** Each guest is limited to 256 concurrent TCP connections and
  256 UDP flows. A UDP flow closes after 60 s idle.
- **DNS.** Names outside the local fixtures are forwarded unchanged to the
  upstream resolvers, retrying over TCP when a reply is truncated. The local
  names (`*.pouf.internal`, the metadata names) keep their local answers. A
  name that resolves to a denied address is still blocked when the guest
  connects.
- **Overlays.** Egress belongs to the overlay, so `--egress*` on a run that
  joins `--network overlay:NAME` is an error. Set it with `pouf network up
  --egress ...` or in the cluster spec instead.

Each egress-enabled run writes `egress.jsonl` in its run directory. It holds
one JSON line per flow and never any payload, and is capped at 8 MiB, after
which records are counted as dropped. Each line records:
- `time`, `instance`, `proto` and `dst`;
- `verdict`: `allowed`, `denied`, or `error` for a failed dial;
- `reason`;
- the bytes each way and `duration_ms`.

The report's `network.egress` field is the policy label, for example
`public+allow:192.168.10.0/24`. The counters `egress_tcp_connections`,
`egress_udp_flows`, `egress_denied`, `egress_bytes_to_host`,
`egress_bytes_to_guest` and `dns_forwarded` sit alongside it. The
`network-services` check states that egress was enabled and the run was not
hermetic, and an informational `egress` check repeats the counts.

**Security note.** With egress, a guest can reach the real internet, and any
private range you allow, from the host's network position. Use it only for
images you trust with that, and keep allow lists narrow. The `msvm` and
`msvm-x64` runners do not support egress.

## Overlay networks (multiple VMs)

An overlay is an emulated provider VPC on one host that several VMs join. Each
VM keeps its own disposable disk, digests, provider metadata service and
report. The overlay owns the addresses, routes guest-to-guest traffic, and
answers each metadata, WireServer and DNS request on behalf of the instance
that sent it. A plain `pouf run` or `pouf check` without an overlay is
unchanged. The design is described in [docs/OVERLAY.md](docs/OVERLAY.md).

| Setting | Value |
| --- | --- |
| Network | `10.0.2.0/24`, gateway, DHCP and DNS at `10.0.2.2` |
| Instance *i* (0-based, in join order) | `10.0.2.(15+i)`, MAC `52:54:00:12:34:(56+i)` in hex |
| Instances per overlay | 1 to 64; a lease is never reused while the overlay lives |
| DNS | Each instance is `NAME.pouf.internal`; `guest.pouf.internal` and `pouf.local` resolve to the asking instance |
| Instance-to-instance traffic | Allowed |
| Host/internet egress | Denied unless the overlay enables it ([Egress](#egress)) |

The overlay routes by IPv4 address and answers ARP itself, as provider VPCs do.
Instances never see each other's ARP, DHCP or broadcast frames. The MAC an ARP
reply returns, and the source MAC a receiver sees, follow the provider:

| Provider | MAC for a peer |
| --- | --- |
| `ec2`, `none` | the peer's own MAC |
| `gce` | the gateway's MAC |
| `azure` | `12:34:56:78:9a:bc` |

Each port only accepts frames from its own lease MAC and IPv4 address.
Others are dropped and counted (`spoofed_frames_dropped`), as are frames for an
address nobody leases (`unroutable_frames_dropped`). A DHCP request may only
ask for the port's own lease. DHCP still hands every provider a `/24`; GCE's
`/32` lease is not emulated.

Every instance gets its own random EC2 instance ID, GCE instance ID or Azure VM
ID, and its own private IP and MAC in the provider metadata. The instance name
becomes the GCE instance name and the Azure hostname.

### Run several VMs together: `pouf cluster`

A `version: 1` spec describes a whole multi-VM environment in one file:
- images and their digests, profiles and arguments;
- per-instance IPs, identities and clocks;
- inline or file inputs (user data, SSH key, GCE startup script and metadata, Azure user data);
- GCE project metadata, the subnet and the seed.

```yaml
version: 1
overlay: lab
provider: ec2
report_dir: out/lab
defaults:
  image: debian-12.qcow2
  args: [--verify-provisioning, --ssh-user, debian, --arch, amd64, --boot, bios]
instances:
  - name: a
    ip: 10.0.2.20
    args: [--assert-command, "getent hosts b.pouf.internal"]
  - name: b
    user_data_file: b-user-data.yaml
```

```sh
bin/pouf cluster --timeout 20m lab.yaml                         # run to completion (also: pouf cluster check)
bin/pouf cluster --report-dir out/lab-2 out/lab/resolved.yaml   # reproduce it
bin/pouf cluster up lab.yaml                                    # keep it running; Ctrl-C or:
bin/pouf cluster ls
bin/pouf cluster down lab
```

- Relative paths in a version 1 spec resolve against the spec's directory.
- Leases are reserved in spec order before anything boots.
- Each run writes `report_dir/resolved.yaml`, a lockfile that pins the seed, leases, instance IDs, image digests and input digests.
- Every key is described in [docs/OVERLAY.md](docs/OVERLAY.md#multi-vm-runs-pouf-cluster).

A spec without `version` keeps the earlier format, shown below: `args` are relative to the current directory, leases are first come, and no lockfile is written.

```json
{
  "overlay": "lab",
  "provider": "ec2",
  "report_dir": "out/lab",
  "instances": [
    {"name": "a", "args": ["--verify-provisioning", "--ssh-user", "debian",
                           "--assert-command", "getent hosts b.pouf.internal",
                           "--arch", "amd64", "--boot", "bios", "a.qcow2"]},
    {"name": "b", "args": ["--verify-provisioning", "--ssh-user", "debian",
                           "--assert-command", "getent hosts a.pouf.internal",
                           "--arch", "amd64", "--boot", "bios", "b.qcow2"]}
  ]
}
```

Legacy spec fields (version 1 adds `subnet`, `seed`, `clock`, `defaults`, `project` and the instance keys in docs/OVERLAY.md):

| Field | Meaning |
| --- | --- |
| `overlay` | Overlay name, a lowercase DNS label. Defaults to `cluster`. |
| `provider` | `ec2`, `gce`, `azure` or `none`. Every instance must use matching metadata. For `none`, pass `--metadata none` in its `args`. |
| `mtu` | Optional overlay MTU, 68 to 9001. Every instance's network MTU must match it. |
| `report_dir` | Output directory. It must not exist yet, or must be empty. |
| `instances` | 1 to 64 entries, each with a unique `name` (lowercase DNS label, not `gateway`, `guest` or `metadata`), an optional `profile` (see [Configuration files and profiles](#configuration-files-and-profiles)) and the `args` of a `pouf check` command. |
| `egress`, `egress_allow`, `egress_dns` | Optional overlay egress: `denied` (default) or `public`, plus allow CIDRs and upstream resolvers. Instances may not set `--egress*`. |

A spec can be JSON, TOML or YAML, chosen by its extension. Unknown spec
fields are rejected. The cluster supplies `--network`,
`--instance-name` and `--output` itself and rejects instances that try to
override them.

The instances run concurrently and independently: one failing does not stop
the others. `--timeout` bounds the whole cluster (0, the default, means no
limit); each instance's own `--timeout` still applies. Each instance's stderr is
shown with a `[NAME]` prefix. When all instances have finished,
`report_dir` contains:

- `NAME/run-*/`: each instance's normal run directory and `report.json`;
- `NAME.json`: the report as `pouf check` would print it;
- `overlay.json`: the overlay snapshot and each instance's lease, status, run
  directory and error. The snapshot covers leases, per-port counters, and
  the egress label and `egress_trace_dropped` under `fabric`.
- `egress.jsonl`: when the spec enables egress, one trace shared by all
  instances, with an `instance` field per record.

A summary table is printed. The command exits nonzero unless every instance
passed.

### Long-lived overlays: `pouf network`

An overlay can also run as its own process, so separately started `pouf run` or
`pouf check` commands can join it:

```sh
# Terminal 1: run the overlay in the foreground (Ctrl-C stops it).
bin/pouf network up --name lab --provider ec2

# Terminals 2 and 3: join it.
bin/pouf check --network overlay:lab --instance-name web --expect-serial 'login:' web.qcow2
bin/pouf check --network overlay:lab --instance-name db  --expect-serial 'login:' db.qcow2

bin/pouf network ls          # live overlays and their attached instances
bin/pouf network down lab    # stop the overlay
```

`network up` takes `--name`, `--provider`, an optional `--mtu` and an optional
`--subnet CIDR`: an IPv4 subnet from `/16` to `/28` with its gateway at the first
host address. The default is `10.0.2.0/24` with gateway `10.0.2.2`. Reserved
addresses follow the provider (see docs/OVERLAY.md "Addressing"). It also takes
`--egress public`, `--egress-allow`, `--egress-dns` and `--egress-trace FILE`.
The egress trace defaults to `egress.jsonl` in the overlay's runtime directory.
`pouf network ls` shows each overlay's egress label. It refuses to
start if a live overlay already has that name. Its control socket is
`$XDG_RUNTIME_DIR/pouf/networks/NAME/control.sock`, or
`/tmp/pouf-UID/networks/NAME/` when `XDG_RUNTIME_DIR` is unset. Those
directories must be owned by you with mode 0700, and on Linux the overlay also
checks that each connecting process runs as the same user.

A joining run keeps its own provider metadata service and serves it to the
overlay over a private Unix socket. Its SSH forward (`--ssh`) listens on the
run's own loopback address. When the run exits or crashes, its instance is
detached and the others keep running. Stopping the overlay makes joined runs
fail with a network error.

### Overlay limits

- One host only.
- One provider per overlay.
- No security groups or route tables. Egress is set per overlay, not per
  instance.
- `--network-device ena-vfio`, `gvnic-vfio` and the Azure ARM64 TCG plugin are
  rejected on overlays, because they still present the single-VM MAC.
- `pouf msvm` and `pouf msvm-x64` cannot join overlays.
- Reachability between instances is shown only by guest-side assertions such
  as `--assert-command 'getent hosts b.pouf.internal'`. The overlay's counters
  do not prove that a guest received a frame.

## EC2 metadata and SSH

```sh
bin/pouf run \
  --arch amd64 --boot bios \
  --ssh --ssh-key ~/.ssh/id_ed25519.pub \
  --user-data cloud-config.yaml \
  --timeout 5m disk.qcow2
```

`--metadata ec2` is the default with isolated networking. It supports directory
traversal, SSH keys, user data, dated paths, and synthetic identity documents.
Each VM run gets a new instance ID, recorded in the report. Metadata values
match the assigned guest address, MAC, and ISA.

IMDSv2 is required by default. For clients that use IMDSv1, such as CirrOS
0.6.3's bootstrap datasource and the tested NetBSD 11.1 ARM64 EC2 startup
scripts, explicitly use `--require-token=false` to permit IMDSv1. Tokens remain
supported in that mode.

`--ssh` allocates an available loopback port. `--ssh-port 2222` selects a fixed
port and also enables forwarding. Pouf prints the actual forwarding address
before VM launch and records it in the report. Connect using the guest image's
user account and an authorized private key:

```sh
ssh -p PRINTED_PORT IMAGE_USER@127.0.0.1
```

The EC2 machine profile supplies a UUID beginning with `ec2`, manufacturer
`Amazon EC2`, and matching DMI serial/UUID values for compatibility with older
and current cloud-init detection. The UUID is derived from the run
instance ID; these are synthetic identifiers, not authentic AWS identity.

`--profile ec2` is the default with EC2 metadata. Use `--profile generic`
to omit these machine identity signals. Metadata alone does not guarantee
datasource selection. Pouf does not modify guest datasource configuration,
inject guest files, or install an SSH server. The run must remain
active for the forwarding listener to stay available. A completed serial-only
check stops the VM and closes the forward; combined checks also wait for
provisioning verification.

The fixture cannot issue real cloud credentials or authentic signed identities.
Azure has a separate integrated cloud-init profile described below.

## Verify EC2 provisioning

```sh
bin/pouf check \
  --arch amd64 --boot bios \
  --verify-provisioning --ssh-user debian \
  --user-data cloud-config.yaml \
  --assert-command 'systemctl is-active my-service' \
  --timeout 5m disk.qcow2
```

Use the image's existing account (`debian`, `ubuntu`, or another configured
user). ARM64 also needs the UEFI flags shown above. Verification requires the
EC2 profile, isolated EC2 metadata, Python 3 in the guest, and root access or
passwordless `sudo` for the selected account.

Pouf generates an ephemeral Ed25519 key in memory and adds its public key to
metadata alongside any key supplied with `--ssh-key`. It connects directly
through the private guest network; verification does not require or expose a
host SSH port. It never reads your private key files, SSH agent, or host SSH
configuration. The first authenticated guest host key's fingerprint is recorded
as evidence from the private VM connection, not as provider attestation.

Required checks establish:

- SSH authentication using the key delivered through metadata.
- Completion of every cloud-init stage without reported fatal or recoverable
  errors.
- Selection of the EC2 datasource (`DataSourceEc2` or `DataSourceEc2Local`).
- A guest instance ID matching this run, rejecting stale provisioning state.
- Guest SMBIOS UUID and manufacturer matching the EC2 profile.
- Successful exit of each repeated `--assert-command`, in order.

Assertions execute in the guest as the selected user. Use `sudo -n` explicitly
when an assertion needs elevated guest privileges. The overall run deadline
bounds SSH retries, cloud-init completion, and guest commands. Failed assertions
produce a failed report; missing access or incomplete evidence is inconclusive.
A guest that logs the verifier in without using the ephemeral key (SSH `none`
authentication, for example an account with an empty password) fails
`ssh-key-delivery`.

If `--expect-serial` is also supplied, both the marker and all provisioning
checks must pass. A marker appearing early does not stop provisioning checks.
The input disk remains unchanged, and the VM stops after the requested checks.
Full cloud hardware compatibility remains future work. The Debian 12 ARM64 genericcloud reference image with cloud-init
22.4.2 has been tested using IMDSv2 without modifying the image.

## Verify GCE cloud-init provisioning

```sh
bin/pouf check \
  --profile gce --arch amd64 --boot bios \
  --verify-provisioning --ssh-user debian \
  --user-data cloud-config.yaml \
  --assert-command 'systemctl is-active my-service' \
  --timeout 5m disk.qcow2
```

`--profile gce` selects GCE metadata by default; `--metadata gce` selects the
GCE profile unless an explicit profile is supplied. Conflicting provider
profiles are rejected. ARM64 requires the UEFI firmware flags shown earlier.

This profile presents manufacturer `Google`, product `Google Compute Engine`,
a `GoogleCloud-` serial, and a UUID derived from a fresh unsigned decimal
instance ID. These are synthetic detection signals. The guest resolves
`metadata.google.internal` through the private DNS server and accesses
`/computeMetadata/v1/` over the isolated network.

The metadata fixture supports:

- Required `Metadata-Flavor: Google` requests and response headers; forwarded
  requests containing `X-Forwarded-For` are rejected.
- Instance ID, zone, hostname, name, machine type, and local interface values.
- Project ID and number, instance/project attributes, tags, and no service accounts.
- Directory listings, recursive JSON/text views, ETags, and bounded change waits.
- Instance `ssh-keys` with username prefixes and cloud-init `user-data`.
  Binary payloads are represented with `user-data-encoding: base64`.

Verification requires the image's existing default cloud-init account, Python 3,
SSH, and root or passwordless sudo, as with EC2. Pouf supplies a managed
ephemeral key, then checks `DataSourceGCE` or `DataSourceGCELocal`, completed
cloud-init stages without errors, matching instance ID, and the configured
SMBIOS manufacturer, product, and UUID. Guest assertions and optional serial
checks must pass. Reports use scope `gce-provisioning`.

Manual SSH forwarding also works with
`--metadata gce --ssh --ssh-user debian --ssh-key YOUR_PUBLIC_KEY`.
GCE key delivery requires `--ssh-user` so each metadata key names its intended
account. Generic cloud-init images can support this profile; an official
Google image with different provisioning agents needs separate validation.

This scope covers cloud-init user data. Native inline startup scripts have a
separate opt-in check described below. Direct guest-agent provisioning also
has its own scope. OS Login, OAuth/identity tokens, guest-attribute writes,
and plugin-based agents remain unfinished.
Metadata updates and change waits are available as described below; their
effects need explicit guest assertions. The pinned direct-agent tests include
automatic SSH key-update processing. Reboot and cached-image reprovisioning verification also support GCE.
Cloud-init scope reports mark the
Google guest-agent environment as untested.

Protocol references:
[Google metadata queries](https://docs.cloud.google.com/compute/docs/metadata/querying-metadata)
and [cloud-init GCE datasource](https://raw.githubusercontent.com/canonical/cloud-init/22.4.2/cloudinit/sources/DataSourceGCE.py).

## Verify GCE guest-agent provisioning without cloud-init

```sh
bin/pouf check \
  --profile gce --arch amd64 --boot bios \
  --verify-guest-agent --ssh-user poufcheck \
  --assert-command 'test "$(id -un)" = poufcheck' \
  --timeout 5m disk.qcow2
```

This scope requires the image's direct Google guest-agent service and a
working default network configuration. The selected account may already exist
or be created by the agent from metadata. Pouf supplies a fresh ephemeral
metadata key, authenticates through its private network, and then requires:

- All four cloud-init units have not executed in the current boot. Absent
  cloud-init units are supported; cached cloud-init state is ignored.
- Matching GCE manufacturer, product, and SMBIOS UUID.
- A direct `google_guest_agent` process in a running, notify-ready
  `google-guest-agent.service`, with current PID/start/invocation evidence.
- The agent's native instance-ID file matches the run's metadata ID.
- The authenticated ephemeral key appears immediately below the agent's
  `# Added by Google` marker in the selected account's authorized keys.

The image needs SSH, Python 3, systemd, and root or passwordless sudo for the
selected account. The supported native state file defaults to
`/etc/google_instance_id`; the legacy `[Instance] instance_id_dir` setting in
`/etc/default/instance_configs.cfg` is respected. Key reads are bounded and
return only a matching fingerprint result, with no key contents in evidence.

Choose either `--verify-provisioning` for cloud-init or
`--verify-guest-agent` for the independent agent path. The flags cannot be
combined. If cloud-init ran, this agent-only scope is unsupported and cannot
pass. Pouf leaves the image's provisioning configuration in place; fixture
preparation, when needed, is a separate explicit step.

Add `--verify-startup-script --startup-script startup.sh` to check the native
startup service after guest-agent checks pass. This combination uses the
agent's authenticated boot ID without requiring cloud-init.

Reports use scope `gce-guest-agent`, or `gce-guest-agent-startup-script` with
the startup check. They link `guest-agent-evidence.json` rather than cloud-init
evidence. The native report records service, process, machine and instance
identity, key-marker proof, and an optional version from matching current-boot
journal records. Missing access or incomplete native state is inconclusive;
a proven identity mismatch or failed service fails the check.

This subset has passed with Debian's direct agent 20211116.00-6+b7 on an ARM64
test fixture with cloud-init disabled. Manager/plugin agents, OS Login,
network reconfiguration, clock management, and guest attributes need further
coverage. A passed account/key check does not certify those services.

## Verify a native GCE startup script

For an image that already contains cloud-init and Google's native startup
script service (or combine with `--verify-guest-agent` as described above):

```sh
bin/pouf check \
  --profile gce --arch amd64 --boot bios \
  --verify-startup-script --ssh-user debian \
  --startup-script startup.sh \
  --assert-command 'test "$(cat /var/tmp/startup-result)" = ready' \
  --timeout 5m disk.qcow2
```

For example, `startup.sh` could contain:

```sh
#!/bin/sh
set -eu
printf ready > /var/tmp/startup-result
```

`--startup-script FILE` supplies the file's exact UTF-8 contents as the instance
`startup-script` attribute, with a 256 KiB limit. It is also available on
`run` and `metadata gce`. The flag conflicts with the same instance attribute
in `--gce-metadata`. Alternatively, use an instance or project
`startup-script` attribute in that JSON file. The native runner's instance
script takes precedence; project metadata supplies the fallback.

`--verify-startup-script` implies provisioning verification and requires the
GCE profile. By default it selects cloud-init verification; when combined
with `--verify-guest-agent`, it selects the independent native path. After
the selected provisioning checks pass, Pouf reads the current boot's
`google-startup-scripts.service` properties and a bounded journal selection.
The unit must complete successfully, and its runner records must show script
discovery, script exit status zero, and completion. Records must match the
boot ID, process ID, start time, and systemd invocation. Forwarded script
output cannot satisfy the runner's exit-status check. Guest assertions then
run to check the script's effects.

This matters because supported Google runners can log a nonzero script exit
while returning zero from the service process. Pouf checks both outcomes.
A recorded script error fails the check. Incomplete or missing current-boot
logs are inconclusive; an absent service or an unsupported entrypoint is
reported as unsupported and prevents this scope from passing.

The supported entrypoint is a direct
`google_metadata_script_runner startup` command in the native systemd unit.
Adapter/plugin entrypoints and URL scripts need further work. This check
requires systemd, journalctl, Python 3, SSH, and the selected account with root
or passwordless sudo. Pouf observes the image's boot
behavior and leaves agent installation and service startup to the image.

Reports use scope `gce-startup-script`, record the initial selected script's
SHA-256, and link `startup-script-evidence.json`. Evidence includes unit
states, runner version, boot/invocation/process identity, and selected native
outcome messages. Script contents and forwarded output are omitted. Journal
reads are limited to the latest 512 records and 512 KiB per probe; incomplete
evidence cannot pass.

While verification is selected, both instance and project startup-script
attributes (including URL variants) stay fixed so the recorded script digest
continues to describe the supplied payload. Other attributes and tags can
still change through metadata control. The direct-agent tests cover SSH key
updates; other guest-agent services and metadata consumers require separate
assertions and coverage.

## Update GCE metadata while a guest runs

Supply initial custom metadata with `--gce-metadata initial.json` on a GCE
`run`, `check`, or standalone `metadata gce` invocation:

```json
{
  "instance_attributes": {"deployment": "before"},
  "project_attributes": {"environment": "local"},
  "tags": ["test"]
}
```

Pouf prints `Metadata control: /tmp/.../metadata-control.sock` before VM
launch (standalone fixtures use `control.sock`). While the VM or fixture is
running, apply a patch from another terminal:

```sh
bin/pouf metadata update --socket PRINTED_SOCKET --file update.json
```

For example, `update.json` can contain:

```json
{
  "instance_attributes": {"deployment": "after", "obsolete": null},
  "project_attributes": {"environment": "updated"},
  "tags": ["test", "updated"]
}
```

Attribute maps are patches: omitted keys remain, `null` deletes a key, and a
string sets its value. A supplied tag array replaces all tags; an empty array
clears them. Each update is validated and committed atomically. A no-op keeps
the existing ETags and update count. The CLI acknowledgement reports whether
anything changed and the current update count.

The endpoint accepts host requests over a Unix socket with mode 0600 in a
private directory. Guest metadata HTTP remains read-only. A standalone fixture
can select `--control-socket PATH` inside an existing private directory; the
default uses a temporary directory. Sockets and pending requests are removed
or canceled at shutdown.

Guest clients can subscribe with `wait_for_change=true`, `last_etag=ETAG`,
and optionally `timeout_sec=N`. A stale ETag returns current data immediately;
a matching ETag waits for that selected value to change. Recursive directory
waits include descendant changes; a plain directory-listing wait is rejected.
Timeouts return current data with its ETag, even if unchanged. Unrelated and
no-op updates do not complete a selected-value wait. Deleting a watched key
returns 404. Cancellation stops the waiter.

Local limits are 1 MiB per encoded update, 128 attributes per scope, 64 tags,
24 MiB of combined attribute data (including managed user data), 64 concurrent
waiters, and a five-minute maximum wait. Larger requested waits are capped;
omitting `timeout_sec` also uses five minutes. The update API changes only
attributes and tags; instance and network identity stay fixed.

Initial `ssh-keys` or `user-data` attributes cannot override keys or user data
supplied through the dedicated flags or managed provisioning key. Live patches
can replace these attributes deliberately. Changing an attribute does not
make cloud-init rerun. A `startup-script` attribute is data for a guest that
already contains Google's script runner; Pouf does not execute it itself.

Run reports record `metadata_control_socket` (historical after shutdown) and
`metadata_updates` when nonzero. `metadata-updates.jsonl` records bounded
acknowledgements with time and count, omitting names and values. An update
acknowledgement does not prove guest processing: use guest assertions to check
the result.

For a running direct-agent verification, project `ssh-keys` updates can add a
user key while preserving Pouf's managed instance key:

```json
{
  "project_attributes": {
    "ssh-keys": "poufcheck:YOUR_COMPLETE_SSH_PUBLIC_KEY"
  }
}
```

Replace the placeholder with a full public key, including its key type and
base64 data. This requires the guest to permit project keys. Replacing the
instance's entire `ssh-keys` value can remove the verification key, so project
keys are useful for this test. The pinned native integration test waits for
the agent's long poll and requires its managed-key file to contain the new
project key.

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
Neither address is assigned to a host interface. Egress remains denied. The
opt-in x64 `TestAzureCloudInit` guest test accepts
`POUF_TEST_MSVM_X64_PLATFORM_DNS=1` to check UDP and TCP DNS and a resolver
lookup inside the guest.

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
Azure runner; the separate x64 MSVM TCG runner supports the check described
above. Azure is
available through integrated `run`/`check`; standalone metadata fixtures
currently support EC2 and GCE.

VMBus hardware is a separate milestone. The Go core implements protocol 3.0
negotiation, channel lifecycle, fragmented GPADLs and shared rings, with protocol
and fuzz tests. A bounded delivery adapter and heartbeat VSP also pass tests
with NetBSD-format responses in simulated rings. These components
now also have an optional [QEMU native VMBus bridge](contrib/qemu/README.md)
with C ABI and header compile checks. Guarded runner integration is available through
`--verify-vmbus-heartbeat`; native KVM acceptance remains pending. Ordinary
Azure provisioning runs retain `vmbus-transport: unsupported` and use virtio.
See [the VMBus design and adapter contract](docs/VMBUS.md) for the transport,
native heartbeat validation and the remaining device acceptance gates.

An initial single-LUN StorVSP controller and `pouf-hv-scsi` QEMU shim are now
implemented for manual secondary-disk bring-up. They support bounded SCSI
discovery and disk I/O, write protection, FUA and cache flushes. Go, native C
archive/pump, NetBSD-format storage and QEMU header checks pass; **native
`hv_storvsc` guest acceptance remains pending**. See the
[storage setup and limits](contrib/qemu/README.md#synthetic-storage-bring-up)
before using this experimental device.

## Verify native VMBus heartbeat (experimental)

The optional QEMU 8.2.2 extension can now be selected through the runner.
This scope requires **Linux/amd64 KVM**, an amd64 Linux image with native
`hv_vmbus`/`hv_utils`, and the explicitly built QEMU executable described in
[the bridge build guide](contrib/qemu/README.md). It also requires host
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

## Verify a reboot

```sh
bin/pouf check \
  --arch amd64 --boot bios \
  --verify-reboot --ssh-user debian \
  --assert-command 'systemctl is-active my-service' \
  --timeout 10m disk.qcow2
```

`--verify-reboot` uses cloud-init provisioning verification unless
`--verify-guest-agent` selects the independent GCE agent path. After the initial
checks pass, Pouf requests a graceful `/sbin/reboot` through the authenticated guest
connection. It keeps the same QEMU process, writable overlay, EFI variables,
metadata instance ID, SMBIOS identity, network, and ephemeral SSH key.
This check supports EC2, GCE and Azure cloud-init provisioning. For GCE it can
be combined with `--verify-startup-script`, which requires current-boot native
startup-script evidence on both boots. Azure reboot verification cannot be
combined with the experimental VMBus heartbeat verification.

The next boot must have a different kernel boot ID and the same SSH host key.
Pouf then verifies the selected provisioning path, instance and SMBIOS
identity, and every `--assert-command` again. Cloud-init stage timestamps or
native agent service evidence must belong to the current boot; cached
completion from a previous boot does not count. An unexpected
additional reboot, changed host key, or changed instance identity fails the
relevant check. Missing evidence or a boot that never returns is inconclusive.

The overall deadline covers both boots and the transition. If a serial marker
is requested, it must appear at least once during the run; it need not repeat
after reboot. Assertions that should hold on both boots can check persistent
files, services, and once-per-instance user-data behavior.

Reboot reports use scope `ec2-reboot`, `gce-reboot`, `azure-reboot`, or
`gce-guest-agent-reboot`, include a `boots` array, and prefix second-boot
checks with `reboot-`. Initial cloud-init evidence remains at
`guest-evidence.json`; second-boot evidence and logs are under `reboot/`.
The native-agent path instead records `guest-agent-evidence.json` and
`reboot/guest-agent-evidence.json`.
For combined GCE startup verification, the report also points to
`startup-script-evidence.json` and `reboot/startup-script-evidence.json`.
`reboot-transition.log` records the reconnect stage. The original image remains
unchanged. This checks a reboot of the same instance; it does not clean caches
or simulate creating a new instance from an already-provisioned disk.
An opt-in Debian amd64 test verifies GCE reboot with gVNIC, a Persistent Disk,
and a 63-character device name. Set `POUF_TEST_GCE_REBOOT=1`,
`POUF_CLOUD_INIT_IMAGE`, `POUF_CLOUD_INIT_USER=debian`, and `POUF_GVE_QEMU`,
then run `go test ./internal/qemu -run '^TestGCERebootIntegration$' -count=1 -timeout=11m`.
The test checks persistent guest data and fetches the disk name from metadata
on both boots; it verifies that the source image is unchanged.
An opt-in Debian amd64 Azure reboot test uses UEFI, the experimental Azure
NVMe model and generic virtio networking. Set `POUF_TEST_AZURE_REBOOT=1`,
`POUF_CLOUD_INIT_IMAGE`, `POUF_CLOUD_INIT_USER=debian`,
`POUF_AZURE_NVME_QEMU`, `POUF_AZURE_NVME_UEFI_CODE`, and
`POUF_AZURE_NVME_UEFI_VARS`, then run `go test ./internal/qemu -run
'^TestAzureRebootIntegration$' -count=1 -timeout=11m`. The test checks the
Azure datasource, identity, fabric readiness and persistent data, and observes
a QMP reset and an unchanged source image. It does not test VMBus reboot.
To test an image prepared with the native GCE agent, set
`POUF_TEST_GCE_NATIVE_REBOOT=1`, `POUF_GCE_AGENT_IMAGE`,
`POUF_CLOUD_INIT_USER` and `POUF_GVE_QEMU`, then run
`go test ./internal/qemu -run '^TestGCENativeAgentRebootIntegration$' -count=1 -timeout=13m`.
For ARM64, also set `POUF_BOOT_ARCH=arm64`, `POUF_BOOT_UEFI_CODE` and
`POUF_BOOT_UEFI_VARS`. This test additionally verifies a startup script on
both boots; the selected image must contain the native agent and startup runner.

## Verify a cached image as a new instance

```sh
bin/pouf check \
  --arch amd64 --boot bios \
  --verify-reprovisioning --ssh-user debian \
  --user-data initial.yaml \
  --reprovision-user-data replacement.yaml \
  --assert-command 'systemctl is-active my-service' \
  --assert-reprovision-command 'test "$(cat /var/tmp/deployment)" = replacement' \
  --timeout 15m disk.qcow2
```

This scenario implies provisioning verification and runs two VM processes
sequentially. It verifies the first instance, requests authenticated
`/sbin/poweroff`, and waits for normal QEMU exit. Only then does it flatten
the stopped overlay into a self-contained `cached-image.qcow2`.

The second VM boots an overlay of that captured image with a new EC2 or GCE
instance ID, SMBIOS UUID, managed SSH key, network stack, and copied EFI variables.
It must accept the new key and pass cloud-init and identity checks. Its
authenticated kernel boot ID must differ. SSH host keys may change between
instances; both fingerprints are retained in their respective child reports.

`--assert-command` runs on both instances; `--assert-reprovision-command` runs
only on the second. Replacement user data is optional and defaults to the
initial user data. When provided, use second-instance assertions to check its
effects. A serial expression, if supplied, must match independently in each
VM. The overall deadline covers both boots, shutdown, and capture.
`--verify-reboot` and `--verify-reprovisioning` select separate scenarios and
cannot be combined. GCE reprovisioning verifies cloud-init provisioning; it
cannot be combined with native guest-agent or startup-script verification.

Pouf preserves cloud-init caches and does not run `cloud-init clean`. If the
new key fails but the previous key authenticates, it may use that key only to
read diagnostic evidence. A completed current boot with the previous instance
ID under the new machine identity fails with `cached-instance-state`; the old
key cannot satisfy provisioning or run workload assertions. Missing access or
unfinished stages remain inconclusive. This exercises cloud-init's
[first-boot cache determination](https://docs.cloud-init.io/en/latest/explanation/first_boot.html),
including images configured to trust a prior instance's cache.

The parent report uses scope `ec2-reprovisioning` or `gce-reprovisioning`,
records the captured image's
digest, and links both child reports through `instances`. Child directories
contain the usual logs, disk overlays, and evidence. The original disk and
captured base are checked for changes after their respective VM runs.
Captured disks retain guest data and caches; keep their private artifact
directories private and remove them when no longer needed.

## Reports and artifacts

`report.json` records:
- `instance_id`, with `identity_source` (`explicit` or `seed`);
- `clock`, when pinned;
- in `invocation`: the `seed`, its `seed_source` (`flag` or `random`) and a `reproduce` note.

Runs retain private artifact directories under `.pouf/runs/run-*/`, or the
parent supplied with `--output DIR`:

- `overlay.qcow2`: writable disk backed by the unchanged input, or a private
  converted qcow2 copy for VHDX inputs. VHDX conversion may require storage
  proportional to the allocated source data.
- `vars.fd`: copied UEFI variables, if applicable.
- `serial.log`: up to 64 MiB of guest output.
- `qemu.log`: up to 4 MiB of diagnostics.
- `qmp.jsonl`: monitor responses and events read during supervision.
- `metadata.jsonl`: up to 8 MiB of request traces when provider metadata is enabled.
- `metadata-updates.jsonl`: up to 8 MiB of GCE host-update acknowledgements.
- `vmbus-backend.json`: selected native QEMU executable path/digest, version
  and required device capabilities when native heartbeat checks are selected.
- `vmbus-heartbeat-evidence.json`: authenticated guest boot/device/driver data,
  native heartbeat snapshots, observation timestamps and partial-failure details.
- `wire.jsonl`: up to 8 MiB of Azure WireServer request traces.
- `ovf-env.xml` and `provisioning.iso`: private Azure provisioning media, including
  supplied custom data; the report records the ISO SHA-256.
- `startup-script-evidence.json`: selected native GCE unit and current-boot
  runner outcomes when startup verification is requested.
- `guest-agent-evidence.json`: native direct-agent readiness, instance/machine
  identity, and managed-key proof when agent verification is selected.
- `guest-evidence.json`: selected cloud-init state, instance ID, hostname,
  version, SMBIOS fields, and reported errors when verification is selected.
- `provisioning.log`: verification diagnostics, guest assertions, and their
  output (up to 256 KiB per stdout/stderr stream per command).
- `assertions.jsonl`: one JSON line per `--assert-command`, with its 1-based
  `index`, `command`, `start` time, `duration_ms`, `exit_status` (-1 plus an
  `error` if the command did not complete), `stdout` and `stderr` (up to 256
  KiB each), and `truncated` when output was cut.
- `guest-diagnostics/`: collected over SSH only when a check fails after SSH
  login succeeded. It holds `index.json` and one file per command:
  - system: `uname`, `os-release`;
  - cloud-init: its status, and the tails of `cloud-init.log` and
    `cloud-init-output.log`;
  - logs: the current boot's journal tail, `dmesg`, failed units;
  - network: addresses, routes, neighbors, the resolver configuration,
    `resolvectl` and sockets.

  Commands run with `sudo -n` when available. Each command has a 20 s
  limit and 256 KiB of output, and the whole bundle 90 s and 4 MiB.
  `/run/cloud-init/instance-data.json` is never collected, because it can
  contain user data. The cloud-init logs and the journal can still contain
  guest secrets, so treat the directory as sensitive (mode 0700, files 0600).
  The report adds a non-required `guest-diagnostics` check. Diagnostics never
  change the verdict.
- `network.pcap`: the guest port's Ethernet frames, with `--capture-network`.
- `egress.jsonl`: the per-flow egress trace, with `--egress public`; see
  [Egress](#egress).
- `report.json`: validation scope, required checks, coverage gaps, machine
  identity, SSH host-key fingerprint, launch arguments, QEMU version, input
  digest, firmware input digests (`firmware_inputs`), and network
  configuration/counters.

Metadata traces omit tokens, query strings, headers, and response bodies.
Network counters record frames, DHCP offers/ACKs sent, DNS queries, and metadata
requests, with separate Azure WireServer request and fabric-health counters.
`unroutable_guest_replies` counts DNS or DHCP replies dropped because the guest
used an address outside the private subnet. On an overlay the network section
also has `mode: "overlay"`, `overlay`, `instance_name`,
`spoofed_frames_dropped` and `unroutable_frames_dropped`. With
`--capture-network` it adds `capture_frames`, `capture_bytes`,
`capture_dropped` and `capture_error`.
Starting network services does not establish guest connectivity;
assertions and request evidence must be interpreted separately.

The QEMU runner digests `--firmware-code`, `--firmware-vars`, a user-supplied
Azure ARM64 TCG EFI boot volume, the TCG plugin and a `--nitro-uefi-chainloader`
before and after the run; the
required `firmware-unchanged` check fails if any of them changed and is
inconclusive if a digest could not be computed. A QEMU monitor that keeps
missing its reply deadline adds an inconclusive `qemu-monitor` check; a single
late reply is tolerated. On Linux, QEMU runs in its own process group and is
killed if Pouf exits unexpectedly; an interrupted or timed-out run is always
inconclusive.

Pouf reaps QEMU, closes network connections/listeners, and joins network
workers before finalizing the report and source digest check. Private control
sockets are removed. Overlays remain for diagnosis and consume space; delete
finished run directories when no longer needed.

| Exit code | Meaning |
| --- | --- |
| 0 | Requested validation passed, or observation-only VM exited normally |
| 1 | Configuration, launch, network-service, or assertion failure |
| 124 | Deadline exceeded |
| 130 | Interrupted |

An observation-only run can exit zero with an inconclusive report. Inspect the
scope, required checks, and provider coverage before treating it as validation.
The report records the resolved QEMU executable path; native heartbeat runs
link their backend and combined guest/host evidence files.

## Standalone metadata fixture

Host-side fixtures remain available independently. EC2 example:

```sh
bin/pouf metadata ec2 --listen 127.0.0.1:8000

TOKEN=$(curl -fsS -X PUT \
  -H 'X-aws-ec2-metadata-token-ttl-seconds: 60' \
  http://127.0.0.1:8000/latest/api/token)
curl -fsS -H "X-aws-ec2-metadata-token: $TOKEN" \
  http://127.0.0.1:8000/latest/meta-data/instance-id
```

GCE example:

```sh
bin/pouf metadata gce --listen 127.0.0.1:8000 \
  --ssh-user debian --ssh-key ~/.ssh/id_ed25519.pub \
  --user-data cloud-config.yaml

curl -fsS -H 'Metadata-Flavor: Google' \
  'http://127.0.0.1:8000/computeMetadata/v1/instance/attributes/?recursive=true'
```

Only literal loopback bind addresses are accepted. This standalone process is
separate from each run's guest-local metadata service.

## End-to-end scenarios

`pouf-e2e` runs Starlark scenarios (`e2e/scenarios/*.star`). A scenario
defines guests with `vm()` and overlays with `overlay()`, boots them with
`start()`, runs commands in the provisioned guests over SSH with `vm.sh()`,
asserts on the results, and releases the guests with `stop()`. Guests stay up
between `start()` and `stop()`, so scenarios can coordinate several VMs
without guessing timings. Guests take the same arguments, profiles and
config files as `pouf check`.

```sh
go build -o .agents-workspace/tmp/pouf-e2e ./cmd/pouf-e2e
pouf-e2e --check e2e/scenarios/*.star       # resolve only, no QEMU
pouf-e2e --preflight e2e/scenarios/*.star   # probe QEMU, qemu-img, firmware, KVM
POUF_CLOUD_INIT_IMAGE=/path/to/genericcloud.qcow2 POUF_CLOUD_INIT_USER=debian \
  pouf-e2e e2e/scenarios/smoke.star
```

- **Artifacts:** each scenario gets
  `.pouf/e2e/<scenario>-<timestamp>/`, or `--artifacts DIR`. It holds the
  scenario log, every VM's run directory and every overlay's snapshot and
  egress trace. On failure the directory is kept, and the tails of the key
  logs are printed. `--keep-artifacts` also keeps it on success.
- **Skips:** a scenario skips itself with `require_env()` or `skip()`. Skips
  are reported as skips, never as passes.
- **Internet:** scenarios that enable public egress contact real networks.
  They run only with `--allow-internet`, which preflight checks and the
  harness enforces at run time.

The scenarios in `e2e/scenarios/` have passed with Debian 12 ARM64 and
x86-64 guests under TCG (see [Tests](#tests)). Builtins, the VM
lifecycle, preflight capabilities and how to add a builtin are in
[docs/E2E.md](docs/E2E.md).

## Tests

```sh
go test -race ./...
POUF_INTEGRATION=1 go test -v ./internal/qemu
```

Network tests exchange actual Ethernet frames between independent stacks. They
cover DHCP negotiation and rejection, UDP/TCP DNS, IMDSv2 and token isolation,
SSH forwarding, denied host/external connections, malformed frame lengths,
and cancellation/listener cleanup. The image test exercises `qemu-img` and
overlay writes when installed.

Overlay unit tests drive synthetic guests without QEMU. They cover:
- the overlay router: leases, per-provider ARP behavior, isolation between
  instances, port security, and per-instance metadata and DNS;
- `pouf cluster` spec handling and the overall verdict;
- the `pouf network` daemon: lifecycle, joining, frame and metadata relay,
  SSH, and detach on exit.

Guest coverage that goes through `pouf check` options lives in Starlark
scenarios (see [End-to-end scenarios](#end-to-end-scenarios)). The provider
sections below describe what each one establishes:

| Scenario | Checks from inside the guests |
| --- | --- |
| `smoke.star` | One guest is provisioned, reports the expected architecture, and cloud-init is done. |
| `overlay-two-guests.star` | Two guests on one EC2 overlay each read their own IMDSv2 instance ID (matching cloud-init's cache, distinct between them), then resolve, connect to (TCP port 22) and ping the peer by name. |
| `overlay-gce.star` | Two guests on one GCE overlay get `/32` leases with the default route via the gateway. Each reads its own GCE metadata (`instance/id` matching cloud-init's cache, hostname, interface IP), then resolves, connects to (TCP port 22) and pings the peer by name through the gateway MAC. |
| `overlay-subnet.star` | Two guests on an EC2 overlay with subnet `172.31.16.0/20`, one at a fixed address. Each sees its address, the `/20` mask and the default route via `172.31.16.1`, and IMDS reports `local-ipv4` and the subnet CIDR. Each then reaches the peer by name. |
| `reproducible.star` | A guest pinned with `--seed`, `--clock` and `--image-sha256` sees the seed-derived instance ID through IMDS, and its system clock and RTC start at the pinned time. A run with a wrong digest fails before QEMU starts. |
| `egress.star` | With `--egress public`:<ul><li>`deb.debian.org` resolves through DNS forwarding, and an HTTP fetch returns 200;</li><li>link-local `169.254.170.2`, the Azure WireServer, a private address and one of the host's addresses are each refused within 5 s;</li><li>`ping` to an outside address fails;</li><li>`egress.jsonl` records the fetch and each denial's reason.</li></ul> |
| `overlay-egress.star` | Two guests on an egress-enabled overlay each fetch, reach the peer and see denials refused. The shared trace attributes every flow to its instance. |
| `ec2-provisioning.star`, `gce-provisioning.star`, `azure-provisioning.star` | Per provider, user data, a caller-supplied SSH key and a serial marker are delivered and verified. A second guest whose workload exits 7 must produce a failed report while every provisioning check passes. EC2 takes `POUF_TEST_NVME=1` (NVMe root) or `POUF_TEST_ENA=1` with `POUF_ENA_QEMU` (amd64, ENA). Azure also checks `--azure-user-data` from inside the guest through IMDS, and needs `xorriso`. |
| `ec2-reboot.star` | A graceful reboot gives a new boot ID with the same SSH host key and instance; files persist, once-per-instance user data does not rerun, and the held session is on the second boot. |
| `ec2-reprovisioning.star` | A captured disk boots as a new instance with new user data. With `manual_cache_clean` it must fail with the `cached-instance-state` diagnosis. |
| `gce-metadata-updates.star` | A guest long poll observes a host update of attributes and tags, sent once the poll is pending; the audit log holds no attribute data. |
| `gce-startup-script.star` | Native startup scripts on a prepared fixture (`POUF_GCE_STARTUP_IMAGE`): success, a failure the unit hides, and project-level fallback. |
| `gce-guest-agent.star` | The GCE guest agent on an agent-only fixture (`POUF_GCE_AGENT_IMAGE`): account, key and startup script, a failing script, and a runtime `ssh-keys` update installed by the agent. |

```sh
POUF_CLOUD_INIT_IMAGE=/path/to/genericcloud.qcow2 POUF_CLOUD_INIT_USER=debian \
  pouf-e2e --allow-internet e2e/scenarios/*.star
```

- **Architecture and emulator.** The scenarios use TCG and the host's ISA by
  default. `POUF_BOOT_ARCH=amd64` or `arm64` selects a foreign guest ISA,
  which allows 30 minutes. `POUF_QEMU` chooses the emulator, for example
  `bazel-bin/contrib/qemu/qemu_nitro_tcg/bin/qemu-system-x86_64`.
- **Internet.** `egress.star` and `overlay-egress.star` contact the real
  internet, and run only with `--allow-internet`.
- **Results.** All of them have passed under TCG on an ARM64 host, with
  Debian 12 ARM64 guests and, except the two GCE fixture scenarios (whose
  fixtures are ARM64 only), Debian 12 x86-64 guests.

The shared Go helper `integrationArtifacts` remains available to Go
integration tests. A test that uses it keeps its run directories when it
fails, and `POUF_TEST_ARTIFACTS=DIR` keeps them under `DIR/TEST-TIMESTAMP/`
even when it passes. On failure, the test output names the directory and
includes the tails of each run's `assertions.jsonl`, `provisioning.log`,
`guest-diagnostics/index.json`, `metadata.jsonl`, `serial.log` and
`qemu.log`.

Native VMBus acceptance requires the custom QEMU build on a Linux/amd64 KVM
host and a matching unchanged cloud-init image:

```sh
POUF_INTEGRATION=1 \
POUF_VMBUS_QEMU=/path/to/qemu-build/qemu-system-x86_64 \
POUF_CLOUD_INIT_IMAGE=/path/to/amd64-genericcloud.qcow2 \
POUF_CLOUD_INIT_USER=debian \
go test -v -race -timeout 10m ./internal/qemu -run TestVMBusHeartbeatIntegration
```

The test skips other hosts or absent native inputs. Its pass requires retained
guest driver evidence, an advancing native heartbeat in one generation, Azure
provisioning, and source preservation. It has not run natively on this ARM64
development host. Unit fixtures reject wrong drivers/instances/boots, stale or
regressing counters, missing device capabilities, malformed QOM schemas and
VM stops, including a stop after the final guest probe. A parser fuzz test is
available as `FuzzNativeHeartbeatState` in `internal/verify`.

An optional Azure test uses the same unchanged cloud-init image, plus host
`xorriso`. It verifies native Azure detection, optical OVF consumption,
IMDS key delivery, matching fabric Ready, user data and source preservation.
Both a successful workload and a deliberate workload failure are exercised:

```sh
POUF_CLOUD_INIT_IMAGE=/path/to/matching-isa-genericcloud.qcow2 \
POUF_CLOUD_INIT_USER=debian \
pouf-e2e e2e/scenarios/azure-provisioning.star
```

Azure unit tests cover IMDS headers, versions and paths; malformed, oversized
and mismatched health reports; concurrent health updates; OVF namespaces and
custom data; private ISO generation and extraction; DHCP discovery/routes;
destination-based separation of IMDS and WireServer; and isolation from other
runs. The real ARM64 test establishes cloud-init 22.4.2 behavior; other versions,
WALinuxAgent and x86-64 still need a pinned validation matrix.

An optional unchanged-image test verifies DHCP, DNS, IMDSv2, SSH key delivery,
denied host/egress access, a serial assertion, and source preservation:

```sh
POUF_INTEGRATION=1 \
POUF_CIRROS_IMAGE=/path/to/matching-isa-cirros-disk.img \
go test -v -timeout 120s ./internal/qemu -run TestGuestNetworkIntegration
```

It requires host `ssh` and `ssh-keygen`, and AAVMF on Linux ARM64. It creates
temporary test keys and known-hosts files. Tests do not download images or use
your existing SSH identity. The optional blank-disk runner test establishes
startup/timeout cleanup rather than guest readiness.

An optional cloud-init image test exercises automatic EC2 detection, IMDSv2,
managed key delivery, user-data execution, combined serial/provisioning checks,
and successful/failed workload assertions:

```sh
POUF_CLOUD_INIT_IMAGE=/path/to/matching-isa-genericcloud.qcow2 \
POUF_CLOUD_INIT_USER=debian \
pouf-e2e e2e/scenarios/ec2-provisioning.star
```

The cloud-init image must already contain Python 3, SSH, and the selected user
with root or passwordless sudo access. No host SSH client or existing private
key is used by this test. The test supplies offline user data; no guest egress
or image downloads are enabled.

The scenario runs its success and failure cases as two concurrent guests,
each bounded by a 15-minute boot timeout (30 minutes for a foreign ISA).
Avoid overlapping `pouf-e2e` runs under TCG.

The optional reboot integration test checks two real boots of the unchanged
cloud-init image, stable instance/SSH identity, persistent files, once-per-instance
user data, repeated assertions, and source preservation:

```sh
POUF_CLOUD_INIT_IMAGE=/path/to/matching-isa-genericcloud.qcow2 \
POUF_CLOUD_INIT_USER=debian \
pouf-e2e e2e/scenarios/ec2-reboot.star
```

Reboot unit tests also reject unchanged boot IDs, stale stage timestamps,
changed SSH keys, changed instance IDs, extra boots, and failed post-reboot
assertions. Keep VM integration runs sequential when using TCG.


The optional reprovisioning integration test captures an initialized disk and
boots it with a new identity, key, and user data. A second case deliberately
enables `manual_cache_clean: true` and requires a stale-cache failure:

```sh
POUF_CLOUD_INIT_IMAGE=/path/to/matching-isa-genericcloud.qcow2 \
POUF_CLOUD_INIT_USER=debian \
pouf-e2e e2e/scenarios/ec2-reprovisioning.star
```

The two cases run concurrently, four guest boots in all. Unit tests cover capture and
phase failures, key rotation during initialization, stale status, mismatched
hardware, and preventing the old key from satisfying verification.

For the GCE cloud-init scenario, use an amd64 Debian cloud image and a Pouf
QEMU build with gVNIC support:

```sh
POUF_TEST_GCE_REPROVISION=1 \
POUF_CLOUD_INIT_IMAGE=/path/to/debian-genericcloud.qcow2 \
POUF_CLOUD_INIT_USER=debian \
POUF_GVE_QEMU=/path/to/pouf-qemu-system-x86_64 \
go test -v -timeout 13m ./internal/qemu -run '^TestGCEReprovisioningIntegration$'
```

Run it again with `POUF_TEST_GCE_REPROVISION_STALE=1` to exercise the
deliberately retained cloud-init cache. Each invocation runs two guest boots
with TCG, a GCE SCSI boot disk and gVNIC.


The optional GCE test boots the same kind of unchanged cloud-init image with
GCE machine identity and metadata, checks automatic datasource selection, DNS,
key delivery, user data, serial evidence, and successful/failed assertions:

```sh
POUF_CLOUD_INIT_IMAGE=/path/to/matching-isa-genericcloud.qcow2 \
POUF_CLOUD_INIT_USER=debian \
pouf-e2e e2e/scenarios/gce-provisioning.star
```

It has passed on Debian 12 ARM64 genericcloud with cloud-init 22.4.2 and QEMU
TCG. It does not establish Google guest-agent compatibility. GCE protocol unit
tests cover headers, forwarded-request rejection, recursive formats, integer
precision, binary payloads, key validation, request-trace privacy, and
unsupported services; network tests verify scoped DNS and private HTTP access.


The optional live-update test waits until a real guest has subscribed, then
atomically patches instance/project attributes and tags through the private
control socket. The guest must observe the new ETag and all updated values:

```sh
POUF_CLOUD_INIT_IMAGE=/path/to/matching-isa-genericcloud.qcow2 \
POUF_CLOUD_INIT_USER=debian \
pouf-e2e e2e/scenarios/gce-metadata-updates.star
```

This has passed on the unchanged Debian 12 ARM64 reference image. Unit and
network tests also cover stale ETag races, scoped notifications, timeouts,
deletion, invalid/oversized atomic patches, concurrent updates, waiter limits,
HTTP write deadlines, socket permissions, trace privacy, and cancellation with
pending long polls. The CLI fixture test exercises both metadata files and the
`metadata update` command.


Native startup-script integration tests accept an image with cloud-init, the
direct Google startup unit enabled, and the selected SSH account:

```sh
POUF_GCE_STARTUP_IMAGE=/path/to/prepared-native-runner.qcow2 \
POUF_CLOUD_INIT_USER=debian \
pouf-e2e e2e/scenarios/gce-startup-script.star
```

The three concurrent cases verify success, script failure despite a zero
service exit (including a misleading line printed by the script), and project
metadata fallback. Unit tests reject prior-boot records, other PIDs and
invocations, forwarded success text, incomplete journals, and unsupported
service configurations.

The combined startup and reboot test additionally sets
`POUF_TEST_GCE_STARTUP_REBOOT=1` and `POUF_GVE_QEMU` to the experimental
QEMU binary. Run `go test ./internal/qemu -run '^TestGCEStartupRebootIntegration$' -count=1 -timeout=13m`.
For ARM64, set `POUF_BOOT_ARCH=arm64`, `POUF_BOOT_UEFI_CODE` and
`POUF_BOOT_UEFI_VARS`. The prepared image must contain the native startup
runner; the test verifies its current-boot evidence and a guest workload on
each boot, while preserving the source image.

An explicit fixture helper can prepare a separate image from the existing
Debian cloud-init reference image and a checksum-pinned, matching-ISA Debian
`google-guest-agent` package. It transfers the package after cloud-init
completes, installs it inside a disposable guest, enables the startup unit,
disables the general agent/shutdown services to isolate the test, powers off,
and captures the disk. The helper records a manifest and preserves the source.
This preparation is separate from product validation and changes the fixture.

The ARM64 fixture has been tested with Debian's
`google-guest-agent_20211116.00-6+b7_arm64.deb` from
[Debian's package pool](https://deb.debian.org/debian/pool/main/g/google-guest-agent/),
SHA-256 `1441a413917b013627fae1d82d09e5b3840f0650fedaeee3ed4b66f3c9984967`.
Supply the local package and its matching checksum explicitly:

```sh
POUF_PREPARE_GCE_STARTUP=1 \
POUF_CLOUD_INIT_IMAGE=/path/to/debian-12-genericcloud-arm64.qcow2 \
POUF_CLOUD_INIT_USER=debian \
POUF_GCE_AGENT_DEB=/path/to/google-guest-agent_arm64.deb \
POUF_GCE_AGENT_SHA256=1441a413917b013627fae1d82d09e5b3840f0650fedaeee3ed4b66f3c9984967 \
POUF_GCE_FIXTURE_OUTPUT=/tmp/pouf-gce-startup-arm64.qcow2 \
go test -v -timeout 12m ./internal/qemu -run TestPrepareGCEStartupFixture
```

The output path must not exist. No integration test downloads packages or
installs software on the host. The prepared fixture's native runner reports
`Debian 20211116.00-6+b7`; this test does not establish compatibility with newer
adapter/plugin agents or an unchanged official Google image.


The independent guest-agent tests use an image with cloud-init inactive and
the direct agent enabled. They test account/key delivery, native startup
success/failure, and automatic project-key updates through the agent's actual
metadata watch:

```sh
POUF_GCE_AGENT_IMAGE=/path/to/agent-only.qcow2 \
POUF_GCE_AGENT_USER=poufagent \
pouf-e2e e2e/scenarios/gce-guest-agent.star
```

A second explicit fixture helper derives an agent-only image from the startup
fixture prepared above. It disables cloud-init for subsequent boots, enables
the already-installed daemon and its account/instance setup, and leaves
network/clock managers disabled to isolate this subset. The default network
configuration remains in the captured image. Both the source and a preparation
manifest are retained:

```sh
POUF_PREPARE_GCE_AGENT=1 \
POUF_GCE_STARTUP_IMAGE=/tmp/pouf-gce-startup-arm64.qcow2 \
POUF_CLOUD_INIT_USER=debian \
POUF_GCE_AGENT_FIXTURE_OUTPUT=/tmp/pouf-gce-agent-arm64.qcow2 \
go test -v -timeout 7m ./internal/qemu -run TestPrepareGCEAgentFixture
```

The output must not exist. Native validation does not invoke either preparation
helper. Unit probes also cover absent/active/incompletely observed cloud-init
units, unmanaged or malformed keys, stale IDs, different processes and journal
invocations, and input-data privacy.

## License

pouf is dual-licensed under the [MIT License](LICENSE-MIT) or the
[Apache License 2.0](LICENSE-APACHE), at your option
(`SPDX-License-Identifier: MIT OR Apache-2.0`). Unless you explicitly state
otherwise, any contribution you intentionally submit for inclusion in pouf is
dual-licensed in the same way, without any additional terms or conditions.

Some files carry a different license in their SPDX header:

| Files | License |
| --- | --- |
| `contrib/qemu/pouf-heartbeat.c`, `pouf-storvsp.c`, `tcg/pouf-hyperv.c`, `tcg/pouf-hyperv.h`, `tcg/pouf-synic-test.c` (QEMU device models built into QEMU) | GPL-2.0-or-later |
| `contrib/qemu/pouf-ena.c`, `pouf-gve.c` | BSD-3-Clause |
| `contrib/qemu/*.S`, `contrib/qemu/tcg/probe.S` | MIT |
| `contrib/msvm/*.patch` (changes to Microsoft's MSVM firmware) | BSD-2-Clause-Patent, the license of that firmware ([LICENSE.msvm](contrib/msvm/LICENSE.msvm)) |

Files without an SPDX header, including the fixtures under `testdata/`, are
covered by the dual license.

The QEMU builds produced by Bazel (`//:qemu_*` and the `pouf msvm-x64`
bundle) contain QEMU, so each is distributed under QEMU's GPL-2.0 as a whole.
Anyone who distributes those binaries must make the corresponding source
available. How pouf code reaches each build:

- The native KVM VMBus QEMU (`//contrib/qemu:qemu`) links the VMBus Go
  archive (`cmd/pouf-vmbus-qemu`) and the GPL-2.0-or-later device models.
- `qemu_nitro_tcg`, `qemu_gce_tcg` and `qemu_provider_arm64_tcg` link the
  ENA/gVNIC Go archive (`cmd/pouf-ena-qemu`) and the BSD-3-Clause device models.
- The plugin builds (`qemu_plugin_tcg`, `qemu_plugin_arm64_tcg`) and the
  msvm-x64 bundle are unmodified upstream QEMU. pouf's VMBus code is in a
  separately loaded TCG plugin. The bundle ships QEMU's license texts and a
  `NOTICE` naming the exact QEMU source archive.

The Go archives use only pouf's own packages, the Go standard library and
`golang.org/x` (BSD-3-Clause), so under the MIT option they are
GPL-2.0-compatible. The `pouf` CLI itself does not link QEMU. Its third-party
dependencies are permissively licensed: gVisor (Apache-2.0), go.starlark.net
(BSD-3-Clause), kong (MIT), BurntSushi/toml (MIT), go.yaml.in/yaml (MIT and
Apache-2.0), insomniacslk/dhcp (BSD-3-Clause) and golang.org/x (BSD-3-Clause).
