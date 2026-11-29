# Experimental Azure ARM64 boot check

`pouf msvm` runs one ARM64 guest using Linux/ARM64 KVM, synthetic VMBus
storage and networking, and either the source-built MSVM firmware described in
[contrib/msvm](../../contrib/msvm/README.md) or the pinned released firmware
with the explicit compatibility option below. It requires `qemu-img` and
`xorriso` on `PATH` and access to `/dev/kvm`. Build it with Go or, on a
Linux/ARM64 host, with `bazel build //:pouf_msvm`. The Bazel executable is
`bazel-bin/cmd/pouf-msvm/pouf-msvm_/pouf-msvm`.

```sh
go run ./cmd/pouf msvm \
  -image /path/to/guest.qcow2 \
  -firmware /path/to/MSVM.fd \
  -expect-serial 'login:' \
  -timeout 5m
```

Bazel can supply the pinned released firmware without a manual extraction:

```sh
bazel build //:pouf_msvm //:msvm_arm64_firmware
bazel-bin/cmd/pouf-msvm/pouf-msvm_/pouf-msvm \
  -image /path/to/azure-image.qcow2 \
  -firmware bazel-bin/contrib/msvm/msvm_arm64_firmware/MSVM.fd \
  -released-firmware-compat -verify-provisioning -timeout 5m
```

Bazel verifies the release archive and the extracted firmware; the adjacent
`LICENSE` contains the firmware license notice.

The `-released-firmware-compat` option accepts the ARM64 `CLANGPDB` release
from [mu_msvm v26.0.50](https://github.com/microsoft/mu_msvm/releases/tag/v26.0.50).
Select `firmware-RELEASE-AARCH64-CLANGPDB.tar.gz` and pass its `FV/MSVM.fd`:

```sh
go run ./cmd/pouf msvm \
  -image /path/to/azure-image.qcow2 \
  -firmware /path/to/FV/MSVM.fd -released-firmware-compat \
  -verify-provisioning -timeout 5m
```

The archive SHA-256 is
`5a61a0460a2f6951de5c0fc33fbacce3ddba3352b7e7a58fd526eb975debe4f3`;
the firmware file must have SHA-256
`8f5ec953388c3c28c7192f0e62b4bb833033805317e16cb5399dabfde7ebffe3`.
Pouf checks the full firmware digest and copies the file into memory, then
changes 66 known executable HVC sites in that private copy and enables a bounded
set of KVM legacy-control filters. The input firmware file is not modified.
The JSON result records its original digest and `firmware_conduit` as
`released-legacy-smccc-compat`. This compatibility path is experimental,
supports only this exact release, and does not implement all legacy hypercall
controls or authenticate the modified in-memory firmware. The source-built
standard-SMCCC path remains available without this option.
If the pinned release is supplied without the option, the runner reports the
required option before starting the VM.

The standalone `pouf-msvm` executable accepts the same options and remains
available through `go run ./cmd/pouf-msvm` or the Bazel target above.

The opt-in guest integration tests can also run through Bazel on Linux/ARM64:

```sh
bazel test //internal/hyperv/msvm:msvm_test --test_strategy=standalone \
  --test_env=POUF_TEST_MSVM_RUNNER=1 \
  --test_env=POUF_TEST_MSVM_ARM64=/path/to/MSVM.fd \
  --test_env=POUF_TEST_MSVM_LINUX_IMAGE=/path/to/prepared-debian.qcow2 \
  --test_arg=-test.v --nocache_test_results
```

The serial-marker and cancellation tests require a Debian cloud-init image
with the MSVM serial console enabled. To run just the provisioning tests with
an unmodified Debian 12 ARM64 genericcloud image, add
`--test_filter=TestAzureARM64Provisioning`. Those tests also check that the
guest's root disk is attached to the synthetic storage controller and that
the synthetic network driver is bound. They do not cover arbitrary images.

Use `-memory-mib` to choose 128–3072 MiB of guest RAM (default 768 MiB).
Use `-disk-size-mib` to grow the disposable OS disk. It cannot shrink the
source, and partition-table and filesystem growth remain guest operations.
The JSON report records the requested size as `memory_mib`. Ubuntu Azure
passed the complete guest checks with 1537 MiB using the released firmware and
3072 MiB using source-built firmware; the guest test touched and verified pages
above 1 GiB and 2 GiB respectively. The opt-in test accepts
`POUF_TEST_MSVM_MEMORY_MIB` to choose the guest size. Set
`POUF_TEST_MSVM_CPUS=8` to exercise all eight CPUs as part of the Ubuntu
guest test.

On hosts with 4 KiB pages, the runner gives SynIC message and event pages
independent backing and quiesces vCPUs while changing their mappings. It
restores the original RAM when an overlay is removed. On hosts with larger
pages it currently falls back to swapping page contents. The VMBus alias guard
remains enabled, and these mechanisms do not protect against uncoordinated
external DMA. The ARM64 runner remains experimental.

The marker is a literal string, not a regular expression. Serial output goes
to standard error; a JSON result goes to standard output, including firmware
and source hashes, source-preservation status, root-disk I/O and network
counters, and fabric reports. Root-disk counters aggregate firmware and guest
access across channel opens; they do not identify which issued an operation.
The report also includes up to 64 decoded firmware boot-device events and a
count of additional events dropped from the report. Firmware boot status alone
does not establish that the guest kernel or userspace started.
An optional `-user-data` file supplies Azure cloud-init custom data.
Add `-firmware-serial-console` to select COM1 as the firmware console and
publish an ACPI SPCR table. This lets guests that use the firmware console or
SPCR write to the emulated PL011; it does not add guest device drivers.
For a single scripted response, `-serial-send-after` waits for a literal
prompt and `-serial-send` supplies the bytes to queue to COM1. Both are limited
to 4096 bytes. `-serial-send-delay` can wait up to one minute after the prompt;
some guests reset their input buffers while entering polling mode. The result's
`serial_input_bytes` counts bytes accepted into the UART, not bytes consumed by
the guest. With serial input configured, `-expect-serial` only matches output
after all input bytes have been accepted into the emulated UART; use it to
check the guest's response.
Use an image configured to output its boot and login messages on the MSVM
PL011 serial console. A serial marker alone does not establish that cloud-init
or an application succeeded.

Add `-verify-guest-network` with a serial marker to require a fresh ICMP echo
reply from `10.0.2.15` after that marker. The result reports whether the check
was requested and verified. A guest firewall or a different address can make
the check time out even when other network traffic works.

For an Azure cloud-init image with Python 3 and passwordless `sudo`, use
`-verify-provisioning` in place of the serial marker. Pouf supplies an
ephemeral SSH key through IMDS, authenticates over the private network, and
checks current-boot cloud-init completion, the Azure datasource, OVF media,
instance and SMBIOS identity, DHCP, metadata and a WireServer Ready report.
The SSH host key is recorded on first use. `-ssh-user` selects the Azure admin
user (default `pouf`), and repeatable `-assert-command` options require guest
commands to succeed after provisioning. The JSON result includes the guest
evidence and checks. If both verification and a serial marker are requested,
both must pass. These checks remain scoped to the experimental hardware and do
not certify behavior on an actual Azure VM.

On provisioning failure, the report includes up to the last 16 KiB of the
verification log in `provisioning.diagnostics`, plus a truncation flag when
needed. It can contain guest command output; the private temporary log is
removed during normal cleanup.

With `-verify-provisioning`, add `-verify-network-reopen` to cycle the guest's
synthetic network interface down and up, reconnect over a new SSH session with
the same observed host key, and check the boot ID and Azure IMDS VM ID. This
requires the guest's `ip` command and passwordless `sudo`. It checks an
interface restart, not a VMBus channel reset or VM reboot.

With `-verify-provisioning`, `-verify-agent-goal-state` checks that the Azure
Linux Agent is running and has stored this instance's legacy shared
configuration. The host also requires the guest to request the explicit
`vmSettings` unsupported response and fetch the hosting and shared
configurations. This requires `systemctl`, Python 3 and passwordless `sudo` in
the guest. It does not check agent updates, certificates, extension execution,
or the FastTrack protocol.

With `-verify-provisioning`, `-verify-storage-io` writes 4 MiB of test data
to a temporary file on the guest root filesystem using direct I/O, requests a
sync, and reads and checks every block using direct I/O. The check also requires
matching read/write byte deltas and a successful sync in the root StorVSP
backend. It requires Python 3, direct-I/O support, and a writable `/var/tmp` on
the root filesystem. Background guest I/O can contribute to the counters;
they are not per-process accounting. The temporary file is removed in the
guest, and writes remain on the disposable disk copy.

Use `-time-sync` to offer the experimental Hyper-V time-synchronization service.
It sends an initial UTC sync and periodic samples correlated with the guest's
partition reference clock. The `time_sync` JSON object reports negotiation and
reply counts when enabled; a reply does not prove the guest adjusted its clock
or establish clock accuracy. The guest decides whether to apply a sample.

With `-verify-provisioning`, `-verify-shutdown` requests a graceful guest
power-off after provisioning succeeds. The runner requires both a VMBus
acknowledgement and a normal KVM power-off event; a reboot, crash or hibernation
does not satisfy the check. The `shutdown` JSON object reports protocol counts,
and `guest_powered_off` records the observed terminal event. An Ubuntu ARM64
Azure guest passed this check with time synchronization enabled.

With `-verify-provisioning`, `-verify-kvp-exchange` sets a per-instance key
in the guest's external KVP pool, verifies its value over SSH, deletes it,
and verifies the key is absent. It also enumerates that key and a guest-provided
automatic-pool entry over VMBus, and checks bounded lookup through enumeration
before and after deletion. This requires the KVP guest daemon, Python 3,
and passwordless `sudo`. The JSON report includes negotiated versions and
request/reply counts. The runner implements host-initiated string SET and DELETE for the external
pool and enumeration of pools 0 through 3. The independent device also has
an experimental GET request; an Ubuntu Azure guest returned an empty value
with success for a nonempty key, so direct GET is not verified. Other KVP
operations are not implemented; enumeration of non-external pools beyond the automatic-pool
probe has not been guest-tested. A
Canonical Ubuntu 22.04 ARM64 Azure image passed this check alongside cloud-init,
NIC restart, and the legacy agent goal-state check. The opt-in
`TestAzureARM64UbuntuAzureImage` accepts that image through
`POUF_TEST_MSVM_UBUNTU_IMAGE`.

This provisioning path passed with an unmodified Debian 12 ARM64 genericcloud
image (SHA-256 `9bc031acc7b1058d0a4f50050af598314ca063969ab228514cef8f67945ebb81`),
including OVF user data, a root disk on StorVSP, NetVSP networking, and a
deliberately failing guest assertion. It did not require serial output. The
source-built firmware used had SHA-256
`32687461eab1e7c5bd140c60f64fba6c44b5555d2787227a72b2a0d9c996a937`.

With firmware serial redirection, the official NetBSD 11.1 evbarm-aarch64
installer reaches its kernel console and reports that its VMBus device is not
configured and its boot device is unknown. This does not reach userspace. The
opt-in `TestAzureARM64NetBSDInstaller` records that diagnostic for this image;
set `POUF_TEST_MSVM_NETBSD_IMAGE` to its decompressed raw path and select that
test with `--test_filter=TestAzureARM64NetBSDInstaller`. Set
`POUF_TEST_MSVM_NETBSD_VERSION` when testing a different version. The test sends `?`
at the root-device prompt after a short delay and checks the kernel's help
response; it does not establish that the installer can mount a root disk.

Use `-resource-disk-mib` to add an initially empty, disposable Azure-style
resource disk (default 0, disabled; maximum 1048576 MiB). Its sparse backing
file is private to the run and removed on normal teardown; guest writes do not
persist across runs. The JSON result reports its requested size and separate
backend I/O counters. The root and resource disks use distinct synthetic
VMBus instance IDs with Azure-compatible OS and resource prefixes. An Ubuntu
22.04 Azure ARM64 guest recognized `/dev/disk/azure/os` and
`/dev/disk/azure/resource`, automatically partitioned and formatted a 256 MiB
resource disk as ext4, and mounted it at `/mnt`. The guest wrote, synced, and
read back a file there; the host observed resource-disk writes and syncs. On a
Linux host whose temporary filesystem supports hole punching, the resource disk
and private root copy also advertise SCSI UNMAP. The Ubuntu guest ran `fstrim` on `/mnt`; the
host observed discard operations on the private sparse backing file. UNMAP is
limited to one range of at most 64 MiB per command, with discarded bytes reading
as zero. An Ubuntu Azure guest also trimmed a bounded range of its mounted root
filesystem and verified a file afterward, with the source-image digest unchanged.
Unsupported backing filesystems do not advertise this capability. Swap setup, other images, and reboot behavior have not been
established by this test. Changing the root instance ID from earlier
Pouf builds also changes its VMBus-based device paths; images that persist
those paths may need updating.

For the Ubuntu Azure ARM64 guest integration test, set
`POUF_TEST_MSVM_NETWORK_REBIND=1` to unbind and rebind its synthetic NIC
driver. The test checks that the host opens a new VMBus network lease during
the guest command, then verifies a fresh authenticated connection and metadata.
Set `POUF_TEST_MSVM_NETWORK_REBIND_COUNT` from 1 through 5 to repeat the
rebind; each cycle must open a new lease and complete a guest metadata query.
Set `POUF_TEST_MSVM_SCSI_SAVED=1` to check SCSI error status and sense data
through the guest's synthetic root disk. This diagnostic currently fails for
saved MODE SENSE and unsupported INQUIRY; an out-of-range read is also checked.
Set `POUF_TEST_MSVM_SCSI_INFO_PAGE=1` to query the informational-exceptions
mode page through both six- and ten-byte SCSI commands. The emulated disk
reports informational-exception notifications disabled; it does not provide
failure prediction or health monitoring.
Set `POUF_TEST_MSVM_OPTICAL_LOAD_EJECT=1` to check that loading the fixed
provisioning disc succeeds, eject reports a media failure, and the disc stays
readable afterward.

The source image is copied to a private raw disk; conversion can require the
full virtual disk size. The guest network is isolated and has no outbound host
or internet access. This path supports one to eight vCPUs (`-cpus 8` selects eight), 128–3072 MiB RAM,
volatile firmware variables and a bounded subset of Hyper-V. The vCPUs are
scheduled serially, so this tests guest SMP behavior without parallel vCPU
execution; multi-vCPU boots can be considerably slower. The released firmware
and an unchanged Ubuntu Azure ARM64 image passed four-vCPU provisioning,
per-CPU affinity, network reopen, KVP, and storage I/O checks. Four-vCPU
checks also passed with source-built standard-SMCCC firmware; a separate
two-vCPU run with 1537 MiB RAM accessed guest physical pages above 1 GiB. It does not offer
an unrestricted interactive serial console, host SSH forwarding, general VM pause/reset or a complete
Azure hardware model. Use a source-built standard-SMCCC firmware or explicitly enable the
pinned released-firmware compatibility path described above. Other operating systems and host architectures
are not supported by this experimental command.

StorVSP reports the Azure-style `Msft` / `Virtual Disk` and `Msft` /
`Virtual CD/ROM` SCSI inquiry identities. Its VPD serial is locally supplied,
not an Azure-issued identifier. Changing the vendor from earlier
Pouf builds also changes the VPD 0x83 identifier and any guest symlink derived
from it; images that persist those paths may need updating.
