# Tests

This page lists the test commands, the Starlark guest scenarios, and every
opt-in guest integration test with its environment variables. Guest tests are
opt-in, and a skipped test is not a pass.

## Unit and network tests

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

## Guest scenarios

Guest coverage that goes through `pouf check` options lives in Starlark
scenarios (see [End-to-end scenarios](e2e.md)). The table
below and the provider sections later on this page describe what each one
establishes:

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

## Go integration test artifacts

The shared Go helper `integrationArtifacts` remains available to Go
integration tests. A test that uses it keeps its run directories when it
fails, and `POUF_TEST_ARTIFACTS=DIR` keeps them under `DIR/TEST-TIMESTAMP/`
even when it passes. On failure, the test output names the directory and
includes the tails of each run's `assertions.jsonl`, `provisioning.log`,
`guest-diagnostics/index.json`, `metadata.jsonl`, `serial.log` and
`qemu.log`.

## Native VMBus acceptance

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

## Azure provisioning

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

## Guest network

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

## EC2 cloud-init provisioning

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

## EC2 reboot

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

## EC2 reprovisioning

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

## GCE reprovisioning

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

## GCE cloud-init provisioning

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

## GCE metadata updates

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

## GCE startup scripts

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

### Startup fixture preparation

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

## GCE guest agent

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
fixture prepared in
[Startup fixture preparation](#startup-fixture-preparation). It disables cloud-init for subsequent boots, enables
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

## Reboot integration tests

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

## Provider boot matrix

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

The opt-in provider boot matrix can also use UEFI: set `POUF_BOOT_UEFI=1`,
`POUF_BOOT_UEFI_CODE`, and `POUF_BOOT_UEFI_VARS` to compatible firmware files.
The guest must already use a serial console. The test checks that QEMU uses a
private variables copy and that both supplied firmware files remain unchanged.
Set `POUF_BOOT_ARCH=arm64` for an AArch64 guest; UEFI is required in that mode.

For an image whose serial login allows the `root` account without a password,
set `POUF_BOOT_NETBSD_ROOT_SHELL=1` with the NetBSD live-image bootstrap to
send `root` at the login prompt and require a shell prompt. This proves an
interactive userspace login, not that an application or service is healthy.

### Smokedegg Nitro ENA regression

The opt-in `TestSmokedeggNitroENA` regression accepts the separately supplied
smokedegg SMP diagnostic image using `POUF_TEST_SMOKEDEGG_IMAGE` and the
experimental QEMU binary using `POUF_TEST_SMOKEDEGG_QEMU`. It allocates 2 GiB,
supplies test user data, and checks ENA, DHCP, metadata and the service listener.
Set `POUF_TEST_SMOKEDEGG_HANDOFF=1` to also run the BIOS handoff diagnostic;
that run does not model Nitro's observed dropped IPIs.

### Nitro handoff and Hyper-V CPU runs

The boot-matrix variables for the Nitro BIOS handoff
(`POUF_BOOT_NITRO_HANDOFF`, `POUF_BOOT_NITRO_KEEP_LINT0`) and the Hyper-V CPU
runs (`POUF_BOOT_HYPERV_TCG`, `POUF_BOOT_NETBSD_HYPERV_DISCOVERY`,
`POUF_BOOT_NETBSD_VMBUS_AUTOEOI_PROBE`) are described with those experiments in
[Nitro x86 and Hyper-V CPU experiments](../hardware/nitro-x86-experiments.md).

## NVMe root

Set `POUF_TEST_NVME=1` with the EC2 provisioning integration test to check
NVMe enumeration and guest provisioning on a prepared cloud-init image.

## GCE disk names

An opt-in Debian amd64 test boots a disposable overlay twice, setting the
second boot's root argument to the full by-id path. Set
`POUF_TEST_GCE_BYID_BOOT=1`, `POUF_CLOUD_INIT_IMAGE` to a Debian 12 cloud
image, and `POUF_GVE_QEMU` to the experimental QEMU binary. Set
`POUF_TEST_GCE_PD_63=1` to use a 63-character name instead of the default
36-character test name, then run
`go test ./internal/qemu -run '^TestGCELongDiskNameBoot$' -count=1 -timeout=9m`.
The test changes GRUB only on the overlay and checks source-image preservation.

## EBS and ENA endpoint tests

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
the restart check at MTU 1500.

For diagnosis, `POUF_EBS_ARM64_ENA_RENEW=1` requests a DHCP renewal after
each restart, and `POUF_EBS_ARM64_MTU_1500=1` runs the fixture at MTU 1500.
The separate `TestEC2VFIOARM64VirtioRecoveryControl` uses the same image and
EBS endpoint with a virtio NIC; enable it with
`POUF_EBS_ARM64_VIRTIO_CONTROL=1`. Add `POUF_EBS_ARM64_MTU_9000=1` to test
that control at MTU 9000. These are test-only overrides.

The opt-in `TestEC2VFIOAMD64Discard` guest test uses the EBS x64 image, firmware, QEMU and
cloud-init variables above together with `POUF_EBS_DISCARD=1`.
Add `POUF_EBS_DISCARD_FOUR=1` or `POUF_EBS_DISCARD_EIGHT=1` to run that
check with four or eight vCPUs. A tested Debian guest attached the matching
number of NVMe I/O queues. Add `POUF_EBS_QUEUE_TRAFFIC=1` to run CPU-pinned
direct reads and require a published completion on every queue. Add
`POUF_EBS_QUEUE_MIXED=1` to run concurrent pinned writes and readback on
separate unpartitioned ranges of the disposable disk.

Set `POUF_EBS_STATS=1` with the EBS guest variables above and run
`go test ./internal/qemu -run '^TestEC2VFIOEBSStatistics$' -v` to check the
vendor page against guest I/O. The opt-in `TestEC2VFIOReboot` and
`TestEC2VFIOARM64Reboot` use their respective EBS image, firmware, QEMU and
cloud-init variables with `POUF_EBS_REBOOT=1`. They check a same-instance
reboot with independent EBS and ENA, including persistent guest data, root
device identity, the firmware log and a stable SSH host key. The source image
is unchanged. Add `POUF_EBS_CACHE_CHECK=1` to query, disable and re-enable
the NVMe volatile cache on each boot.

## gVNIC endpoint tests

The opt-in tests `TestGCEVFIOGuestBoot` and `TestGCEVFIOARM64GuestBoot` use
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

## TCG DMA coherency diagnostic

To repeat the diagnostic with an ARM64 QEMU binary and GNU cross-binutils, run
`POUF_TEST_TCG_DMA_QEMU=/path/to/qemu-system-aarch64 go test ./internal/vfiouser -run '^TestTCGExternalDMACodeCoherency$' -v`.

## gVNIC and ENA device tests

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

## Azure x64 MSVM tests

The opt-in guest tests can set `POUF_TEST_MSVM_X64_SMP_SHARED_RAM=1` with
`POUF_TEST_MSVM_X64_SMP_PROBE=1` and 2048 MiB to use shared-RAM atomics for
SynIC words under multi-threaded TCG. While the BSP is inside its bounded idle
callback, an AP hypercall can wake its poll through a coalescing nonblocking
pipe. This cannot wake a BSP after the callback has returned. The probe still
has unsynchronized page overlays, DMA and idle wakeups; it does not establish
general SMP safety. The plugin rejects page collisions between SynIC,
hypercall and VP-assist overlays, but this does not quiesce vCPUs or DMA.

An opt-in Debian 12 test trims a bounded range of the disposable synthetic
root filesystem and checks a file afterward. Set
`POUF_TEST_MSVM_X64_SYNTHETIC_ROOT_TRIM=1`,
`POUF_TEST_MSVM_X64_PROVISION_IMAGE` to the cloud image, and the firmware,
QEMU, data and plugin paths used by the
[`pouf msvm-x64` runner](../providers/azure.md#pouf-msvm-x64-x64-tcg), then run
`go test ./internal/msvmx64 -run '^TestAzureAuthenticatedProvisioning$' -count=1 -timeout=14m`.
The test requires an ext4 root and host hole-punch support.
Set `POUF_TEST_MSVM_X64_MODE_SENSE=1` with the same image and artifact paths
to exercise current, changeable and default MODE SENSE page controls on the
synthetic boot disk using guest SG_IO. Add
`POUF_TEST_MSVM_X64_MODE_SENSE_SAVED=1` to test saved values; this currently
fails because SG_IO reports success for a command the model rejects.
Add `POUF_TEST_MSVM_X64_SCSI_TRACE=1` to capture guest SCSI completion
tracepoints during that diagnostic when tracefs is available.

The opt-in `POUF_TEST_MSVM_X64_SUSTAINED=1` guest tests exercise repeated metadata requests and require observed heartbeat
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

The opt-in x64 `TestAzureCloudInit` guest test accepts
`POUF_TEST_MSVM_X64_PLATFORM_DNS=1` to check UDP and TCP DNS and a resolver
lookup inside the guest.
