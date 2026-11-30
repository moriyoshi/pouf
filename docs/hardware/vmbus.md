# VMBus emulation

VMBus is a required hardware milestone for Azure image validation. The existing
Azure profile verifies cloud-init using virtio storage/networking and synthetic
platform services. It does **not** establish Hyper-V device compatibility.

The Go protocol engine, bounded delivery adapter and heartbeat VSP are
implemented in `internal/hyperv/vmbus`. An optional QEMU 8.2.2 C device now
connects its native VMBus transport to the shared Go heartbeat service.
The C ABI and QEMU header compile checks pass; native KVM guest validation is
still pending. The runner now offers a guarded `--verify-vmbus-heartbeat`
scope; ordinary Azure provisioning retains the VMBus hardware gap.

## Implemented core

The engine consumes copied `HvCallPostMessage` input bytes and
`HvCallSignalEvent` arguments, and produces SynIC messages and event requests.
Its memory interface operates on validated guest physical addresses.

- Explicit protocol 3.0 negotiation, including rejection of newer versions so
  guests can retry older versions. Version 6.0 contact messages may include a
  client ID; the server returns the original unsupported-version response for
  those extended requests without interpreting their version-specific fields.
  The format follows the MIT-licensed [OpenVMM protocol definitions](https://openvmm.dev/rustdoc/linux/vmbus_core/protocol/index.html).
- Offers with correctly encoded interface/instance GUIDs, relation IDs, dedicated
  event connection IDs, and an all-offers-delivered reply. No device is offered
  by default; a known device GUID requires a VSP implementation.
- Fragmented GPADL assembly, with a single page-aligned range containing
  noncontiguous PFNs. Incomplete descriptors reserve their full quota.
- Open/results, close, GPADL teardown, relation release, host rescind, and unload.
  Open state exposes the target VP, request ID, event connection and device data.
  A teardown of a pinned non-ring GPADL is accepted but its completion is
  deferred until all existing pins close; new pins are refused in the meantime.
  An open that names a GPADL with a deferred teardown or a live pin as its ring
  fails.
  The adapter reserves queue capacity before collecting completion messages.
  Direct `Bus` users must call `CompleteTeardowns` after device work and retain
  every returned message until delivery or partition reset.
- Separate guest-to-host and host-to-guest rings over the GPADL. Supports in-band
  and completion packets, guest GPA-direct snapshots and host transfer-page
  indications, with bounded range counts, 8-byte alignment, transaction IDs, ring trailers,
  noncontiguous pages, page/ring wraparound, and the empty/full distinction.
- Publication ordering, interrupt masks and empty-to-nonempty notifications.
  Consuming guest packets also handles the guest's pending-send threshold.
  Host sends return `ErrFull` and require adapter/VSP retry; the host producer
  does not advertise pending-send optimization.
- Per-partition resource bounds, input copying, descriptor revalidation after
  copying shared bytes, and cleanup of partial mappings on reset/unload.

Current fixed limits:

| Resource | Limit |
| --- | --- |
| Virtual processors | 256 |
| Channels | 32 |
| GPADLs, including incomplete ones | 64 |
| Pages per GPADL | 4096 (16 MiB) |
| Total reserved GPADL pages | 8192 (32 MiB) |
| SynIC control payload | 240 bytes |
| In-band/completion packet, excluding ring trailer | 64 KiB |
| GPA-direct request data | 128 KiB |

Hyper-V pages are always 4 KiB. A guest's kernel page size can differ; the
transport must preserve the PFN list supplied by the guest, including gaps
around larger guest header pages. No cross-ISA or native guest compatibility
claim is established by these protocol tests.

Protocol 4.x/5.x, multi-range or unaligned GPADLs, subchannels, channel retargeting,
and full synthetic NIC transport are not implemented. The ring supports GPA-direct
requests from the guest and transfer-page indications to the guest, not both
directions for each packet type. Mapping quotas support a 15 MiB receive buffer but must be
revisited against additional real guest configurations and storage workloads.

## Delivery adapter and heartbeat VSP

`NewAdapter` now connects the bus core to a bounded delivery queue and a
host-initiated heartbeat service. It configures one heartbeat offer with the
standard heartbeat interface GUID and an explicit nonzero instance GUID.
The generic `New` bus still offers no devices unless configured.

The adapter owns its bus and serializes control calls, service work, queue
delivery and reset. Its `Sink` interface is the remaining VMM-specific boundary:

- `TryMessage` accepts an owned message copy or reports busy. A busy route keeps
  its queued replies in order, while other VP/SINT routes can progress. The sink
  must implement the SynIC slot pending/EOM handshake and retain any message it
  accepts until delivery or an explicit reset.
- `Signal` sets the channel event bit before injecting the SINT; it must retain
  the event when the SINT is masked. Repeated events for the same channel/route
  coalesce.
- `Reset` synchronously discards staged deliveries from the previous generation.
  The VMM must first stop vCPUs and quiesce callbacks.

The default queue holds 128 messages/events combined; configurable capacity is
2–4096. Optional device factories can add explicit offers and run one service
per open channel. The queue must accommodate all offers and the final marker.
Before changing bus state, `PostMessage` reserves room for the maximum replies
for that operation. A full queue returns
`HV_STATUS_INSUFFICIENT_BUFFERS` (19) without accepting the call. Host rescind
similarly requires delivery capacity and quiesces the heartbeat service while
the guest closes the channel, tears down GPADLs and releases the relation ID.

Every adapter operation takes the captured partition generation. Reset advances
it, rejects stale callbacks, clears queues and bus mappings, and invalidates
heartbeat evidence. Channel opens also have monotonically increasing generations,
so closing/reopening with the same guest `openid` cannot reuse negotiated state.
Heartbeat request IDs remain unique across opens and adapter resets.

The heartbeat VSP negotiates **IC framework 3.0 and heartbeat service 3.0**;
these are separate from VMBus protocol 3.0. It offers one version of each,
requires the guest to select those versions, then sends sequence-number probes.
Only a correctly matched guest response with the incremented sequence establishes
liveness. Negotiation, channel open and host requests alone do not.

Validation includes pipe and IC lengths, alignment padding, message type,
response flags/status, outer and inner transaction IDs, selected versions,
reserved bytes and heartbeat sequence. Unsolicited, duplicated and old-open
replies fail. A missed deadline marks the heartbeat unhealthy without failing
the adapter and retires the request: its late reply is validated against that
request and discarded, and only a fresh valid reply restores liveness. A
malformed late reply still fails. Snapshot evidence includes the channel
generation, phase, request/reply counts, latest sequence, reply timestamp and
outstanding deadline.

The default probe interval is 2 seconds and response deadline is 5 seconds;
both are configurable. Unsent ring-full requests are retried without advancing
IDs or starting a deadline. Once committed, requests are not blindly retried.
Memory, delivery and protocol failures leave the adapter failed until reset.
A blocked control-delivery queue at an outstanding service deadline is reported
as a transport stall rather than missing guest heartbeat proof. Any adapter
failure revokes its current liveness claim.

There are no background goroutines or timers: the VMM must periodically call
`Tick` with monotonic host time, including when no guest signal arrives.
`Tick` attempts control replies before service traffic. A new service starts
only after queued control replies are delivered, while already-open services
can continue if an unrelated control reply is blocked and queue capacity remains.
It drains guest responses even if a signal was coalesced, retries full rings and
checks deadlines.
After delivery completion/EOM, call `Drain` with the original captured generation.
Sink callbacks run under the adapter lock and must not call back into it.

The pure-Go adapter does not create a VM or implement CPU features and ACPI
discovery. The `internal/hyperv/synic` package adds a guest-memory delivery
sink and a generation-checked partition interface for SynIC register writes,
EOM, hypercall inputs and periodic ticks. It is not yet connected to a VM
backend. The optional QEMU device below uses QEMU's native bus instead, sharing
`HeartbeatService` through the `HeartbeatTransport` interface.

`NewKVMARM64Machine` now assembles the fixed-RAM Linux/ARM64 KVM setup:
SMCCC filters, vCPUs, their run mappings, GICv3, a quiescer and the configured
PPI injector. The two-vCPU instruction probe runs on that setup. It borrows
caller-owned RAM and requires the owner to supply signal handling, quiesce
vCPUs and devices before close, and implement firmware loading, boot registers,
MMIO, guest instruction validation and device discovery. It is not yet a
production VM runner or Azure image boot path.

`KVMARM64EventPump` provides periodic vCPU wakeups for a frontend that must
poll devices when the guest is idle. Its timer only kicks the vCPU; the poll
callback runs synchronously after `KVM_RUN` returns, so it can coordinate SynIC
and GIC work with exit handling. The owner still handles every KVM exit, other
vCPUs, virtual-time deadlines, cancellation and teardown. Close the pump after
the run loop stops and before closing the vCPU. An opt-in KVM test exercises
idle wakeups, cancellation and poll errors, and the Azure provisioning harness
uses this pump for network and VMBus polling.

`KVMARM64MMIOBus` validates and routes MMIO exits to nonoverlapping device
regions while the vCPU is stopped. It rejects malformed or boundary-crossing
accesses and commits read data only after the device succeeds. The firmware
boot harness uses it for the firmware registers and both PL011 ports; callers
remain responsible for handling unmapped exits and stopping on device errors.

`KVMARM64HyperV` assembles a single-vCPU partition, SynIC page overlays, an
explicit caller authorization policy, and standard SMCCC exit handling on an
existing machine. It exposes device snapshots, polling, and retryable teardown;
the source-firmware provisioning test uses it. Its owner still drives the vCPU
and other exits, stabilizes guest translation and DMA, keeps the construction
context live through teardown, and stops workers before closing. It is a
runtime component, not a complete frontend or a privilege policy.

`KVMARM64Frontend.Step` joins the event pump, Hyper-V SMCCC handling and MMIO
bus for one vCPU. It reports unhandled exits to its owner, which must handle
them and call `AcknowledgeUnhandled` before re-entry. The frontend refuses
re-entry while an exit is pending and latches device or execution errors as
fatal. It leaves device, clock, authorization, reset and
machine lifecycle policy to that owner. Its required device-poll callback runs
on the stopped-vCPU thread on idle wakeups and after hypercalls. The MSVM
peripheral group supplies a callback that polls both UART receive timeouts and
the firmware watchdog, and reports the earliest VM-time deadline. The owner
must provide a clock that stops on VM pause and an interval appropriate to
the devices' deadlines. The source-firmware provisioning test drives this
frontend; another KVM test checks idle polling and an unmapped MMIO exit.
`VMClock` provides a pause-aware device clock based on a monotonic source; it
starts paused and the owner must coordinate its pause and resume with vCPU and
device workers. It does not control KVM's architectural timer. The ARM64 guest
test uses it for the frontend, UARTs, firmware clock, watchdog, and Hyper-V
reference counter. The counter advances by at least one 100 ns tick on each
running read and remains fixed while paused. Unit tests verify that watchdog
and reference time do not advance during a pause; a complete VM pause and
resume path is not yet implemented.

`NewMSVMARM64VolatilePlatform` assembles the firmware registers, both PL011
ports, generation ID, watchdog, clock, crypto and in-memory NVRAM services.
The caller supplies guest memory, VM time, interrupts and lifecycle callbacks,
and drives the peripheral group. Variables disappear when the platform is
discarded; authenticated variables and secure boot are not implemented. The
Linux guest harness uses this assembly for both standard-SMCCC and experimental
breakpoint firmware paths.

`NewKVMARM64MSVMRuntime` combines the firmware loader, volatile platform,
single-vCPU Hyper-V partition and frontend on a caller-owned machine. The
source-firmware Azure guest test uses this runtime for boot and teardown. It
requires a caller-supplied authorization policy, VM clock, device backends and
callbacks, and rejects vCPU steps while the clock is paused. The owner still
handles unrecognized exits, machine and backend lifetimes, VM pause/reset, and
page-table/DMA stability; this is not yet a complete CLI runner.

`LoadMSVMARM64Firmware` installs an 8 MiB Microsoft ARM64 UEFI image, bootstrap
stack and identity page tables, and sets the primary vCPU state using the
[MIT-licensed OpenVMM ARM64 loader](https://github.com/microsoft/openvmm/blob/a87959568a59641801717838482c084aee5f2aaa/vm/loader/src/uefi/mod.rs)
layout. `BuildMSVMARM64Config` builds the required platform records from
the machine topology and caller-provided GUID, entropy and MMIO windows; it
can include caller-supplied ACPI tables. `BuildMSVMARM64MADT` builds the GICv3
MADT from the machine's controller addresses and vCPU affinities. With this
configuration, the opt-in probe routes firmware MMIO through
`MSVMFirmwareMMIO` and reaches a firmware event reporting no boot devices.
The probe has no disk attached. Its variable service uses
`NewMSVMInMemoryNVRAM`. This bounded, disposable store supports basic variable
reads, writes, enumeration, and the runtime transition. It retains variables
only for the lifetime of the store, including variables marked nonvolatile; it
does not provide persistent storage, authenticated variables, or secure boot.
The dispatcher also uses `MSVMGenerationID`, `MSVMClock`, `MSVMCrypto`,
`MSVMWatchdog`, and caller-provided diagnostics and event callbacks. The VM
owner must schedule watchdog polling at its VM-time deadline, handle expiry,
and pulse the ACPI interrupt on Generation-ID changes. Clock settings and
NVRAM are not persistent. A complete VM runner and platform discovery remain
to be implemented. A separate negative probe verifies the missing configuration
diagnostic. Neither is a successful UEFI or disk boot. With a
matching ARM64 MSVM.fd image, run:

```sh
POUF_TEST_MSVM_ARM64=/path/to/MSVM.fd go test ./internal/hyperv/synic \
  -run '^TestKVMMSVMARM64(EarlyFirmware|ConfiguredFirmware|LegacyFirmwareVMBus|InstrumentedEFIHandoff)$' -count=1 -v
```

The separate legacy VMBus probe instruments a private copy of the firmware by
replacing aligned `HVC #1` words with debug breakpoints. For the tested image,
KVM debug exits drive the existing Hyper-V partition: firmware negotiates VMBus
3.0, opens a StorVSP channel, and reads an empty disposable in-memory disk.
The EFI handoff probe instead generates a GPT/FAT disk and a small ARM64 EFI
application in memory and verifies that the firmware loads and executes it.
This binary-wide transformation is only a test instrument; it can change data
that resembles an instruction and is not a safe general interception mechanism.
The opt-in Linux boot test uses the same firmware instrumentation and a supplied
raw ARM64 Debian 12 disk to reach systemd's `local-fs.target` through StorVSP
on KVM. The image must already direct the console to the MSVM PL011, for example
with `console=ttyAMA0,115200 earlycon=pl011,mmio32,0xeffec000` in its kernel
command line. The test maps the disk privately so guest writes are discarded,
and compares the complete source SHA-256 before and after the child exits;
it does not verify login or networking. Run it with:

```sh
POUF_TEST_MSVM_ARM64=/path/to/MSVM.fd \
POUF_TEST_MSVM_LINUX_IMAGE=/path/to/serial-configured.raw \
  go test ./internal/hyperv/synic -run '^TestKVMMSVMARM64InstrumentedLinuxBoot$' -count=1 -v
```

An additional opt-in test waits for the serial login prompt and verifies that
the guest echoes input through the PL011 receive path and GIC. It uses the same
variables and `-run '^TestKVMMSVMARM64InstrumentedLinuxSerialInput$'`. The
image must start a serial getty without waiting for a network service or cloud
metadata; the test image used `cloud-init=disabled` and masked
`systemd-networkd-wait-online.service` in its kernel command line. The test
drives the UART receive timeout while the vCPU is stopped; it does not provide a
general VM-time scheduler or verify authentication.

An opt-in Linux/ARM64 KVM network probe attaches the NetVSP device to the
isolated network alongside StorVSP. With instrumented firmware and a Debian 12
guest running a DHCP client, the guest's `hv_netvsc` driver completed the DHCP
discover/request exchange and the isolated network sent an acknowledgement.
That demonstrates guest transmit and receive through the synthetic NIC. A
second probe continues until the guest makes an HTTP request to the isolated
metadata address after DHCP. The tested guest requested `/openstack` and the
Azure handler returned HTTP 400, so this is evidence of post-DHCP connectivity,
not Azure datasource selection or provisioning. Run the DHCP check with the same firmware and image variables
as the boot test plus `POUF_TEST_MSVM_NETWORK=1` and
`-run '^TestKVMMSVMARM64InstrumentedNetwork$'`. The image needs a DHCP client;
this Go integration test is excluded from the Bazel SynIC test target because
it additionally links the isolated network stack. The probe polls devices from
the stopped vCPU loop and retains its one network stream across firmware and
OS channel opens through `netvsp.SharedBackend`. It gives each channel an
exclusive lease and revokes old leases on close. Frames already in flight or
queued can cross the lease boundary. The VM owner closes the shared backend;
this is not a finished runtime frontend.

To check the post-DHCP HTTP request, additionally set
`POUF_TEST_MSVM_NETWORK_METADATA=1` and select
`TestKVMMSVMARM64InstrumentedNetworkMetadata`. The separate
`TestKVMMSVMARM64HardwareBreakpointNetworkMetadata` also requires
`POUF_TEST_MSVM_HW_PROBE=1` and uses the exact-image hardware-breakpoint
experiment described below; the same guest request passed with firmware bytes
unmodified. Both checks require a guest that initiates a metadata request.

The opt-in `TestKVMMSVMARM64HardwareBreakpointAzureIMDS` goes further with a
prepared disposable Debian image: its startup service performs an Azure IMDS
request, verifies the returned VM ID and prints `POUF_AZURE_IMDS_OK` to the
serial console. The host checks both the HTTP 200 and the guest marker after
DHCP. Install the example
[`azure-imds-probe.service`](../../internal/hyperv/synic/testdata/azure-imds-probe.service)
in a copy of a serial-enabled image and enable it for `network-online.target`;
the image also needs `curl`, systemd-networkd and DHCP. Then set
`POUF_TEST_MSVM_NETWORK=1`, `POUF_TEST_MSVM_HW_PROBE=1`,
`POUF_TEST_MSVM_AZURE_IMDS=1`, `POUF_TEST_MSVM_ARM64`, and
`POUF_TEST_MSVM_LINUX_IMAGE` to run that test. This verifies a test service's
IMDS read, not cloud-init datasource selection or Azure provisioning.

The companion `TestKVMMSVMARM64HardwareBreakpointAzureFabric` checks a guest
read of the WireServer goal state: the host records a successful goal-state
request and the guest validates the returned VM ID before writing a serial
marker. Enable the example
[`azure-fabric-probe.service`](../../internal/hyperv/synic/testdata/azure-fabric-probe.service)
in the prepared image, and use the same environment with
`POUF_TEST_MSVM_AZURE_FABRIC=1`. This uses the WireServer address and route,
but does not establish that the guest consumed its DHCP discovery option or
reported provisioning readiness.

`TestKVMMSVMARM64HardwareBreakpointAzureReady` uses the example
[`azure-ready-probe.service`](../../internal/hyperv/synic/testdata/azure-ready-probe.service)
to retrieve goal state, submit a matching `Ready` health report and print a
serial marker after the accepted response. The host checks the identity-bound
report as well as the guest marker. Enable that service in the prepared image
and set `POUF_TEST_MSVM_AZURE_READY=1` with the network and hardware-probe
variables above. This is a test-generated report, not evidence that cloud-init
or an Azure guest agent has completed provisioning.

For a network probe, set `POUF_TEST_MSVM_REQUIRE_DISK_WRITE=1` to require at
least one guest storage write before success. The prepared Azure Ready image
has passed this check with hundreds of private writes while its source digest
remained unchanged. The digest comparison also runs on a failed or timed-out
child; concurrent external changes to the source make the check fail.

`TestKVMMSVMARM64PreparedDiskBoot` exercises the existing `PrepareRawDisk`
storage backend during a real ARM64 KVM boot. It converts an inspected source
to a private temporary raw copy, verifies the source before and after, and
checks that firmware closes the disk channel, the OS reopens it, and the guest
writes to the disposable copy before reaching `local-fs.target`. The test has
passed with raw, qcow2 and dynamic VHD sources of the same Debian image. It
requires `qemu-img`, sufficient temporary disk space for the virtual capacity,
the exact-image hardware-breakpoint firmware setup described below, and a
serial-enabled guest. Run with `POUF_TEST_MSVM_PREPARED_DISK=1`,
`POUF_TEST_MSVM_HW_PROBE=1`, `POUF_TEST_MSVM_ARM64`, and
`POUF_TEST_MSVM_LINUX_IMAGE`. The conversion is a disposable raw copy, not a
space-efficient overlay; this integration test does not make it a VM runner.

StorVSP also offers a bounded read-only CD-ROM device with 2,048-byte blocks.
The opt-in `TestKVMMSVMARM64InstrumentedAzureOVF` generates an Azure OVF ISO,
offers it as a separate VMBus storage controller and verifies Linux enumerates
`sr0` and the optical backend receives reads. Set `POUF_TEST_MSVM_NETWORK=1`,
`POUF_TEST_MSVM_AZURE_OVF=1`, `POUF_TEST_MSVM_ARM64` and
`POUF_TEST_MSVM_LINUX_IMAGE`; `xorriso` must be available. The stronger
`TestKVMMSVMARM64InstrumentedAzureOVFRead` uses
`POUF_TEST_MSVM_AZURE_OVF_READ=1` and a guest prepared with the example
[`azure-ovf-probe.service`](../../internal/hyperv/synic/testdata/azure-ovf-probe.service).
That guest mounts the ISO read-only and reads `ovf-env.xml` before printing a
serial marker. Both tests use instrumented firmware. Media change, eject,
and complete MMC support remain open.

The opt-in `TestKVMMSVMARM64InstrumentedAzureProvisioning` goes further: it
adds the Azure SMBIOS chassis asset tag and VM serial, provides OVF user data,
and requires cloud-init's completion line to name `DataSourceAzure`, the user
data marker, a successful Azure IMDS request and an accepted WireServer
`Ready` report. The tested Debian 12 ARM64 image had serial-console kernel
arguments; its source digest remained unchanged during the run. Set
`POUF_TEST_MSVM_NETWORK=1`, `POUF_TEST_MSVM_AZURE_PROVISION=1`,
`POUF_TEST_MSVM_ARM64`, and `POUF_TEST_MSVM_LINUX_IMAGE` to run it.
`TestKVMMSVMARM64HardwareBreakpointAzureProvisioning` additionally requires
`POUF_TEST_MSVM_HW_PROBE=1` and has passed with the unmodified firmware image
and the limited, image-specific breakpoint strategy described below. Neither
test verifies general firmware interception or other guest images; the test
fixture supplies ephemeral local identity and networking.

`TestKVMMSVMARM64HardwareBreakpointAzureSSH` also requires
`POUF_TEST_MSVM_AZURE_SSH=1` and verifies authenticated SSH. It generates a
fresh key, exposes only its public half through Azure IMDS, connects directly
through the private network without a host listener, records the observed host
key fingerprint, and checks an OVF user-data-created file, the `hv_storvsc`
and `hv_netvsc` device bindings and `/dev/sda1` root in the guest. This check
assumes the tested Debian image's root partition layout. The host key is observed on first use in this isolated test, not
authenticated against an independently trusted identity. The test uses the
same exact firmware and breakpoint limitations as above.

`TestKVMMSVMARM64PreparedAzureSSH` combines that provisioning and SSH check
with `PrepareRawDisk` in a single boot. Set `POUF_TEST_MSVM_NETWORK=1`,
`POUF_TEST_MSVM_HW_PROBE=1`, `POUF_TEST_MSVM_PREPARED_AZURE_SSH=1`,
`POUF_TEST_MSVM_ARM64`, and `POUF_TEST_MSVM_LINUX_IMAGE`; `qemu-img` and
`xorriso` are required. A qcow2 Debian source passed with guest disk writes,
firmware-to-OS channel reopen, OVF optical reads, Azure cloud-init, IMDS,
WireServer Ready and authenticated SSH, and its complete source hash remained
unchanged. The test remains a harness, not a generally safe firmware backend.

Explicit virtual and physical timer PPIs (20 and 19 for this
setup) are needed to match the firmware's virtual timer. `MSVMPL011` supplies
bounded serial device emulation. On ARM64 KVM, its interrupt callback can use
`KVMARM64Machine.SetSPILevel` with absolute GIC IDs 33 and 34 for the first
and second ports; the owner must serialize each line, quiesce callbacks before
closing the machine, and schedule receive timeouts. An opt-in KVM test verifies
serial receive assertion and deassertion against the virtual GIC. The stage-1
instruction walker and KVM HVC validator support
MMU-enabled guests, but their owner must ensure privilege authorization and
stable page tables and TLBs. `KVMSynICOverlay` provides zeroed pages
while preserving hidden guest RAM; its owner must coordinate other devices and
overlays with the same quiescer. `SynICInitiallyEnabled` explicitly selects
the initial controller state used in this firmware probe.

On Linux/ARM64, `KVMGuestMemory` adapts fixed, page-aligned writable RAM
mappings to the SynIC memory interface. It checks guest and host-range overlap,
rejects holes and overflow, and uses sequentially consistent atomic word
operations. The VM owner registers these same pages with KVM, prevents aliases
through separately mapped backing pages, excludes MMIO/ROM and overlays, and
keeps mappings stable until all vCPUs and devices are quiesced. The real KVM
probe uses this adapter; it does not by itself create or boot a VM.

On ARM64, `ARM64SMCCCDiscovery` returns the Hyper-V vendor UID for the SMCCC
vendor-hypervisor UID query. A frontend must intercept the configured conduit,
validate the caller and return all four result registers. Arm DEN0028 specifies
function ID `0x8600ff01`; the Microsoft feature-discovery page currently lists
a different ID. `DecodeARM64HVCRegisters` translates the documented SMCCC `HVC #0`
and legacy `HVC #1` register conventions. `ARM64Hypercall` supports bounded,
memory-based Get/Set VP register calls for guest OS identity, VP index, and the
implemented SynIC controls. It also exposes early, read-only version, privilege,
recommendation, implementation-limit and hardware-feature registers, with a
conservative capability mask. When configured with a VM-owned reference clock,
it also exposes `HvRegisterTimeRefCount` before OS identification and advertises
the reference-counter privilege. The callback supplies partition-relative 100 ns
ticks and must honor VM suspension and strictly increasing cross-vCPU reads.
It validates guest identity, self-partition/VTL0
targets, rep progress and page bounds; the VM frontend must still validate the
instruction, caller privilege and partition privileges. `ExecuteARM64FastRegisterHVC`
implements single-element fast Get/Set VP-register calls for both conventions;
other fast register forms remain unsupported. An opt-in Linux/ARM64
KVM test installs SMCCC filters and runs guest `HVC #0` instructions to discover
the UID, read features before identification, set identity, configure and read back SynIC, post
VMBus contact, and read the
version response from the SynIC message page. The test maps its one SINT to
PPI 18 and sets the KVM GICv3 pending latch while the vCPU is stopped. The guest
acknowledges two separate interrupts and reads a subsequent channel offer; the
second request is issued by the host fixture after the guest clears its slot.
`VPQuiescer` provides a reusable vCPU entry barrier and exclusive operation: it
kicks registered running vCPUs, waits for their exits, and blocks re-entry until
the operation finishes. `LatchedVPKick` retains early kicks and arms an
immediate-exit flag before signaling an active vCPU. The frontend must supply
nonblocking flag and signal callbacks, pin the vCPU thread, check
`KVM_CAP_IMMEDIATE_EXIT`, and serialize other GIC state writers through the
same barrier. On Linux/ARM64, `KVMVCPU` wraps the pinned KVM run thread and
immediate-exit mapping. `KVMGICPendingInjector` combines the barrier with a
redistributor pending-latch update for one configured vector and PPI; it takes
explicit KVM affinity encodings and preserves other pending bits. The owner
still supplies the signal callback, VM lifecycle and architecture-specific
vector mapping. `HandleKVMARM64SMCCC` dispatches supported KVM hypercall exits
through the partition, checks the exit format and EL1 state, and restores
register results, including the supported SMCCC fast register calls. Its required validator must confirm the guest instruction is HVC #0
and check caller and partition permissions, including virtual-address
translation when the guest MMU is enabled. The tested MSVM firmware uses legacy
`HVC #1`; on this host KVM did not forward those calls after installing filters
for their control values. Without a separate interception method, the
unmodified firmware reports VMBus contact failure. A frontend capable of
safely intercepting that convention is still needed.

`HandleKVMARM64LegacyHVC` dispatches an already intercepted `HVC #1` and
advances the stopped vCPU. `NewKVMARM64LegacyHVCValidator` checks the actual
instruction through the supported EL1 translation walker and calls an explicit
authorization policy. These helpers do not intercept instructions; their
caller must keep page tables and TLB state consistent, stop competing vCPUs
and DMA, and stop the VM if register updates fail.

Another **test-only** experiment replaces aligned `HVC #1` words in a private
firmware copy with `HVC #0`, then filters the legacy control values through KVM
and dispatches their original register convention. With the prepared Debian
ARM64 image, it reaches Azure cloud-init, IMDS, WireServer Ready and SSH using
VMBus storage and networking, without debug breakpoints. It is enabled with
`POUF_TEST_MSVM_LEGACY_SMCCC_PROBE=1`, together with the firmware, image,
network and KVM variables used by the provisioning test. This word-wise
transformation can corrupt embedded data and is not safe for general firmware.
A separate build of `mu_msvm` commit `e40f28cf73aa58eac627a107375f4e00223f0470`
with [the source conduit patch](../../contrib/msvm/legacy-smccc.patch) also passed
the provisioning and SSH test, with no binary rewriting or debug breakpoints.
Set `POUF_TEST_MSVM_SMCCC_SOURCE_FIRMWARE=1` when supplying that build. The
tested build's firmware SHA-256 was
`8e6e132fcbc367fda9a3c2582fb27ed7f8e5870b2878eee1fe547f00a6259409`;
build outputs may vary. The filter set, guest privileges and all firmware and
OS hypercalls still need a general policy, and the test frontend is not a
production VM runner.

A further source build uses [the standard SMCCC conduit patch](../../contrib/msvm/standard-smccc.patch),
which adapts the firmware's ARM64 assembly inputs and fast-register outputs to
the Hyper-V `HVC #0` register convention. Its provisioning test passed with
the existing Hyper-V SMCCC filters, without the extra legacy-control filters,
binary rewriting or debug breakpoints. The tested firmware SHA-256 was
`32687461eab1e7c5bd140c60f64fba6c44b5555d2787227a72b2a0d9c996a937`;
build output may vary. Run `TestKVMMSVMARM64StandardSMCCCProvisioning` with
`POUF_TEST_MSVM_STANDARD_SMCCC_PROBE=1` and the usual firmware, image, network
and KVM variables. This validates the GNU-style assembly build and the tested
guest path, not all firmware calls, privilege policies, or other toolchains.

An experimental KVM single-step probe handles the first `HVC #1` from the
unmodified MSVM image before KVM executes it, without changing the firmware
bytes. `TestKVMARM64LegacySingleStepExperiment` also verifies dispatch and
continued execution in a tiny instruction fixture. This is not a firmware boot
solution: the experiment assumes identity-mapped trusted firmware, and a
longer trial exhausted 10 million exits without reaching VMBus contact. An
actual frontend would need to handle translation and TLB consistency,
interrupts, all debug exits, vCPU coordination and performance safely.

A further **test-only** experiment installs hardware breakpoints at five HVC
addresses observed in an instrumented trace of one specific firmware image
(SHA-256 `8f5ec953388c3c28c7192f0e62b4bb833033805317e16cb5399dabfde7ebffe3`)
with 768 MiB RAM. Using the unmodified firmware and a privately mapped Debian
disk, it reaches `local-fs.target` and a separate test checks serial input echo
at the login prompt. Run both with:

```sh
POUF_TEST_MSVM_HW_PROBE=1 POUF_TEST_MSVM_ARM64=/path/to/MSVM.fd \
POUF_TEST_MSVM_LINUX_IMAGE=/path/to/serial-configured.raw \
  go test ./internal/hyperv/synic -run '^TestKVMMSVMARM64HardwareBreakpointLinux' -count=1 -v
```

The serial test also needs the cloud-init and network-wait configuration
described above. The host needs at least five hardware breakpoints. This is
not a safe general interception policy: untraced paths, different firmware,
allocation or RAM layout, and altered guests can use other HVC addresses, and
the test assumes identity-mapped firmware and a trusted single vCPU. The exact
firmware hash is checked, and unexpected configurations can fail or time out.

The fixture then starts two vCPUs and verifies that the pending latch returns
`EBUSY` both while they run and after only the target vCPU is stopped. It stops
the other vCPU through `VPQuiescer` and the KVM injector, delivers the queued
all-offers response, and resumes both; the target acknowledges a third
interrupt. The test also checks an unrelated pending PPI remains set. A separate fixture
step signals a vCPU just before `KVM_RUN` and confirms immediate exit prevents
guest execution. These are instruction-level tests, not a production VM
frontend. A backend must also prevent
concurrent interrupt-state updates during the pending-register read/modify/write.
The fixture also reports
whether the PPI trigger mode is writable.
On the tested host, PPI 18 remained level-sensitive after a configuration
write. KVM’s documented ARM64 IRQFD routes target SPIs or LPIs, not PPIs; see
the [KVM IRQFD API](https://docs.kernel.org/virt/kvm/api.html#kvm-irqfd).
This serialized fixture does not establish a production interrupt delivery
mechanism or general ARM SynIC routing. Run it on a capable host with:

```sh
POUF_TEST_KVM_ARM64=1 go test ./internal/hyperv/synic \
  -run '^TestKVMARM64SynICPost$' -count=1 -v
```

The Linux C archive exports `PoufPartitionCreateWithARM64` for an optional
versioned reference-clock callback and `PoufPartitionExecuteARM64` for a VM frontend.
The HVC dispatcher combines UID discovery and register dispatch, checks the partition
generation and VP, and returns X0–X3 only on success. The native C harness tests
the ABI, including the legacy HVC convention and stale-generation handling.
`PoufPartitionExecuteARM64Fast` also exposes the single-element fast Get/Set
VP Registers calls with X0–X17 for both supported HVC conventions; it leaves
the register array unchanged on error.
The VM still owns instruction/privilege validation and interrupt injection.

This is an instruction-level fixture, not an image boot or an integrated KVM
backend. Multi-element fast calls, production interrupt routing and
deassertion, firmware, storage and network frontend integration
remain open.

`Partition.Hypercall` decodes slow `HvCallPostMessage` and both forms of
`HvCallSignalEvent`, validates the control word and input alignment, and copies
slow-call inputs from guest RAM. It reports unreadable input separately so the
backend can handle the memory access rather than return a successful call. The
backend using this raw dispatcher must check the caller's privilege and
hypercall interface state and implement architecture-specific fault and overlay
rules.
For x64, an optional `HypercallOverlay` backend supplies the protected mapping;
the partition then implements the guest OS ID, hypercall and VP-index registers,
gates trapped calls on interface state and execution mode, and prevents overlap
with its SynIC pages. Overlay changes are transactional: a failed installation
or removal must leave the old mapping intact. A failed removal during reset
prevents reset from advancing, so the VM owner must handle that error. No
production VM backend supplies this interface yet.

The `vmbus_archive` C ABI also exports a standalone partition interface with
RAM, atomic-word and interrupt callbacks, SynIC register access, hypercall
dispatch, ticks and reset. It offers heartbeat and can also offer a synthetic
SCSI disk and NIC through explicit disposable-disk and Ethernet callback
interfaces. The owner must supply network isolation, CPU interception,
hypercall-page and VP-assist mappings, and fault handling. Optional x64
callbacks expose the Go register and overlay lifecycle and a mode-checked
hypercall entry point, including MSR `0x40000073`;
no production VM backend is connected to these entry points. The linked C
harness tests guest-memory message delivery, interrupt backpressure, StorVSP
negotiation, scatter/gather disk I/O, NVSP/RNDIS frame transfer, and lease
cleanup, not a booted guest.

The optional `VPAssistOverlay` interface similarly lets a backend supply the
per-VP, guest-writable assist-page overlay and implements MSR `0x40000073`.
Assist pages are checked against one another, the hypercall page and SynIC
pages. An overlay backend must implement the actual page mapping and must not
advertise unsupported assist features. If overlay removal fails during reset,
the partition rejects guest operations until reset is retried. This Go path is
connected to the diagnostic TCG plugin, which intercepts the per-VP register
and uses RAM-swapped shadow pages. This is not a protected mapping and does not
serialize concurrent guest accesses or DMA. The plugin does not advertise EOI
assist, and this diagnostic support is not a production VM backend.

For x86, `PoufPartitionCreateWithX64Clock` accepts the same partition-relative
100 ns clock contract as the ARM64 constructor and exposes the read-only
reference-counter MSR. AutoEOI can be supplied independently. The VM must stop
guest reads while the clock is paused and preserve the clock across reset. This
C ABI is not connected to the current QEMU TCG CPU implementation.

`PoufPartitionCreateWithX64SynIC` adds a native callback for atomic SynIC
message and event page overlays, with optional AutoEOI, clock and timers. The
backend must stop vCPUs, serialize DMA and mapping changes, initialize new pages,
and restore hidden mappings on disable. A failed callback leaves both mappings
unchanged; reset and close must be retried after cleanup failure. The previous
constructors retain their existing contracts. This is an integration interface,
not a QEMU TCG implementation.

`PoufPartitionX64CPUID` supplies an opt-in Hyper-V CPUID profile for an x86
backend with both CPU overlays, SynIC page overlays, AutoEOI and a reference
clock configured. It advertises reference count, SynIC, hypercall and VP-index
registers plus PostMessage and SignalEvent; it does not advertise timers or
assist optimizations. The frontend must set the architectural hypervisor-present
bit, route CPUID leaves and satisfy the CPU and device contracts. Its version is
a synthetic compatibility identity. This is not connected to the QEMU TCG
frontend and does not establish guest acceptance.

`PoufPartitionCreateWithX64Timers` additionally enables four synthetic timers per vCPU in message or direct
interrupt mode. Internal timer samples may repeat the same 100 ns count;
consecutive guest register reads must still advance. The owner must drive `Tick` while the guest is
running, even when vCPUs are idle. One-shot and periodic expirations use the
shared reference clock and retry when the SINT is masked or its message slot
is occupied. Direct interrupts bypass SynIC message pages and retry if the
backend cannot yet inject them. Lazy mode is rejected by this constructor. The current clock
contract rejects counter regression, including a 64-bit wrap. Deadlines beyond
the representable range stay pending, and missed periodic signals are skipped
without shifting the period phase. Backend integration
and booted guest acceptance remain open.

`PoufPartitionCreateWithX64LazyTimers` opts into lazy timers by requiring an
availability callback for each vCPU. A halted vCPU that can be awakened is
available; a suspended or unscheduled vCPU is unavailable. The owner must
schedule ticks at deadlines and when availability changes, and avoid spinning
on a deferred deadline. Deferred periodic expirations are coalesced, including
skipping a stale signal in the final eighth before the next period. This API
does not advertise the timer CPUID feature: a production frontend still needs
to implement and validate the scheduling and idle behavior.

`PoufPartitionTimerNextWake` calculates an absolute partition-clock wake from
the next representable timer and caller-set polling and retry bounds. Call it
after `Tick`, wake immediately when blocked delivery or VP availability changes,
and schedule against the same pausable clock while vCPUs are halted. Other
devices may require earlier wakes.

Go frontends can use `SyntheticTimerPump` with a host-provided timer. Native
frontends can use `PoufPartitionTimerPumpCreate` and arm/cancel callbacks.
The owner serializes callbacks with partition operations, refreshes the pump
after timer or readiness changes, and closes it before partition reset or close.
Queued callbacks carry tokens that remain unique across pump recreation. If
cancellation fails, stop the VM and retry close; its output reports whether
cleanup completed even if an earlier error remains. Neither interface creates
the host timer, wakes a vCPU, or advertises timer capability by itself.

`WallTimerHost` supplies a real host timer for Go frontends whose VM reference
clock runs at wall-clock rate while the VM runs. It posts callback tokens to
a coalescing channel and invokes a nonblocking owner-provided kick; the VM
owner handles the token and partition tick on its serialized event loop. Pause
the pump before freezing the reference clock, and refresh it when the clock
mapping changes. The kick must wake an idle owner; asynchronous kick failures
are fatal and available through `Failure`. Scaled and replayed clocks require
a different host timer implementation.

`KVMARM64SyntheticTimerPump` connects this host timer to a single KVM vCPU's
latched kick and handles callbacks only after KVM has stopped. The owner must
serialize VM state, handle KVM exits, and schedule other devices. A host-side
fixture verifies an idle WFI vCPU is kicked and a GIC interrupt becomes
pending. A second KVM fixture executes a guest HVC that programs a message
timer, enters WFI, and verifies the timer message and GIC pending interrupt.
The fixture supplies the register request data. The Azure ARM64 runner uses
its existing periodic stopped-vCPU poll to drive opt-in message timers; a KVM
frontend test verifies the same guest HVC, WFI, message and GIC path. If a host kick fails while KVM_RUN is blocked,
cancellation cannot guarantee that KVM_RUN returns.

An opt-in partition with a reference counter also supports the ARM64 synthetic
timer virtual registers through memory and fast Get/SetVpRegisters calls.
Message delivery is implemented; x86-style direct interrupt configuration is
rejected. Timer privileges remain unadvertised until a frontend integrates the
frontend validates guest OS scheduling and lifecycle behavior.

The SynIC sink publishes message slots and event flags in guest RAM and asks
the backend to inject the configured interrupt. Busy message slots retain their
pending bit and queued messages until EOM or a later tick. Masked or temporarily
undeliverable notifications are retained for retry. A backend must supply
writable RAM with atomic 32-bit operations, prevent overlaps with other
hypervisor-owned pages, initialize guest pages, translate invalid register
writes into guest faults, and stop vCPUs before reset. It must also implement
CPU discovery, the hypercall page and interception, and interrupt delivery.
The sink supports AutoEOI only when its backend implements the explicit
`AutoEOIInjector` contract: the backend must deliver without leaving the vector
in the x86 APIC in-service register. `PoufPartitionCreateWithX64AutoEOI`
offers this through a separate opt-in C callback. Existing constructors reject
the bit, and neither the current TCG nor ARM64 KVM backend implements this
capability. Polling is unsupported. `Tick` must continue even when the guest is idle, including to
resolve message-slot races and delivery backpressure. These interfaces have
in-process tests but do not establish that an Azure guest boots with them.

## Adapter contract

`Bus` is partition-local and serializes its operations. The VMM adapter owns
vCPUs, RAM mappings, SynIC state, delivery queues and synthetic-device workers.

1. Configure explicit device offers and a `Memory` implementation. Guest PFNs
   must resolve only to RAM belonging to this partition, with ROM/MMIO rejected.
   Never reinterpret a GPA as a host pointer. Mappings must remain stable while
   descriptors or operations can reference them.
2. Implement atomic, naturally aligned, sequentially consistent 32-bit memory
   accesses. Ring publication and notification races require real memory
   ordering across the VMM and guest CPUs. A Go mutex around ordinary accesses
   to externally modified memory is not sufficient.
3. Copy and validate the guest's slow hypercall inputs before calling the
   engine. `PostMessage` takes the full 256-byte input. The transport validates
   its GPA/alignment and fast/slow hypercall conventions. `SignalEvent` accepts
   the fast argument or the copied 64-bit slow argument.
4. Reserve bounded delivery capacity before accepting a call, process calls and
   their returned batches in order, and retain messages while a guest SynIC
   message slot is busy. A batch can contain up to 33 messages. Handle pending
   messages and end-of-message notifications without overwriting or dropping a
   reply. If an accepted reply cannot be delivered, stop/reset the partition.
5. Register each open channel's dedicated event port. On a signal, schedule its
   VSP to drain `Receive` until empty, with fair bounded scheduling. Signal
   coalescing is expected; an event need not correspond to exactly one packet.
   Apply returned events by setting the target VP's channel flag before
   injecting its SINT. Inspect channel lifecycle after control calls so closed
   ports and rescinded devices cannot continue processing.
6. Implement device-specific open-data validation and packet protocols. The
   generic engine cannot establish a VSP's functional readiness. Unsupported
   operations must fail, and a full ring must never silently discard a packet.
7. Treat memory access failures, corrupt rings, and delivery failures as
   transport/channel faults. A memory failure after publishing an index can
   occur after the transfer committed; do not blindly retry such operations.
8. On reset, stop vCPUs, quiesce device workers, discard queued messages/events
   from the old connection, reset protocol state, and only then unmap memory or
   allow new calls. On rescind, stop VSP work and let the guest close the channel,
   tear down GPADLs and release its relation ID before recycling resources.

No private socket or host-path mapping protocol has been exposed yet. Such an
interface will need version negotiation, RAM-only region descriptors, bounded
framing, explicit ownership, and reset generation tracking.

## QEMU integration

QEMU 8.2.2 already implements a VMBus bridge, PC ACPI discovery, channel control,
GPADLs and shared-ring/SynIC handling. The earlier statement that QEMU lacked
VMBus support was too broad. CPU enlightenments alone do not instantiate a bus;
the native `vmbus-bridge` device does.

An optional `pouf-hv-heartbeat` device is now implemented in
`contrib/qemu/pouf-heartbeat.c`. It subclasses QEMU's native VMBus device and
calls the Go heartbeat service through a versioned cgo C archive built from
`cmd/pouf-vmbus-qemu`. QEMU owns transport and Go owns the IC protocol. This
path shares the heartbeat service with the pure-Go adapter but uses QEMU's
existing control/ring engine, whose negotiated version and limits differ.

The C archive's native harness passes, and the shim compiles with `-Werror`
against configured QEMU 8.2.2 x86 headers on this ARM64 host. A linked native x86
KVM guest boot and interrupt/lifecycle validation remain pending. The runner
now offers an explicit `--verify-vmbus-heartbeat` scope with native driver and
fresh reply requirements; ordinary Azure provisioning retains the hardware gap.

See [the build and native bring-up guide](../../contrib/qemu/README.md) for the
pinned installer, build commands, QOM state property, C ABI contract and
acceptance procedure. This is an experimental Linux/x86-64 KVM target.
Migration/hot unplug are disabled. ARM64 KVM, macOS and Virtualization.framework
need separate transport work.

## Runner scope

`--verify-vmbus-heartbeat` requires Linux/amd64 KVM, the Azure profile, an
explicit `--qemu-binary` extension build and a guest login account. It implies
Azure provisioning checks and selects `azure-vmbus-heartbeat`. The runner
records the backend path/digest and capabilities before launch, adds the native
devices and Hyper-V CPU flags, and checks the QOM schema after startup.

The authenticated probe reads native sysfs `class_id`, `device_id` and driver
binding for the fixed heartbeat instance. The host observer requires a new
reply within one channel generation, coherent sequence/count/timestamp changes,
and a running VM. It then rechecks the guest boot/driver and host state.
Static liveness or negotiation is insufficient. Backend and combined evidence
are saved privately; partial evidence includes failure details.

The suite covers QMP argument routing, capability rejection, unsupported hosts,
native probe parsing, stale/duplicate/malformed schemas, wrong driver/identity,
reopens, counter/time regression, cancellation, and VM stops before/after the
final probe. A matching native x86 KVM acceptance test is opt-in and remains
unrun on the current ARM64 host. See
[Native VMBus acceptance](../testing/tests.md#native-vmbus-acceptance)
for its exact command.

## Device and validation order

1. **Bus bring-up:** unchanged Linux guest loads `hv_vmbus`, negotiates protocol
   3.0 and enumerates explicitly configured offers in `/sys/bus/vmbus`. Correlate
   native guest evidence with host protocol records.
2. **Heartbeat VSP:** host negotiation and sequence probes are implemented in Go
   and tested with NetBSD-format response fixtures. Native
   `hv_utils` replies in a booted guest remain the acceptance gate; the host
   cannot manufacture successful heartbeat evidence.
3. **StorVSP:** initial single-LUN negotiation, bounded SCSI, disposable-disk
   block callbacks and native DMA shim are implemented. Protocol 6.2, 512-byte
   sectors and 128 KiB transfers are the supported subset. Go/C ABI tests,
   native pump fault tests, NetBSD-format storage fixtures and real QEMU header
   compilation pass. The Go VMBus adapter can now offer the controller and
   process storage requests, with guest-RAM scatter/gather writes, bounded
   completion retry and backend lease cleanup. The optional `RawDisk` backend
   converts an inspected raw, qcow2, VHD, or clean standalone 512-byte-sector
   VHDX input to a private temporary raw copy, checks the source digest, and
   preserves the copy across channel reopens. Conversion can require the full virtual disk's space and time.
   A synthetic guest test negotiates the controller and reads and writes disk
   blocks through the adapter. To test an existing boot image, set
   `POUF_STOR_IMAGE` and run
   `go test ./internal/hyperv/storvsp -run TestPreparedRawDiskBootImage -timeout 10m`;
   it compares the complete virtual disk and verifies the source after a
   private write. Set `POUF_STOR_SYNIC=1` to route the synthetic guest's control calls and
   storage events through the Go hypercall dispatcher and SynIC pages. This
   path passed with Debian 12 qcow2 and NetBSD 10.2 raw boot images; it reads
   and writes disk sectors in a test fixture and does not boot either guest.
   A small version of this test also runs in the regular Go test suite.
   A separate experimental ARM64 KVM path now boots the root disk and reads an
   Azure OVF optical ISO from Linux via StorVSP, as described above. General
   guest coverage and a general Azure provisioning runner remain acceptance work. Verify root
   and provisioning media actually use `hv_storvsc`. Booting solely through
   VMBus also requires compatible firmware storage drivers; kernel-only direct
   boot is not an image bootloader check.
4. **NetVSP:** NVSP/RNDIS negotiation, receive/send buffers and native
   `hv_netvsc`, bridged to Pouf's isolated Ethernet stack with DHCP, Azure IMDS
   and WireServer. Preserve denied host/internet egress. The standalone
   `internal/hyperv/netvsp` RNDIS component now covers version 1.0 control
   initialization, selected Ethernet OIDs, filtering, and single-frame
   encapsulation. A standalone NVSP v1 engine now negotiates the protocol,
   pins registered receive/send buffers through a channel-scoped VMBus GPADL
   mapper, and stages RNDIS control responses and frames in bounded slots until
   acknowledged. An in-process service now connects it to the Go VMBus rings and
   the isolated network's bounded stream, with backpressure and completion
   tracking. The adapter can offer and drive this service as a second channel;
   a Go integration test exchanges ARP and DHCP with the real isolated network
   through synthetic guest ring packets. It also exercises slow PostMessage and
   fast SignalEvent dispatch, SynIC message slots, EOM, event flags and interrupt
   requests using guest RAM. This remains a synthetic guest, not a VM boot.
   Guest transmit packets may include bounded Hyper-V hash hints and 802.1Q
   metadata; VLAN metadata is converted into an Ethernet tag. Empty metadata
   offsets used by some guests are accepted. A synthetic guest has sent an
   ARP request with a hash hint through both adapter and SynIC paths to the
   isolated network, and full-sized tagged frames pass the stream tests. Native
   network ABI version 2 permits 1,518-byte frames for a full-sized VLAN tag;
   version 1 remains accepted with its original 1,514-byte limit. Checksum and
   segmentation offloads and receive VLAN offload metadata remain unimplemented.
   The x64 QEMU/TCG VMBus frontend remains experimental and has idle-wakeup and
   SMP limitations despite successful single-vCPU guest boots. The
   isolated network integration test runs with `go test`; the Bazel suite covers the
   protocol and ring tests without the network package.
5. **Full image scenarios:** firmware boot from a disposable disk, Azure
   provisioning, native device-driver evidence, workload I/O, reboot, rescind,
   malformed data, backpressure, cancellation and repeated/concurrent runs.

Use a separate validation scope for VMBus hardware. An Azure cloud-init pass
with virtio devices must retain the hardware gap.

## Tests

```sh
go test -race ./internal/hyperv/vmbus
go test ./internal/hyperv/vmbus -run '^$' \
  -fuzz FuzzControlSequence -fuzztime 10s -parallel 2
go test ./internal/hyperv/vmbus -run '^$' \
  -fuzz FuzzRingRead -fuzztime 10s -parallel 2
go test ./internal/hyperv/vmbus -run '^$' \
  -fuzz FuzzHeartbeatResponse -fuzztime 10s -parallel 2
```

Tests use independently encoded protocol byte vectors and simulated guest
RAM. They cover negotiation/fallback, GUID wire order, offer layout, fragmented
GPADLs, quotas, invalid/overflowing PFNs, channel state, cross-channel misuse,
rescind/teardown, shared-memory mutations, ring wraparound, publication,
interrupt masks, flow control, partition isolation and reset. These are protocol
and memory-model tests; real guest VMBus boot tests remain pending native
validation of the optional QEMU device.
Delivery tests also cover busy-slot retention, per-route FIFO order, other-VP
progress, atomic queue-capacity reservation, event coalescing, backend staging
reset, stale callback generations and fatal transport errors. Heartbeat tests
cover negotiation, reply validation, sequence/replay rejection, missed signals,
periodic probes, full-ring retry, clock regression, deadlines and rescind.

The NetBSD heartbeat fixture independently encodes its version negotiation and
sequence response and exercises them through simulated rings. It does not run
a guest driver or validate interrupts.

## Primary references

- [Linux VMBus architecture](https://docs.kernel.org/virt/hyperv/vmbus.html).
- [HvCallPostMessage](https://learn.microsoft.com/en-us/virtualization/hyper-v-on-windows/tlfs/hypercalls/hvcallpostmessage).
- [HvCallSignalEvent](https://learn.microsoft.com/en-us/virtualization/hyper-v-on-windows/tlfs/hypercalls/hvcallsignalevent).
- [QEMU Hyper-V enlightenments](https://www.qemu.org/docs/master/system/i386/hyperv.html).

## StorVSP validation

The initial controller is in `internal/hyperv/storvsp`; the optional QEMU
device and manual secondary-disk procedure are documented in
[the native bridge guide](../../contrib/qemu/README.md#synthetic-storage-bring-up).
Pouf's heartbeat runner scope continues to use virtio disks and networking.

```sh
go test -race ./internal/hyperv/storvsp ./cmd/pouf-vmbus-qemu
go test ./internal/hyperv/storvsp -run '^$' \
  -fuzz '^FuzzRequest$' -fuzztime 10s -parallel 2
```

An independently encoded NetBSD storage fixture checks version negotiation and
read/write requests, including its full-command SRB length. It does not execute
the guest driver or test DMA and interrupt transport. Native `hv_storvsc`
enumeration and lifecycle tests remain pending on Linux/x86-64 KVM.

## TCG CPU and software SynIC

The separate `//:qemu_hyperv_tcg` target implements opt-in Hyper-V CPUID discovery,
OS ID/hypercall control, VP index/reference count, x64 VMCALL and software SynIC.
CPUID advertises reference count, SynIC, hypercall MSRs and VP index
(`40000003.EAX = 0x66`), plus PostMessage/SignalEvent privileges (`EBX = 0x30`).
SynIC control, version, message/event pages and sixteen SINTs are implemented;
APIC interrupts, masking, pending-slot/EOM handling and connection routing use
QEMU's native SynIC machinery. Auto-EOI, polling, timers and multiple VPs are
unsupported. RAM pages must be writable, bounded and nonoverlapping.

The booted x86 probe passes on this ARM64 host, including actual message/event
hypercalls through a bounded test fixture, IRQ delivery and coalescing, full-slot
retry, repeated EOM, event bounds and reset with pending work. It also verifies
#GP/#UD faults, feature-off control and CPU/migration configuration rejection.

Production VMBus device types remain excluded from this target. Routing QEMU's
VMBus bridge and the Go heartbeat/StorVSP services through TCG is the next step.
Unmodified Linux driver enumeration and I/O remain acceptance gates; the runner's
native heartbeat scope still requires KVM. See [the subset and probe artifacts](../../contrib/qemu/tcg/README.md).
