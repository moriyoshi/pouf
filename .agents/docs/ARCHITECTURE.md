# Pouf Architecture

## Repository Layout

```text
pouf/
  cmd/
    pouf/                 # main CLI: inspect, run, check, msvm, msvm-x64, metadata
    pouf-msvm/            # experimental Azure ARM64 KVM boot check (also `pouf msvm`)
    pouf-vmbus-qemu/      # Go c-archive behind the QEMU VMBus devices (heartbeat, StorVSP, partition pump)
    pouf-ena-qemu/        # Go c-archive behind the in-process ENA / gVNIC QEMU devices
  internal/
    image/                 # disk inspection, VHDX, disposable overlays, EFI-only volumes
    qemu/                  # QEMU runner, QMP supervision, provider hardware selection, integration tests
    network/               # private per-VM IPv4 network: DHCP, DNS, reachability (gVisor netstack)
    provider/              # shared machine-identity evidence
      ec2/ gce/ azure/     # synthetic IMDS / metadata / OVF + WireServer fixtures
    verify/                # guest-reported provisioning evidence over SSH
    report/                # structured run reports
    hyperv/
      vmbus/ synic/        # bounded VMBus protocol engine and guest-memory delivery sink
      storvsp/ netvsp/     # synthetic SCSI and NIC
      kvp/ timesync/ shutdown/
                           # Hyper-V integration services
      msvm/                # Azure ARM64 boot check
    msvmcli/               # Azure ARM64 serial boot check CLI
    msvmx64/               # single-vCPU Azure x64 TCG check, bundles, provisioning, reprovisioning
    nitro/
      ena/ nvme/           # independently implemented ENA and NVMe components
      enavfio/ ebsvfio/    # vfio-user adapters for ENA and EBS NVMe
      lapic/               # opt-in xAPIC handoff compatibility policy
    gce/
      gvnic/ gvnicvfio/    # gVNIC model and its vfio-user transport
    vfiouser/              # vfio-user transport for separately hosted PCI endpoints
    testutil/              # test helpers (EFI disks)
  contrib/
    qemu/                  # pinned QEMU build, C device shims, Nitro handoff/probe assembly, qtest probes
    qemu/tcg/              # opt-in Hyper-V CPU and software SynIC for x86 TCG
    msvm/                  # MSVM firmware patches, extraction, x64 TCG bundle packaging
  docs/                    # human-facing build and VMBus guides
```

## Component Model

```text
CLI / scenario file
        |
    Run controller
        |
        +-- Image inspection and disposable storage
        +-- Provider profile
        +-- Virtual network and platform services
        +-- VM backend: QEMU / Virtualization.framework
        +-- Guest observation and assertions
        +-- Report and diagnostic artifacts
```

- Run controller: lifecycle, deadlines, cancellation, reboots, cleanup.
- Image manager: format checks, overlays, firmware state, isolated inspection.
- Provider profile: identity, metadata, provisioning media, devices, API versions.
- Network service: DHCP, DNS, endpoint routing, egress policy, request traces.
- Backend: VM lifecycle, serial output, machine configuration, capabilities.
- Verifier: guest logs, provider requests, SSH checks, workload assertions.

Provider profiles are versioned independently. Backend capabilities are
checked before launch, especially identity and device controls; a failed
preflight is not a guest failure.

### Runner invariants

The ordinary QEMU runner (`pouf run`/`pouf check`, `internal/qemu`) and the
Azure runners (`internal/hyperv/msvm`, `internal/msvmx64`) share one
discipline:

- Digest the source image before and after the run (the QEMU runner also
  digests firmware code and variable templates, a user-supplied Azure ARM64
  EFI boot volume and the TCG plugin, behind a required `firmware-unchanged`
  check), and boot a private disk: a qcow2 overlay, or a private
  raw copy where a device backend needs raw storage (StorVSP, the vfio-user
  NVMe endpoints). Standalone VHDX is converted to such a private copy because
  the bundled TCG QEMU has no VHDX driver. `--disk-size-mib` grows only the
  private copy; partition and filesystem growth is the guest's job.
- Supervise QEMU through QMP and bounded logs. On Linux, QEMU runs in its own
  process group with a parent-death signal, so it cannot outlive Pouf, and a
  canceled or timed-out run is always inconclusive. Ordered serial steps
  (`--serial-send-after`/`--serial-send`, paired by position) run before the
  serial assertion, which is matched only after the final input.
- Gate completion on explicit evidence. `--verify-guest-network` pings the
  guest from the isolated gateway with a fresh token after the serial
  assertion; a timeout is inconclusive. In the Azure x64 runner, a plugin
  fatal marker, a nonzero QEMU exit, an unexpected signal or an
  isolated-network error fails the run even after the serial marker. Host
  evidence markers in plugin output count only as complete lines, and guest
  firmware log text is printed with a `pouf firmware log: ` prefix that never
  matches a marker.
- Disk files the runner creates (reboot continuation, reprovisioning capture)
  are re-inspected with their known `raw` format; only user inputs are
  format-probed.
- Advisories in `guest_diagnostics` (for example `gce-gvnic-binding` or an
  ARM64-only EFI fallback loader) inform the report but never stop the VM or
  change assertion and provisioning outcomes.

## Backend Strategy

| Host and guest | Backend |
| --- | --- |
| Linux, matching ISA | QEMU + KVM |
| macOS, matching ISA | QEMU + HVF |
| Different ISAs | QEMU + TCG, with longer deadlines |
| macOS, later release | Virtualization.framework |

HVF acceleration and Virtualization.framework are separate integrations.
Virtualization.framework does not boot an x86-64 Linux distribution on Apple
Silicon; application translation inside ARM Linux is not whole-system
virtualization.

Boot through the installed BIOS or EFI bootloader. Direct kernel boot would
bypass relevant image defects. Keep EFI state separate for every run. The
Azure ARM64 TCG mode is a disclosed exception: firmware boots from a separate,
generated EFI-only virtio volume while the guest mounts its root over StorVSP.

References: [QEMU accelerators and QMP](https://www.qemu.org/docs/master/system/introduction.html),
[Apple Linux binary translation](https://developer.apple.com/documentation/virtualization/running-intel-binaries-in-linux-vms?language=objc).

## Provider Requirements

### Detection

A metadata HTTP server is insufficient. Reproduce relevant SMBIOS/DMI and
architecture-specific identification signals. Test against pinned cloud-init
and guest-agent versions. Forced datasource selection must not count as
successful automatic detection.

Reference: [cloud-init detection](https://raw.githubusercontent.com/canonical/cloud-init/main/tools/ds-identify).

### EC2

- Metadata at `169.254.169.254`.
- IMDSv2 issuance, token validation and expiry, configurable IMDSv1 policy.
- Directory listings and supported dated paths as well as `/latest`.
- Consistent identifiers, placement, hostname, network information, SSH keys,
  user data, and synthetic identity document.
- Profile-specific firmware and storage expectations.
- Explicit gaps for ENA hardware behavior and authentic AWS identity signatures.

Reference: [EC2 datasource](https://docs.cloud-init.io/en/latest/reference/datasources/ec2.html),
[AWS IMDS](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-instance-metadata-service.html).

### Google Compute Engine

- Metadata IP and DNS names and `/computeMetadata/v1/`.
- `Metadata-Flavor: Google` request and response behavior.
- Project and instance metadata, SSH keys, startup scripts, network values.
- Recursive queries, ETags, waiting for metadata changes.
- cloud-init user-data attributes where applicable.
- Tests for both cloud-init and Google's guest environment.

References: [guest environment](https://docs.cloud.google.com/compute/docs/images/guest-environment),
[metadata queries](https://docs.cloud.google.com/compute/docs/metadata/querying-metadata).

### Azure Compute

Azure is a separate feasibility milestone:

- IMDS at `169.254.169.254`, required headers, supported API versions.
- Provisioning media with `ovf-env.xml`, correct filesystem and attachment.
- Machine identity, DHCP behavior, and WireServer discovery.
- Bounded WireServer behavior at `168.63.129.16`.
- Readiness gating, goal-state handling, provisioning status reporting.
- Resource-disk scenarios supported by the selected profile.

Prototype against selected cloud-init and WALinuxAgent versions. IMDS alone
does not establish Azure provisioning compatibility. Document unsupported
extension, host-agent, and fabric interactions.

References: [Azure datasource](https://docs.cloud-init.io/en/latest/reference/datasources/azure.html),
[WireServer](https://learn.microsoft.com/en-us/azure/virtual-network/what-is-ip-address-168-63-129-16),
[Azure IMDS](https://learn.microsoft.com/en-us/azure/virtual-machines/instance-metadata-service).

### Identity services

Use synthetic credentials only in explicit mock scenarios. Locally signed
documents cannot establish authentic provider identity. Unsupported identity
services must not fabricate successful authentication.

## Networking

Each run gets an isolated virtual network (`internal/network`, built on the
gVisor netstack). Provider addresses stay inside that network; metadata IPs
are never assigned to host interfaces.

Requirements:

- Provider-specific DHCP options and routes.
- Metadata DNS names and link-local address handling.
- Local interception of metadata and WireServer traffic.
- Loopback-only SSH forwarding.
- Configurable egress and DNS; block access to host/upstream metadata services.
- Isolation between concurrent runs.
- Request traces and optional packet capture.

Do not inherit unrestricted host forwarding without an explicit policy.

The built-in resolver answers only local fixtures (no public, Route 53
private-zone or project-specific names). Provider-style resolver addresses
are scoped to the selected profile, over UDP and TCP:

| Profile | Resolver endpoints |
| --- | --- |
| EC2 | `169.254.169.253` and the VPC-plus-two gateway address |
| GCE | The metadata IP, with `google.internal` and `pouf.internal` search domains and a `metadata.` alias |
| Azure | `168.63.129.16` when WireServer is configured |
| Others | The gateway |

The link MTU follows the NIC: 9000 by default for ENA and gVNIC (ENA also
accepts the EC2 limit of 9001), 1500 for virtio. `--network-mtu` sets the
isolated link and DHCP MTU but cannot force a guest to adopt it.

Acceptance gate: metadata is reachable through the unmodified image's normal
network configuration, without injected guest routes.

Host-side DHCP or metadata counters are not proof that the guest received or
used a packet; record guest evidence independently.

## Provider Hardware and Device Transports

Generic virtio, virtio-SCSI and NVMe paths are useful boot controls but cannot
test cloud-specific drivers. Provider hardware is selected explicitly in the
QEMU runner (`internal/qemu/provider_capabilities.go`) and preflighted against
the selected QEMU build's advertised capabilities. A capability advertisement
is only a prerequisite; it does not prove that a driver bound or that I/O
worked. A missing capability makes the run inconclusive without launching a
VM.

| Profile | `--provider-hardware` default | Accepted replacements |
| --- | --- | --- |
| EC2 | `nitro-ebs` root + `ena` | `nitro-ebs-vfio`, `ena-vfio` |
| GCE | `gce-pd` root + `gvnic` | `gce-nvme-vfio`, `gvnic-vfio`, explicit legacy `virtio` NIC |
| Azure | VMBus front end, ARM64 TCG only (needs the plugin and an EFI boot volume) | none; other Azure runs use `pouf msvm` or `pouf msvm-x64` |

Any other conflicting root or network device fails validation
(`internal/qemu/config.go`). `--network none` attaches only the provider
disk and marks network compatibility untested. Provider disk identity flows
through to metadata and the report: `--ebs-volume-id` becomes the NVMe serial
(without the hyphen) and EC2 metadata maps the root to `/dev/sda1`;
`--gce-disk-device-name` (1 to 63 characters) becomes the SCSI device
identifier (the VPD serial page holds only 36 bytes) or the GCE NVMe namespace
identification, and the boot-disk metadata.

Device models are independently implemented Go code. They reach the guest
through one of four transports:

- **In-process QEMU devices.** Thin C shims in `contrib/qemu/*.c` use QEMU's
  native APIs and call into Go c-archives (`cmd/pouf-vmbus-qemu`,
  `cmd/pouf-ena-qemu`). For the QEMU 8.2.2 native VMBus devices, QEMU
  provides the bridge, ACPI discovery, channel control, GPADLs, rings and
  SynIC delivery, and the C device does not run Pouf's own bus engine.
- **Pouf-owned VMBus partition.** Pouf's Go bus engine
  (`internal/hyperv/vmbus`) drives the partition paths in
  `cmd/pouf-vmbus-qemu/partition*.go` (used by the QEMU 11 TCG plugin
  bundles) and the ARM64 KVM `pouf msvm` frontend (`internal/hyperv/msvm`).
- **TCG plugins and CPU extensions.** `contrib/qemu/tcg` adds an opt-in
  Hyper-V CPU interface and software SynIC for x86 TCG; the ARM64 TCG plugin
  handles HVC/SMCCC discovery. Test-only interception stays bounded to
  documented fixtures.
- **Independent vfio-user PCI endpoints.** `internal/vfiouser` provides
  framing, requests/replies, file descriptors, mappings, interrupts,
  cancellation and disconnect for separately hosted ENA, EBS NVMe, gVNIC and
  GCE NVMe endpoints (`internal/nitro/*vfio`, `internal/gce/gvnicvfio`).
  These endpoints are Linux-host only and use QEMU's `vfio-user-pci` client.
  The server negotiates protocol version 0.0 and requires the client to offer
  `max_dma_maps`. DMA is either message-based over the socket or through
  shared-memfd guest RAM. Synchronous message DMA on the control socket during
  an MMIO callback is unsafe. MSI-X pending-bit fidelity is partial, because
  the tested QEMU client masks assigned vectors locally without telling the
  backend.

Under TCG, direct external shared-memory DMA has a demonstrated
translated-code coherency hazard: TCG can keep executing stale translated
code after an outside write, on x86-64 as well as ARM64. The explicit
mediated-DMA modes are opt-in per device and Linux TCG only:
`--ec2-ebs-coherent-dma`, `--ec2-ena-coherent-dma`, `--gce-nvme-coherent-dma`
and `--gce-gvnic-coherent-dma`. They route device writes to guest memory
through QEMU's qtest memory channel. Within a provider, one serialized writer
and one QEMU process fence are shared, and each write has a bounded deadline.
An ambiguous or failed write, an unmap that overlaps an active write, queue
exhaustion, a worker error, or a reset with pending work stops and reaps QEMU
before the DMA mapping is released. Reports carry `tcg-shared-dma-coherency`
for an unmediated independent device under TCG and `tcg-mediated-dma` for a
mediated one; both are unsupported checks with stated limits.

## VMBus, Hyper-V, and the Azure Runners

The Go VMBus engine (`internal/hyperv/vmbus`) implements the host side of
contact, offers, GPADLs, channel open/close/reopen and the adapter that
schedules services against a bounded control queue. It is reused by the TCG
plugin and the ARM64 KVM frontend through `cmd/pouf-vmbus-qemu`.

- Only VMBus 3.0 is accepted; a newer contact is rejected so the guest retries
  at 3.0. Non-ring GPADLs may be partial-page and multi-range, while channel
  rings must be a single page-aligned range.
- Lifetime and backpressure are the core invariants. The adapter keeps
  stepping open services while a control reply is blocked, and it gates a new
  service only on its own channel. Control-queue room is reserved per request
  kind. Heartbeats retry with fresh transactions and keep a bounded history of
  expired requests. An opt-in alias guard rejects GPADL or direct-buffer pages
  that overlap SynIC, hypercall or VP-assist overlays.
- StorVSP (`internal/hyperv/storvsp`) reports Azure's `Msft` inquiry
  identity. It advertises UNMAP only when a probe proves that hole punching
  is safe on the backing filesystem, and it bounds each service pass to 64
  requests. A fixed optical device carries OVF provisioning media. NetVSP
  (`internal/hyperv/netvsp`) answers RNDIS 1.0. Its frame-stream ABI has
  versioned frame limits, and lease epochs discard receives that started
  before a channel reopen.
- Integration services (`kvp/`, `timesync/`, `shutdown/`, plus heartbeat) are
  reported as separate claims: offer, negotiation, host-request
  acknowledgement, guest readback and observed side effect.

Azure guests also need a Hyper-V CPU interface, SynIC and synthetic timers.
Two separate TCG implementations exist and must not be conflated:

- The patched-QEMU target `//:qemu_hyperv_tcg` (`contrib/qemu/tcg`) runs
  single-vCPU through QEMU's native machinery.
- The public-plugin bridge `//:vmbus_tcg_probe` intercepts discovery, MSRs,
  hypercalls and selected port I/O. It forwards them to the independent
  partition (`internal/hyperv/synic`), which advertises only a minimal
  capability set. This is what `pouf msvm-x64` uses.

TCG offers plugins no interrupt-injection or timer API. The bridge therefore
relies on a bounded synchronous idle callback and on sampled block execution,
and wakeup while halted is not guaranteed. The pinned x64 MSVM firmware never
enables SCONTROL, so the MSVM path pre-enables SynIC as a declared fixture
input. The general partition default stays at the TLFS reset value.

Azure runs combine these with Microsoft's BSD-2-Clause-Patent MSVM firmware
(`contrib/msvm`):

- **`pouf msvm-x64`.** The firmware is loaded at `0x100000` and entered in
  SEC by a project-owned bootstrap with preinitialized MTRRs; firmware-service
  ports are `0x28` and `0x2c`. The PC machine boots from StorVSP with 1 to
  4 GiB of RAM. The Q35 `--nvme-boot` mode boots from generic QEMU NVMe with
  1 to 8 GiB and needs MCFG and a BAR aperture that match the real ECAM.
  Reboot is whole-VM continuation: a fresh QEMU and VMBus instance with the
  same VM ID and synchronized disks. The Bazel bundle `//:msvm_x64_tcg_bundle`
  packages the project-selected QEMU, VMBus plugin, firmware and a manifest;
  `--bundle` validates artifact digests and rejects mixing the bundle with
  explicit paths. The manifest detects accidental mixing; it is not a
  signature authenticating an untrusted bundle.
- **`pouf msvm`.** A project-written ARM64 KVM frontend (GICv3, PL011, SynIC,
  synthetic timers) schedules its vCPUs serially. SynIC pages use memfd
  backing remapped into the KVM slot on 4 KiB-page hosts.
- **Azure ARM64 TCG mode.** An HVC-intercepting plugin drives the same
  partition. The firmware boots from a generated EFI-only virtio volume, a
  disposable EFI application installs the VMBus SSDT, an SMCCC shim lets the
  guest discover the hypervisor, and a private qtest socket raises
  the wake interrupt.

The private two-vCPU x64 path (a VMBus worker thread plus external or qtest
MSI delivery) is a diagnostic, not a supported configuration. Like mediated
DMA and the ARM64 wake, its qtest mechanisms grant broad guest access and are
not production transports. See [docs/hardware/vmbus.md](../../docs/hardware/vmbus.md) and
[docs/development/build.md](../../docs/development/build.md).

## Nitro Handoff Compatibility

`internal/nitro/lapic` models one observed EC2 m6a state: a
software-disabled BSP xAPIC at handoff, on which INIT/SIPI and fixed
interrupts to the BSP are dropped. It is exported through the ENA C archive
but is not wired into the normal runner. Only the UEFI chainloader's SVR and
LVT handoff state (`--nitro-uefi-chainloader`) reaches real guests, and the
report marks it inconclusive. Tested guests re-enable the BSP APIC before
sending IPIs, so their SMP boots do not exercise the drop path.

## Images, Evidence, and Reproducibility

Preserve inputs and record digests. Create overlays and isolated EFI state.
Specify formats and validate backing-file references. Inspect guest
filesystems in an isolated helper environment rather than mounting them
directly on the host.

Record backend, firmware, profile, and observable guest-agent versions. Retain
serial logs, protocol traces, and diagnostic events. Bound execution, log
retention, and eventually overlay growth. Source-image copies, generated EFI
disks, temporary keys, metadata and logs have distinct ownership and cleanup
requirements.

## Guest Verification

Provision an ephemeral SSH public key through the intended provider path.
Verify selected datasource, provisioning completion/errors, guest-agent state,
hostname, keys, user-data effects, disk growth, and workload assertions.
Retain platform-side and serial evidence if SSH fails. Insufficient evidence
produces an inconclusive result.

Test first boot and subsequent reboot. Preserve identity across reboot and
change it for a fresh instance. Detect stale provisioning caches instead of
silently cleaning them.

## Language and Native Apple Integration

Go was chosen because the work centers on orchestration, HTTP protocols,
network services, state, and diagnostics. Rust remains a viable alternative
if team experience or low-level device work favors it.

Use a narrow native bridge/helper for Virtualization.framework. Prototype EFI
disk boot, custom networking, disposable storage, and identity controls before
committing to parity. Publish the backend's actual supported subset.

## Build System

The Go module (`go.mod`, Go 1.26 or newer) builds and tests with the standard
toolchain. Bazel (`MODULE.bazel`, `.bazelversion`) additionally owns the
pinned QEMU source, Go c-archives, device staging, firmware fetch/verification,
bundles, and test suites such as `//:vmbus_tests`, `//:ena_tests`,
`//:gvnic_tests` and `//:nitro_lapic_tests`. Target details are in
[docs/development/build.md](../../docs/development/build.md).
