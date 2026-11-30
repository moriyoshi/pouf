# Pouf Project Overview

Pouf is a local cloud-image validation tool written in Go. It inspects disk
images, boots disposable QEMU overlays (KVM, HVF or TCG), and observes guest
behavior under synthetic Amazon EC2, Google Compute Engine, and Azure Compute
profiles so that users can check disk images before deployment. A native
Virtualization.framework backend is later work.

The promise is: **This image boots and provisions correctly under the selected
profile, with these compatibility gaps.** Local checks cannot fully certify
compatibility with cloud hardware or authentic provider identity.

## Scope

Initial scope: local disk inputs on Linux and macOS, x86-64 and ARM64 hosts and
guests. Cloud control-plane emulation, image export/download, Windows, and
complete device emulation are later work. An AMI ID is not a local disk: runs
require an available disk file and explicit launch settings.

Boot target: Linux and NetBSD images under the EC2, GCE, and Azure profiles.
Each OS/provider combination is tested with a serial or other observable
userspace-ready signal and an unchanged source image, recording which provider
devices and accelerators are actually exercised. Provider-specific boot storage
and network drivers, metadata/provisioning, and native VMBus must be verified
separately rather than inferred from a generic-device boot.

## Current Shape

- Go CLI (`cmd/pouf`) with image inspection and JSON output; raw, qcow2, VHD
  and standalone VHDX handling; SHA-256 input identification and post-run
  preservation checks; disposable qcow2 overlays or private raw copies; copied
  UEFI variable stores; explicit architecture, BIOS/UEFI and accelerator
  selection; QMP supervision, deadlines, cancellation and cleanup; bounded
  serial/diagnostic logs and structured reports.
- A private IPv4 network per run (gVisor netstack) with DHCP, local DNS
  (including provider-style fixture resolvers), optional loopback SSH
  forwarding, per-run counters, and synthetic metadata at `169.254.169.254`.
  Host and internet egress are denied.
- Provider profiles with synthetic SMBIOS identity: EC2 IMDSv2, GCE metadata
  (recursive queries, ETags, change waits, startup scripts, a direct guest-agent
  scope), and Azure OVF media, IMDS and bounded WireServer.
- Authenticated provisioning verification over SSH with ephemeral keys:
  cloud-init completion, user data, same-instance reboot, current-boot
  timestamp checks, and cached-image reprovisioning as a new instance with
  stale-cache detection.
- Experimental provider hardware, selected as a pair with
  `--provider-hardware`: Nitro EBS NVMe and ENA (EC2), Google-identified
  SCSI/NVMe disks and gVNIC (GCE), and Azure VMBus (heartbeat, StorVSP,
  NetVSP, KVP, time sync, shutdown). Devices are delivered either in-process
  through QEMU C ABI shims or as independent vfio-user PCI endpoints, with an
  optional mediated-DMA mode under TCG. Nitro, GCE and x64 VMBus guest
  evidence is TCG only; Azure ARM64 VMBus also has KVM runs.
- Experimental Azure runners:
  - `pouf msvm`: Linux/ARM64 KVM, MSVM firmware, 1 to 8 serially scheduled
    vCPUs.
  - `pouf msvm-x64`: single-vCPU x64 TCG with MSVM firmware, booting from
    StorVSP (PC machine) or generic NVMe (Q35, `--nvme-boot`), with
    provisioning, whole-VM reboot continuation and reprovisioning. A
    two-vCPU path exists only as a private diagnostic.
  - An Azure ARM64 TCG mode in `pouf check`: single vCPU, firmware booting
    from a generated EFI-only virtio volume while the guest mounts its root
    over StorVSP.
- NetBSD has not been shown to bind gVNIC, and NetBSD 11.1 ARM64 does not
  attach VMBus. Their passing GCE and Azure ARM64 runs use virtio-net or generic
  NVMe.
- Bazel builds the CLI, a pinned project-controlled QEMU, plugins, device
  archives and firmware bundles ([docs/development/build.md](../../docs/development/build.md)).

### Guest boot matrix

The six provider/OS combinations below have passed against the current
implementation. Each run checked source-image integrity. These are specific
tested paths, not claims of full hardware fidelity or support for every guest
and architecture.

| Provider | Guest | Exercised path | Evidence |
| --- | --- | --- | --- |
| EC2 | Debian 12 ARM64 | Independent EBS and ENA, mediated DMA | Authenticated provisioning, device identities, IMDSv2, disk persistence and reboot. |
| EC2 | NetBSD 11.1 x64 | Independent EBS and ENA, mediated DMA | Root shell, DHCP, metadata and two ENA interface restarts. |
| GCE | Debian 12 ARM64 | Independent NVMe and gVNIC, mediated DMA | Authenticated provisioning, disk identity and metadata on both sides of reboot. |
| GCE | NetBSD 11.1 ARM64 | Independent NVMe, mediated DMA, virtio-net | Root shell, metadata on both sides of reboot and persistent disk marker. |
| Azure | Debian 12 ARM64 | VMBus StorVSP and NetVSP, separate EFI volume | Authenticated Azure provisioning, root mount and guest networking. |
| Azure | NetBSD 11.1 x64 | VMBus StorVSP and NetVSP | Root and resource disks, metadata across reboots, resource persistence and shutdown. |

In particular, the NetBSD GCE run uses virtio networking, the Azure ARM64
firmware path uses a separate EFI volume, and the Azure x64 runner is limited
to one vCPU. The experimental Nitro handoff does not implement the observed
disabled-BSP IPI-drop behavior. Open gaps are tracked in [TODO.md](TODO.md).

## Validation Posture

| Layer | Evidence |
| --- | --- |
| Image structure | Container, partition layout, architecture, bootloader |
| Boot | Installed bootloader loads kernel and mounts root filesystem |
| Networking | DHCP, DNS, routing, and metadata reachability |
| Provider detection | Intended cloud-init datasource or guest agent selected |
| Provisioning | Hostname, keys, user data, disk initialization |
| Workload | User assertions and health checks |
| Cloud hardware | Required drivers plus explicitly stated runtime gaps |

Results distinguish passed, failed, unsupported, and inconclusive. Required
checks that are unsupported or inconclusive prevent an overall pass for that
validation scope. Backend limitations must not be reported as image defects. A
passed serial assertion establishes only the supplied expression;
provisioning verification has its own explicit scope. Inputs are never
silently repaired: explicit troubleshooting modifications use disposable
copies and are disclosed in reports. The detailed rules are in
[QUALITY_GATE.md](QUALITY_GATE.md).

## Delivery Phases

| Phase | Deliverable | Acceptance gate |
| --- | --- | --- |
| Feasibility | Firmware boot, metadata network, detection, Azure spike | Unmodified reference images select their intended datasource |
| Core runner | Lifecycle, overlays, logs, deadlines, reports | Repeatable runs preserve inputs and clean up processes |
| EC2 MVP | Connected IMDSv2 profile, provisioning and SSH | Good images pass; deliberately broken images fail correctly |
| GCE | Metadata semantics and guest environment | Keys, startup scripts, metadata updates work |
| Azure | Media, IMDS, bounded WireServer | Selected agent versions complete provisioning |
| Portability | macOS HVF, ARM64 matrix, packaging | Published capability matrix passes |
| Native Mac | Virtualization.framework backend | Declared subset passes shared scenarios |

The original planning estimate was 12–18 weeks for two engineers familiar
with virtualization and cloud-init to produce a useful QEMU preview for
selected Linux images across all providers. Azure and networking are the main
risks. The native Apple backend is scoped after feasibility testing.

## Documentation Map

- `README.md`: human-facing essentials (what pouf is, requirements, build,
  a first run) and links into `docs/`.
- `docs/index.md`: map of the user and developer documentation: usage,
  configuration, reports, per-provider verification recipes, device models,
  networking, tests and builds.
- `docs/testing/tests.md`: test commands and every opt-in integration-test
  recipe with its environment variables.
- `docs/development/build.md`: Bazel QEMU, plugin, firmware and bundle targets.
- `docs/hardware/vmbus.md`: VMBus emulation design, implemented core and remaining work.
- `docs/networking/overlay-design.md`: overlay network design.
- `cmd/pouf-msvm/README.md`, `contrib/msvm/README.md`,
  `contrib/qemu/README.md`, `contrib/qemu/tcg/README.md`: component guides.
- `.agents/docs/ARCHITECTURE.md`: repository layout, components, backends,
  provider requirements, networking, and device transports.
- `.agents/docs/QUALITY_GATE.md`: claim discipline, evidence rules, test and
  lint gates.
- `.agents/docs/TODO.md`: active backlog.
- `.agents/docs/JOURNAL.md`: append-only chronological log of entries not yet
  consolidated, plus the record of those that were.
- `.agents/docs/LTM/INDEX.md`: long-term memory index; topic documents there
  hold the detailed evidence, commands and pitfalls per subsystem.

## Operating Model

Prefer small, explicit milestones and surface blockers and test scope early.
Earlier work accumulated long compatibility investigations without a clear
enough progress view; the user explicitly asked why it was taking so long.
Update the guest boot matrix as evidence changes, and avoid treating
additional experimental exploration as a prerequisite for a narrower completed
goal.
