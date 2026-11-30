# Pouf documentation

This is the map of the pouf documentation. The [README](../README.md) has the
essentials; the pages below hold the details.

## Overview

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
separately started runs to join. See [Overlay networks](networking/overlays.md).

**Host and internet egress are denied by default.** `--egress public` opts a run
or overlay into relayed TCP/UDP egress; see [Egress](networking/egress.md). EC2, GCE and Azure profiles supply synthetic
SMBIOS identity and can verify cloud-init completion over SSH. Experimental
provider-specific paths include Nitro EBS and ENA, GCE gVNIC, and Azure VMBus
storage and networking; their supported guests and limitations are described
in the [provider guides](#providers) and
[Provider devices](hardware/provider-devices.md). GCE also has a separate direct guest-agent scope for account/key
delivery and service readiness. Provider hardware fidelity, Google's plugin/OS
Login environment, Azure WALinuxAgent behavior, and the native
Virtualization.framework backend remain unfinished. A passed serial assertion
establishes only the supplied expression; provisioning verification has its
own explicit scope.

See [ARCHITECTURE.md](../.agents/docs/ARCHITECTURE.md) for the architecture,
[TODO.md](../.agents/docs/TODO.md) for remaining work, and the
[long-term memory index](../.agents/docs/LTM/INDEX.md) for detailed evidence.
VMBus hardware support is in development; the Go protocol core, delivery
adapter, heartbeat VSP and remaining guest transport/device work are described
in [VMBus](hardware/vmbus.md).

## Start here

- [Getting started](getting-started.md): host requirements, building
  the CLI, accelerator selection and a first inspect and check.

## Using pouf

- [Running and checking images](usage/running.md): `pouf inspect`,
  `pouf run` and `pouf check`, command-line conventions, disk growth, serial
  input, guest networking, EC2 metadata and SSH, and the standalone metadata
  fixture.
- [Configuration files and profiles](usage/configuration.md): TOML,
  YAML and JSON configuration, profiles and presets, precedence, `pouf config
  show`, and the `invocation` record.
- [Reproducible runs](usage/reproducibility.md): `--seed`,
  `--instance-id`, `--clock` and `--image-sha256`.
- [Reports and artifacts](usage/reports.md): run directories,
  `report.json`, evidence files, guest diagnostics and exit codes.
- [Reboot and reprovisioning verification](usage/verification.md):
  `--verify-reboot` and `--verify-reprovisioning` across providers.

## Providers

- [EC2](providers/ec2.md): EC2 cloud-init provisioning verification.
- [GCE](providers/gce.md): cloud-init and guest-agent provisioning,
  native startup scripts, and live metadata updates.
- [Azure](providers/azure.md): cloud-init provisioning, the native
  VMBus heartbeat scope, the Azure ARM64 TCG mode, and the `pouf msvm` and
  `pouf msvm-x64` runners.

## Networking

- [Overlay networks](networking/overlays.md): several VMs on one
  emulated provider VPC with `pouf cluster` and `pouf network`.
- [Egress](networking/egress.md): opt-in relayed TCP/UDP egress, its
  policy and its trace.
- [Overlay network design](networking/overlay-design.md): fabric,
  addressing, router rules, runner attachment, cluster specs and lockfiles,
  the overlay daemon and the egress mechanism.

## Hardware and device models

- [Provider storage and network devices](hardware/provider-devices.md):
  NVMe, Nitro EBS, GCE Persistent Disk and NVMe, ENA and gVNIC, their QEMU
  builds and vfio-user endpoints.
- [Nitro x86 and Hyper-V CPU experiments](hardware/nitro-x86-experiments.md):
  Nitro local-APIC handoff fixtures, probes and UEFI chainloader, and Hyper-V
  CPU runs.
- [VMBus](hardware/vmbus.md): VMBus emulation design, implemented core
  and remaining work.

## Testing

- [Tests](testing/tests.md): unit tests, Starlark guest scenarios and
  every opt-in guest integration test with its environment variables.
- [End-to-end scenarios](testing/e2e.md): the `pouf-e2e` harness,
  its scenario language, hold mode and preflight.

## Development

- [Bazel QEMU builds](development/build.md): Bazel QEMU, plugin,
  firmware and bundle targets.
- [License](licensing.md): the dual license, per-file exceptions and
  the licenses of the QEMU builds.

## Component guides

- [`pouf-msvm`](../cmd/pouf-msvm/README.md): the experimental Azure ARM64 boot
  check (`pouf msvm`, Linux/ARM64 KVM).
- [MSVM firmware](../contrib/msvm/README.md): the experimental ARM64 MSVM
  firmware conduit patches and the x64 firmware investigation.
- [QEMU VMBus devices](../contrib/qemu/README.md): the optional native KVM
  VMBus heartbeat and synthetic storage devices for QEMU 8.2.2, their build,
  runner integration and validation.
- [TCG Hyper-V CPU and SynIC](../contrib/qemu/tcg/README.md): the experimental
  Hyper-V CPU interface and software SynIC under TCG, and its supported subset.

## Project internals

- [Architecture](../.agents/docs/ARCHITECTURE.md), [overview and boot
  matrix](../.agents/docs/OVERVIEW.md), [quality gate](../.agents/docs/QUALITY_GATE.md),
  [to-do list](../.agents/docs/TODO.md) and the
  [long-term memory index](../.agents/docs/LTM/INDEX.md).
