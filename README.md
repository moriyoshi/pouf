# Pouf

Local cloud-image validation, written in Go.

Pouf boots a disk image under QEMU inside a synthetic Amazon EC2, Google
Compute Engine or Azure environment and checks, from inside the guest, that the
image boots and provisions the way it would in that cloud. Every run works on a
disposable overlay, so the source image is never modified. Every result comes
with a report of exactly what was exercised.

The promise is: **this image boots and provisions correctly under the selected
profile, with these compatibility gaps.** A local run cannot certify cloud
hardware compatibility or authentic provider identity.

## What it does

- **Inspects images:** raw, qcow2, VHD and VHDX containers, with their SHA-256.
- **Emulates the cloud around the guest:**
  - a private network with DHCP, local DNS and metadata at `169.254.169.254`
    (EC2 IMDSv2, GCE metadata, Azure IMDS, OVF media and WireServer);
  - synthetic SMBIOS identity.
- **Denies egress by default:** the guest reaches neither the host nor the
  internet unless you opt in with `--egress public`.
- **Verifies guest behavior** over an authenticated SSH session with ephemeral
  keys:
  - cloud-init or GCE guest-agent provisioning, user data and your own
    assertions;
  - reboot, and reprovisioning a cached image as a new instance;
  - GCE startup scripts;
  - a serial-console marker.
- **Runs several VMs on one emulated VPC:**
  - `pouf cluster` runs them from one spec file, with per-instance IPs,
    identities and inputs;
  - every run writes a lockfile that reproduces it;
  - `pouf network` runs an overlay that separately started VMs can join.
- **Makes runs reproducible:** a seed, explicit instance IDs, a pinned guest
  clock and pinned image digests.
- **Experimental provider hardware:**
  - Nitro EBS and ENA, GCE NVMe and gVNIC, and Azure VMBus devices;
  - the Azure runners `pouf msvm` (ARM64 KVM) and `pouf msvm-x64` (x64 TCG).
- **End-to-end scenarios** written in Starlark, run by `pouf-e2e`.

Pouf is in development. The guest/provider combinations that have passed, and
the known gaps, are listed in the [project overview](.agents/docs/OVERVIEW.md)
and [TODO](.agents/docs/TODO.md).

## Requirements

- Linux or macOS, x86-64 or ARM64. KVM or HVF is used when the guest ISA
  matches the host; TCG otherwise.
- Go 1.26 or newer.
- QEMU 7.2 or newer (`qemu-system-x86_64` or `qemu-system-aarch64`) and
  `qemu-img`.
- UEFI firmware for UEFI guests, for example AAVMF or OVMF.
- `xorriso` for the Azure profile.

Bazel builds the CLI too, as well as the pinned QEMU, plugins and device
builds that the experimental provider hardware needs. See
[Bazel QEMU builds](docs/development/build.md).

## Quick start

```sh
go build -o bin/pouf ./cmd/pouf

# Inspect an image.
bin/pouf inspect debian-12-genericcloud-amd64.qcow2

# Boot it under the EC2 profile and verify cloud-init provisioning over SSH.
bin/pouf check --verify-provisioning --ssh-user debian --timeout 15m \
  debian-12-genericcloud-amd64.qcow2

# The same under GCE or Azure.
bin/pouf check --profile gce   --verify-provisioning --ssh-user debian --timeout 15m disk.qcow2
bin/pouf check --profile azure --verify-provisioning --ssh-user debian --timeout 15m disk.qcow2
```

`pouf check` prints a JSON report and exits nonzero unless every required check
passed. The run directory under `.pouf/runs/` keeps the serial log, the
metadata trace and the guest evidence. For an ARM64 guest, add
`--boot uefi --firmware-code … --firmware-vars …`; see
[Running and checking images](docs/usage/running.md).

Several VMs on one emulated VPC, from one spec:

```yaml
# lab.yaml
version: 1
provider: ec2
report_dir: out/lab
defaults:
  image: debian-12-genericcloud-amd64.qcow2
  args: [--verify-provisioning, --ssh-user, debian]
instances:
  - name: web
    ip: 10.0.2.20
  - name: db
    user_data_file: db-user-data.yaml
```

```sh
bin/pouf cluster lab.yaml                                       # run to completion
bin/pouf cluster --report-dir out/lab-2 out/lab/resolved.yaml   # reproduce it
bin/pouf cluster up lab.yaml                                    # keep it running
```

## Documentation

The [documentation index](docs/index.md) maps everything. The main entry points
are:

| Topic | Page |
| --- | --- |
| Requirements, build, accelerators | [Getting started](docs/getting-started.md) |
| `inspect`, `run`, `check`, guest networking | [Running and checking images](docs/usage/running.md) |
| Configuration files and profiles | [Configuration](docs/usage/configuration.md) |
| Reproducible runs | [Reproducibility](docs/usage/reproducibility.md) |
| Reports and artifacts | [Reports](docs/usage/reports.md) |
| Provider recipes | [EC2](docs/providers/ec2.md), [GCE](docs/providers/gce.md), [Azure](docs/providers/azure.md), [reboot and reprovisioning](docs/usage/verification.md) |
| Multi-VM overlays, `pouf cluster`, `pouf network` | [Overlay networks](docs/networking/overlays.md), [design](docs/networking/overlay-design.md) |
| Egress | [Egress](docs/networking/egress.md) |
| Provider hardware (experimental) | [Provider devices](docs/hardware/provider-devices.md), [VMBus](docs/hardware/vmbus.md) |
| Tests and end-to-end scenarios | [Tests](docs/testing/tests.md), [End-to-end scenarios](docs/testing/e2e.md) |

## Development

```sh
go test ./...
go vet ./...
go build -o bin/pouf-e2e ./cmd/pouf-e2e
POUF_CLOUD_INIT_IMAGE=disk.qcow2 POUF_CLOUD_INIT_USER=debian \
  bin/pouf-e2e e2e/scenarios/smoke.star
```

Guest tests are opt-in; see [Tests](docs/testing/tests.md). Contributors and
coding agents should read [AGENTS.md](AGENTS.md) for the project rules and the
quality gate.

## License

Pouf is dual-licensed under the [MIT License](LICENSE-MIT) or the
[Apache License 2.0](LICENSE-APACHE), at your option. Some files under
`contrib/` carry a different license in their SPDX header. QEMU builds that
include pouf's device code are distributed under QEMU's GPL-2.0. See
[Licensing](docs/licensing.md) for the details.
