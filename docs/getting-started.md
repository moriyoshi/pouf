# Getting started

This page covers host requirements, building the `pouf` CLI, accelerator
selection and a first run. Provider-specific QEMU builds are described in
[Bazel QEMU builds](development/build.md).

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
selected separately, as described in [Bazel build targets](development/build.md).

## Accelerators

Linux uses KVM when the guest ISA matches and `/dev/kvm` is accessible.
Matching-ISA macOS uses HVF; other configurations default to TCG. Select
`--accel tcg` explicitly when needed. Virtualization.framework is a separate
planned backend.

## Networking implementation

Networking uses gVisor's Go TCP/IP stack, an existing DHCP parser, and local
DNS message handling. No TAP interface, host routes, privileged network helper,
or network daemon is required.

## First inspect and check

Inspect a disk image, then boot it and wait for a serial marker. The options
are described in [Running and checking images](usage/running.md), and
the private network each run gets in
[Guest networking](usage/running.md#guest-networking).

```sh
bin/pouf inspect disk.qcow2
bin/pouf inspect --timeout 10m large-disk.raw
```

```sh
bin/pouf run --arch amd64 --boot bios --timeout 3m disk.qcow2

bin/pouf check \
  --arch amd64 --boot bios \
  --expect-serial 'POUF_WORKLOAD_READY' \
  --timeout 3m disk.qcow2
```
