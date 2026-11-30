# Nitro x86 and Hyper-V CPU experiments

This page describes experimental x86 work on the Nitro local-APIC handoff (a
BIOS test fixture, a UEFI probe, a UEFI chainloader and an xAPIC policy) and
the experimental Hyper-V CPU build under TCG. The Nitro EBS and ENA device
models are described in [Provider devices](provider-devices.md),
and the boot-matrix variables these runs extend in
[Tests](../testing/tests.md#provider-boot-matrix).

## Nitro BIOS handoff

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

## Hyper-V CPU runs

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

## UEFI loader LAPIC probe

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
[LTM/nitro-lapic-handoff-and-uefi-chainloader.md](../../.agents/docs/LTM/nitro-lapic-handoff-and-uefi-chainloader.md).

## Nitro UEFI chainloader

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
[Nitro handoff notes](../../.agents/docs/LTM/nitro-lapic-handoff-and-uefi-chainloader.md) for guest results and limits.

## m6a xAPIC compatibility policy

An opt-in m6a xAPIC compatibility policy is available to VM backends through
the `ena_archive` C ABI. It models the observed disabled BSP handoff and a
deterministic subset of its interrupt behavior. It is not connected to the
QEMU runner and does not yet reproduce the failure in a booted guest.
