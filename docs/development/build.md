# Bazel QEMU builds

Bazel owns the pinned QEMU source download, the Go C archive, staging of both
Pouf devices, the QEMU build, and a relocatable output directory. It can also fetch and verify
the separately pinned ARM64 MSVM firmware release. The main Go CLI and the
experimental ARM64 MSVM command also have Bazel targets.

Use Bazelisk, which reads `.bazelversion` (Bazel 8.5.1), or install that Bazel
version directly. Bzlmod pins rules_go and downloads Go 1.27.4 for the archive;
the archive build does not use the host Go installation or module cache.
`MODULE.bazel.lock` records resolved module dependencies.

## Targets

| Target | Output / purpose | Build host |
| --- | --- | --- |
| `//:pouf` | Main CLI, including EC2, GCE, and Azure runners | Linux; cross-built for macOS ARM64 |
| `//:qemu` | QEMU 8.2.2 with native VMBus, Pouf heartbeat and StorVSP | Linux x86-64 |
| `//:pouf_msvm` | Experimental native Azure ARM64 KVM serial-check command | Linux ARM64 |
| `//:msvm_arm64_firmware` | Verified published ARM64 MSVM release and license notice | Any Bazel host with Python 3 |
| `//:msvm_x64_firmware` | Verified published x64 MSVM release and license notice | Any Bazel host with Python 3 |
| `//:qemu_tcg` | QEMU 8.2.2 x86 system emulator with TCG; no VMBus devices | Linux, including ARM64 |
| `//:qemu_plugin_tcg` | QEMU 11.1.3 x86 TCG bundle for public plugin experiments | Linux, including ARM64 |
| `//:qemu_plugin_arm64_tcg` | QEMU 11.1.3 ARM64 TCG bundle for the experimental Azure runner | Linux ARM64 |
| `//internal/qemu/testdata:arm64_hvc_tcg_probe.so` | ARM64 VMBus plugin used by the experimental Azure runner | Linux ARM64 |
| `//:vmbus_tcg_probe` | Experimental single-vCPU VMBus diagnostic plugin | Linux, including ARM64 |
| `//:qemu_nitro_tcg`, `//:qemu_gce_tcg` | TCG bundle with experimental EBS identity, ENA and gVNIC PCI models and qtest probes | Linux, including ARM64 |
| `//:qemu_hyperv_tcg` | Experimental single-VP Hyper-V CPU/SynIC and boot probes; no VMBus | Linux, including ARM64 |
| `//:qemu_api_check` | Compile both VMBus shims against real QEMU headers and the Go ABI | Linux, including ARM64 |
| `//:vmbus_archive` | Go service archive | Linux |
| `//:ena_archive` | Shared experimental ENA and gVNIC Go C archive | Linux |
| `//:ena_tests` | ENA core and C ABI callback tests | Linux |
| `//:gvnic_tests` | gVNIC core and C ABI callback tests | Linux |
| `//:vmbus_tests` | Protocol, native C ABI, pump/DMA and build-tool tests | Linux |

The plain TCG target supports build/package verification and ordinary image tests on
an ARM host. It does not implement Hyper-V MSRs, hypercalls or SynIC under TCG.
The separate `//:qemu_hyperv_tcg` target implements an experimental CPU
interface and software SynIC with booted instruction/message/event probes.
Production VMBus devices remain unavailable in that target.
The native target requires an x86-64 build host, but building it does not require
access to `/dev/kvm`. Running its VMBus devices does require usable x86 KVM.

Build the CLI and run its Bazel tests with:

```sh
bazel build //:pouf
bazel test //cmd/pouf:pouf_test //internal/qemu:qemu_test //internal/provider/ec2:ec2_test //internal/provider/gce:gce_test
bazel-bin/cmd/pouf/pouf_/pouf version
```

The CLI embeds its ARM64 ACPI installer fixture. QEMU, plugins, firmware, and
guest images remain separately selected inputs; building the CLI does not
establish guest compatibility. The CLI target has been cross-built for Linux
x86-64 and macOS ARM64, but those cross-builds have not been run on those hosts.

## Azure ARM64 firmware

The optional firmware target downloads Microsoft's pinned mu_msvm v26.0.50
ARM64 release. Bazel checks the archive SHA-256; the extraction action checks
the firmware's size and SHA-256, extracts only that regular file, and includes
the firmware's license notice. It does not compile firmware source.

```sh
bazel build //:pouf_msvm //:msvm_arm64_firmware
bazel-bin/cmd/pouf-msvm/pouf-msvm_/pouf-msvm \
  -firmware bazel-bin/contrib/msvm/msvm_arm64_firmware/MSVM.fd \
  -released-firmware-compat -image /path/to/azure-image.qcow2 \
  -verify-provisioning -timeout 5m
```

The runner verifies the digest again and applies the explicitly selected
compatibility transformation to a private in-memory copy. The extracted file
is unchanged. This remains an experimental Linux/ARM64 KVM path; it does not
enable x86 TCG VMBus. See the [runner documentation](../../cmd/pouf-msvm/README.md)
for the exact release and compatibility limits. When network access is
unavailable, `--distdir` can point to a directory containing the exact archive
under its published filename.

## Native VMBus build

Install a C/C++ compiler, binutils, Python 3.11.8 or newer with venv support,
Meson, Ninja, pkg-config, and development packages for GLib, zlib and libfdt.
For Debian/Ubuntu, the main package names are:

```sh
sudo apt-get install build-essential python3 python3-venv meson ninja-build \
  pkg-config libglib2.0-dev zlib1g-dev libfdt-dev
```

Meson 1.3.2 and Ninja 1.11.1 were used for the build checks. Meson must be
importable by the `python3` on the action's PATH. Compiler tools come from the
Bazel C++ toolchain; QEMU's build still uses host Meson/Ninja, pkg-config and
system libraries. This is a local foreign build, not a fully hermetic or
remote-executable toolchain. After changing system libraries or host tools in
place, use `bazel clean` before rebuilding.

The QEMU 11 plugin targets require Meson 1.5 or newer. Avoid adding an older
Meson to `PYTHONPATH`: it can shadow the newer version installed in QEMU's
build environment.

```sh
bazel test //:vmbus_tests
bazel build //:qemu_api_check
bazel build //:qemu
```

Outputs:

```text
bazel-bin/contrib/qemu/qemu/
  bin/qemu-system-x86_64
  bin/qemu-img
  share/qemu/...
  build-manifest.json
  COPYING
  COPYING.LIB
  LICENSE
```

The manifest records the source SHA-256, build mode, compiler/Meson/Ninja
versions and, for the native target, the archive and bridge-input digests.
Firmware is packaged beside the executable. Keep the directory together when
moving it; the binary must not depend on Bazel's temporary build directories.

Each build checks executable versions and accelerator availability. Native
builds additionally require all three device names in `-device help`. Both
targets run a paused TCG machine with packaged firmware and a QMP
capabilities/status/quit exchange. These are build/startup checks, not a native
guest acceptance run.

Use the resulting native bundle with Pouf:

```sh
go build -o bin/pouf ./cmd/pouf
export PATH="$PWD/bazel-bin/contrib/qemu/qemu/bin:$PATH"
bin/pouf check \
  --profile azure --arch amd64 --boot bios --accel kvm \
  --qemu-binary "$PWD/bazel-bin/contrib/qemu/qemu/bin/qemu-system-x86_64" \
  --verify-vmbus-heartbeat --ssh-user debian --timeout 5m disk.qcow2
```

PATH also selects the bundled `qemu-img`. Azure still requires `xorriso`.
The heartbeat runner scope continues to use virtio disks/networking; StorVSP
has a separate [secondary-disk bring-up procedure](../../contrib/qemu/README.md#synthetic-storage-bring-up).
Neither this build target nor the startup smoke check establishes native
`hv_utils`/`hv_storvsc` acceptance.

## TCG build on ARM64

```sh
bazel build //:qemu_tcg
bazel-bin/contrib/qemu/qemu_tcg/bin/qemu-system-x86_64 --version
```

This builds the same pinned x86 emulator with KVM disabled. The native VMBus
target is explicitly incompatible with ARM hosts; it cannot silently produce
a TCG-only substitute for `//:qemu`.

For development with an isolated dependency SDK, pass environment settings as
Bazel action inputs to the action key:

```sh
bazel build //:qemu_tcg \
  --action_env=PATH \
  --action_env=PYTHONPATH \
  --action_env=PKG_CONFIG_PATH \
  --action_env=PKG_CONFIG_SYSROOT_DIR \
  --action_env=QEMU_EXTRA_CFLAGS \
  --action_env=QEMU_EXTRA_LDFLAGS
```

Set these variables to the SDK's tool/module/pkg-config paths and compiler/link
flags before invoking Bazel. The repository contains no machine-specific SDK
paths.

## Experimental TCG CPU and SynIC

```sh
bazel build //:qemu_hyperv_tcg
```

This target applies the pinned CPU/SynIC patch and boots an x86 probe under
TCG with the feature both enabled and disabled. It checks CPUID/MSRs, hypercall
page setup, guest #GP/#UD faults, message/event pages, software APIC delivery,
PostMessage/SignalEvent routing, masking, full-slot/EOM handling and event bounds.
A second probe resets the machine with a message waiting for EOM and repeats
its initial-state and transport checks. Unsupported multi-vCPU/migration
configurations are rejected. It additionally requires an x86 GNU assembler/linker:
install `binutils-x86-64-linux-gnu` on ARM64, or use native GNU binutils on x86-64.

The probe explicitly attaches the inert-until-configured `pouf-hv-synic-test`
fixture at I/O port `0x3000`; it does not offer a VMBus device. The build checks
that production VMBus device types are absent. Its manifest records CPU and
SynIC probe results separately from unmodified guest-driver acceptance.

See [the supported subset and evidence](../../contrib/qemu/tcg/README.md). Its output is
in `bazel-bin/contrib/qemu/qemu_hyperv_tcg`. It does not enable the existing
runner's VMBus scope under TCG or validate unmodified Linux Hyper-V drivers.
When using extracted binutils in an isolated SDK, pass its library path with
`--action_env=LD_LIBRARY_PATH` as well as the environment settings above.

The separate `//:vmbus_tcg_probe` target builds the test-only public-plugin
bridge at `bazel-bin/internal/qemu/testdata/vmbus_tcg_probe.so` using the
Bazel-built VMBus archive. It requires the QEMU 11 plugin interface supplied
by `//:qemu_plugin_tcg`. Set `POUF_PLUGIN_VMBUS_LIBRARY` to the shared
object's absolute path when running the opt-in MSVM x64 guest diagnostic.
This artifact uses
the diagnostic's single-vCPU, bounded-idle and pre-enabled SynIC assumptions;
it is not a production device, CLI backend, or general VM lifecycle.

## Device API checks on ARM64

```sh
bazel test //:vmbus_tests
bazel build //:qemu_api_check
```

This target builds the same Go archive and generated header consumed by the
native target, stages both device sources into a fresh pinned QEMU tree, and
configures its x86 system-emulator target with KVM disabled. It generates the
real QEMU/QAPI headers and compiles both shims with the configured compiler
flags and `-Werror`. It needs the same host development dependencies as the
executable builds and supports the isolated SDK action-environment settings
above. It does not require a preconfigured QEMU tree or a manually built
archive.

Outputs in `bazel-bin/contrib/qemu/qemu_api_check` are
`pouf-heartbeat.o`, `pouf-storvsp.o` and `build-manifest.json`. The manifest
records all bridge/archive/header digests plus object digests, and marks
`build_kind: "api_check"`, `linked_qemu: false`, `vmbus_devices: false`
and `guest_acceptance: "not_run"`.

This is C API and ABI-header compilation coverage on the host ISA. The separate
C ABI test links and exercises the archive. These checks do not link the
devices into QEMU, execute x86 guest interrupts or replace a native KVM build
and guest-driver acceptance. The target's action, source and toolchain are
Bazel-managed to the same extent as the executable foreign builds; installed
host library/tool contents remain outside Bazel's inputs.

## Source and incremental behavior

`MODULE.bazel` downloads the official QEMU 8.2.2 tarball and checks SHA-256
`847346c1b82c1a54b2c38f6edbd85549edeb17430b7d4d3da12620e2962bc4f3`.
The builder checks the digest again before extracting it into a private
temporary directory. Configure runs with downloads disabled. The source
repository, archive inputs, and the existing manually configured QEMU tree
are never modified.

Changing Go service sources rebuilds the archive and native QEMU target.
Changing either shim, its ABI header, installer or builder invalidates the
corresponding action. Unchanged inputs reuse Bazel's local action cache.
QEMU's internal Ninja directory is temporary: a changed foreign-build action
performs a fresh QEMU build. Host library/tool changes require a clean because
their installed contents are not Bazel-managed inputs. The local action is
excluded from remote execution and remote caching.

For a QEMU version upgrade, update the tarball pin and installer VMBus pins
together, recheck the C API, rebuild both targets, then repeat native guest
acceptance. Manual source-tree installation remains available in the
[bridge guide](../../contrib/qemu/README.md).

## Validation recorded during implementation

On Linux/ARM64, all five Bazel test targets passed, along with a complete
`//:qemu_tcg` source build, firmware/QMP startup after relocation, qcow2
creation/inspection with the relocated `qemu-img`, and a cached repeat build.
The native installer was checked with the Bazel-produced archive and header,
including repeated staging. `//:qemu_api_check` now repeats both real QEMU 8.2.2
header checks from a fresh source extraction with the Bazel-built archive and
generated header. Go race tests and vet also passed.

The `//:qemu_hyperv_tcg` build also passed its booted x86 CPU/SynIC probe,
feature-off control, reset with a pending message, and configuration/migration
rejection checks on this ARM64 host. Message/event interrupts, masking,
full-slot/EOM handling and event bounds passed. All three ARM64-compatible
QEMU build targets and all five Bazel test targets passed after these changes.
VMBus integration and unmodified Linux driver tests under TCG remain pending.

The full `//:qemu` KVM build was not executed on this ARM64 host. Its platform
rejection was checked. A complete native build and subsequent unmodified guest
driver acceptance remain to be run on Linux/x86-64.
