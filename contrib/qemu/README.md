# Optional QEMU VMBus devices

This is an experimental Linux/x86-64 KVM integration for QEMU **8.2.2**.
It adds `pouf-hv-heartbeat` and `pouf-hv-scsi`: heartbeat and an initial
single-LUN synthetic storage controller. Their service protocols run in Go
through a statically linked C archive.

QEMU already provides the VMBus bridge, PC ACPI discovery, channel control,
GPADLs, shared rings, SynIC delivery and event notification. The thin C device
uses those native APIs; it does not run Pouf's separate Go bus/control engine.
Both paths share the Go heartbeat service and its protocol tests.

The C archive links and passes a native C harness on the development ARM64 host.
The device shim compiles with `-Werror` against the real configured QEMU 8.2.2
x86 headers. **A linked x86 KVM guest run has not been validated here.**
The runner can now opt in through `--verify-vmbus-heartbeat`; ordinary Azure
provisioning runs keep the VMBus hardware gap.

## Build with Bazel

On Linux/x86-64, the supported build entry point pins the source and Go SDK,
builds the Go archive, stages both devices into a private QEMU tree and packages
the executables with firmware:

```sh
bazel test //:vmbus_tests
bazel build //:qemu
```

Use `bazel-bin/contrib/qemu/qemu/bin/qemu-system-x86_64` for
`--qemu-binary`, and put the bundle's `bin` directory on PATH to use its
`qemu-img`. See [Bazel build requirements, targets and validation](../../docs/development/build.md).
The Linux/ARM64-compatible `//:qemu_tcg` target builds an x86 TCG emulator
without VMBus; it is a separate target and cannot satisfy native acceptance.

The opt-in `//:qemu_plugin_tcg` target separately builds stock QEMU 11.1.3
with its [public TCG plugin interface](https://www.qemu.org/docs/master/devel/tcg-plugins.html). It requires Meson 1.5 or
later, Ninja, Python packages `pycotap` and `qemu.qmp`, and QEMU's native build
dependencies to be installed on the host. The build does not fetch Python
packages during the Bazel action. This target has no Pouf provider devices.
`//:qemu_plugin_arm64_tcg` builds the corresponding AArch64 system binary
with the same prerequisites and no Pouf provider devices. Both targets are
host-dependent builds; they can supply the generic NVMe model option used by
the Azure NVMe identity check when the built binary advertises it.
If these dependencies are installed outside the usual system locations, make
their paths visible to the Bazel action explicitly, for example:

```sh
bazel build --action_env=PATH --action_env=PYTHONPATH \
  --action_env=PKG_CONFIG_PATH --action_env=PKG_CONFIG_SYSROOT_DIR \
  --action_env=QEMU_EXTRA_CFLAGS --action_env=QEMU_EXTRA_LDFLAGS \
  //:qemu_plugin_tcg
```

Set only the variables needed by the local SDK before running this command.
The resulting executable may depend on that SDK's shared libraries and is not
a portable, self-contained binary; keep those libraries available at runtime.
After building it, the synthetic instruction-redirect probe can be run with:

```sh
POUF_PLUGIN_QEMU="$PWD/bazel-bin/contrib/qemu/qemu_plugin_tcg/bin/qemu-system-x86_64" \
POUF_PLUGIN_FIRMWARE="$PWD/bazel-bin/contrib/qemu/qemu_plugin_tcg/share/qemu" \
  go test ./internal/qemu -run '^TestTCGPluginInstructionRedirect$' -count=1 -v
```

The probe intercepts a synthetic `WRMSR` and redirects execution over a fault
guard. It neither emulates the register nor injects an interrupt; it is not a
VMBus device or a guest-boot acceptance test.

`TestTCGPluginAPICInterrupt`, using the same environment variables, tests
plugin-originated MSI writes and repeated interrupt delivery to a synthetic
single-vCPU x86 guest. Its experimental EOI callback is attached to an
interrupt-entry event and checks the LAPIC's highest in-service vector; no
handler marker is needed. The negative control verifies that the second
interrupt remains pending without EOI. A higher-priority interrupt is left
for the guest to acknowledge. `TestTCGPluginIdleVCPUInterrupt` separately
starts a second x86 vCPU, waits for plugin-reported idle transitions, and sends
two MSIs to its physical APIC ID while it is halted. It checks delivery with
plugin EOI and the missing-EOI failure. These fixtures do not provide a general
AutoEOI backend or VMBus device integration.

`TestTCGPluginVMBusContactAndOffer` links an independent test plugin to the
Bazel-built Go partition. Its synthetic guest submits VMBus contact and offer
requests, checks the heartbeat offer GUID, and receives two AutoEOI MSIs.
The test also runs without the plugin and with EOI suppressed. To run it:

```sh
bazel build //:qemu_plugin_tcg //cmd/pouf-vmbus-qemu:vmbus_archive //cmd/pouf-vmbus-qemu:export_header
archive=$(bazel cquery //cmd/pouf-vmbus-qemu:vmbus_archive --output=files 2>/dev/null)
POUF_PLUGIN_QEMU="$PWD/bazel-bin/contrib/qemu/qemu_plugin_tcg/bin/qemu-system-x86_64" \
POUF_PLUGIN_FIRMWARE="$PWD/bazel-bin/contrib/qemu/qemu_plugin_tcg/share/qemu" \
POUF_PLUGIN_VMBUS_ARCHIVE="$PWD/$archive" \
POUF_PLUGIN_VMBUS_HEADER="$PWD/bazel-bin/cmd/pouf-vmbus-qemu/abi/libpouf_vmbus.h" \
  go test ./internal/qemu -run '^TestTCGPluginVMBusContactAndOffer$' -count=1 -v
```

The test plugin reads SynIC `WRMSR` values and hypercall arguments from the
guest's registers, and writes the hypercall status back to `RAX`. It is scoped
to the synthetic boot sector and the runtime register-descriptor layout
observed in QEMU 11.1.3. Its RAM operations assume a single vCPU with no
concurrent DMA. The test swaps RAM contents for SynIC page overlays and checks
message-page zeroing and backing restoration. With the same environment,
`TestTCGPluginHypercallPage` installs a test hypercall page at `0x9000`, moves
it to `0xb000`, checks protected-mode kernel calls at both addresses, rejects
real-mode and user-mode calls, and verifies backing restoration. This controlled
page accepts only whitelisted RAM ranges and does not enforce guest write
protection; VP-assist overlays are rejected. These probes do not provide
synchronized mappings for a general VM, generic instruction interception,
device I/O, or a bootable VMBus backend.

`bazel build //:qemu_api_check` configures a fresh pinned QEMU tree, builds
the Go archive and compiles both shims against the real generated headers with
`-Werror`, on Linux/ARM64 or x86-64. Its output contains object files and an
API-check manifest, not a runnable QEMU. It replaces the manual header setup
for routine development; the compile-only helper below remains available for
an existing configured tree.

An independently written BIOS boot-sector probe measures the BSP local APIC
SVR at boot and LINT1 readback after disabling and enabling the APIC:

```sh
python3 contrib/qemu/test-nitro-lapic.py \
  bazel-bin/contrib/qemu/qemu_nitro_tcg/bin/qemu-system-x86_64
```

It requires x86 GNU binutils (cross-binutils on non-x86 hosts). Use
`--expect-svr 0xff` to require the m6a Nitro observation, or `0x1ff` for the
SeaBIOS handoff measured in the bundled QEMU. The latter also accepts an
unmasked LINT1 write while the software APIC is disabled.

An experimental, test-only BIOS handoff trampoline can be exercised with
`python3 contrib/qemu/test-nitro-bios-handoff.py <qemu>`. It uses QEMU's GDB
remote interface to run a short guest instruction sequence at the boot sector,
then verifies restoration of the overwritten memory, exposed registers,
segment caches and descriptor tables before continuing the probe. The probe
checks the resulting `SVR=0xff` and masked LINT1. The optional EC2 boot-matrix
test can also run this handoff before a real disk image using
`POUF_BOOT_NITRO_HANDOFF=1`; see the [boot-test instructions](../../docs/hardware/nitro-x86-experiments.md#nitro-bios-handoff).
This changes the handoff
state in that test VM only; it is not integrated into the image runner and does
not implement Nitro's APIC interrupt delivery or prevent later LVT writes.
It requires x86 GNU binutils and QEMU's monitor and GDB interfaces.

`python3 contrib/qemu/test-nitro-bios-irq.py <qemu>` compares the BIOS timer
with the normal SeaBIOS state, the full experimental handoff, and a diagnostic
handoff that preserves LINT0. On the bundled TCG build the timer advances in
the first and third cases but stalls when LINT0 is masked. The probe uses a
bounded instruction loop and QEMU's virtual instruction clock. Preserving LINT0
is an explanatory control, not the observed full Nitro handoff.

The companion `python3 contrib/qemu/test-nitro-ipi.py <qemu>` starts a second
vCPU with INIT/SIPI first with the BSP's software APIC disabled and then
enabled. It reports whether the AP ran, plus the BSP's ICR and ESR readback;
the enabled run is a required control. With the bundled TCG build both runs
start the AP, unlike the failures observed on m6a Nitro. The probe also has the
AP send a fixed interrupt to the BSP with its APIC enabled and disabled, then
checks for delayed delivery after re-enabling. In this TCG build the enabled
control was delivered; the interrupt sent while disabled was delivered after
re-enabling. The probe does not test NMI delivery or UEFI handoff, and it does
not implement Nitro APIC behavior.
`--expect-disabled-start 1` checks the current TCG result; `0` checks for a
failure to start in that individual run, not Nitro's reported variability.
`--expect-disabled-fixed 0 --expect-reenabled-fixed 1` checks the observed
fixed-interrupt result. Each wait uses a bounded guest instruction loop.

The separate [TCG CPU and SynIC implementation](tcg/README.md) is built with
`bazel build //:qemu_hyperv_tcg`. It has an opt-in single-vCPU CPU interface,
software interrupt delivery and message/event hypercalls. Booted x86 probes
exercise EOM, masking and reset with a pending message. Production VMBus devices
and unmodified Linux driver acceptance remain pending.

## Manual build on the target Linux/x86-64 host

Requirements: Go 1.26+, cgo and a C compiler, QEMU's development dependencies
(including GLib, zlib, libfdt, Meson/Ninja and Python), and usable KVM/SynIC support.

Use the official QEMU source archive, which includes its required subprojects.
The archive downloaded during implementation had SHA-256
`847346c1b82c1a54b2c38f6edbd85549edeb17430b7d4d3da12620e2962bc4f3`.
The installer additionally checks pinned hashes of the VMBus C source and header.

```sh
curl --fail --location https://download.qemu.org/qemu-8.2.2.tar.xz \
  --output /tmp/qemu-8.2.2.tar.xz
tar -xJf /tmp/qemu-8.2.2.tar.xz -C /tmp

# From the Pouf repository:
mkdir -p /tmp/pouf-qemu-go
CGO_ENABLED=1 go build -buildmode=c-archive \
  -o /tmp/pouf-qemu-go/libpouf_vmbus.a ./cmd/pouf-vmbus-qemu
python3 contrib/qemu/install.py /tmp/qemu-8.2.2 /tmp/pouf-qemu-go

mkdir -p /tmp/qemu-8.2.2/build-pouf
cd /tmp/qemu-8.2.2/build-pouf
../configure --target-list=x86_64-softmmu --enable-kvm --disable-docs \
  -Dpouf_vmbus_lib=/tmp/pouf-qemu-go/libpouf_vmbus.a
ninja qemu-system-x86_64
```

Build the Go archive for the same host architecture as the QEMU executable.
The installer copies both shims and the public ABI header and appends an optional
Meson dependency. It rejects unexpected QEMU versions/content and conflicting
destination files. Running it again with identical inputs is supported.
It does not alter QEMU's VMBus implementation. The library is linked only into
targets with `CONFIG_VMBUS`; a TCG-only target does not provide this device.

## Run through Pouf

After building the extension on Linux/amd64, use the guarded native scope:

```sh
bin/pouf check \
  --profile azure --arch amd64 --boot bios --accel kvm \
  --qemu-binary /path/to/qemu-build/qemu-system-x86_64 \
  --verify-vmbus-heartbeat --ssh-user debian \
  --timeout 5m disk.qcow2
```

This implies cloud-init/Azure provisioning verification, generates private OVF
media (host `xorriso` required), and preserves the source through an overlay.
It checks backend capabilities and requires the configured device bound to
`hv_utils` inside the same authenticated guest boot, plus advancing native
heartbeat replies while QEMU is running. It saves executable and guest/host
evidence. A missing extension cannot produce a virtio-only pass.

This integration is experimental. The protocol, probe, QMP and failure fixtures
pass, but native KVM acceptance remains pending; use
`TestVMBusHeartbeatIntegration` with the inputs documented in
[Native VMBus acceptance](../../docs/testing/tests.md#native-vmbus-acceptance).

## Manual native guest bring-up

Use a disposable image or QEMU's temporary snapshot mode. This first check boots
through virtio storage and offers the heartbeat device; synthetic storage has
a separate manual bring-up procedure below. NetVSP remains unfinished. The guest must contain `hv_vmbus` and `hv_utils`.

```sh
pouf_run=$(mktemp -d)
./qemu-system-x86_64 \
  -machine q35,accel=kvm \
  -cpu host,hv-vpindex=on,hv-synic=on,hv-time=on \
  -m 1024 -smp 2 -snapshot \
  -drive file=/path/to/reference.qcow2,if=virtio,format=qcow2 \
  -device vmbus-bridge,id=pouf-vmbus \
  -device pouf-hv-heartbeat,id=pouf-heartbeat,bus=vmbus \
  -nic none -nographic \
  -qmp unix:"$pouf_run/qmp.sock",server=on,wait=off
```

After connecting a QMP client to the private Unix socket, enable capabilities
and query the read-only QOM property:

```json
{"execute":"qmp_capabilities"}
{"execute":"qom-get","arguments":{"path":"/machine/peripheral/pouf-heartbeat","property":"heartbeat-state"}}
```

The return value is a JSON string containing `HeartbeatSnapshot`. A useful
native acceptance result needs `Negotiated: true`, `Alive: true`, increasing
reply/sequence counts, and matching native guest evidence in
`/sys/bus/vmbus/devices` for class GUID
`57164f39-9115-4e78-ab55-382f3bd5422d`. A host-created offer or channel open is
insufficient. This procedure is the remaining native acceptance gate, not a
record of a completed guest boot test.

## Runtime boundary

- QEMU owns channel/open/close state and all guest memory/interrupt handling.
  It negotiates its own VMBus version (up to 4.0 in the pinned implementation).
  Pouf's separate pure-Go core negotiates 3.0; its quotas and transport tests
  do not establish validation of QEMU's native bus implementation.
- Go owns IC framework/service version 3.0 negotiation, probe IDs, sequence
  validation, deadlines, replay rejection and liveness snapshots.
- The ABI is versioned and checks its struct size and required callbacks.
  Function pointers are copied during creation. Callbacks borrow packet buffers
  synchronously and may not retain Go pointers or reenter the service.
- Each exported operation pins its native OS thread. QEMU callbacks therefore
  retain their BQL/RCU thread context across Go->C calls. Device work runs in
  QEMU's event loop, with a 10 ms virtual-clock timer and native channel wakeups.
- Timestamps/deadlines use QEMU virtual nanoseconds so VM pause does not consume
  a service deadline. JSON timestamp values encode that clock relative to the
  Unix epoch; they are not wall-clock observation times.
- QEMU's `-ENOSPC`/`-EAGAIN` send reservations become retryable ring-full
  results without advancing request IDs or starting a deadline. Other failures
  stop the VM with `RUN_STATE_INTERNAL_ERROR` and retain failed service state.
- Each open has a new generation; reset/close clear negotiated state without
  reusing request IDs. Unrealize removes the timer and closes the Go handle
  before native device state is freed. C callers must quiesce callbacks before
  destroying the opaque context.
- Migration is blocked and hot unplug is disabled. Native reset/reboot,
  signals/runtime coexistence, malformed-ring behavior and interrupt lifecycle
  still need validation in a real KVM guest. ARM64 KVM and macOS are not enabled.

## Validation

```sh
go test -v ./cmd/pouf-vmbus-qemu
go test -race ./...
```

The C harness builds and links the actual archive. It exercises thread affinity,
negotiation/probes, ring-full retry, diagnostics, ABI validation, reset,
invalid/stale handles and concurrent snapshot/close. On amd64 it also instruments
the archive with Go's race detector. On this ARM64 host, embedded race
initialization fails before bridge code executes; the harness uses the production
archive and the outer Go packages still run with `-race`.

For a configured QEMU x86 build, a compile-only check uses its generated headers
and compiler flags:

```sh
python3 contrib/qemu/check-build.py /path/to/qemu-build \
  /tmp/pouf-qemu-go /tmp/pouf-heartbeat.o
```

The default checks both shims and writes the storage object beside the
requested heartbeat output as `pouf-heartbeat-storvsp.o`. Select one shim with
`--device heartbeat` or `--device storvsp`.

This can check the C API on an ARM64 host configured for x86 TCG. It does not link
the KVM device into that target or run guest interrupts. A native x86 build and
the guest checks above remain necessary.

Primary interfaces:

## Synthetic storage bring-up

The extension also registers `pouf-hv-scsi`, class GUID
`ba6163d9-04a1-4d29-b605-72e2ffb1dc7f`, instance GUID
`83f8638b-8dca-4e4c-a7cb-4e0b05d56c83`. It offers one fixed disk at SCSI
path/target/LUN 0. Its native acceptance gate is still pending on an x86 KVM
host. This device is not selected by Pouf's runner yet.

First boot the guest through its existing virtio root disk, and attach an empty
secondary disk to StorVSP. The guest needs `hv_vmbus` and `hv_storvsc`.
Use the patched QEMU executable built above:

```sh
pouf_run=$(mktemp -d)
qemu-img create -f qcow2 "$pouf_run/storage.qcow2" 64M
./qemu-system-x86_64 \
  -machine q35,accel=kvm \
  -cpu host,hv-vpindex=on,hv-synic=on,hv-time=on \
  -m 1024 -smp 2 -snapshot \
  -drive file=/path/to/reference.qcow2,if=virtio,format=qcow2 \
  -drive file="$pouf_run/storage.qcow2",if=none,id=stor,format=qcow2 \
  -device vmbus-bridge,id=pouf-vmbus \
  -device pouf-hv-scsi,id=pouf-storage,bus=vmbus,drive=stor,serial=pouf-test-disk \
  -nic none -nographic \
  -qmp unix:"$pouf_run/qmp.sock",server=on,wait=off
```

In the guest, load `hv_storvsc` if it is a module. Confirm the class/instance
GUID under `/sys/bus/vmbus/devices`, a driver binding to `hv_storvsc`, and a
SCSI block device with serial `pouf-test-disk`, 64 MiB capacity and 512-byte
logical sectors. Select the secondary disk by that serial before doing any
test writes. Check write/fsync/readback through the guest block device and
reopen it to check persistence within the same VM. Read-only backing should
enumerate with write protection and reject writes.

Query host state through QMP after enabling capabilities:

```json
{"execute":"qom-get","arguments":{"path":"/machine/peripheral/pouf-storage","property":"storage-state"}}
```

The result is a JSON string with `Generation`, `Phase`, `Version`, capacity,
read-only status, command/I/O/flush counters and transferred-byte counts.
Require `Phase: "ready"`, `Version: 1538` (6.2), and counters advancing with
the authenticated guest test while QEMU remains running. These observations
are manual diagnostics, not a new automated pass scope.

Supported subset:

- Protocol 6.2 only, one primary channel, one fixed disk, 128 KiB transfers.
- INQUIRY and VPD pages 00/80/83, TEST UNIT READY, REQUEST SENSE, READ CAPACITY
  10/16, REPORT LUNS, caching MODE SENSE 6/10, READ/WRITE 6/10/16, SYNCHRONIZE
  CACHE 10/16, basic fixed-disk START STOP and PREVENT ALLOW.
- Fixed-format check-condition sense, short-I/O errors, capacity/overflow checks,
  read-only rejection, FUA writes and explicit flushes. Unsupported operations
  return errors; discard/UNMAP, optical media, protection information,
  reservations, subchannels and live capacity changes are not implemented.
- QEMU block callbacks operate on the selected backend. Go opens no disk paths.
  The manual command uses QEMU temporary snapshot mode for both drives.
- DMA accepts at most 33 nonoverlapping RAM-only segments and 128 KiB total,
  rejecting ROM, MMIO and RAM devices. The whole SGL is validated before disk
  side effects and again before DMA access.
- Completion space is reserved before executing disk I/O. Ring-full requests
  remain unconsumed. Publication/DMA faults stop the VM; uncertain writes are
  never retried by the pump. Processing is synchronous, with at most 16
  requests per timer dispatch. This is a correctness prototype with limited
  throughput; asynchronous I/O and full native lifecycle acceptance remain.
- Migration and hot unplug are disabled. The native QEMU bus still owns all
  ring/control parsing; the Go core's GPADL quotas do not apply to that path.

Do not switch image validation to a synthetic root disk until firmware support
and guest boot have been demonstrated. A virtio-root boot with a StorVSP
secondary disk does not validate the image's bootloader on VMBus storage.
Optical OVF media and the runner's synthetic-storage evidence scope remain
unfinished.

Storage tests include the actual native pump body with injected full-ring,
send/reservation/DMA faults and dispatch quotas, plus a linked native C archive
exercise of negotiation, DMA and disk I/O. NetBSD-format storage requests
are also checked independently; these tests do not load a guest driver.

Primary storage references:
[Microsoft OpenVMM StorVSP](https://github.com/microsoft/openvmm/blob/main/vm/devices/storage/storvsp/src/lib.rs).
