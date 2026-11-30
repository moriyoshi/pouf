# Experimental Hyper-V CPU and software SynIC under TCG

`//:qemu_hyperv_tcg` builds a separate QEMU 8.2.2 executable with an opt-in
`x-pouf-hyperv-tcg` CPU property. It runs on Linux/ARM64 as an x86-64 TCG
emulator and implements the CPU interface and software SynIC. VMBus enumeration,
heartbeat and StorVSP under TCG remain pending.

```sh
bazel test //:vmbus_tests
bazel build //:qemu_hyperv_tcg
```

Use the host dependencies in [the build guide](../../../docs/development/build.md).
The boot probes additionally need an x86 assembler and linker. On an ARM64
Debian/Ubuntu host, install `binutils-x86-64-linux-gnu`; on x86-64, native GNU
`as` and `ld` work. The foreign action remains local and uses these host
tools. No KVM access is required.

The output bundle is `bazel-bin/contrib/qemu/qemu_hyperv_tcg`. Builds run the
probes automatically and fail if their checks fail. Evidence:

- `checks/tcg-cpu-probe.json`: CPU/SynIC results, feature-off control, image
  digest, reset with pending work and configuration/migration rejection checks.
- `checks/tcg-cpu-probe.img`: BIOS-bootable x86 test image built from
  [probe.S](probe.S).
- `checks/tcg-cpu-reset-probe.img` and `checks/tcg-cpu-reset.log`: a second
  probe leaves a message waiting for EOM, then repeats initial-state and transport
  checks after a QMP machine reset.
- `build-manifest.json`: pinned source and patch/implementation/fixture/probe
  digests, `tcg_hyperv_cpu_probe: "passed"`, `tcg_hyperv_synic_probe: "passed"`
  and `synic: true`. Production devices and driver acceptance remain separate:
  `vmbus_devices: false`, `guest_acceptance: "not_run"`.

The probes passed on the Linux/ARM64 development host. They execute actual guest
instructions through the patched emulator; they do not load a Linux kernel or
establish `hv_vmbus`, `hv_utils` or `hv_storvsc` compatibility.

## Implemented subset

The explicit CPU selection is:

```text
-machine q35,accel=tcg -cpu max,x-pouf-hyperv-tcg=on -smp 1
```

The property defaults to off. Ordinary `//:qemu_tcg` and the KVM `//:qemu`
target use pristine CPU sources and do not expose this property.

- CPUID identifies `Microsoft Hv` and `Hv#1`, with leaves through
  `0x40000005`. Feature bits advertise reference count, SynIC, hypercall MSRs
  and VP index (`CPUID.40000003.EAX == 0x66`). EBX `0x30` advertises
  PostMessage/SignalEvent privileges. Unknown Hyper-V leaves return zero.
- Guest OS ID (`0x40000000`) and Hypercall (`0x40000001`) MSRs hold control
  state. Enabling a hypercall page before OS identification has no effect on
  the page; clearing OS ID disables calls.
- VP index (`0x40000002`) reads zero. The reference counter
  (`0x40000020`) reads QEMU virtual time in 100 ns units. Pause does not
  consume that clock.
- Hypercall and enabled SynIC pages must be complete writable normal-RAM pages
  within the configured guest physical address width, without mutual overlap.
  ROM, MMIO and RAM devices are rejected before page writes or mappings.
  SynIC page GPA zero is unsupported. The hypercall page contains a VMCALL/RET
  stub populated through QEMU memory APIs.
- SynIC control/version, event/message page and EOM MSRs (`0x40000080..84`),
  plus sixteen SINTs (`0x40000090..9f`), use QEMU's native SynIC machinery.
  SINTs reset masked. Unmasked vectors must be 16..255. Software APIC delivery
  honors controller and SINT masks, including delivery after unmask/re-enable.
  Auto-EOI, polling and synthetic timers are unsupported.
- Slow PostMessage copies its input from guest RAM once, validates that copy
  and passes it to a handler registered with `pouf_hv_set_msg_handler`; the
  message is never fetched from guest memory again. An unregistered connection
  returns `HV_STATUS_INVALID_CONNECTION_ID`. Fast/slow SignalEvent route
  through registered QEMU event-flag handlers. Input pages, connection IDs and
  payload lengths are bounded. Full message slots retain their payload, set pending and acknowledge
  an empty slot through EOM. Repeated EOM writes coalesce completion callbacks.
- VMCALL executes only in protected 64-bit CPL0 with a valid enabled interface.
  Unknown calls return `HV_STATUS_INVALID_HYPERCALL_CODE`; unsupported control
  fields return `HV_STATUS_INVALID_HYPERCALL_INPUT`. 32-bit hypercalls, XMM
  input, rep calls and hypercall MSR locking are unsupported.
- Unsupported Hyper-V MSRs and writes to read-only registers raise #GP.
  A disabled/invalid hypercall interface raises #UD. The probe handles and
  verifies these actual guest exceptions.
- CPU reset clears interface state and masks SINTs. Reset generations prevent
  stale routes and queued work from writing to new pages; pending completions
  release their routes safely. Migration, multiple configured/possible vCPUs
  and mixing legacy `hv-*` feature flags are rejected.

## Transport fixture and coverage

The explicit `-device pouf-hv-synic-test` fixture uses ISA I/O port `0x3000`.
It remains inert until guest setup, registers only message connection 8 and
event connection 7 for VP 0/SINT 2, and allows one in-flight message. This
bounded fixture exercises QEMU's real message/event paths without a VMBus offer.
The build rejects accidental inclusion of production VMBus device types.

The guest checks payload delivery, APIC interrupts, duplicate-event coalescing,
masked message/event delivery, full-slot retry, repeated EOM, event number 2048
rejection, disabled-controller behavior and invalid inputs. The reset probe
confirms a message is pending before reset and passes the transport checks twice.
A failed run removes old success metadata before starting.

`apply.py` verifies the version and SHA-256 of every upstream file it edits.
It checks all patch anchors before changing the private extracted source tree.
Unexpected source versions or existing implementation files cause a failure.
It does not patch the user's workspace or a system QEMU installation.

## Next milestone

Route QEMU's VMBus bridge and the Go heartbeat/StorVSP services through TCG.
Require an unmodified Linux guest to enumerate offers and produce native driver
evidence before enabling a TCG VMBus verification scope. The existing runner
continues to reject TCG for its native heartbeat scope.

Primary references:
[Microsoft feature discovery](https://learn.microsoft.com/en-us/virtualization/hyper-v-on-windows/tlfs/feature-discovery),
[hypercall interface](https://learn.microsoft.com/en-us/virtualization/hyper-v-on-windows/tlfs/hypercall-interface),
[inter-partition communication](https://github.com/MicrosoftDocs/Virtualization-Documentation/blob/main/virtualization/hyper-v-on-windows/tlfs/inter-partition-communication.md),
[message layout](https://learn.microsoft.com/en-us/virtualization/hyper-v-on-windows/tlfs/datatypes/hv_message).
