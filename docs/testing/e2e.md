# End-to-end scenarios (pouf-e2e)

`pouf-e2e` runs Starlark scenarios that boot real guests under QEMU on private pouf networks and assert on what happens inside them. A scenario is a script (`e2e/scenarios/*.star`) that defines overlay networks and VMs, starts them, runs commands in the verified guests and checks the results. The harness is modeled on the cornus e2e harness (Apache-2.0); the Starlark interpreter is go.starlark.net (BSD-3-Clause).

Scenarios replace the `sleep 60` hack of the two-guest integration tests. A VM is booted through `qemu.Run` in hold mode: once provisioning verification has fully passed, the runner hands the open SSH session to the scenario and keeps the guest up until the scenario calls `stop`.

A scenario run is evidence only for what it asserts: the provider metadata, guest image, architecture and accelerator it actually used. A skipped scenario is not a pass.

## Quick start

`pouf-e2e` runs Starlark scenarios (`e2e/scenarios/*.star`). A scenario
defines guests with `vm()` and overlays with `overlay()`, boots them with
`start()`, runs commands in the provisioned guests over SSH with `vm.sh()`,
asserts on the results, and releases the guests with `stop()`. Guests stay up
between `start()` and `stop()`, so scenarios can coordinate several VMs
without guessing timings. Guests take the same arguments, profiles and
config files as `pouf check`.

```sh
go build -o .agents-workspace/tmp/pouf-e2e ./cmd/pouf-e2e
pouf-e2e --check e2e/scenarios/*.star       # resolve only, no QEMU
pouf-e2e --preflight e2e/scenarios/*.star   # probe QEMU, qemu-img, firmware, KVM
POUF_CLOUD_INIT_IMAGE=/path/to/genericcloud.qcow2 POUF_CLOUD_INIT_USER=debian \
  pouf-e2e e2e/scenarios/smoke.star
```

- **Artifacts:** each scenario gets
  `.pouf/e2e/<scenario>-<timestamp>/`, or `--artifacts DIR`. It holds the
  scenario log, every VM's run directory and every overlay's snapshot and
  egress trace. On failure the directory is kept, and the tails of the key
  logs are printed. `--keep-artifacts` also keeps it on success.
- **Skips:** a scenario skips itself with `require_env()` or `skip()`. Skips
  are reported as skips, never as passes.
- **Internet:** scenarios that enable public egress contact real networks.
  They run only with `--allow-internet`, which preflight checks and the
  harness enforces at run time.

The scenarios in `e2e/scenarios/` have passed with Debian 12 ARM64 and
x86-64 guests under TCG (see
[Guest scenarios](tests.md#guest-scenarios)). Builtins, the VM lifecycle,
preflight capabilities and how to add a builtin are described in
[Scenario language](#scenario-language), [Hold mode](#hold-mode),
[Preflight](#preflight) and [Adding a builtin](#adding-a-builtin).

## Running

```
go build -o .agents-workspace/tmp/pouf-e2e ./cmd/pouf-e2e
POUF_CLOUD_INIT_IMAGE=/path/to/guest.qcow2 POUF_CLOUD_INIT_USER=debian \
  .agents-workspace/tmp/pouf-e2e e2e/scenarios/smoke.star
```

Or with Bazel: `bazel build //cmd/pouf-e2e` and run `bazel-bin/cmd/pouf-e2e/pouf-e2e_/pouf-e2e`.

```
pouf-e2e [--check] [--preflight] [--skip-preflight] [--allow-internet]
         [--artifacts DIR] [--keep-artifacts] SCENARIO.star...
```

| Flag | Meaning |
| --- | --- |
| `--check` | Parse and resolve the scenarios without running them (undefined names, syntax errors, top-level structure). Needs no QEMU. |
| `--preflight` | Probe the requirements of the scenarios (see "Preflight") and exit. |
| `--skip-preflight` | Run without probing first. |
| `--allow-internet` | Permit scenarios that use public egress. Without it such scenarios fail preflight and the harness refuses to build the overlay or VM. |
| `--artifacts DIR` | Parent of the per-scenario artifact directories (default `.pouf/e2e`). |
| `--keep-artifacts` | Keep the artifact directory of passed and skipped scenarios too. |

Order of work: resolve every scenario, then preflight, then run the scenarios one after another. A resolve error or a failed preflight stops before anything runs.

Exit status: 0 when no scenario failed (skips are listed in the summary and never counted as passes; when every scenario skipped, the summary says nothing was exercised), 1 when a scenario failed or `--check` found an error, 2 for usage errors, resolve errors before a run and failed preflight, 130 when interrupted.

The summary lists PASS, SKIP (with the reason) and FAIL (with the first line of the error and the artifact directory) for every scenario, followed by the counts.

## Artifacts

Each scenario gets `<artifacts>/<scenario>-<UTC timestamp>/` (for example `.pouf/e2e/smoke-20261129T120000Z/`):

```
scenario.log                    log() output and harness progress
tmp/001/, tmp/002/, ...         directories returned by temp_dir()
vms/<vm>/run-XXXX/              one pouf run directory per vm: report.json,
                                serial.log, qemu.log, provisioning.log,
                                assertions.jsonl, guest-evidence.json,
                                guest-diagnostics/ (on failure), network.pcap, ...
overlays/<overlay>/overlay.json final fabric snapshot (written at teardown)
overlays/<overlay>/egress.jsonl egress trace (only with egress = "public")
```

On failure the directory is kept, its path is printed, and the tails of each run's `assertions.jsonl`, `provisioning.log`, `guest-diagnostics/index.json`, `metadata.jsonl`, `serial.log` and `qemu.log` are printed. On success it is removed unless `--keep-artifacts` is given. The tail logic lives in `internal/e2e/artifacts` (a leaf package, so the integration tests of `internal/qemu` use it too).

## Scenario language

Scenarios are Starlark with top-level `for`/`if` and reassignment of globals enabled (`TopLevelControl`, `GlobalReassign`). Builtin errors carry the Starlark call stack. A failed assertion fails the scenario; `skip` and `require_env` end it as skipped. Whatever the outcome, every started VM is stopped and every overlay closed.

`load("lib/guest.star", "guest_args")` loads a module relative to the directory of the loading file (a relative `.star` path with forward slashes). A module runs once per scenario with the same builtins, and its globals are frozen. `--check` follows loads and requires every loaded name to be defined at the module's top level. The shared modules live in `e2e/scenarios/lib/`:

| Module | Defines |
| --- | --- |
| `lib/guest.star` | `guest_args(user="", timeout="", memory="1024", cpus="2", arch="")`: the TCG arguments for the ISA from `POUF_BOOT_ARCH` (AAVMF UEFI on arm64, skipping if it is missing; BIOS on amd64), `POUF_QEMU` and a timeout of 15m, or 30m for a foreign ISA. Also `guest_arch()`, `py(code)` (a guest command running a Python 3 program), `file(name, content, mode)` (`write_file` into a fresh `temp_dir()`), `checks(report)` (`{name: status}`), `assert_checks(report, names, status="passed")` and `assert_run(vm, status)` (the report status, with a run error exactly when it did not pass). |
| `lib/provisioning.star` | `provisioning_pair(...)` and `assert_provisioning(...)`: the success and workload-failure runs shared by the EC2, GCE and Azure provisioning scenarios. |

### Environment and utilities

| Builtin | Meaning |
| --- | --- |
| `HOST_ARCH` | Constant: the host's guest ISA name, `"amd64"` or `"arm64"`. |
| `require_env(name)` | The value of the environment variable, or skips the scenario with a reason if it is unset or empty. |
| `getenv(name, default="")` | The value, or the default if unset or empty. |
| `skip(reason)` | Ends the scenario as skipped. |
| `log(msg)` | Writes `msg` to the scenario log. |
| `host_ipv4()` | The first non-loopback, non-link-local IPv4 address of the host, or `""`. |
| `json.decode(s)`, `json.encode(v)`, `json.indent(s)` | The go.starlark.net `json` module, for example to read `egress.jsonl` lines from `read_file`. |
| `temp_dir()` | A new directory under the scenario artifact directory (`tmp/NNN`). |
| `read_file(path, default)` | The file's text. If the file does not exist: `default` when given (any value, including `None`), otherwise an error. |
| `write_file(path, content, mode=0o644)` | Writes a file and returns its absolute path. The path must lie inside the scenario artifact directory (normally under `temp_dir()`); anything else is an error. For user data, SSH keys, startup scripts and `--gce-metadata` files. |
| `path_exists(path)` | Whether anything (file, directory, socket, symlink) exists at the path. |
| `file_sha256(path)` | The hex SHA-256 of a file, for example to show a firmware template was not modified by a run. |
| `which(name)` | The path of an executable on `PATH`, or `""`; for skipping when an optional host tool such as `xorriso` is missing. |
| `ssh_public_key()` | A freshly generated ed25519 public key in `authorized_keys` format (the private half is discarded), for key delivery checks. |
| `sleep(seconds)` | Sleeps; returns early with an error when the run is cancelled. |
| `fail(msg)` | Fails the scenario. |
| `assert_eq(a, b, msg="")` | Fails unless `a == b`. |
| `assert_true(cond, msg="")` | Fails unless `cond` is truthy. |
| `assert_contains(haystack, needle, msg="")` | Fails unless the string contains the needle. |

### overlay

```
overlay(name, provider, egress="denied", egress_allow=[], egress_dns=[], mtu=0, subnet="")
```

Creates an in-process overlay network (`network.NewFabric`), the same fabric `pouf cluster` uses. `name` is a lowercase DNS label; `provider` is `ec2`, `gce`, `azure` or `none` and selects the metadata services; every VM on the overlay must use the same metadata provider. `egress = "public"` relays guest TCP and UDP to real networks under the egress policy (`egress_allow` adds private IPv4 CIDRs, `egress_dns` sets upstream resolvers) and requires `--allow-internet`. `mtu` of 0 selects the default. `subnet` (a CIDR, `/16` to `/28`) gives the overlay a custom subnet with its gateway at `.1` ([Addressing](../networking/overlay-design.md#addressing)); the value has `.subnet` and `.gateway` attributes.

Value attributes and methods: `.name`, `.provider`, `.egress`, `.dir`, `.trace()` (the `egress.jsonl` records written so far, as a list of dicts with `time`, `instance`, `proto`, `dst`, `verdict`, `reason`, `bytes_to_host`, `bytes_to_guest` and `duration_ms`; empty when egress is denied) and `.snapshot()` (the fabric snapshot as a dict: `provider`, `subnet`, `lease_prefix`, `gateway`, `dns`, `mtu`, `egress`, `attachments`).

### vm

```
vm(name, image, args=[], profile="", config=[], overlay=None, ip="")
```

Defines a VM without starting it. Boot it with `start` (held after verification) or `run` (to completion, without a hold). `args` are `pouf check` arguments, parsed by the same code as `pouf check` (`internal/vmcli`), with `--output`, and with an overlay also `--network overlay:NAME` and `--instance-name NAME`, supplied by the harness first; overriding them is an error. `image` is the guest disk image. `profile` and `config` (a list of files) are applied as `--profile` and `--config`; the user configuration directory is not read, so a scenario does not depend on the host's `~/.config`. Without `overlay` the guest gets pouf's default isolated network. A VM on an overlay reserves its lease when it is defined: `ip`, or the next free address. Leases therefore follow definition order, whatever the start order. `ip` requires `overlay`.

`start` requires a verification mode (`--verify-provisioning` with `--ssh-user`, `--verify-guest-agent`, or a profile or config file that enables one), because hold mode needs it, and rejects `--verify-reprovisioning`. `run` accepts any `pouf check` options, including serial-only runs and reprovisioning. `--egress public` requires `--allow-internet`.

Value attributes and methods:

| Member | Valid | Meaning |
| --- | --- | --- |
| `.name` | always | The vm name. |
| `.ip` | between `start` and `stop` | The guest's lease address. |
| `.dir` | after `start` | The run directory (`vms/<name>/run-XXXX`). |
| `.sh(cmd, timeout=60)` | between `start` and `stop` | Runs `cmd` over the verified SSH session and returns `{"code": int, "stdout": str, "stderr": str}`. A nonzero exit status is a normal result. A timeout (seconds) or a transport failure is an error. |
| `.report()` | after `stop` or `run` | `report.json` of the run as a dict. |
| `.error()` | after `stop` or `run` | The run's error text, or `None` if it returned none. |
| `.serial()` | after `start` or `run` | The text of `serial.log` (last 4 MiB). |
| `.metadata_update(update, wait_for_waiters=0, timeout=60)` | between `start` and `stop`, GCE metadata | Sends a metadata update through the run's control socket (as `pouf metadata update` does). `update` is a dict in the `--gce-metadata` format (`instance_attributes`, `project_attributes`, `tags`; a `None` attribute value deletes it). With `wait_for_waiters=N` it waits until N guest long polls (`wait_for_change`) are pending, so a waiting guest sees the update as one change. Returns `{"changed", "updates", "waiters"}`. |

### start and stop

```
start(*vms)
stop(*vms)
```

`start` boots all the given VMs concurrently, each through `qemu.Run` with a `Hold` that signals readiness, and returns when every guest is verified and held. If any VM fails before readiness, the others are released or cancelled and the scenario fails with that VM's report status, failed required checks, error and the tails of the key logs of the scenario's runs. Each VM has its own boot deadline, taken from its `--timeout` and counted until the guest is ready; a held VM is limited to 30 minutes.

`stop` releases the holds and waits for the runs to finish; it fails unless every report status is `passed`. A VM that was never started is an error; stopping a stopped VM only re-checks its report.

```
run(*vms)
```

`run` boots the given VMs concurrently without a hold and returns when every run has finished. Each run is bounded by its `--timeout`, as for `pouf check`. It does not judge the outcome: the scenario asserts on `.report()` and `.error()`, so expected failures (a workload that exits nonzero, a stale cache, a failing startup script) can be tested. A VM may be started with either `start` or `run`, once. VMs can be held with `start` while others go through `run`.

Teardown: when the scenario ends, still-running VMs are released and waited for. If the scenario failed, the release is an error, so each held session is recorded as a failed `held-session` check and the guest diagnostics (`guest-diagnostics/`) are collected from the live guest. If it passed without calling `stop`, the harness logs a warning, stops the VMs and still fails the scenario when a report is not `passed`. Overlays are closed after the VMs and their `overlay.json` is written.

## Hold mode

`qemu.RunOptions.Hold func(ctx context.Context, g HeldGuest) error` is the runner feature behind `start` and `stop`.

- It is called once, after provisioning verification (and any `AssertCommands`) has fully passed, while the guest is running and the verified SSH client is open. With `--verify-reboot` it runs after the reboot, on the second boot.
- `HeldGuest` offers `SSH() *ssh.Client`, `Exec(ctx, cmd) ExecResult` (stdout, stderr, `ExitStatus`, `Err`), `Directory()` (the run directory), `Network()` (the `network.Snapshot` at handover) and `Serial()` (the path of `serial.log`). Hold must not close the client and must honor `ctx`.
- Hold returning nil records a passed required check `held-session`. An error records it as failed and `Run` returns it (guest diagnostics are collected while the guest is still up). Cancellation of the context makes the check inconclusive and the run inconclusive, as for any other interrupted run.
- After Hold returns, the guest is shut down as for runs without Hold.
- Hold requires a verification mode and cannot be combined with `--verify-reprovisioning`; `Run` rejects it otherwise. Runs without Hold behave as before.

## Preflight

Preflight scans the scenario sources (a static scan of string literals and calls, not an execution), probes each distinct requirement once, and reports every requirement with the scenarios that need it. The first failure stops the run with exit status 2. Requirements:

| Capability | Needed when | Probe |
| --- | --- | --- |
| `qemu` | a scenario calls `vm(`: `qemu-system-aarch64` for arm64, `qemu-system-x86_64` for amd64, or an explicit binary | executable on `PATH` |
| `qemu-img` | a scenario calls `vm(` | executable on `PATH` |
| `firmware` | an arm64 guest is planned and the scenario names a `*.fd` path | file readable |
| `kvm` | a literal `--accel kvm` | `/dev/kvm` opens read-write |
| `internet` | public egress (see below) | `--allow-internet` was given |

What the scan sees: the guest architecture from literal `--arch X` / `--arch=X` options and from the environment variable `POUF_BOOT_ARCH` when the scenario mentions it (default: the host's); an explicit emulator from a literal `--qemu-binary X` or from `POUF_QEMU` when the scenario mentions it; absolute string literals ending in `.fd` as firmware. A value computed at run time, or an emulator selected by a profile or config file, is invisible to the scan; such scenarios should read `POUF_QEMU` as the smoke scenario does. Prerequisites such as images are checked by the scenario itself with `require_env`, which skips. A scenario whose top level calls `require_env("NAME")` with a literal name, before any statement that calls `vm`, `overlay`, `start` or `run`, certainly skips when that variable is unset; preflight then probes none of its requirements, so a scenario for hardware the host lacks (for example amd64 KVM) does not fail the run of the others. A `--qemu-binary` value computed at run time from anything other than `POUF_QEMU` is invisible to the scan, and the default emulator is not probed in its place. Modules loaded with `load` are scanned too.

### The internet opt-in

Public egress contacts real networks and is not hermetic, so it is an explicit opt-in. Preflight requires the `internet` capability for a scenario that calls `overlay(..., egress = "public")` (keyword or third positional argument) or contains the options `--egress public` / `--egress=public`; without `--allow-internet` it fails with a message naming the scenarios. The harness enforces the same at run time (`overlay` and `vm` refuse public egress), so `--skip-preflight` does not bypass it.

## Adding a builtin

1. Write the builtin as a method on `*Harness` in `internal/e2e` with the signature `func(args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error)`. Use `starlark.UnpackArgs` with the Starlark-visible parameter names (`"name?"` marks optional ones) so keyword calls and error messages read naturally. Return plain errors; the harness adds the call stack. Return `&SkipError{Reason: ...}` to skip a scenario.
2. Register it in `predeclared()` in `harness.go` with `b("name", h.bName)`, and add the name to `predeclaredNames()`. `TestPredeclaredNamesInSync` fails if the two differ.
3. Methods of a new value type implement `starlark.HasAttrs`: `Attr` returns `builtin("type.method", fn)` closures, `AttrNames` lists them (embed `userValue` for the boilerplate). Keep Starlark-thread state single-threaded; goroutines may write fields only before closing a channel the thread then receives from.
4. If the builtin implies an external requirement, teach `scanScenario` in `preflight.go` to find it and add a `Capability` with a probe and a hint. Add a test with fake probes.
5. Test it with a fake: `runSource` in `harness_test.go` runs scenario text; `fakeRunner` in `vm_test.go` stands in for `qemu.Run` and calls `Hold` with a fake `HeldGuest`. No test starts QEMU.
6. Document the signature here.

Scenarios must parse: `TestScenariosParse` checks every `e2e/scenarios/*.star`, and `pouf-e2e --check e2e/scenarios/*.star` does the same from the command line.

## Smoke scenario

`e2e/scenarios/smoke.star` boots one guest on the default isolated network with TCG and EC2 metadata, asserts on `uname -m` and `cloud-init status --wait`, stops it and asserts the report status. It reads `POUF_CLOUD_INIT_IMAGE` and `POUF_CLOUD_INIT_USER` (required; it skips without them), `POUF_BOOT_ARCH` (default: the host's) and `POUF_QEMU`. The AAVMF firmware paths are used for arm64 guests.
