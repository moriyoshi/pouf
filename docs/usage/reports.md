# Reports and artifacts

`report.json` records:
- `instance_id`, with `identity_source` (`explicit` or `seed`);
- `clock`, when pinned;
- in `invocation`: the `seed`, its `seed_source` (`flag` or `random`) and a `reproduce` note.

Runs retain private artifact directories under `.pouf/runs/run-*/`, or the
parent supplied with `--output DIR`:

- `overlay.qcow2`: writable disk backed by the unchanged input, or a private
  converted qcow2 copy for VHDX inputs. VHDX conversion may require storage
  proportional to the allocated source data.
- `vars.fd`: copied UEFI variables, if applicable.
- `serial.log`: up to 64 MiB of guest output.
- `qemu.log`: up to 4 MiB of diagnostics.
- `qmp.jsonl`: monitor responses and events read during supervision.
- `metadata.jsonl`: up to 8 MiB of request traces when provider metadata is enabled.
- `metadata-updates.jsonl`: up to 8 MiB of GCE host-update acknowledgements.
- `vmbus-backend.json`: selected native QEMU executable path/digest, version
  and required device capabilities when native heartbeat checks are selected.
- `vmbus-heartbeat-evidence.json`: authenticated guest boot/device/driver data,
  native heartbeat snapshots, observation timestamps and partial-failure details.
- `wire.jsonl`: up to 8 MiB of Azure WireServer request traces.
- `ovf-env.xml` and `provisioning.iso`: private Azure provisioning media, including
  supplied custom data; the report records the ISO SHA-256.
- `startup-script-evidence.json`: selected native GCE unit and current-boot
  runner outcomes when startup verification is requested.
- `guest-agent-evidence.json`: native direct-agent readiness, instance/machine
  identity, and managed-key proof when agent verification is selected.
- `guest-evidence.json`: selected cloud-init state, instance ID, hostname,
  version, SMBIOS fields, and reported errors when verification is selected.
- `provisioning.log`: verification diagnostics, guest assertions, and their
  output (up to 256 KiB per stdout/stderr stream per command).
- `assertions.jsonl`: one JSON line per `--assert-command`, with its 1-based
  `index`, `command`, `start` time, `duration_ms`, `exit_status` (-1 plus an
  `error` if the command did not complete), `stdout` and `stderr` (up to 256
  KiB each), and `truncated` when output was cut.
- `guest-diagnostics/`: collected over SSH only when a check fails after SSH
  login succeeded. It holds `index.json` and one file per command:
  - system: `uname`, `os-release`;
  - cloud-init: its status, and the tails of `cloud-init.log` and
    `cloud-init-output.log`;
  - logs: the current boot's journal tail, `dmesg`, failed units;
  - network: addresses, routes, neighbors, the resolver configuration,
    `resolvectl` and sockets.

  Commands run with `sudo -n` when available. Each command has a 20 s
  limit and 256 KiB of output, and the whole bundle 90 s and 4 MiB.
  `/run/cloud-init/instance-data.json` is never collected, because it can
  contain user data. The cloud-init logs and the journal can still contain
  guest secrets, so treat the directory as sensitive (mode 0700, files 0600).
  The report adds a non-required `guest-diagnostics` check. Diagnostics never
  change the verdict.
- `network.pcap`: the guest port's Ethernet frames, with `--capture-network`.
- `egress.jsonl`: the per-flow egress trace, with `--egress public`; see
  [Egress](../networking/egress.md).
- `report.json`: validation scope, required checks, coverage gaps, machine
  identity, SSH host-key fingerprint, launch arguments, QEMU version, input
  digest, firmware input digests (`firmware_inputs`), and network
  configuration/counters.

Metadata traces omit tokens, query strings, headers, and response bodies.
Network counters record frames, DHCP offers/ACKs sent, DNS queries, and metadata
requests, with separate Azure WireServer request and fabric-health counters.
`unroutable_guest_replies` counts DNS or DHCP replies dropped because the guest
used an address outside the private subnet. On an overlay the network section
also has `mode: "overlay"`, `overlay`, `instance_name`,
`spoofed_frames_dropped` and `unroutable_frames_dropped`. With
`--capture-network` it adds `capture_frames`, `capture_bytes`,
`capture_dropped` and `capture_error`.
Starting network services does not establish guest connectivity;
assertions and request evidence must be interpreted separately.

The QEMU runner digests `--firmware-code`, `--firmware-vars`, a user-supplied
Azure ARM64 TCG EFI boot volume, the TCG plugin and a `--nitro-uefi-chainloader`
before and after the run; the
required `firmware-unchanged` check fails if any of them changed and is
inconclusive if a digest could not be computed. A QEMU monitor that keeps
missing its reply deadline adds an inconclusive `qemu-monitor` check; a single
late reply is tolerated. On Linux, QEMU runs in its own process group and is
killed if Pouf exits unexpectedly; an interrupted or timed-out run is always
inconclusive.

Pouf reaps QEMU, closes network connections/listeners, and joins network
workers before finalizing the report and source digest check. Private control
sockets are removed. Overlays remain for diagnosis and consume space; delete
finished run directories when no longer needed.

| Exit code | Meaning |
| --- | --- |
| 0 | Requested validation passed, or observation-only VM exited normally |
| 1 | Configuration, launch, network-service, or assertion failure |
| 124 | Deadline exceeded |
| 130 | Interrupted |

An observation-only run can exit zero with an inconclusive report. Inspect the
scope, required checks, and provider coverage before treating it as validation.
The report records the resolved QEMU executable path; native heartbeat runs
link their backend and combined guest/host evidence files.
