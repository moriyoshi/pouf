# Overlay networks (multiple VMs)

An overlay is an emulated provider VPC on one host that several VMs join. Each
VM keeps its own disposable disk, digests, provider metadata service and
report. The overlay owns the addresses, routes guest-to-guest traffic, and
answers each metadata, WireServer and DNS request on behalf of the instance
that sent it. A plain `pouf run` or `pouf check` without an overlay is
unchanged. The design is described in
[Overlay network design](overlay-design.md).

| Setting | Value |
| --- | --- |
| Network | `10.0.2.0/24`, gateway, DHCP and DNS at `10.0.2.2` |
| Instance *i* (0-based, in join order) | `10.0.2.(15+i)`, MAC `52:54:00:12:34:(56+i)` in hex |
| Instances per overlay | 1 to 64; a lease is never reused while the overlay lives |
| DNS | Each instance is `NAME.pouf.internal`; `guest.pouf.internal` and `pouf.local` resolve to the asking instance |
| Instance-to-instance traffic | Allowed |
| Host/internet egress | Denied unless the overlay enables it ([Egress](egress.md)) |

The overlay routes by IPv4 address and answers ARP itself, as provider VPCs do.
Instances never see each other's ARP, DHCP or broadcast frames. The MAC an ARP
reply returns, and the source MAC a receiver sees, follow the provider:

| Provider | MAC for a peer |
| --- | --- |
| `ec2`, `none` | the peer's own MAC |
| `gce` | the gateway's MAC |
| `azure` | `12:34:56:78:9a:bc` |

Each port only accepts frames from its own lease MAC and IPv4 address.
Others are dropped and counted (`spoofed_frames_dropped`), as are frames for an
address nobody leases (`unroutable_frames_dropped`). A DHCP request may only
ask for the port's own lease. DHCP still hands every provider a `/24`; GCE's
`/32` lease is not emulated.

Every instance gets its own random EC2 instance ID, GCE instance ID or Azure VM
ID, and its own private IP and MAC in the provider metadata. The instance name
becomes the GCE instance name and the Azure hostname.

## Run several VMs together: `pouf cluster`

A `version: 1` spec describes a whole multi-VM environment in one file:
- images and their digests, profiles and arguments;
- per-instance IPs, identities and clocks;
- inline or file inputs (user data, SSH key, GCE startup script and metadata, Azure user data);
- GCE project metadata, the subnet and the seed.

```yaml
version: 1
overlay: lab
provider: ec2
report_dir: out/lab
defaults:
  image: debian-12.qcow2
  args: [--verify-provisioning, --ssh-user, debian, --arch, amd64, --boot, bios]
instances:
  - name: a
    ip: 10.0.2.20
    args: [--assert-command, "getent hosts b.pouf.internal"]
  - name: b
    user_data_file: b-user-data.yaml
```

```sh
bin/pouf cluster --timeout 20m lab.yaml                         # run to completion (also: pouf cluster check)
bin/pouf cluster --report-dir out/lab-2 out/lab/resolved.yaml   # reproduce it
bin/pouf cluster up lab.yaml                                    # keep it running; Ctrl-C or:
bin/pouf cluster ls
bin/pouf cluster down lab
```

- Relative paths in a version 1 spec resolve against the spec's directory.
- Leases are reserved in spec order before anything boots.
- Each run writes `report_dir/resolved.yaml`, a lockfile that pins the seed, leases, instance IDs, image digests and input digests.
- Every key is described in [Overlay network design](overlay-design.md#multi-vm-runs-pouf-cluster).

A spec without `version` keeps the earlier format, shown below: `args` are relative to the current directory, leases are first come, and no lockfile is written.

```json
{
  "overlay": "lab",
  "provider": "ec2",
  "report_dir": "out/lab",
  "instances": [
    {"name": "a", "args": ["--verify-provisioning", "--ssh-user", "debian",
                           "--assert-command", "getent hosts b.pouf.internal",
                           "--arch", "amd64", "--boot", "bios", "a.qcow2"]},
    {"name": "b", "args": ["--verify-provisioning", "--ssh-user", "debian",
                           "--assert-command", "getent hosts a.pouf.internal",
                           "--arch", "amd64", "--boot", "bios", "b.qcow2"]}
  ]
}
```

Legacy spec fields (version 1 adds `subnet`, `seed`, `clock`, `defaults`, `project` and the instance keys in [Version 1 specs](overlay-design.md#version-1-specs)):

| Field | Meaning |
| --- | --- |
| `overlay` | Overlay name, a lowercase DNS label. Defaults to `cluster`. |
| `provider` | `ec2`, `gce`, `azure` or `none`. Every instance must use matching metadata. For `none`, pass `--metadata none` in its `args`. |
| `mtu` | Optional overlay MTU, 68 to 9001. Every instance's network MTU must match it. |
| `report_dir` | Output directory. It must not exist yet, or must be empty. |
| `instances` | 1 to 64 entries, each with a unique `name` (lowercase DNS label, not `gateway`, `guest` or `metadata`), an optional `profile` (see [Configuration files and profiles](../usage/configuration.md)) and the `args` of a `pouf check` command. |
| `egress`, `egress_allow`, `egress_dns` | Optional overlay egress: `denied` (default) or `public`, plus allow CIDRs and upstream resolvers. Instances may not set `--egress*`. |

A spec can be JSON, TOML or YAML, chosen by its extension. Unknown spec
fields are rejected. The cluster supplies `--network`,
`--instance-name` and `--output` itself and rejects instances that try to
override them.

The instances run concurrently and independently: one failing does not stop
the others. `--timeout` bounds the whole cluster (0, the default, means no
limit); each instance's own `--timeout` still applies. Each instance's stderr is
shown with a `[NAME]` prefix. When all instances have finished,
`report_dir` contains:

- `NAME/run-*/`: each instance's normal run directory and `report.json`;
- `NAME.json`: the report as `pouf check` would print it;
- `overlay.json`: the overlay snapshot and each instance's lease, status, run
  directory and error. The snapshot covers leases, per-port counters, and
  the egress label and `egress_trace_dropped` under `fabric`.
- `egress.jsonl`: when the spec enables egress, one trace shared by all
  instances, with an `instance` field per record.

A summary table is printed. The command exits nonzero unless every instance
passed.

## Long-lived overlays: `pouf network`

An overlay can also run as its own process, so separately started `pouf run` or
`pouf check` commands can join it:

```sh
# Terminal 1: run the overlay in the foreground (Ctrl-C stops it).
bin/pouf network up --name lab --provider ec2

# Terminals 2 and 3: join it.
bin/pouf check --network overlay:lab --instance-name web --expect-serial 'login:' web.qcow2
bin/pouf check --network overlay:lab --instance-name db  --expect-serial 'login:' db.qcow2

bin/pouf network ls          # live overlays and their attached instances
bin/pouf network down lab    # stop the overlay
```

`network up` takes `--name`, `--provider`, an optional `--mtu` and an optional
`--subnet CIDR`: an IPv4 subnet from `/16` to `/28` with its gateway at the first
host address. The default is `10.0.2.0/24` with gateway `10.0.2.2`. Reserved
addresses follow the provider (see [Addressing](overlay-design.md#addressing)). It also takes
`--egress public`, `--egress-allow`, `--egress-dns` and `--egress-trace FILE`.
The egress trace defaults to `egress.jsonl` in the overlay's runtime directory.
`pouf network ls` shows each overlay's egress label. It refuses to
start if a live overlay already has that name. Its control socket is
`$XDG_RUNTIME_DIR/pouf/networks/NAME/control.sock`, or
`/tmp/pouf-UID/networks/NAME/` when `XDG_RUNTIME_DIR` is unset. Those
directories must be owned by you with mode 0700, and on Linux the overlay also
checks that each connecting process runs as the same user.

A joining run keeps its own provider metadata service and serves it to the
overlay over a private Unix socket. Its SSH forward (`--ssh`) listens on the
run's own loopback address. When the run exits or crashes, its instance is
detached and the others keep running. Stopping the overlay makes joined runs
fail with a network error.

## Overlay limits

- One host only.
- One provider per overlay.
- No security groups or route tables. Egress is set per overlay, not per
  instance.
- `--network-device ena-vfio`, `gvnic-vfio` and the Azure ARM64 TCG plugin are
  rejected on overlays, because they still present the single-VM MAC.
- `pouf msvm` and `pouf msvm-x64` cannot join overlays.
- Reachability between instances is shown only by guest-side assertions such
  as `--assert-command 'getent hosts b.pouf.internal'`. The overlay's counters
  do not prove that a guest received a frame.
