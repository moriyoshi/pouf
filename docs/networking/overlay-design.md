# Overlay Network

An overlay is an emulated provider VPC on one host that several VMs join.
Each VM keeps its own private disk, digests, provider service and report. The
overlay owns the switch, address leases and the platform-service addresses
(gateway, DNS, metadata, WireServer), and routes each request to the instance
that sent it.

Plain `pouf run`/`check` without an overlay is unchanged: the runner still
creates a private network with exactly one guest, using the current fixed
addresses.

This is the design reference. The user guide, with `pouf cluster` and
`pouf network` examples, is [Overlay networks](overlays.md),
and the egress options are described in [Egress](egress.md).

## Scope

- One host. Cross-host tunnels are out of scope.
- One provider per overlay (`ec2`, `gce`, `azure` or `none`). The provider
  decides DHCP options, DNS addresses and which metadata addresses exist.
- Guest-to-guest traffic is allowed inside an overlay.
- No egress unless it is explicitly enabled; see "Egress". Without it, as in
  the isolated network, the services stack has no forwarding, NAT,
  promiscuous mode or default route, and never dials host sockets for the
  guest.
- QEMU runner (`internal/qemu`) only. The Azure runners keep their private
  networks for now.

## Addressing

| Item | Default (`Subnet` unset) | Custom subnet (`--subnet`, `FabricConfig.Subnet`) |
| --- | --- | --- |
| Subnet | `10.0.2.0/24` | IPv4 CIDR, `/16` to `/28`, no host bits, clear of `0/8`, `127/8`, `169.254/16`, `168.63.129.16`, `224/4` and `240/4` |
| Gateway, DHCP server | `10.0.2.2`, MAC `52:54:00:12:34:01` | the first host address (`.1`), same MAC |
| Never leased | anything outside `.15` to `.78` | network and broadcast; `ec2` and `azure` also `.1` to `.3`; `gce` also `.1` and the second-to-last address; none also `.1` |
| Automatic lease | next free address from `.15` | next free non-reserved address, in order |
| Lease MAC | `52:54:00:12:34:(0x56+i)` for `10.0.2.(15+i)` | `02:00:a:b:c:d` for `a.b.c.d` (locally administered) |
| Lease mask | `/32` for `gce`, `/24` otherwise and for the one-guest network | `/32` for `gce`, the subnet's length otherwise |
| Maximum leases | 64 | 64, or the usable addresses if fewer |

The reserved addresses follow the providers' documentation:
- AWS VPC User Guide, "Subnet sizing for IPv4": network, VPC router, DNS, future use and broadcast.
- Azure Virtual Network FAQ: network, gateway, two Azure DNS addresses and broadcast.
- Google Cloud VPC "Subnets": unusable addresses.

The DNS server handed out is the gateway for `ec2` and none, `169.254.169.254` for `gce` and `168.63.129.16` for `azure`. EC2 guests also keep `169.254.169.253`.

Reservations (`Fabric.Reserve`, `FabricConfig.Reservations`, and `vm(ip=)` in scenarios) fix a name's lease before it attaches. A zero IP takes the next free address, so reserving in a fixed order makes leases deterministic. On the default subnet an explicit IP must lie in `.15` to `.78`. Addresses and names are never reused while the overlay lives, so a restarted VM gets a new identity rather than inheriting a stale one. A one-attachment overlay on the default subnet behaves exactly like the old private network.

Metadata reports the overlay's addressing:
- EC2 `subnet-ipv4-cidr-block`, plus `vpc-ipv4-cidr-block(s)` on a custom subnet;
- GCE `gateway` and the subnet's `subnetmask`, even on a `/32` lease;
- Azure IMDS `ipv4.subnet`.

## Fabric (`internal/network`)

```go
type FabricConfig struct {
	Provider string // "ec2", "gce", "azure" or "" for no metadata
	MTU      uint16 // 0 means MTU
	// Metadata, WireServer and HostPlugin select which service addresses
	// exist. Handlers are supplied per attachment.
	Metadata, WireServer, HostPlugin bool
	// LeasePrefix is the DHCP lease mask: 0 selects the provider default
	// (32 for "gce", 24 otherwise); 24 and 32 are accepted.
	LeasePrefix int
}

func NewFabric(ctx context.Context, cfg FabricConfig) (*Fabric, error)
func (f *Fabric) Attach(cfg AttachConfig) (*Attachment, error)
func (f *Fabric) Snapshot() FabricSnapshot // per-attachment summaries
func (f *Fabric) Close()

type AttachConfig struct {
	Name       string // DNS label, unique in the overlay: [a-z0-9-]{1,63}
	SocketPath string // Unix listener; QEMU's -netdev stream connects here
	Metadata, WireServer, HostPlugin http.Handler // nil if not served
	SSH        bool
	SSHPort    int
	ObserveARP      func(ARPEvent)
	ObserveICMPEcho func(ICMPEchoEvent)
}

// Attachment has the per-guest surface that *Network has today.
func (a *Attachment) IP() string
func (a *Attachment) MAC() string
func (a *Attachment) Snapshot() Snapshot
func (a *Attachment) Errors() <-chan error
func (a *Attachment) FirstErrorTime() time.Time
func (a *Attachment) DialGuestSSH(ctx context.Context) (net.Conn, error)
func (a *Attachment) Close() // detach; other attachments keep running
```

`network.New(ctx, Config)` remains. It builds a fabric with one attachment
and returns a `*Network` that delegates to it, so existing callers, reports
and tests keep their behavior.

### Router

The fabric is an IPv4 router with proxy ARP, not a learning switch, because
provider VPCs are layer 3. The hypervisor answers ARP, and instances see no
broadcast or multicast from each other. The services stack is one gVisor NIC
with the gateway MAC. Each attachment is a port fed by its QEMU stream.

The provider selects the ARP and rewrite rule. Each rule matches observable,
publicly documented VPC behavior.

| Provider | ARP reply for a peer's leased IP | Source MAC a receiver sees |
| --- | --- | --- |
| `ec2`, none | the peer's lease MAC | the sender's lease MAC |
| `gce` | the gateway MAC | the gateway MAC |
| `azure` | `12:34:56:78:9a:bc` | `12:34:56:78:9a:bc` |

- **Port security.** A frame from a port is dropped and counted
  (`spoofed_frames_dropped`) unless its source MAC is the port's lease MAC.
  - Its IPv4 source must be the lease IP. `0.0.0.0` is allowed only for
    DHCP client traffic (UDP 68 to 67) and for IGMP reports to link-local
    multicast `224.0.0.0/24`. RFC 3376 §4.2.13 permits those from a host
    that has no address yet, and Linux sends them while it reconfigures an
    interface. They are dropped like any other non-DHCP multicast.
  - An ARP sender IP must be the lease IP, or `0.0.0.0` for a probe.
- **ARP from a port is never delivered to another port.**
  - A request for a service address (gateway, DNS, metadata, WireServer)
    goes to the services stack, as today.
  - A request for an IP leased to another attachment is answered by the
    fabric itself, using the provider's rule.
  - Any other ARP is consumed without a reply. That includes requests for
    unleased IPs, gratuitous ARP and probes.
- **Unicast IPv4 from a port is routed by destination IP.** The destination
  MAC must be one this port could have learned: the gateway MAC, the
  provider's proxy MAC, or, for `ec2`, the target's lease MAC.
  - A service address goes to the services stack, with the destination MAC
    rewritten to the gateway MAC.
  - An IP leased to another attachment goes to that port. The destination
    MAC is rewritten to the port's lease MAC and the source MAC to the
    provider's rule. The IP packet is unchanged: no TTL decrement or NAT.
  - Anything else is dropped and counted (`unroutable_frames_dropped`).
- **Broadcast and multicast from a port** reach only the services stack, and
  only for DHCP (UDP 68 to 67). Everything else, including non-IPv4
  ethertypes, is dropped.
- **Traffic from the services stack** is delivered by destination MAC to the
  matching port.
  - A broadcast ARP request from the services stack goes only to the port
    that leases the target IP.
  - A broadcast DHCP reply goes only to the port whose MAC equals `chaddr`.
  - No other broadcast is delivered. Other instances never see another
    lease.
- **Legacy behavior is unchanged.** With one attachment there are no peer
  leases, so a one-guest network still exchanges exactly today's frames.
  DHCP on the one-guest network keeps its `/24` subnet mask for every
  provider.
- **Lease prefix.** `gce` overlays lease a `/32`, as Compute Engine does.
  Option 121 then lists `10.0.2.2/32` on-link first, then `0.0.0.0/0` via
  `10.0.2.2` and the metadata host route. A `/32` guest ARPs only for the
  gateway and sends peer traffic to the gateway MAC, which the router
  forwards by IP. Other providers lease a `/24`. Overlay snapshots and
  overlay-mode reports carry `lease_prefix`.
- **Failure isolation.** A stream error on one port is reported on that
  attachment's `Errors()` and detaches only that port. A services-stack
  failure is reported to every attachment.

### Per-instance services

- **DHCP** looks up the attachment by client MAC and leases its fixed IP.
  Unknown MACs get no reply.
- **DNS** keeps today's fixtures and adds `<name>.pouf.internal`, which
  resolves to that name's lease from the moment it is reserved or attached
  until the overlay closes, including after the instance detaches.
  `guest.pouf.internal` and `pouf.local` resolve to the requester's own IP.
- **Metadata, WireServer and host plugin** are served on the shared service
  addresses. The HTTP server maps the request's remote IP to the attachment
  and calls that attachment's handler. A source with no handler gets 404.
  Request counters are per attachment.
- **SSH and reachability** dial or ping the attachment's own lease from the
  services stack. Each SSH loopback listener belongs to one attachment.

## Runner attachment (`internal/qemu`)

`pouf run|check --network overlay:NAME --instance-name N` puts the QEMU
runner in overlay mode (`Config.Network == "overlay"`). The runner joins
through `RunOptions.AttachNetwork`, a `NetworkAttacher`
(`internal/qemu/overlay.go`), in two steps:

1. `Reserve` claims a lease before the provider services exist. The provider
   metadata then uses the lease IP and MAC, and the guest NIC is launched with
   the lease MAC.
2. `NetworkLease.Start` attaches the run's handlers and returns the
   `GuestNetwork`. That is the same surface as `*network.Network`: snapshot,
   errors, SSH dial, guest wait and close.

`Release` frees a lease whose run failed before `Start`. Two attachers exist:

- `FabricAttacher(fabric)` for an in-process fabric (`pouf cluster`). Until
  `Start`, its handlers answer 503. A service the instance does not offer
  answers 404.
- The overlay daemon client (`pouf network`).

Per-instance provider identities are derived from the overlay and instance
names, unless the run sets them explicitly:

- the EC2 instance ID;
- the GCE instance ID and name;
- the Azure VM ID and hostname.

The report's network section has `mode: "overlay"`, `overlay` and
`instance_name`.

Overlay mode does not yet support the vfio-user network devices (`ena-vfio`,
`gvnic-vfio`) or the Azure ARM64 TCG plugin. They present the overlay lease MAC:
the vfio-user device models take it as a parameter, and the TCG plugin takes it
through its `mac=` option. They stay rejected on overlays until an overlay guest
run validates them.

## Multi-VM runs (`pouf cluster`)

`pouf cluster SPEC` (also `pouf cluster check SPEC`) starts every instance of a spec in one process on one in-process fabric and waits for all of them. `pouf cluster up SPEC` keeps them running instead; see "Long-running clusters".

A spec is JSON, TOML or YAML, chosen by extension. A spec with `version: 1` describes the whole environment. A spec without `version` is the legacy format below and behaves as before.

### Version 1 specs

```yaml
version: 1
overlay: lab                 # cluster and overlay name (default: cluster)
provider: gce                # ec2, gce, azure or none
subnet: 172.31.16.0/20       # default 10.0.2.0/24
report_dir: out/lab          # relative to this file; must be missing or empty
seed: lab-1                  # default: random, recorded in the lockfile
clock: "2030-01-01T00:00:00Z"
egress: denied               # or public, with egress_allow / egress_dns
defaults:
  image: images/debian-12.qcow2
  image_sha256: 0f3a…        # optional pin; applies to instances using defaults.image
  profile: gce
  args: [--verify-provisioning, --ssh-user, debian]
project:                     # gce only: merged into every instance's metadata
  attributes: {enable-oslogin: "false"}
  ssh_keys: ["admin:ssh-ed25519 AAAA… admin"]
instances:
  - name: web
    ip: 172.31.16.10         # default: next free address, in spec order
    args: [--assert-command, "getent hosts db.pouf.internal"]
    user_data: |
      #cloud-config
      hostname: web
    ssh_keys: ["ssh-ed25519 AAAA… me"]
    metadata: {attributes: {role: web}, tags: [http]}
    identity: {instance_id: "4242424242"}
  - name: db
    image: images/postgres.qcow2
    user_data_file: db-user-data.yaml
    user_data_sha256: 6203…  # optional; a mismatch fails before boot
    startup_script_file: db-startup.sh
```

| Key | Meaning |
| --- | --- |
| `version` | `1`. |
| `overlay` | Overlay and cluster name, a lowercase DNS label. Default `cluster`. |
| `provider` | `ec2`, `gce`, `azure` or `none`. The cluster passes `--metadata` itself. |
| `mtu`, `subnet` | Overlay MTU and IPv4 subnet (see "Addressing"). |
| `report_dir` | Output directory, relative to the spec. `--report-dir DIR` (relative to the current directory) replaces it. |
| `egress`, `egress_allow`, `egress_dns` | Overlay egress, as before. |
| `seed` | Identity seed of every instance. Without it, pouf draws one and records it in the lockfile. Instance IDs still differ, because the name is part of the derivation. |
| `clock` | Guest RTC start time of every instance (`--clock`). |
| `defaults` | `image`, `image_sha256`, `profile` and `args` for every instance. `defaults.args` come before an instance's `args`. |
| `project` | GCE only: `attributes` and `ssh_keys` (`USER:KEY` entries that become the project `ssh-keys` attribute), merged into every instance's `--gce-metadata`. |
| `instances[]` | 1 to 64 instances; see below. |

| Instance key | Meaning |
| --- | --- |
| `name` | Unique lowercase DNS label, not `gateway`, `guest` or `metadata`. |
| `ip` | Fixed lease. Every lease is reserved in spec order before any VM boots, so leases do not depend on boot order. |
| `image`, `image_sha256` | Image and optional pin. The image comes from `image`, `defaults.image` or a single positional in `args`, exactly one source. |
| `profile`, `args` | As `pouf run`/`check` arguments. Path-valued options inside `args` (those marked as paths in configuration files, plus `--config`) resolve against the spec's directory. |
| `identity.instance_id` | Explicit provider instance ID (`--instance-id`). |
| `clock` | Overrides the top-level `clock`. |
| `user_data` / `user_data_file` | EC2, GCE, Azure. |
| `ssh_keys` / `ssh_key_file` | EC2, GCE, Azure; one key (`--ssh-key`). More GCE keys go in `project.ssh_keys`. |
| `startup_script` / `startup_script_file` | GCE. |
| `azure_user_data` / `azure_user_data_file` | Azure. |
| `metadata` | GCE `attributes` and `tags`. Other providers have no such input and reject it. |
| `arg_digests` | Also allowed in `defaults`. Pins files that path-valued options in the same scope's `args` name. Keys resolve like the options: relative to the spec's directory, or a bare `--qemu-binary` command name looked up in `PATH`. Values are 64-digit hexadecimal SHA-256 digests. A key that no path-valued option in that scope names is rejected; images use `image_sha256`. Every file a path-valued option names must exist and be a regular file, pinned or not, or the run fails before any VM boots. |

- **Inputs:** each is given inline or as a file, never both.
  - A `*_file` may pin its digest with the matching `*_sha256` key, for example `user_data_sha256`.
  - Inline inputs are written to `report_dir/NAME/inputs/` (directory 0700, files 0600) and passed through the usual flags.
- **Spec-owned options:** `args` may not set `--network`, `--instance-name`, `--output`, `--metadata`, `--seed`, `--instance-id`, `--clock`, `--image-sha256`, `--profile` or the input flags.
- **Unknown keys** are errors that name their path, for example `instances[1].metadata.colour`.
- **Checks before boot:** pouf validates the spec, digests and checks file inputs, and parses every instance. It then creates the fabric and reserves every lease, and inspects every image against its pin. A failure at any step boots nothing and removes what the run created in `report_dir`.

### Lockfile

Every version 1 run writes `report_dir/resolved.yaml` (mode 0600), pass or fail. It is a version 1 spec with every chosen value explicit:
- the seed and the subnet;
- each instance's lease, instance ID and image digest, and the clocks.

How it records things:
- Paths are absolute, so the lockfile works from any directory.
- Inline inputs are copied verbatim. File inputs keep their path plus a `*_sha256` pin; their contents are never copied.
- Files named by path-valued options in `args` are pinned in `arg_digests`, a map from the resolved path to its SHA-256. The options are `--firmware-code`, `--firmware-vars`, `--reprovision-user-data`, `--azure-arm64-tcg-plugin`, `--azure-arm64-tcg-efi-boot`, `--nitro-uefi-chainloader`, `--config`, and `--qemu-binary` given as a path. The map lives under `defaults` for `defaults.args` and under each instance for its own `args`.
- A `--qemu-binary` given as a bare command name is pinned under that name with the digest of the executable the run reported. A rerun looks the name up in `PATH` and compares.
- Its `resolved` block records:
  - the pouf version, the spec and its digest;
  - the gateway, egress and `hermetic`;
  - the verdict;
  - each instance's MAC, status, report, and QEMU binary and version.

  The block is ignored on load, except `resolved.config_files`: the configuration files the instances read, which may define profiles. A rerun must read the same files with the same digests; deleting the key skips the check.

Rerun it with a fresh report directory:

```sh
pouf cluster --report-dir out/lab-2 out/lab/resolved.yaml
```

The rerun reproduces the same per-instance invocations: the same leases, instance IDs and image digests. The IDs are now explicit, so the reports say `identity_source: explicit`. A changed input file, file named in `args`, or image fails before any VM boots, and nothing is left in the report directory.

### Long-running clusters

`pouf cluster up SPEC` boots the instances with `pouf run` semantics. It keeps the overlay and the VMs running until any of these happens:
- Ctrl-C or SIGTERM;
- `pouf cluster down NAME`;
- `--timeout` expires. Under `up` it is a lifetime, and `[cluster] timeout` in a configuration file applies here too;
- every instance has exited.

How instances behave under `up`:
- Each instance prints its IP and SSH forward (`--ssh`).
- An instance with a verification mode is held after it passes. Its `--timeout` bounds only the time until it is verified, and on stop it shuts down gracefully with a passed `held-session` check.
- An instance without an assertion runs until the cluster stops. Its report is then inconclusive, as after Ctrl-C on `pouf run`.
- `--expect-serial` without a verification mode, `--verify-reprovisioning` and `--verify-vmbus-heartbeat` are rejected, because they end the run on their own.
- `--stop-timeout` (default 2m) bounds the shutdown. On stop, pouf writes the reports, `overlay.json` and the lockfile.

The control socket:
- The cluster listens on `$XDG_RUNTIME_DIR/pouf/clusters/NAME/control.sock` (or `/tmp/pouf-UID/clusters/NAME/`), with the overlay daemon's directory and socket permissions and peer check.
- A second `up` with the same name is refused.
- `pouf cluster ls` lists live clusters with their instances' IPs and SSH forwards. `pouf cluster down NAME` stops one and waits until its reports and lockfile are written.

While `pouf cluster up` runs, its overlay is also served as overlay NAME, on the same control socket an overlay daemon uses (`$XDG_RUNTIME_DIR/pouf/networks/NAME/control.sock`):
- `pouf network ls` lists it with OWNER `cluster`.
- `pouf run|check --network overlay:NAME --instance-name N ...` joins it as an extra instance. With a version 1 spec, the instance gets the next free lease after the spec's reservations. The spec's instance names are refused, and so is a name that has already attached.
- `pouf network down NAME` is refused; use `pouf cluster down NAME`.
- When the cluster stops, joined runs are detached as when an overlay daemon stops: their session ends and the run fails with a network error. Their attachments appear in `overlay.json` under `fabric.attachments`, but not in `instances`, the verdict or the lockfile.
- A cluster and an overlay daemon never share a name. `cluster up` is refused while `pouf network up` serves that name, and `network up` is refused while a `cluster up` of that name runs.

### Legacy specs

A spec without `version` keeps the earlier behavior:
- `args` are `pouf check` arguments with paths relative to the current directory;
- leases are first come;
- no lockfile is written;
- the v1 keys are rejected, with a hint to add `version: 1`.

```json
{"provider": "ec2", "report_dir": "out/", "instances": [
  {"name": "a", "args": ["--expect-serial", "login:", "a.qcow2"]},
  {"name": "b", "args": ["--expect-serial", "login:", "b.qcow2"]}]}
```

### Results

- Each instance writes its normal report under `report_dir/NAME/` and `report_dir/NAME.json`. Its network section adds `overlay`, `instance_name` and its lease.
- `report_dir/overlay.json` lists the attachments, leases, per-port counters and each instance's verdict. The cluster passes only if every instance passes.
- The EC2 instance ID, GCE instance ID and Azure VM ID derive from the seed and the instance name unless `identity.instance_id` pins them. The private IP and MAC come from the lease.
- An instance's name (`NAME.pouf.internal`) resolves for the whole life of the overlay: from the moment its lease is reserved, which is before boot in a cluster, until the overlay closes, including after the instance has stopped. Addresses are never reused, so the answer cannot be ambiguous.
- In a run to completion, each instance powers off as soon as it is verified, so an `--assert-command` that connects to another instance races against that instance's shutdown. Name lookups no longer race. Check cross-instance connectivity with `pouf cluster up`, where verified instances are held, or in an e2e scenario, which holds every VM until `stop()`.

## Overlay daemon (`pouf network`)

- `pouf network up --name NAME --provider P [--subnet CIDR]` runs a fabric in the
  foreground, with control socket `$XDG_RUNTIME_DIR/pouf/networks/NAME/control.sock`
  (falling back to `/tmp/pouf-$UID/networks/NAME/`, mode 0700).
  - `pouf network ls` lists live overlays. Its columns are NAME, PROVIDER, EGRESS, INSTANCES (`-` when none) and OWNER: `-` for a daemon, `cluster` for the overlay of a running `pouf cluster up NAME`.
  - `pouf network down NAME` stops one.
- `pouf run|check --network overlay:NAME --instance-name N ...` attaches
  through the control socket. Each run serves its provider handler on its own
  Unix socket, and the daemon splices guest TCP connections to the service
  addresses to that socket. SSH dials are spliced the other way.
  - The run's control connection is its lease. When it closes (the run
    exits or crashes), the daemon detaches the port.

## Egress

Egress is off by default, and every run stays hermetic unless the run or
overlay explicitly enables it. When it is enabled, the services stack relays
guest-initiated TCP connections and UDP flows to host sockets, subject to one
policy. The policy is checked when the host socket is dialed, using the
destination IP from the guest's packet.

### Policy

| Destination | Default (`public`) | With `allow` CIDRs |
| --- | --- | --- |
| Public IPv4 unicast | allowed | allowed |
| RFC 1918 `10/8`, `172.16/12`, `192.168/16`; CGNAT `100.64/10`; benchmarking `198.18/15`; `192.0.0/24` | denied | allowed if inside an allow CIDR |
| Loopback `127/8`, `0/8`, link-local `169.254/16` (cloud metadata), `168.63.129.16` (Azure WireServer), multicast `224/4`, reserved `240/4`, broadcast | always denied | always denied |
| Any address of a host interface, checked at dial time | always denied | always denied |
| The overlay's own subnet `10.0.2.0/24` | never relayed; routed inside the overlay | same |

Further limits:

- Egress is IPv4 only.
- ICMP is not relayed, and the router drops it before the services stack sees
  it. A promiscuous stack would otherwise answer a guest's ping to any
  address and fake reachability. Pings to the gateway and other service
  addresses still work.
- A guest packet to a denied destination gets a TCP RST, and for UDP is
  silently dropped. Each denial is counted and traced.
- Allow CIDRs must be IPv4. A CIDR that lies wholly inside the always-denied
  set is rejected. A wider CIDR such as `0.0.0.0/0` is accepted, but never
  overrides the always-denied set or the host's addresses.

### Mechanism

- The router hands off-subnet unicast IPv4 from a port to the services stack
  only when egress is enabled. Without egress it is still dropped as
  unroutable.
- The services stack runs in promiscuous mode with spoofing allowed, and has
  a default route. That lets it terminate a connection for any destination
  address.
- Bound service listeners (DNS, metadata, WireServer) keep priority over the
  relay.
- A TCP forwarder completes the guest handshake only after a host dial to the
  same address and port succeeds, so a refused or denied dial reaches the
  guest as a reset. It then splices both directions.
- UDP flows get a per-flow host socket, which closes after 60 s idle.
- Bounds:
  - 256 concurrent TCP connections and 256 UDP flows per attachment. A flow
    refused at the cap counts as denied;
  - a 10 s dial timeout;
  - per-direction byte counters.

### DNS

With egress enabled, names outside the local fixtures are forwarded to
upstream resolvers. The local fixtures are `*.pouf.internal`, `pouf.local`,
the metadata names, and `*.google.internal` for GCE.

- The query bytes are forwarded unchanged over UDP. TCP is used when the
  answer comes back truncated.
- The upstreams default to the host's `/etc/resolv.conf` nameservers and can
  be configured.
- These upstreams are the only host addresses the relay ever contacts on the
  guest's behalf, apart from allowed destinations. A loopback upstream such as
  `127.0.0.53` is contacted by the host itself and is not reachable from the
  guest.
- An answer that points at a denied address is returned unchanged, because
  the connect-time policy still blocks the connection.

### Evidence

- **Snapshot:** `egress` becomes `"public"`, or `"public+allow:CIDR,..."`.
- **Counters per attachment:**
  - `egress_tcp_connections`, `egress_udp_flows` and `egress_denied`;
  - `egress_bytes_to_host` and `egress_bytes_to_guest`;
  - `dns_forwarded`.
- **Trace:** a bounded `egress.jsonl` in the run directory, capped at 8 MiB
  with drops counted.
  - It has one record per flow, written when the flow ends.
  - Fields: `time` (flow start), `instance`, `proto`, `dst`, `verdict`,
    `reason`, `bytes_to_host`, `bytes_to_guest` and `duration_ms`.
  - `verdict` is `allowed`, `denied`, or `error` for a failed host dial.
  - Payloads are never recorded.
- **Report:** the `network-services` detail states that egress was enabled
  and the run was not hermetic.

## Claims

An overlay run proves only what its checks observed. Guest-to-guest
reachability is shown only by a guest-side assertion, such as
`--assert-command` reaching a peer by name. Host-side switch counters are
not proof that a guest received a frame.
