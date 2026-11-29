# Overlay Network

An overlay is an emulated provider VPC on one host that several VMs join.
Each VM keeps its own private disk, digests, provider service and report. The
overlay owns the switch, address leases and the platform-service addresses
(gateway, DNS, metadata, WireServer), and routes each request to the instance
that sent it.

Plain `pouf run`/`check` without an overlay is unchanged: the runner still
creates a private network with exactly one guest, using the current fixed
addresses.

## Scope

- One host. Cross-host tunnels are out of scope.
- One provider per overlay (`ec2`, `gce`, `azure` or `none`). The provider
  decides DHCP options, DNS addresses and which metadata addresses exist.
- Guest-to-guest traffic is allowed inside an overlay.
- No egress. As in the isolated network, the services stack has no
  forwarding, NAT, promiscuous mode or default route, and never dials host
  sockets for the guest.
- QEMU runner (`internal/qemu`) only. The Azure runners keep their private
  networks for now.

## Addressing

| Item | Value |
| --- | --- |
| Subnet | `10.0.2.0/24` |
| Gateway, DHCP, DNS | `10.0.2.2`, MAC `52:54:00:12:34:01` |
| Attachment *i* (0-based) | IP `10.0.2.(15+i)`, MAC `52:54:00:12:34:(0x56+i)` |
| Maximum attachments | 64 (`.15` to `.78`) |

Attachment 0 has the legacy `GuestIP`/`GuestMAC`, so a one-attachment overlay
behaves exactly like the old private network. Leases are fixed by attachment
slot. A slot is not reused while the overlay lives, so a restarted VM gets a
new identity rather than inheriting a stale one.

## Fabric (`internal/network`)

```go
type FabricConfig struct {
	Provider string // "ec2", "gce", "azure" or "" for no metadata
	MTU      uint16 // 0 means MTU
	// Metadata, WireServer and HostPlugin select which service addresses
	// exist. Handlers are supplied per attachment.
	Metadata, WireServer, HostPlugin bool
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
    DHCP client traffic (UDP 68 to 67).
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
  DHCP keeps its current `/24` subnet mask for every provider. GCE's `/32`
  lease is a separate follow-up, because it changes validated guest boots.
- **Failure isolation.** A stream error on one port is reported on that
  attachment's `Errors()` and detaches only that port. A services-stack
  failure is reported to every attachment.

### Per-instance services

- **DHCP** looks up the attachment by client MAC and leases its fixed IP.
  Unknown MACs get no reply.
- **DNS** keeps today's fixtures and adds `<name>.pouf.internal`, which
  resolves to that attachment's IP. `guest.pouf.internal` and `pouf.local`
  resolve to the requester's own IP.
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
`gvnic-vfio`) or the Azure ARM64 TCG plugin. They still present the one-guest
MAC.

## Multi-VM runs (`pouf cluster`)

`pouf cluster SPEC.json` starts every instance in one process on one fabric:

```json
{
  "provider": "ec2",
  "report_dir": "out/",
  "instances": [
    {"name": "a", "args": ["--expect-serial", "login:", "a.qcow2"]},
    {"name": "b", "args": ["--expect-serial", "login:", "b.qcow2"]}
  ]
}
```

- `args` are parsed exactly as `pouf check` arguments. `--network` must be
  absent or `isolated`, and `--metadata` must be absent or match `provider`.
- Each instance writes its normal report under `report_dir/<name>/`. Its
  network section adds `overlay`, `instance_name` and its own lease.
- `report_dir/overlay.json` lists the attachments, leases, per-port counters
  and each instance's verdict. The cluster passes only if every instance
  passes.
- Per-instance identity: the EC2 instance ID, GCE instance ID/name and Azure
  VM ID are derived from the instance name, so they differ between
  instances. The private IP and MAC come from the lease.

## Overlay daemon (`pouf network`)

- `pouf network up --name NAME --provider P` runs a fabric in the
  foreground, with control socket `$XDG_RUNTIME_DIR/pouf/networks/NAME/control.sock`
  (falling back to `/tmp/pouf-$UID/networks/NAME/`, mode 0700).
  - `pouf network ls` lists live overlays.
  - `pouf network down NAME` stops one.
- `pouf run|check --network overlay:NAME --instance-name N ...` attaches
  through the control socket. Each run serves its provider handler on its own
  Unix socket, and the daemon splices guest TCP connections to the service
  addresses to that socket. SSH dials are spliced the other way.
  - The run's control connection is its lease. When it closes (the run
    exits or crashes), the daemon detaches the port.

## Claims

An overlay run proves only what its checks observed. Guest-to-guest
reachability is shown only by a guest-side assertion, such as
`--assert-command` reaching a peer by name. Host-side switch counters are
not proof that a guest received a frame.
