# Egress

By default a guest's network is hermetic: DHCP, local DNS and the metadata
services only, with no route off the host. Egress is opt-in. It relays the
guest's own TCP connections and UDP flows to real networks through host
sockets, and it makes the run non-hermetic.

```sh
bin/pouf check --egress public --verify-provisioning --ssh-user debian \
  --assert-command 'getent hosts deb.debian.org' disk.qcow2

# Also allow one private range, and choose the upstream resolvers.
bin/pouf check --egress public --egress-allow 192.168.10.0/24 \
  --egress-dns 192.168.10.1 --expect-serial 'login:' disk.qcow2
```

| Option | Meaning |
| --- | --- |
| `--egress denied\|public` | `denied` (the default) or `public`. Not available with `--network none`. |
| `--egress-allow CIDR` | Repeatable. Also permits an IPv4 private range. Requires `--egress public`. |
| `--egress-dns ADDR[:PORT]` | Repeatable. Upstream resolvers for names outside the local fixtures, port 53 by default. Requires `--egress public`. Without it, the host's `/etc/resolv.conf` nameservers are used. |

What `public` allows:

| Destination | With `--egress public` |
| --- | --- |
| Public IPv4 addresses | Allowed |
| Private ranges (`10/8`, `172.16/12`, `192.168/16`), CGNAT `100.64/10`, `198.18/15`, `192.0.0/24` | Only inside an `--egress-allow` CIDR |
| Loopback, `0/8`, link-local `169.254/16` (cloud metadata, including the host's own), the Azure WireServer `168.63.129.16`, multicast, reserved, broadcast | Never; an allow CIDR cannot override this |
| Any address of a host interface | Never |
| The guest network `10.0.2.0/24` | Never relayed; served locally |

- **Protocols.** Only IPv4 TCP and UDP are relayed. ICMP to outside
  addresses is not relayed, so `ping` to the internet fails even when TCP
  works. A denied TCP connection is reset, and a denied UDP datagram is
  dropped.
- **Limits.** Each guest is limited to 256 concurrent TCP connections and
  256 UDP flows. A UDP flow closes after 60 s idle.
- **DNS.** Names outside the local fixtures are forwarded unchanged to the
  upstream resolvers, retrying over TCP when a reply is truncated. The local
  names (`*.pouf.internal`, the metadata names) keep their local answers. A
  name that resolves to a denied address is still blocked when the guest
  connects.
- **Overlays.** Egress belongs to the overlay, so `--egress*` on a run that
  joins `--network overlay:NAME` is an error. Set it with `pouf network up
  --egress ...` or in the cluster spec instead.

Each egress-enabled run writes `egress.jsonl` in its run directory. It holds
one JSON line per flow and never any payload, and is capped at 8 MiB, after
which records are counted as dropped. Each line records:
- `time`, `instance`, `proto` and `dst`;
- `verdict`: `allowed`, `denied`, or `error` for a failed dial;
- `reason`;
- the bytes each way and `duration_ms`.

The report's `network.egress` field is the policy label, for example
`public+allow:192.168.10.0/24`. The counters `egress_tcp_connections`,
`egress_udp_flows`, `egress_denied`, `egress_bytes_to_host`,
`egress_bytes_to_guest` and `dns_forwarded` sit alongside it. The
`network-services` check states that egress was enabled and the run was not
hermetic, and an informational `egress` check repeats the counts.

**Security note.** With egress, a guest can reach the real internet, and any
private range you allow, from the host's network position. Use it only for
images you trust with that, and keep allow lists narrow. The `msvm` and
`msvm-x64` runners do not support egress.

The relay's policy, mechanism and evidence are specified in
[Overlay network design](overlay-design.md#egress).
