# Running and checking images

This page covers `pouf inspect`, `pouf run` and `pouf check`, the private guest
network, EC2 metadata and SSH forwarding, and the standalone metadata fixture.

## Inspect an image

```sh
bin/pouf inspect disk.qcow2
bin/pouf inspect --timeout 10m large-disk.raw
```

JSON output includes canonical path, format, virtual/allocated sizes, and
SHA-256. Supports self-contained raw, qcow2, VHD (`vpc`), and standalone VHDX
containers; rejects backing chains, external qcow2 data files, and encrypted
images. VHDX must have 512-byte logical sectors and no active log or parent
locator. Fixed VHD footer checks select the VHD format even when automatic
probing reports raw, so the footer is not exposed as part of the guest disk.
Local VHDX support does not establish that a particular cloud service or disk
type accepts VHDX for upload.

Container inspection does not infer partitions, bootloader validity, kernel
drivers, or guest ISA. Override `--arch` for foreign images.

## Run or check an image

Command lines are parsed with [kong](https://github.com/alecthomas/kong):
- **Values:** both `--flag value` and `--flag=value` work.
- **Booleans:** they accept `--flag`, `--flag=true` and `--flag=false`, for
  example `--require-token=false`.
- **Repeatable options** such as `--assert-command` and `--serial-send` take
  each occurrence verbatim, commas included.
- **Order:** options may appear before or after the image filename.
- **Two dashes:** long options need them. The single-dash forms accepted by
  the earlier parser, such as `-timeout 5m`, are no longer recognized; use
  `--timeout 5m`.
- **Help:** `-h`, `--help` and `pouf help COMMAND` print help to standard
  output.

```sh
bin/pouf run --arch amd64 --boot bios --timeout 3m disk.qcow2

bin/pouf check \
  --arch amd64 --boot bios \
  --expect-serial 'POUF_WORKLOAD_READY' \
  --timeout 3m disk.qcow2
```

ARM64 UEFI example on Linux:

```sh
bin/pouf run \
  --arch arm64 --boot uefi \
  --firmware-code /usr/share/AAVMF/AAVMF_CODE.fd \
  --firmware-vars /usr/share/AAVMF/AAVMF_VARS.fd \
  --ssh --timeout 5m disk.qcow2
```

Firmware locations depend on the host. Pouf copies the variable template and
boots the installed bootloader. It supplies generic virtio block, entropy,
and network devices. Guest reboot is disabled by default. Use
`--allow-guest-reboot` for images that reboot during initial setup, such as
after expanding their root filesystem. The normal timeout still applies;
allowing reboot does not itself verify that a reboot occurred. Reboot is also
enabled during reboot verification and the initial reprovisioning capture,
which requires a graceful poweroff.
First-boot expansion may take longer than the default one-minute deadline, so
set a longer deadline such as `--timeout 5m` for those images.

`check` requires a serial expression or one of `--verify-provisioning`,
`--verify-reboot`, `--verify-reprovisioning`, `--verify-startup-script`, and
`--verify-guest-agent`, or `--verify-vmbus-heartbeat`. A serial
expression must not match empty output. The guest must already send the marker
to its serial console. Matching uses a rolling
64 KiB window, including markers split across writes. QMP startup alone never
counts as guest boot.

To pin the instance identity, the guest clock and the image digest, see
[Reproducible runs](reproducibility.md). Provisioning checks are
described in the [provider guides](../index.md#providers), and reboot and
reprovisioning checks in
[Reboot and reprovisioning verification](verification.md).

### Disk growth

For the ordinary QEMU runner, `--disk-size-mib` can grow the disposable disk
to a specified capacity. It cannot shrink the source and does not modify the
source image. The guest must resize its partition and filesystem itself; GPT
backup relocation may be needed before the partition can grow. The report's
`guest_disk_size_bytes` records the capacity presented to the guest.
Use `--allow-guest-reboot` if the guest's growth procedure reboots the VM.

### Serial input

The QEMU runner also accepts `--serial-send-after` and `--serial-send` to send
literal input once a literal output trigger appears. Repeat each option up to
16 times to pair triggers and inputs in order; each value is limited to 4096
bytes. A `serial-input` check records successful writes to QEMU's stdin pipe;
pair it with `--expect-serial` for evidence of the guest's response. When
input is configured, the assertion considers only output observed after the
last input write succeeds. For example, in Bash,
`--serial-send-after 'login:' --serial-send $'root\r'` sends a login name.
To answer a boot prompt before login, add a first pair such as
`--serial-send-after 'root device' --serial-send $'sd0a\r\r\r\r'` before
the login pair. The guest must actually emit each trigger.
Guest output, including echoed input, is retained in the serial log.

## Guest networking

The default `--network isolated` creates a separate userspace stack for each run:

| Setting | Value |
| --- | --- |
| Network | `10.0.2.0/24` |
| Guest lease | `10.0.2.15` |
| Guest MAC | `52:54:00:12:34:56` |
| Gateway | `10.0.2.2` |
| DNS | `10.0.2.2`; EC2 also serves `169.254.169.253`, GCE metadata uses `169.254.169.254`, Azure WireServer uses `168.63.129.16` |
| Provider metadata | `169.254.169.254:80` |
| Azure WireServer | `168.63.129.16:80`; DNS on TCP/UDP port 53 when configured |
| Host/internet egress | Denied by default; see [Egress](../networking/egress.md) |
| IPv6 | Not provided |

DHCP supplies the address, subnet mask, gateway, DNS, MTU, and a metadata host
route. For EC2 it also supplies a host route for the link-local DNS endpoint. The same addresses can be reused across concurrent runs because the
stacks and QEMU sockets are separate.

DNS answers `gateway.pouf.internal`, `guest.pouf.internal`, `pouf.local`,
and, when enabled, `metadata.pouf.internal`. Selecting GCE metadata also
enables `metadata.google.internal` and `metadata`, pointing to the private
metadata address. Both UDP and TCP are supported. Unknown names in the local
fixture domains receive a negative answer; other unknown names are refused.
Unless egress is enabled, queries never reach the host resolver.

Without egress there is no NAT or guest-to-host forwarding, and package
downloads and external service calls are unavailable. The explicit SSH forward is the only host TCP
listener, and is bound to IPv4 loopback. GCE metadata control uses a private
Unix socket that the guest cannot reach.

Other modes:

```sh
# DHCP and local DNS, without provider metadata.
bin/pouf run --metadata none --arch amd64 disk.qcow2

# No network device, metadata service, or SSH forwarding.
bin/pouf run --network none --arch amd64 disk.qcow2
```

`--network none` defaults metadata to `none` and rejects explicit metadata or
SSH forwarding. `--user-data` and `--ssh-key` require EC2, GCE or Azure metadata.

`--capture-network` records every Ethernet frame that crosses the guest's
network port to `network.pcap` in the run directory, in classic pcap format
(`LINKTYPE_ETHERNET`), capped at 64 MiB. Frames are recorded before port
security, so dropped spoofed frames are visible too. The capture is diagnostic
only: the report adds a non-required `network-capture` check with the frame and
byte counts and any frames dropped at the cap. It works with `--network
isolated` and with overlays, and is rejected with `--network none`.

## EC2 metadata and SSH

```sh
bin/pouf run \
  --arch amd64 --boot bios \
  --ssh --ssh-key ~/.ssh/id_ed25519.pub \
  --user-data cloud-config.yaml \
  --timeout 5m disk.qcow2
```

`--metadata ec2` is the default with isolated networking. It supports directory
traversal, SSH keys, user data, dated paths, and synthetic identity documents.
Each VM run gets a new instance ID, recorded in the report. Metadata values
match the assigned guest address, MAC, and ISA.

IMDSv2 is required by default. For clients that use IMDSv1, such as CirrOS
0.6.3's bootstrap datasource and the tested NetBSD 11.1 ARM64 EC2 startup
scripts, explicitly use `--require-token=false` to permit IMDSv1. Tokens remain
supported in that mode.

`--ssh` allocates an available loopback port. `--ssh-port 2222` selects a fixed
port and also enables forwarding. Pouf prints the actual forwarding address
before VM launch and records it in the report. Connect using the guest image's
user account and an authorized private key:

```sh
ssh -p PRINTED_PORT IMAGE_USER@127.0.0.1
```

The EC2 machine profile supplies a UUID beginning with `ec2`, manufacturer
`Amazon EC2`, and matching DMI serial/UUID values for compatibility with older
and current cloud-init detection. The UUID is derived from the run
instance ID; these are synthetic identifiers, not authentic AWS identity.

`--profile ec2` is the default with EC2 metadata. Use `--profile generic`
to omit these machine identity signals. Metadata alone does not guarantee
datasource selection. Pouf does not modify guest datasource configuration,
inject guest files, or install an SSH server. The run must remain
active for the forwarding listener to stay available. A completed serial-only
check stops the VM and closes the forward; combined checks also wait for
provisioning verification.

The fixture cannot issue real cloud credentials or authentic signed identities.
Azure has a separate integrated cloud-init profile described in
[Azure](../providers/azure.md#verify-azure-cloud-init-provisioning).

## Standalone metadata fixture

Host-side fixtures remain available independently. EC2 example:

```sh
bin/pouf metadata ec2 --listen 127.0.0.1:8000

TOKEN=$(curl -fsS -X PUT \
  -H 'X-aws-ec2-metadata-token-ttl-seconds: 60' \
  http://127.0.0.1:8000/latest/api/token)
curl -fsS -H "X-aws-ec2-metadata-token: $TOKEN" \
  http://127.0.0.1:8000/latest/meta-data/instance-id
```

GCE example:

```sh
bin/pouf metadata gce --listen 127.0.0.1:8000 \
  --ssh-user debian --ssh-key ~/.ssh/id_ed25519.pub \
  --user-data cloud-config.yaml

curl -fsS -H 'Metadata-Flavor: Google' \
  'http://127.0.0.1:8000/computeMetadata/v1/instance/attributes/?recursive=true'
```

Only literal loopback bind addresses are accepted. This standalone process is
separate from each run's guest-local metadata service.
