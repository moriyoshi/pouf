# Reboot and reprovisioning verification

These verification modes apply to more than one provider. Provider-specific
provisioning checks are in the [EC2](../providers/ec2.md),
[GCE](../providers/gce.md) and [Azure](../providers/azure.md) guides,
and the opt-in reboot integration tests in
[Tests](../testing/tests.md#reboot-integration-tests).

## Verify a reboot

```sh
bin/pouf check \
  --arch amd64 --boot bios \
  --verify-reboot --ssh-user debian \
  --assert-command 'systemctl is-active my-service' \
  --timeout 10m disk.qcow2
```

`--verify-reboot` uses cloud-init provisioning verification unless
`--verify-guest-agent` selects the independent GCE agent path. After the initial
checks pass, Pouf requests a graceful `/sbin/reboot` through the authenticated guest
connection. It keeps the same QEMU process, writable overlay, EFI variables,
metadata instance ID, SMBIOS identity, network, and ephemeral SSH key.
This check supports EC2, GCE and Azure cloud-init provisioning. For GCE it can
be combined with `--verify-startup-script`, which requires current-boot native
startup-script evidence on both boots. Azure reboot verification cannot be
combined with the experimental VMBus heartbeat verification.

The next boot must have a different kernel boot ID and the same SSH host key.
Pouf then verifies the selected provisioning path, instance and SMBIOS
identity, and every `--assert-command` again. Cloud-init stage timestamps or
native agent service evidence must belong to the current boot; cached
completion from a previous boot does not count. An unexpected
additional reboot, changed host key, or changed instance identity fails the
relevant check. Missing evidence or a boot that never returns is inconclusive.

The overall deadline covers both boots and the transition. If a serial marker
is requested, it must appear at least once during the run; it need not repeat
after reboot. Assertions that should hold on both boots can check persistent
files, services, and once-per-instance user-data behavior.

Reboot reports use scope `ec2-reboot`, `gce-reboot`, `azure-reboot`, or
`gce-guest-agent-reboot`, include a `boots` array, and prefix second-boot
checks with `reboot-`. Initial cloud-init evidence remains at
`guest-evidence.json`; second-boot evidence and logs are under `reboot/`.
The native-agent path instead records `guest-agent-evidence.json` and
`reboot/guest-agent-evidence.json`.
For combined GCE startup verification, the report also points to
`startup-script-evidence.json` and `reboot/startup-script-evidence.json`.
`reboot-transition.log` records the reconnect stage. The original image remains
unchanged. This checks a reboot of the same instance; it does not clean caches
or simulate creating a new instance from an already-provisioned disk.

## Verify a cached image as a new instance

```sh
bin/pouf check \
  --arch amd64 --boot bios \
  --verify-reprovisioning --ssh-user debian \
  --user-data initial.yaml \
  --reprovision-user-data replacement.yaml \
  --assert-command 'systemctl is-active my-service' \
  --assert-reprovision-command 'test "$(cat /var/tmp/deployment)" = replacement' \
  --timeout 15m disk.qcow2
```

This scenario implies provisioning verification and runs two VM processes
sequentially. It verifies the first instance, requests authenticated
`/sbin/poweroff`, and waits for normal QEMU exit. Only then does it flatten
the stopped overlay into a self-contained `cached-image.qcow2`.

The second VM boots an overlay of that captured image with a new EC2 or GCE
instance ID, SMBIOS UUID, managed SSH key, network stack, and copied EFI variables.
It must accept the new key and pass cloud-init and identity checks. Its
authenticated kernel boot ID must differ. SSH host keys may change between
instances; both fingerprints are retained in their respective child reports.

`--assert-command` runs on both instances; `--assert-reprovision-command` runs
only on the second. Replacement user data is optional and defaults to the
initial user data. When provided, use second-instance assertions to check its
effects. A serial expression, if supplied, must match independently in each
VM. The overall deadline covers both boots, shutdown, and capture.
`--verify-reboot` and `--verify-reprovisioning` select separate scenarios and
cannot be combined. GCE reprovisioning verifies cloud-init provisioning; it
cannot be combined with native guest-agent or startup-script verification.

Pouf preserves cloud-init caches and does not run `cloud-init clean`. If the
new key fails but the previous key authenticates, it may use that key only to
read diagnostic evidence. A completed current boot with the previous instance
ID under the new machine identity fails with `cached-instance-state`; the old
key cannot satisfy provisioning or run workload assertions. Missing access or
unfinished stages remain inconclusive. This exercises cloud-init's
[first-boot cache determination](https://docs.cloud-init.io/en/latest/explanation/first_boot.html),
including images configured to trust a prior instance's cache.

The parent report uses scope `ec2-reprovisioning` or `gce-reprovisioning`,
records the captured image's
digest, and links both child reports through `instances`. Child directories
contain the usual logs, disk overlays, and evidence. The original disk and
captured base are checked for changes after their respective VM runs.
Captured disks retain guest data and caches; keep their private artifact
directories private and remove them when no longer needed.
