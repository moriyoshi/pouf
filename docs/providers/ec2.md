# EC2

This page covers EC2 provisioning verification. EC2 metadata and SSH
forwarding are described in
[Running and checking images](../usage/running.md#ec2-metadata-and-ssh),
the Nitro EBS and ENA device models in
[Provider devices](../hardware/provider-devices.md), and reboot and
reprovisioning checks in
[Reboot and reprovisioning verification](../usage/verification.md).

## Verify EC2 provisioning

```sh
bin/pouf check \
  --arch amd64 --boot bios \
  --verify-provisioning --ssh-user debian \
  --user-data cloud-config.yaml \
  --assert-command 'systemctl is-active my-service' \
  --timeout 5m disk.qcow2
```

Use the image's existing account (`debian`, `ubuntu`, or another configured
user). ARM64 also needs the UEFI flags shown in
[Run or check an image](../usage/running.md#run-or-check-an-image). Verification requires the
EC2 profile, isolated EC2 metadata, Python 3 in the guest, and root access or
passwordless `sudo` for the selected account.

Pouf generates an ephemeral Ed25519 key in memory and adds its public key to
metadata alongside any key supplied with `--ssh-key`. It connects directly
through the private guest network; verification does not require or expose a
host SSH port. It never reads your private key files, SSH agent, or host SSH
configuration. The first authenticated guest host key's fingerprint is recorded
as evidence from the private VM connection, not as provider attestation.

Required checks establish:

- SSH authentication using the key delivered through metadata.
- Completion of every cloud-init stage without reported fatal or recoverable
  errors.
- Selection of the EC2 datasource (`DataSourceEc2` or `DataSourceEc2Local`).
- A guest instance ID matching this run, rejecting stale provisioning state.
- Guest SMBIOS UUID and manufacturer matching the EC2 profile.
- Successful exit of each repeated `--assert-command`, in order.

Assertions execute in the guest as the selected user. Use `sudo -n` explicitly
when an assertion needs elevated guest privileges. The overall run deadline
bounds SSH retries, cloud-init completion, and guest commands. Failed assertions
produce a failed report; missing access or incomplete evidence is inconclusive.
A guest that logs the verifier in without using the ephemeral key (SSH `none`
authentication, for example an account with an empty password) fails
`ssh-key-delivery`.

If `--expect-serial` is also supplied, both the marker and all provisioning
checks must pass. A marker appearing early does not stop provisioning checks.
The input disk remains unchanged, and the VM stops after the requested checks.
Full cloud hardware compatibility remains future work. The Debian 12 ARM64 genericcloud reference image with cloud-init
22.4.2 has been tested using IMDSv2 without modifying the image.
