# Reproducible runs

pouf randomizes each run's instance identity. Four options pin what it would otherwise vary, from the command line or from config files and profiles (keys `seed`, `instance-id`, `clock`, `image-sha256`):

- `--seed STRING` derives the EC2 instance ID, GCE instance ID or Azure VM ID, and the SMBIOS identity that follows from it. STRING is 1 to 256 bytes of text, used verbatim (not hex-decoded). Without it, pouf draws a random seed and records it as `invocation.seed` with `seed_source: "random"`; passing that value back as `--seed` reproduces the identities. Guests on one overlay that share a seed still get distinct IDs, because the instance name is part of the derivation.
- `--instance-id VALUE` sets the ID explicitly and overrides `--seed`. The format depends on the provider: EC2 takes `i-` plus 8 or 17 lowercase hex digits, GCE a nonzero decimal integer, and Azure a lowercase UUID. With `--verify-reprovisioning` it applies to the first instance only; the second always derives a fresh ID from the seed.
- `--clock 2030-01-01T00:00:00Z` starts the guest RTC at that time, via QEMU `-rtc base=`. The value is RFC 3339 with whole seconds, converted to UTC. Guest time keeps advancing from there. The guest can still move it:
  - systemd advances a clock that is earlier than its own build time ("System time before build time, advancing clock"), so pin a time after the guest's systemd build;
  - on x86 KVM the paravirtual clock reports host time;
  - time synchronization can correct it.
- `--image-sha256 HEX` fails the run before QEMU starts, with a failed required `image-digest` check, if the source image's SHA-256 differs.

SSH verification keys, IMDS tokens and guest-side randomness are not pinned. `pouf msvm` and `pouf msvm-x64` take the same four options, also as keys of their `[msvm]` and `[msvm-x64]` sections. The seed derives the Azure VM ID as `pouf run` does for Azure (empty instance name), and the VM ID also sets the SMBIOS system serial and BIOS GUID. Their JSON result records:
- `invocation.seed`, `seed_source` and `reproduce`;
- `instance_id` (equal to `vm_id`) and `identity_source`;
- `clock`;
- with `--image-sha256`, a required `image-digest` entry in `checks`. A mismatch fails before the firmware is read.

`--clock` reaches different guest time sources in each runner:
- `msvm-x64` passes QEMU `-rtc base=`, the emulated CMOS RTC. EFI GetTime and the `--time-sync` service come from the VMBus plugin and still report host time. After a guest reboot under `--allow-guest-reboot`, QEMU restarts from the pinned time plus the whole seconds since the first launch.
- `msvm` (ARM64 KVM) starts its VM wall clock at the pinned time when the vCPUs first run, and advances it only while they run. That clock backs EFI GetTime/SetTime and, with `--time-sync`, the time-sync samples.

Neither runner's clock pin has been checked from inside a guest. `e2e/scenarios/reproducible.star` checks the pins from inside a guest.

The `invocation` record and the identity derivation are described in
[Configuration files and profiles](configuration.md#reproducibility),
and the cluster lockfile in
[Lockfile](../networking/overlay-design.md#lockfile).
