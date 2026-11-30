# GCE

This page covers the GCE profile: cloud-init provisioning, direct guest-agent
provisioning, native startup scripts and live metadata updates. The GCE disk
and gVNIC device models are described in
[Provider devices](../hardware/provider-devices.md), and reboot and
reprovisioning checks in
[Reboot and reprovisioning verification](../usage/verification.md).

## Verify GCE cloud-init provisioning

```sh
bin/pouf check \
  --profile gce --arch amd64 --boot bios \
  --verify-provisioning --ssh-user debian \
  --user-data cloud-config.yaml \
  --assert-command 'systemctl is-active my-service' \
  --timeout 5m disk.qcow2
```

`--profile gce` selects GCE metadata by default; `--metadata gce` selects the
GCE profile unless an explicit profile is supplied. Conflicting provider
profiles are rejected. ARM64 requires the UEFI firmware flags shown in
[Run or check an image](../usage/running.md#run-or-check-an-image).

This profile presents manufacturer `Google`, product `Google Compute Engine`,
a `GoogleCloud-` serial, and a UUID derived from a fresh unsigned decimal
instance ID. These are synthetic detection signals. The guest resolves
`metadata.google.internal` through the private DNS server and accesses
`/computeMetadata/v1/` over the isolated network.

The metadata fixture supports:

- Required `Metadata-Flavor: Google` requests and response headers; forwarded
  requests containing `X-Forwarded-For` are rejected.
- Instance ID, zone, hostname, name, machine type, and local interface values.
- Project ID and number, instance/project attributes, tags, and no service accounts.
- Directory listings, recursive JSON/text views, ETags, and bounded change waits.
- Instance `ssh-keys` with username prefixes and cloud-init `user-data`.
  Binary payloads are represented with `user-data-encoding: base64`.

Verification requires the image's existing default cloud-init account, Python 3,
SSH, and root or passwordless sudo, as with EC2. Pouf supplies a managed
ephemeral key, then checks `DataSourceGCE` or `DataSourceGCELocal`, completed
cloud-init stages without errors, matching instance ID, and the configured
SMBIOS manufacturer, product, and UUID. Guest assertions and optional serial
checks must pass. Reports use scope `gce-provisioning`.

Manual SSH forwarding also works with
`--metadata gce --ssh --ssh-user debian --ssh-key YOUR_PUBLIC_KEY`.
GCE key delivery requires `--ssh-user` so each metadata key names its intended
account. Generic cloud-init images can support this profile; an official
Google image with different provisioning agents needs separate validation.

This scope covers cloud-init user data. Native inline startup scripts have a
separate opt-in check described in
[Verify a native GCE startup script](#verify-a-native-gce-startup-script). Direct guest-agent provisioning also
has its own scope. OS Login, OAuth/identity tokens, guest-attribute writes,
and plugin-based agents remain unfinished.
Metadata updates and change waits are available as described in
[Update GCE metadata while a guest runs](#update-gce-metadata-while-a-guest-runs); their
effects need explicit guest assertions. The pinned direct-agent tests include
automatic SSH key-update processing. Reboot and cached-image reprovisioning verification also support GCE.
Cloud-init scope reports mark the
Google guest-agent environment as untested.

Protocol references:
[Google metadata queries](https://docs.cloud.google.com/compute/docs/metadata/querying-metadata)
and [cloud-init GCE datasource](https://raw.githubusercontent.com/canonical/cloud-init/22.4.2/cloudinit/sources/DataSourceGCE.py).

## Verify GCE guest-agent provisioning without cloud-init

```sh
bin/pouf check \
  --profile gce --arch amd64 --boot bios \
  --verify-guest-agent --ssh-user poufcheck \
  --assert-command 'test "$(id -un)" = poufcheck' \
  --timeout 5m disk.qcow2
```

This scope requires the image's direct Google guest-agent service and a
working default network configuration. The selected account may already exist
or be created by the agent from metadata. Pouf supplies a fresh ephemeral
metadata key, authenticates through its private network, and then requires:

- All four cloud-init units have not executed in the current boot. Absent
  cloud-init units are supported; cached cloud-init state is ignored.
- Matching GCE manufacturer, product, and SMBIOS UUID.
- A direct `google_guest_agent` process in a running, notify-ready
  `google-guest-agent.service`, with current PID/start/invocation evidence.
- The agent's native instance-ID file matches the run's metadata ID.
- The authenticated ephemeral key appears immediately below the agent's
  `# Added by Google` marker in the selected account's authorized keys.

The image needs SSH, Python 3, systemd, and root or passwordless sudo for the
selected account. The supported native state file defaults to
`/etc/google_instance_id`; the legacy `[Instance] instance_id_dir` setting in
`/etc/default/instance_configs.cfg` is respected. Key reads are bounded and
return only a matching fingerprint result, with no key contents in evidence.

Choose either `--verify-provisioning` for cloud-init or
`--verify-guest-agent` for the independent agent path. The flags cannot be
combined. If cloud-init ran, this agent-only scope is unsupported and cannot
pass. Pouf leaves the image's provisioning configuration in place; fixture
preparation, when needed, is a separate explicit step.

Add `--verify-startup-script --startup-script startup.sh` to check the native
startup service after guest-agent checks pass. This combination uses the
agent's authenticated boot ID without requiring cloud-init.

Reports use scope `gce-guest-agent`, or `gce-guest-agent-startup-script` with
the startup check. They link `guest-agent-evidence.json` rather than cloud-init
evidence. The native report records service, process, machine and instance
identity, key-marker proof, and an optional version from matching current-boot
journal records. Missing access or incomplete native state is inconclusive;
a proven identity mismatch or failed service fails the check.

This subset has passed with Debian's direct agent 20211116.00-6+b7 on an ARM64
test fixture with cloud-init disabled. Manager/plugin agents, OS Login,
network reconfiguration, clock management, and guest attributes need further
coverage. A passed account/key check does not certify those services.

## Verify a native GCE startup script

For an image that already contains cloud-init and Google's native startup
script service (or combine with `--verify-guest-agent` as described in
[Verify GCE guest-agent provisioning without cloud-init](#verify-gce-guest-agent-provisioning-without-cloud-init)):

```sh
bin/pouf check \
  --profile gce --arch amd64 --boot bios \
  --verify-startup-script --ssh-user debian \
  --startup-script startup.sh \
  --assert-command 'test "$(cat /var/tmp/startup-result)" = ready' \
  --timeout 5m disk.qcow2
```

For example, `startup.sh` could contain:

```sh
#!/bin/sh
set -eu
printf ready > /var/tmp/startup-result
```

`--startup-script FILE` supplies the file's exact UTF-8 contents as the instance
`startup-script` attribute, with a 256 KiB limit. It is also available on
`run` and `metadata gce`. The flag conflicts with the same instance attribute
in `--gce-metadata`. Alternatively, use an instance or project
`startup-script` attribute in that JSON file. The native runner's instance
script takes precedence; project metadata supplies the fallback.

`--verify-startup-script` implies provisioning verification and requires the
GCE profile. By default it selects cloud-init verification; when combined
with `--verify-guest-agent`, it selects the independent native path. After
the selected provisioning checks pass, Pouf reads the current boot's
`google-startup-scripts.service` properties and a bounded journal selection.
The unit must complete successfully, and its runner records must show script
discovery, script exit status zero, and completion. Records must match the
boot ID, process ID, start time, and systemd invocation. Forwarded script
output cannot satisfy the runner's exit-status check. Guest assertions then
run to check the script's effects.

This matters because supported Google runners can log a nonzero script exit
while returning zero from the service process. Pouf checks both outcomes.
A recorded script error fails the check. Incomplete or missing current-boot
logs are inconclusive; an absent service or an unsupported entrypoint is
reported as unsupported and prevents this scope from passing.

The supported entrypoint is a direct
`google_metadata_script_runner startup` command in the native systemd unit.
Adapter/plugin entrypoints and URL scripts need further work. This check
requires systemd, journalctl, Python 3, SSH, and the selected account with root
or passwordless sudo. Pouf observes the image's boot
behavior and leaves agent installation and service startup to the image.

Reports use scope `gce-startup-script`, record the initial selected script's
SHA-256, and link `startup-script-evidence.json`. Evidence includes unit
states, runner version, boot/invocation/process identity, and selected native
outcome messages. Script contents and forwarded output are omitted. Journal
reads are limited to the latest 512 records and 512 KiB per probe; incomplete
evidence cannot pass.

While verification is selected, both instance and project startup-script
attributes (including URL variants) stay fixed so the recorded script digest
continues to describe the supplied payload. Other attributes and tags can
still change through metadata control. The direct-agent tests cover SSH key
updates; other guest-agent services and metadata consumers require separate
assertions and coverage.

## Update GCE metadata while a guest runs

Supply initial custom metadata with `--gce-metadata initial.json` on a GCE
`run`, `check`, or standalone `metadata gce` invocation:

```json
{
  "instance_attributes": {"deployment": "before"},
  "project_attributes": {"environment": "local"},
  "tags": ["test"]
}
```

Pouf prints `Metadata control: /tmp/.../metadata-control.sock` before VM
launch (standalone fixtures use `control.sock`). While the VM or fixture is
running, apply a patch from another terminal:

```sh
bin/pouf metadata update --socket PRINTED_SOCKET --file update.json
```

For example, `update.json` can contain:

```json
{
  "instance_attributes": {"deployment": "after", "obsolete": null},
  "project_attributes": {"environment": "updated"},
  "tags": ["test", "updated"]
}
```

Attribute maps are patches: omitted keys remain, `null` deletes a key, and a
string sets its value. A supplied tag array replaces all tags; an empty array
clears them. Each update is validated and committed atomically. A no-op keeps
the existing ETags and update count. The CLI acknowledgement reports whether
anything changed and the current update count.

The endpoint accepts host requests over a Unix socket with mode 0600 in a
private directory. Guest metadata HTTP remains read-only. A standalone fixture
can select `--control-socket PATH` inside an existing private directory; the
default uses a temporary directory. Sockets and pending requests are removed
or canceled at shutdown.

Guest clients can subscribe with `wait_for_change=true`, `last_etag=ETAG`,
and optionally `timeout_sec=N`. A stale ETag returns current data immediately;
a matching ETag waits for that selected value to change. Recursive directory
waits include descendant changes; a plain directory-listing wait is rejected.
Timeouts return current data with its ETag, even if unchanged. Unrelated and
no-op updates do not complete a selected-value wait. Deleting a watched key
returns 404. Cancellation stops the waiter.

Local limits are 1 MiB per encoded update, 128 attributes per scope, 64 tags,
24 MiB of combined attribute data (including managed user data), 64 concurrent
waiters, and a five-minute maximum wait. Larger requested waits are capped;
omitting `timeout_sec` also uses five minutes. The update API changes only
attributes and tags; instance and network identity stay fixed.

Initial `ssh-keys` or `user-data` attributes cannot override keys or user data
supplied through the dedicated flags or managed provisioning key. Live patches
can replace these attributes deliberately. Changing an attribute does not
make cloud-init rerun. A `startup-script` attribute is data for a guest that
already contains Google's script runner; Pouf does not execute it itself.

Run reports record `metadata_control_socket` (historical after shutdown) and
`metadata_updates` when nonzero. `metadata-updates.jsonl` records bounded
acknowledgements with time and count, omitting names and values. An update
acknowledgement does not prove guest processing: use guest assertions to check
the result.

For a running direct-agent verification, project `ssh-keys` updates can add a
user key while preserving Pouf's managed instance key:

```json
{
  "project_attributes": {
    "ssh-keys": "poufcheck:YOUR_COMPLETE_SSH_PUBLIC_KEY"
  }
}
```

Replace the placeholder with a full public key, including its key type and
base64 data. This requires the guest to permit project keys. Replacing the
instance's entire `ssh-keys` value can remove the verification key, so project
keys are useful for this test. The pinned native integration test waits for
the agent's long poll and requires its managed-key file to contain the new
project key.
