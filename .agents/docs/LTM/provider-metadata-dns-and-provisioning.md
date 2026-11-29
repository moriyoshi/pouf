# Provider Metadata, DNS and Provisioning

## Summary

Pouf serves guest-local, profile-scoped fixtures for EC2 IMDS, GCE metadata and Azure IMDS/WireServer plus a fixture DNS resolver on the isolated network, and verifies provisioning from inside an authenticated guest rather than from a serial login. This document records what each fixture accepts, which DNS endpoints exist per provider, how provider identity reaches the guest (SMBIOS, OVF media, disk identity in metadata), and the reboot, reprovisioning, startup-script and guest-agent verification scenarios with their exact tested scope.

## Key Facts

- Fixtures answer only local data: no public, Route 53 private-zone or GCE project-specific DNS; Azure IMDS implements a static compute/network subset only (no IMDS user data, credentials or attestation).
- Azure IMDS accepted versions (`internal/provider/azure/metadata.go`): `2018-02-01`, `2019-06-01`, `2020-09-01`, `2021-02-01`, `2021-08-01`, `2025-04-07`. The same ordered list drives validation, `/metadata/versions` and the `newest-versions` error body. The `Metadata` header value is case-insensitive true; duplicate headers, duplicate version parameters and forwarded requests are rejected.
- DNS endpoints: GCE metadata IP (when GCE metadata is enabled) with `google.internal` and `pouf.internal` search domains and a GCE-only `metadata.` alias; Azure `168.63.129.16` (when WireServer is configured); EC2 `169.254.169.253` (plus the VPC+2 gateway). All serve UDP and TCP. Other profiles use gateway DNS.
- EC2 metadata `ami` and `root` block-device mappings report `/dev/sda1` for Nitro EBS runs and `/dev/vda` otherwise.
- `--ebs-volume-id` (Nitro EBS root only) sets the NVMe serial to the ID without the hyphen; default `vol-00000000000000000`. `--gce-disk-device-name` (GCE PD/NVMe root) sets serial, boot-disk metadata and report; default `persistent-disk-0`.
- Azure guest identity: Azure VM ID as system serial, chassis asset tag, matching firmware UUID, and SMBIOS product version `Hyper-V UEFI Release v4.1` (needed for `systemd-detect-virt` to report `microsoft`).
- Verification scopes: `gce-reboot`, `gce-guest-agent-reboot`, `gce-reprovisioning`, `azure-reboot` (plus the EC2 scenarios). Reboot checks require a new boot ID, stable SSH host key, current-boot evidence and unchanged identity.
- Forced datasource selection does not count; locally signed identity does not establish provider authenticity.

## Details

### Original provisioning milestones (PLAN.md checklist)

Complete at the checklist's last edit: standalone EC2 IMDS fixture with tokens, traversal and user data; isolated network with DHCP, local DNS and guest-local EC2 metadata; optional loopback SSH forwarding and per-run counters; EC2 SMBIOS identity and guest evidence of automatic datasource selection; EC2 cloud-init verification with ephemeral SSH keys and guest assertions; same-instance graceful reboot verification; current-boot timestamp checks rejecting replayed cloud-init completion; cached-image capture after graceful poweroff and reprovisioning as a new instance with a new key and diagnostic-only detection of retained caches; GCE static metadata, DNS, machine identity and cloud-init verification; atomic GCE metadata patches, private host control and bounded ETag waits; native GCE inline startup-script checks; independent direct-agent readiness, account/key provisioning and runtime project-key updates; Azure cloud-init feasibility (OVF media, IMDS, DHCP discovery, bounded WireServer). Open at that time: wider pinned distro/agent coverage, Google manager/plugin agents and OS Login, Azure WALinuxAgent and extensions (tracked in [TODO](../TODO.md)).

### EC2 metadata and identity

- IMDSv2-only is the default policy. NetBSD 11.1's EC2 startup scripts attempt IMDSv1 and retry when rejected; `--require-token=false` allowed IMDSv1 and removed those retries (serial assertion only, no provisioning claim).
- Block-device mapping: before the fix, metadata always reported `/dev/vda` even when Nitro EBS identified its launch mapping as `sda1`. Debian 12 amd64 TCG with Nitro EBS and ENA checked both metadata values and EBS sysfs identity.
- `--ebs-volume-id` accepts short (`vol-` + 8 hex) and long (`vol-` + 17 hex) lowercase IDs, rejects other root controllers, and exposes the ID in the JSON report. With `vol-0123456789abcdef0`, an unmodified Debian 12 amd64 guest under Nitro EBS/ENA TCG saw `vol0123456789abcdef0` in sysfs and in an NVMe Identify Controller it issued, checked its launch mapping against IMDS and passed a 9000-byte echo. This is configurable emulated identity, not AWS volume access or vendor-command support. Device details: [nitro-ebs-nvme-device](./nitro-ebs-nvme-device.md).
- Combined EBS+ENA provisioning (`POUF_TEST_ENA_EBS=1`): the authenticated guest verifies the root is on the NVMe disk with the expected EBS model, serial and PCI identity, the NIC uses the ENA driver, cloud-init identity checks pass, plus an unfragmented 9000-byte echo. Debian 12 amd64 (SHA-256 `d8533680bab71d55bb181c95d60a1f394614aac761b73f1a6930938ecc0f9f54`) passed under TCG in 69.49 s.
- EBS shutdown and reprovisioning with the independent endpoint: reprovisioning captures the stopped EBS raw disk (not the unused qcow2 overlay) and boots a fresh instance from the captured qcow2. x86-64 TCG Debian 12 powered off, rebooted from the capture with a new EC2 identity, and passed cloud-init and persisted-state assertions.

### GCE metadata and disk identity

- `--gce-disk-device-name`: names are lowercase RFC 1035; the current validator accepts 1 to 63 characters. The SCSI backend exposes at most 36 serial bytes in VPD page 0x80; page 0x83 can carry the full name. Initially names were capped at 36 because, in the tested Debian guest, the `scsi-0Google_PersistentDisk_...` symlink retained only 20 characters; later work (see [gce-storage-identity-and-nvme](./gce-storage-identity-and-nvme.md)) extended this, and a 63-character name passed the GCE reboot scenario with the full by-id link and metadata name. The VPD page 0x80 serial-number limit for names over 36 characters remains a fidelity gap; the original entry also noted that Google permits longer device names than the fixture's original 36-character cap.
- Evidence: Debian 12 amd64 GCE gVNIC TCG with `boot-abcdefghijklmno` (20 chars) and `boot-abcdefghijklmnopqrstuvwxyz01234` (36 chars) checked VPD serial, symlink, metadata name and 9000-byte echo. This exercises the Google-identified generic SCSI backend, not a provider-authentic disk.
- NetBSD GCE metadata: NetBSD 10.2 live booted from the Google-identified PD under TCG, got DHCP on virtio-net, exchanged 1400-byte ICMP and fetched/checked its instance hostname with the required metadata header. The NetBSD ARM64 GCE NVMe reboot test (independent Google-identified NVMe, mediated DMA, virtio-net) fetches metadata on both boots and checks a persisted marker; two DHCP acknowledgements and two metadata requests were observed. Neither establishes NetBSD gVNIC support.

### GCE verification scenarios

- **Reboot** (`--verify-reboot`, scope `gce-reboot`): different boot ID, same SSH host key, current-boot cloud-init, matching instance and machine identity, and each requested guest assertion. Debian 12 amd64 TCG passed with gVNIC, GCE SCSI PD and a 63-character device name, checking a persistent file, once-per-instance user data, full by-id link and metadata name on both boots, a QMP reset and metadata requests on both boots. Rechecked with two vCPUs on the current bundled provider binary.
- **Startup script across reboot** (`--verify-reboot --verify-startup-script`, cloud-init path): native startup service and bounded current-boot journal evidence must pass on both boots; reports keep `startup-script-evidence.json` and `reboot/startup-script-evidence.json`, second-boot checks use a `reboot-` prefix. Debian 12 ARM64 TCG with a prepared native startup-runner fixture (general agent daemon disabled), gVNIC and GCE SCSI passed. The runner requests the recursive attributes endpoint, so tests must not assert a narrower metadata path.
- **Native guest agent across reboot** (`--verify-reboot --verify-guest-agent`, scope `gce-guest-agent-reboot`): uses the independent native-agent path, checks agent current boot, managed SSH key, machine and instance identity per boot; keeps `guest-agent-evidence.json` and `reboot/guest-agent-evidence.json`; cloud-init evidence is never substituted. Debian 12 ARM64 prepared-agent fixture (specific direct-agent version, network and clock managers disabled) passed with gVNIC, GCE SCSI and startup verification, including cloud-init inactivity on both boots.
- **Cached-image reprovisioning** (scope `gce-reprovisioning`): second guest gets a new instance ID, machine UUID and managed key plus optional replacement user data; stale-cache diagnosis checks the GCE product and compares UUIDs case-insensitively. Debian 12 amd64 passed fresh-instance and deliberately retained-cache scenarios under TCG with gVNIC and GCE SCSI; the stale case was diagnosed as `cached-instance-state`. Native guest-agent and startup-script verification are not part of this scenario.

### Azure IMDS and WireServer

- The Azure Linux Agent requests compute metadata with `2018-02-01` and `Metadata: True`; cloud-init later used `2020-09-01`. Debian 12 and NetBSD 11.1 on Azure x64 TCG requested the VM ID with `2025-04-07`, matching SMBIOS and the configured ID.
- `/metadata/versions` (unversioned) needs the same header and rejects forwarded requests. Debian 12 x64 TCG discovered the list, checked the missing-version JSON error, selected the newest and matched its VM ID; NetBSD 11.1 fetched the list and used the 2025 version. Listing a version does not imply the full schema.
- OVF provisioning media: `pouf msvm-x64` generates and attaches Azure OVF media by default (`--user-data`, `--ssh-key`, `--admin-user`, `--provisioning-media=false`) on a read-only StorVSP optical controller ([storvsp-synthetic-scsi-and-optical](./storvsp-synthetic-scsi-and-optical.md)). Without Azure firmware identity records, a Debian control fell back to `DataSourceNone` and ignored custom data.

### Azure provisioning results

- **Debian 12 amd64, x64 TCG**: booted from StorVSP, selected `DataSourceAzure`, obtained DHCP, contacted IMDS and WireServer and ran supplied custom data. The opt-in acceptance waits for the completed datasource report and independently requires the custom-data marker and observed network requests.
- **NetBSD 11.1 x64**: enumerated the Microsoft virtual CD-ROM, mounted the ISO and read OVF custom data, plus DHCP, gateway and metadata VM ID; it emitted unsupported optical command diagnostics despite reading successfully.
- **Ubuntu 22.04 Azure amd64 release 20261109** (VHD SHA-256 `0045bcd697fbadfcbd212c9773ff59e52dc754bdd45b497390a9aa016e7cb0a2`, converted to qcow2 with identical virtual blocks via `qemu-img compare`): under x64 TCG MSVM firmware with StorVSP/NetVSP it completed Azure cloud-init and user data, DHCP, IMDS, WireServer, KVP negotiation and post-serial echo in about 379 s (the default five-minute deadline was too short; a configurable ten-minute deadline was used). A separate run verified the agent's successful compute metadata response and provisioning log, with 110 heartbeat replies.
- **Authenticated x64 provisioning verifier**: generates a one-run SSH key and requires authenticated current-boot cloud-init and Azure identity evidence, guest assertions, fabric Ready, DHCP and metadata activity; a serial marker is optional; diagnostics are bounded and the guest is stopped on cancellation. For Ubuntu 22.04 one run timed out after 12 minutes (network stage done, config/final stages queued behind `snapd.seeded.service`, Azure fabric already Ready); snapshots showed an LXD install hook and a long-running 4096-bit RSA key generation. A later run passed after 639.57 s with datasource, matching guest/machine identities, ephemeral-key SSH, user-data and VMBus assertions, fabric Ready and unchanged source. One success does not prove repeatability.
- **Azure ARM64 TCG authenticated provisioning**: Debian 12 ARM64 completed cloud-init via the Azure datasource and OVF media; the temporary key authenticated over NetVSP; the verifier checked identity, fabric readiness, cloud-init completion and user data; guest assertions verified `/dev/sda1` root and the NetVSP driver. Source disk and separate EFI volume unchanged. Firmware, vCPU and lifecycle limits in [azure-arm64-kvm-and-tcg](./azure-arm64-kvm-and-tcg.md).
- **Ubuntu 22.04 Azure ARM64 TCG**: with an EFI-only volume and only `console=ttyAMA0` added, the guest mounted the synthetic disk, networked, logged in, authenticated with the temporary key, selected the Azure datasource and negotiated KVP, but cloud-init did not finish within 12 minutes (also with the snap-profile service masked). Snapshots via the verifier's own SSH connection (a second diagnostic connection failed to establish in one run) showed `snapd.service`/`snapd.seeded.service` starting or running and `cloud-final.service` queued, taken before polling began. A virtio control with the same EFI volume and serial argument also authenticated, selected the Azure datasource, reported fabric Ready and stayed incomplete at 12 minutes, so the delay reproduces without VMBus devices; but that control differs in interrupt-controller configuration and advertises Azure identity without a KVP device. A direct-boot virtio control on the original image stopped after the EFI stub; a virtio-overlay control with the prepared EFI volume mounted `/dev/vdb1` and reached SSH.
- **Azure cloud-init reboot** (QEMU runner, scope `azure-reboot`): authenticated provisioning and workload assertions on both boots with new boot ID, stable host key and unchanged identity; requires Azure optical seed, chassis evidence and the latest fabric Ready. Debian 12 amd64 passed under TCG with UEFI, the Azure NVMe model and generic virtio networking; it does not establish native VMBus lifecycle or Azure-specific NVMe PCI behavior.

### Azure SMBIOS product version and KVP

An Ubuntu probe showed `systemd-detect-virt` returning `none` and the KVP daemon's virtualization condition failing although the KVP channel was open; the same Ubuntu on the ARM64 KVM Azure runner reported `microsoft`, citing SMBIOS product version `Hyper-V UEFI Release v4.1`. An ARM64 TCG control changing only BIOS and board fields still reported `none`; changing the product version reported `microsoft` and the KVP daemon started and negotiated. Azure's QEMU provider identity supplies that product version (`internal/provider/azure/identity.go`); EC2 and GCE keep their defaults. With the regular provider SMBIOS argument, Ubuntu reported `microsoft`, KVP negotiated, and the guest mounted the synthetic root and passed DHCP, metadata and delayed-ARP checks. These TCG runs used a disposable copy, an EFI-only virtio boot volume, a serial argument and a masked snap profile service; no KVP set/get exchange was verified. KVP protocol: [hyperv-integration-services](./hyperv-integration-services.md).

### Fixture DNS

- **GCE**: when GCE metadata is enabled the network advertises the metadata IP as DNS and serves UDP/TCP there and at the gateway; DHCP includes `google.internal` and `pouf.internal` search domains. `metadata.` is a GCE-only single-label alias for guests that drop the DHCP search list (Debian 12's systemd-managed `resolv.conf` contained `search .`). Unknown fixture-domain names get a negative answer so the resolver can try the next search domain; external names are refused. Debian 12 GCE with independent gVNIC passed cloud-init, UDP/TCP DNS at the metadata address and `getaddrinfo("metadata")`.
- **Azure**: with WireServer configured, DNS is served at `168.63.129.16` over UDP/TCP and DHCP advertises it; metadata-only Azure uses the gateway. Debian 12 x64 TCG with the independent VMBus worker completed cloud-init and checked UDP and TCP DNS at the platform address plus a fixture-name lookup. NetBSD 11.1 booted with the same DHCP configuration and recovered network and metadata after an `hvn0` restart but did not query DNS.
- **EC2**: DNS at `169.254.169.253` over UDP/TCP in addition to the VPC+2 gateway; DHCP includes a host route for the link-local endpoint even when metadata is disabled; scoped to the EC2 metadata-provider selection. Debian 12 x64 TCG with independent EBS and ENA verified the route and queried both transports. NetBSD 11.1 x64 EBS/ENA passed UDP and TCP DNS in two TCG runs (four DNS queries each); the test adds the metadata route but not the DNS route.

### Specification and reference sources

- Microsoft [Azure IMDS](https://learn.microsoft.com/en-us/azure/virtual-machines/instance-metadata-service): versions, instance-ID query, endpoint shape and error format.
- [Ubuntu 22.04 release-20261109 cloud images](https://cloud-images.ubuntu.com/releases/jammy/release-20261109/): source of the Ubuntu Azure x64 image tested.
- [GCE internal DNS](https://docs.cloud.google.com/compute/docs/internal-dns), [Azure platform address 168.63.129.16](https://learn.microsoft.com/azure/virtual-network/what-is-ip-address-168-63-129-16), and [AWS Amazon DNS concepts](https://docs.aws.amazon.com/vpc/latest/userguide/AmazonDNS-concepts.html) (link-local and VPC-plus-two addresses): fixture DNS endpoints.
- [AWS: identify the EBS device on NVMe](https://docs.aws.amazon.com/ebs/latest/userguide/identify-nvme-ebs-device.html): volume ID as NVMe serial without the hyphen.

## Files

- `internal/provider/ec2/metadata.go`, `internal/provider/ec2/identity.go` - EC2 IMDS fixture and SMBIOS identity.
- `internal/provider/gce/metadata.go`, `internal/provider/gce/identity.go`, `internal/provider/gce/startup.go`, `internal/provider/gce/control.go` - GCE metadata, identity, startup scripts, host control.
- `internal/provider/azure/metadata.go`, `internal/provider/azure/identity.go`, `internal/provider/azure/media.go` - Azure IMDS/WireServer, identity (`ProductVersion`), OVF media.
- `internal/network/dns.go`, `internal/network/dhcp.go`, `internal/network/network.go` - fixture DNS, DHCP options, endpoint addresses (`EC2DNSIP`, `WireServerIP`).
- `internal/verify/verify.go`, `internal/verify/reboot.go`, `internal/verify/cached.go`, `internal/verify/startup.go`, `internal/verify/agent.go`, `internal/verify/azure_agent.go`, `internal/verify/azure_kvp.go` - provisioning, reboot, cache, startup, agent and KVP verifiers.
- `internal/qemu/config.go` - `--ebs-volume-id` and `--gce-disk-device-name` validation; `internal/qemu/run.go` - `/dev/sda1` mapping and scenario scopes.
- `internal/qemu/reprovision.go` - cached-image capture and reprovisioning.
- `internal/msvmx64/provision.go`, `internal/msvmx64/reprovision.go` - Azure x64 authenticated provisioning and reprovisioning.

## Test Coverage

- Azure IMDS: `TestIMDSContractAndPrivacy`, `TestIMDSVersionDiscovery`, `TestWireServerBindsReportsToGoalState` (`internal/provider/azure/metadata_test.go`).
- DNS: `TestGCEMetadataDNSOverPrivateNetwork`, `TestGCEDNSSearchNegativeAnswers`, `TestGCEDNSAdvertisementRequiresMetadata` (`internal/network/gce_test.go`); `TestAzurePlatformDNSOverPrivateNetwork`, `TestAzureDNSWithoutWireServerUsesGateway` (`internal/network/azure_test.go`); `TestEC2LinkLocalDNSOverPrivateNetwork`, `TestEC2LinkLocalDNSRouteIsScoped` (`internal/network/ec2_dns_test.go`).
- Guest DNS: `TestEC2VFIOLinkLocalDNS` with `POUF_EBS_LINKLOCAL_DNS=1`; NetBSD x64 with `POUF_EBS_NETBSD_LINKLOCAL_DNS=1` (`internal/qemu/ebs_vfio_runner_integration_test.go`); Azure `TestAzureCloudInit` with `POUF_TEST_MSVM_X64_PLATFORM_DNS=1` (`internal/msvmx64/run_integration_test.go`).
- EC2: `TestEC2ProvisioningIntegration`, `TestEC2RebootIntegration`, `TestENAJumboGuestIntegration` with `POUF_TEST_ENA_EBS=1`, `TestEC2VFIOReprovisioning`.
- GCE: `TestGCERebootIntegration`, `TestGCEVFIORebootIntegration`, `TestGCEVFIOARM64RebootIntegration`, `TestGCEStartupRebootIntegration`, `TestGCENativeAgentRebootIntegration`, `TestGCEReprovisioningIntegration`, `TestGCEGuestAgentIntegration` (`internal/qemu`). Simulated verifier tests cover success, missing reboot, changed host key, stale cloud-init, wrong instance, extra reboot, failing workload, stale/failed startup evidence and stale agent boot IDs.
- Azure: `TestAzureRebootIntegration`, `TestAzureProvisioningIntegration` (`internal/qemu`); `TestAzureAuthenticatedProvisioning`, `TestAzureAgentIMDS` (`internal/msvmx64`); `TestAzureARM64TCGGenericProvisioningControl` (`internal/qemu/azure_arm64_tcg_test.go`).
- Opt-in commands are in the [README](../../../README.md) "Tests" section.

## Pitfalls

- The network race suite's `TestMetadataOverEthernetAndInstanceIsolation` (EC2 two-stack isolation) intermittently timed out on the second stack's HTTP request (2 of 5 and 2 of 8 repetitions). Failures showed five received frames, two sent, no metadata request and no stream error; the first guest ARP appeared 1-1.8 s into the two-second deadline. A buffered Unix-stream fixture also reproduced it (so `net.Pipe` alone is not the cause). It passed 15 times with `GOMAXPROCS=4` and 12 times with an eight-second deadline; gVisor's TCP stack sizes its processor count from `runtime.GOMAXPROCS(0)` (20 on the host, four stacks in the test). No root cause is established; the test reports counters on failure.
- Do not read root-only data (such as the SMBIOS UUID) from an unprivileged guest assertion; an Azure reboot identity check failed this way.
- Ubuntu cloud images under TCG can spend many minutes in snap seeding; use deadlines of ten minutes or more and do not read a timeout as an emulator defect without controls.
- Without the Azure SMBIOS product version, Ubuntu's KVP daemon does not start even when the channel is open.
- A metadata-path assertion can be too specific: the GCE startup runner uses the recursive attributes endpoint.
- Host-side DNS counters are not proof of guest use; NetBSD's Azure run never queried DNS.
- GCE startup-script and native-agent checks are not combined with cached-image reprovisioning.

## Sources

- `## NetBSD GCE disk and metadata check`
- `## Azure x64 OVF media and cloud-init`
- `## Ubuntu Azure x64 cloud image`
- `## Experimental authenticated Azure x64 provisioning verification`
- `## Combined Nitro EBS and ENA provisioning`
- `## Azure IMDS 2025 version for the static subset`
- `## Azure IMDS version discovery`
- `## Nitro EBS block-device metadata consistency`
- `## Configurable Nitro EBS root volume ID`
- `## Configurable GCE Persistent Disk name`
- `## Authenticated GCE reboot verification`
- `## GCE startup-script verification across reboot`
- `## Native GCE guest-agent reboot verification`
- `## GCE cached-image reprovisioning`
- `## Azure cloud-init reboot verification`
- `## EBS shutdown and reprovisioning`
- `### GCE metadata-address DNS`
- `### Azure platform DNS endpoint`
- `### EC2 link-local DNS endpoint`
- `### Azure SMBIOS product version and KVP service`
- `### Azure ARM64 TCG authenticated provisioning`
- `### Ubuntu ARM64 TCG provisioning investigation`
- `### NetBSD GCE metadata after reboot`
- `## PLAN.md status snapshot` / `### Implementation checklist` (provisioning items)
- `## ARM64 EC2 and GCE TCG provider bundle` (IMDSv1 retries and `--require-token=false`)
