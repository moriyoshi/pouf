# Pouf Development Journal

This is the append-only, chronological log of findings, experiments, and
review notes. Add new entries at the end as `## YYYY-MM-DD — <title>`; do not
edit existing sections (the `reconcile-journal-ltm` skill is the sole
exception).

Every entry recorded up to 2026-11-29 has been consolidated into the topic
documents under [LTM/](LTM/INDEX.md) and removed from this file; the record
below maps each removed section to the documents that now hold it. New
entries appended after the record await the next `good-sleep` pass.
[README.md](../../README.md), the implementation, and the tests remain the
source of truth for current options and restrictions.

## LTM Consolidation Record

On 2026-11-29 the journal was audited against `.agents/docs/LTM/` and
`.agents/docs/TODO.md` (`reconcile-journal-ltm`). The 404 sections migrated
from the former `PLAN.md` progress history (the status snapshot and
implementation checklist, then every entry through "TCG guest boot matrix")
had been distilled by the first `good-sleep` pass into 18 source topic
documents. The audit checked that every section heading is cited in the
"Sources" list of its topic documents, that about 94% of the distinctive
tokens (test names, `POUF_*` variables, CLI options, hex values, source
paths) occur in LTM or TODO, and sampled sections without such tokens by
hand. The gaps it found were filled before the entries were removed: about 50
specification and vendor references (now under "Specification and reference
sources" in each topic document), the `--memory-mib` and `--bundle` options,
and several opt-in test variables. The pre-reconciliation journal was backed up
outside version control in
`.agents-workspace/tmp/doc-reorg-backup/reconcile/JOURNAL.pre-reconcile.md`.

Notes carried over from the `good-sleep` consolidation:

- The migrated text of "Nitro ENA and GCE device milestones" and its "Azure
  ARM64 firmware and Linux progress" subsection contained literal
  "[The remainder of this excerpt was not captured.]" markers; that content was
  already lost before migration, and some x86/NetBSD amd64 paragraphs were
  filed under the ARM64 heading.
- "Azure ARM64 repeated network-channel rebind" cited a GPADL deferred-teardown
  change that no section described; it is recorded in
  `LTM/development-history-synthesis.md` section 4 and
  `TestAdapterDefersPinnedGPADLTeardownUntilDeliveryCapacity`.
- README/journal discrepancies are tracked in `TODO.md`
  (`gce-nvme-netbsd-second-boot-network`, `readme-ena-queue-pair-claim`).
- Three earlier to-do items were closed or replaced during that pass: the TCG
  VMBus guest-driver item (closed for single-vCPU x64 TCG), StorVSP
  firmware/root boot (replaced by `storvsp-optical-media-change`), and TCG
  Hyper-V CPU compatibility (replaced by `tcg-hyperv-production-frontend`).

### Journal sections to LTM documents

| Section | LTM Document |
|---------|-------------|
| Active AP during idle injection | `azure-x64-smp-investigation.md` |
| Additional recovered historical excerpts | `vmbus-core-channel-lifetime-and-plugin.md`, `tcg-hyperv-cpu-synic-and-timers.md` |
| AP real-mode CPUID and WRMSR continuations | `azure-x64-smp-investigation.md` |
| AP real-mode GPE byte I/O continuation | `azure-x64-smp-investigation.md` |
| AP real-mode GPE word I/O dispatch | `azure-x64-smp-investigation.md` |
| AP real-mode RDMSR continuation | `azure-x64-smp-investigation.md` |
| AP storage-notification observation | `azure-x64-smp-investigation.md` |
| AP timer and interrupt refresh wakeups | `azure-x64-smp-investigation.md` |
| AP-deferred BSP interrupt experiment | `azure-x64-smp-investigation.md` |
| AP-delivered BSP MSI diagnostic | `azure-x64-smp-investigation.md` |
| AP-delivery quiet-state observation | `azure-x64-smp-investigation.md` |
| AP-hypercall-triggered pump diagnostic | `azure-x64-smp-investigation.md` |
| ARM64 Azure diagnostic NetVSP | `azure-arm64-kvm-and-tcg.md`, `netvsp-rndis-synthetic-nic.md` |
| ARM64 Azure diagnostic synthetic root boot | `azure-arm64-kvm-and-tcg.md` |
| ARM64 Azure diagnostic VMBus and storage I/O | `azure-arm64-kvm-and-tcg.md`, `storvsp-synthetic-scsi-and-optical.md` |
| ARM64 Azure frontend timer polling | `azure-arm64-kvm-and-tcg.md`, `tcg-hyperv-cpu-synic-and-timers.md` |
| ARM64 Azure graceful shutdown | `hyperv-integration-services.md`, `azure-arm64-kvm-and-tcg.md` |
| ARM64 console receive timeout | `azure-arm64-kvm-and-tcg.md` |
| ARM64 diagnostic asynchronous network wake experiment | `azure-arm64-kvm-and-tcg.md`, `netvsp-rndis-synthetic-nic.md` |
| ARM64 diagnostic pause and network-peer failure | `azure-arm64-kvm-and-tcg.md`, `netvsp-rndis-synthetic-nic.md` |
| ARM64 diagnostic transmit backpressure and shutdown | `azure-arm64-kvm-and-tcg.md`, `netvsp-rndis-synthetic-nic.md` |
| ARM64 EC2 and GCE TCG provider bundle | `provider-hardware-selection-and-boot-matrix.md` |
| ARM64 EFI-only boot volume with synthetic root | `azure-arm64-kvm-and-tcg.md` |
| ARM64 fast hypercall native interface | `azure-arm64-kvm-and-tcg.md` |
| ARM64 guests with the independent Nitro endpoints | `nitro-ebs-nvme-device.md` |
| ARM64 KVM content-swap alias guard | `azure-arm64-kvm-and-tcg.md` |
| ARM64 KVM polling during frequent exits | `azure-arm64-kvm-and-tcg.md` |
| ARM64 KVM SynIC backing implementation | `azure-arm64-kvm-and-tcg.md` |
| ARM64 synthetic timer register calls | `azure-arm64-kvm-and-tcg.md`, `tcg-hyperv-cpu-synic-and-timers.md` |
| ARM64 TCG guest memory and VMBus contact fixture | `azure-arm64-kvm-and-tcg.md` |
| ARM64 TCG HVC diagnostic with a Linux guest | `azure-arm64-kvm-and-tcg.md` |
| ARM64 TCG HVC instruction fixture | `azure-arm64-kvm-and-tcg.md` |
| ARM64 TCG HVC privilege and PSCI controls | `azure-arm64-kvm-and-tcg.md` |
| ARM64 TCG KVP set and guest readback | `hyperv-integration-services.md`, `azure-arm64-kvm-and-tcg.md` |
| ARM64 TCG SMCCC discovery and guest driver probe | `azure-arm64-kvm-and-tcg.md` |
| ARM64 TCG synthetic interrupt fixture | `azure-arm64-kvm-and-tcg.md` |
| ARM64 TCG translated HVC fixture | `azure-arm64-kvm-and-tcg.md` |
| ARM64 TCG VMBus ACPI installation | `azure-arm64-kvm-and-tcg.md` |
| ARM64 TCG wake fast path | `azure-arm64-kvm-and-tcg.md` |
| Authenticated GCE reboot verification | `provider-metadata-dns-and-provisioning.md` |
| Automatic Azure ARM64 TCG EFI volume | `azure-arm64-kvm-and-tcg.md`, `runner-lifecycle-images-and-reporting.md` |
| Automatic private Nitro UEFI staging | `nitro-lapic-handoff-and-uefi-chainloader.md` |
| Azure ARM64 disposable resource disk | `storvsp-synthetic-scsi-and-optical.md` |
| Azure ARM64 eight-vCPU runner | `azure-arm64-kvm-and-tcg.md` |
| Azure ARM64 firmware and Linux progress | `azure-arm64-kvm-and-tcg.md` |
| Azure ARM64 four-vCPU boot | `azure-arm64-kvm-and-tcg.md` |
| Azure ARM64 KVM time synchronization | `hyperv-integration-services.md`, `azure-arm64-kvm-and-tcg.md` |
| Azure ARM64 provider-hardware selection | `azure-arm64-kvm-and-tcg.md` |
| Azure ARM64 repeated network-channel rebind | `vmbus-core-channel-lifetime-and-plugin.md`, `netvsp-rndis-synthetic-nic.md` |
| Azure ARM64 serial matching and timer regression | `azure-arm64-kvm-and-tcg.md` |
| Azure ARM64 shared network lease boundaries | `netvsp-rndis-synthetic-nic.md` |
| Azure ARM64 source firmware and compatibility validation | `azure-arm64-kvm-and-tcg.md` |
| Azure ARM64 TCG authenticated provisioning | `azure-arm64-kvm-and-tcg.md`, `provider-metadata-dns-and-provisioning.md` |
| Azure ARM64 TCG runner integration | `azure-arm64-kvm-and-tcg.md` |
| Azure cloud-init reboot verification | `provider-metadata-dns-and-provisioning.md` |
| Azure fixed optical media control | `storvsp-synthetic-scsi-and-optical.md` |
| Azure guest-memory short-read handling | `tcg-hyperv-cpu-synic-and-timers.md` |
| Azure high-half hypercall mode recovery | `tcg-hyperv-cpu-synic-and-timers.md` |
| Azure high-half hypercall-page aliases | `tcg-hyperv-cpu-synic-and-timers.md` |
| Azure high-half supervisor CPUID aliases | `tcg-hyperv-cpu-synic-and-timers.md` |
| Azure high-half supervisor MSR aliases | `tcg-hyperv-cpu-synic-and-timers.md` |
| Azure high-half supervisor PM I/O aliases | `tcg-hyperv-cpu-synic-and-timers.md` |
| Azure idle pump with a pending BSP interrupt | `azure-x64-smp-investigation.md` |
| Azure IMDS 2025 version for the static subset | `provider-metadata-dns-and-provisioning.md` |
| Azure IMDS version discovery | `provider-metadata-dns-and-provisioning.md` |
| Azure mediated two-vCPU recheck | `tcg-dma-coherency-and-mediated-dma.md`, `azure-x64-smp-investigation.md` |
| Azure mediated-write overlay reservation | `tcg-dma-coherency-and-mediated-dma.md` |
| Azure network reads spanning channel reopen | `vmbus-core-channel-lifetime-and-plugin.md`, `netvsp-rndis-synthetic-nic.md` |
| Azure NVMe accelerator model | `azure-x64-msvm-firmware-and-runner.md` |
| Azure NVMe firmware compatibility reporting | `azure-x64-msvm-firmware-and-runner.md` |
| Azure optical configuration query | `storvsp-synthetic-scsi-and-optical.md` |
| Azure optical READ DISC INFORMATION | `storvsp-synthetic-scsi-and-optical.md` |
| Azure optical READ TRACK INFORMATION | `storvsp-synthetic-scsi-and-optical.md` |
| Azure optical session table of contents | `storvsp-synthetic-scsi-and-optical.md` |
| Azure platform DNS endpoint | `provider-metadata-dns-and-provisioning.md` |
| Azure post-serial guest network verification | `runner-lifecycle-images-and-reporting.md`, `netvsp-rndis-synthetic-nic.md` |
| Azure qtest stream failure handling and bundle rebuild | `tcg-dma-coherency-and-mediated-dma.md`, `azure-x64-msvm-firmware-and-runner.md` |
| Azure qtest transport prerequisite | `tcg-dma-coherency-and-mediated-dma.md` |
| Azure receive filters and guest transmission | `netvsp-rndis-synthetic-nic.md` |
| Azure resource-disk discard | `storvsp-synthetic-scsi-and-optical.md` |
| Azure root-disk discard | `storvsp-synthetic-scsi-and-optical.md` |
| Azure SMBIOS product version and KVP service | `hyperv-integration-services.md`, `provider-metadata-dns-and-provisioning.md` |
| Azure SMP control with an NVMe root | `azure-x64-smp-investigation.md` |
| Azure SMP NVMe control without NetVSP | `azure-x64-smp-investigation.md` |
| Azure SMP storage ring observations | `azure-x64-smp-investigation.md` |
| Azure StorVSP absent-LUN inquiry length | `storvsp-synthetic-scsi-and-optical.md` |
| Azure StorVSP SCSI inquiry identity | `storvsp-synthetic-scsi-and-optical.md` |
| Azure synthetic disk mode pages | `storvsp-synthetic-scsi-and-optical.md` |
| Azure synthetic disk zero-length I/O | `storvsp-synthetic-scsi-and-optical.md` |
| Azure synthetic network success counters | `netvsp-rndis-synthetic-nic.md` |
| Azure synthetic storage multi-range UNMAP | `storvsp-synthetic-scsi-and-optical.md` |
| Azure synthetic-disk informational exceptions | `storvsp-synthetic-scsi-and-optical.md` |
| Azure worker channel shutdown ordering | `tcg-dma-coherency-and-mediated-dma.md`, `azure-x64-msvm-firmware-and-runner.md` |
| Azure x64 ACPI power-management timer | `azure-x64-smp-investigation.md` |
| Azure x64 AP hypercall pump request | `azure-x64-smp-investigation.md` |
| Azure x64 concurrent network reopen diagnostic | `netvsp-rndis-synthetic-nic.md` |
| Azure x64 diagnostic VP-assist pages | `azure-x64-smp-investigation.md`, `tcg-hyperv-cpu-synic-and-timers.md` |
| Azure x64 direct MSI diagnostic | `vfio-user-transport-and-external-msi.md`, `azure-x64-smp-investigation.md` |
| Azure x64 disposable resource disk | `storvsp-synthetic-scsi-and-optical.md` |
| Azure x64 FAT32 EFI architecture advisory | `runner-lifecycle-images-and-reporting.md` |
| Azure x64 firmware processor topology prerequisite | `azure-x64-smp-investigation.md` |
| Azure x64 gated shared-RAM atomics | `azure-x64-smp-investigation.md` |
| Azure x64 GPE register subset and storage trace | `azure-x64-smp-investigation.md` |
| Azure x64 hypercall marker publication | `tcg-hyperv-cpu-synic-and-timers.md`, `azure-x64-smp-investigation.md` |
| Azure x64 idle-injection correlation | `azure-x64-smp-investigation.md`, `nitro-lapic-handoff-and-uefi-chainloader.md`, `provider-hardware-selection-and-boot-matrix.md`, `runner-lifecycle-images-and-reporting.md` |
| Azure x64 independent single-vCPU worker | `azure-x64-msvm-firmware-and-runner.md` |
| Azure x64 interrupt and shared-memory investigation | `azure-x64-smp-investigation.md` |
| Azure x64 KVP acknowledgement probe | `hyperv-integration-services.md` |
| Azure x64 KVP offer | `hyperv-integration-services.md` |
| Azure x64 Linux initramfs diagnostic | `azure-x64-smp-investigation.md` |
| Azure x64 Linux secondary SynIC trace | `azure-x64-smp-investigation.md` |
| Azure x64 Linux SMP fixture correction and controls | `azure-x64-smp-investigation.md` |
| Azure x64 live boot correlation | `azure-x64-smp-investigation.md` |
| Azure x64 network failure propagation | `runner-lifecycle-images-and-reporting.md`, `netvsp-rndis-synthetic-nic.md` |
| Azure x64 overlay collision validation | `azure-x64-msvm-firmware-and-runner.md` |
| Azure x64 OVF media and cloud-init | `provider-metadata-dns-and-provisioning.md`, `azure-x64-msvm-firmware-and-runner.md` |
| Azure x64 pending-interrupt wakeup follow-up | `azure-x64-smp-investigation.md` |
| Azure x64 runner failure reporting | `runner-lifecycle-images-and-reporting.md`, `azure-x64-msvm-firmware-and-runner.md` |
| Azure x64 secondary CPUID handling | `azure-x64-smp-investigation.md` |
| Azure x64 secondary interrupt retry notification | `azure-x64-smp-investigation.md` |
| Azure x64 secondary pump recheck | `azure-x64-smp-investigation.md` |
| Azure x64 secondary synthetic-timer forwarding | `azure-x64-smp-investigation.md` |
| Azure x64 secondary-CPU interrupt and pumping controls | `azure-x64-smp-investigation.md` |
| Azure x64 secondary-CPU reference-clock handling | `azure-x64-smp-investigation.md` |
| Azure x64 secondary-processor hypercall probe | `azure-x64-smp-investigation.md` |
| Azure x64 SMP control with verified amd64 image | `azure-x64-smp-investigation.md` |
| Azure x64 StorVSP discard | `storvsp-synthetic-scsi-and-optical.md` |
| Azure x64 synthetic NIC interface restart | `netvsp-rndis-synthetic-nic.md` |
| Azure x64 synthetic OS-disk discard evidence | `storvsp-synthetic-scsi-and-optical.md` |
| Azure x64 TCG artifact bundle | `azure-x64-msvm-firmware-and-runner.md` |
| Azure x64 time synchronization | `hyperv-integration-services.md` |
| Azure x64 timeout trace and two-vCPU follow-up | `azure-x64-smp-investigation.md` |
| Azure x64 two-vCPU ACPI discovery experiment | `azure-x64-smp-investigation.md` |
| Azure x64 two-vCPU firmware exploration | `azure-x64-smp-investigation.md` |
| Azure x86 EFI boot-services handoff | `azure-x64-msvm-firmware-and-runner.md` |
| Azure x86 firmware disk-image probe | `azure-x64-msvm-firmware-and-runner.md` |
| Azure x86 firmware Hyper-V feature boundary | `azure-x64-msvm-firmware-and-runner.md` |
| Azure x86 firmware memory-size control | `azure-x64-msvm-firmware-and-runner.md` |
| Azure x86 firmware native service boundary | `azure-x64-msvm-firmware-and-runner.md` |
| Azure x86 firmware StorVSP read under TCG | `azure-x64-msvm-firmware-and-runner.md` |
| Azure x86 firmware timer expiration probe | `azure-x64-msvm-firmware-and-runner.md` |
| Azure x86 firmware timer interrupt probe | `azure-x64-msvm-firmware-and-runner.md` |
| Azure x86 MSVM firmware prerequisites | `azure-x64-msvm-firmware-and-runner.md` |
| Azure x86 SEC firmware layout validation | `azure-x64-msvm-firmware-and-runner.md` |
| Azure x86 SEC with preinitialized test MTRRs | `azure-x64-msvm-firmware-and-runner.md` |
| Azure x86 TCG firmware-port instruction probe | `azure-x64-msvm-firmware-and-runner.md` |
| Azure x86 TCG MSVM SEC handoff diagnostic | `azure-x64-msvm-firmware-and-runner.md` |
| Bazel-built main CLI | `runner-lifecycle-images-and-reporting.md` |
| Bazel-built x64 VMBus diagnostic plugin | `azure-x64-msvm-firmware-and-runner.md` |
| Bounded 64-bit Nitro ICR experiment | `nitro-lapic-handoff-and-uefi-chainloader.md` |
| Bounded AP-to-BSP idle wakeup | `azure-x64-smp-investigation.md` |
| Bounded TCG idle-callback experiment | `tcg-hyperv-cpu-synic-and-timers.md` |
| Chainloader-triggered Nitro APIC interception experiment | `nitro-lapic-handoff-and-uefi-chainloader.md` |
| Combined Nitro EBS and ENA provisioning | `provider-metadata-dns-and-provisioning.md`, `nitro-ena-device.md`, `nitro-ebs-nvme-device.md` |
| Complete plugin fatal messages | `vmbus-core-channel-lifetime-and-plugin.md` |
| Complete supported GCE SCSI device identifiers | `gce-storage-identity-and-nvme.md` |
| Concurrent EBS queue I/O | `nitro-ebs-nvme-device.md` |
| Concurrent mediated DMA failure fence | `tcg-dma-coherency-and-mediated-dma.md` |
| Configurable GCE Persistent Disk name | `gce-storage-identity-and-nvme.md`, `provider-metadata-dns-and-provisioning.md` |
| Configurable Nitro EBS root volume ID | `nitro-ebs-nvme-device.md`, `provider-metadata-dns-and-provisioning.md` |
| Controlled Nitro UEFI handoff policy | `nitro-lapic-handoff-and-uefi-chainloader.md` |
| Copy-on-write preparation for raw Azure images | `runner-lifecycle-images-and-reporting.md` |
| Correlated AP-deferred interrupt trace | `azure-x64-smp-investigation.md` |
| Correlated no-device SMP interrupt trace | `azure-x64-smp-investigation.md` |
| CPU-scaled independent gVNIC queues | `gce-gvnic-device.md` |
| Current Azure guest recheck | `azure-x64-smp-investigation.md` |
| Current GCE two-vCPU reboot recheck | `provider-hardware-selection-and-boot-matrix.md` |
| Deadline-aware TCG diagnostic pump | `tcg-hyperv-cpu-synic-and-timers.md` |
| Deferred external MSI acknowledgement | `vfio-user-transport-and-external-msi.md` |
| Deferred synthetic-MSI experiment | `azure-x64-smp-investigation.md` |
| Direct-buffer overlay alias guard | `vmbus-core-channel-lifetime-and-plugin.md` |
| Disposable guest disk capacity | `runner-lifecycle-images-and-reporting.md`, `azure-x64-msvm-firmware-and-runner.md` |
| Early Azure x64 image advisory | `runner-lifecycle-images-and-reporting.md` |
| EBS firmware-slot log and ARM64 reboot | `nitro-ebs-nvme-device.md` |
| EBS no-volatile-cache completion | `nitro-ebs-nvme-device.md` |
| EBS shutdown and reprovisioning | `nitro-ebs-nvme-device.md`, `provider-metadata-dns-and-provisioning.md` |
| EC2 and GCE UEFI provider boots | `provider-hardware-selection-and-boot-matrix.md` |
| EC2 ENA eight-queue support | `nitro-ena-device.md` |
| EC2 ENA jumbo MTU | `nitro-ena-device.md` |
| EC2 link-local DNS endpoint | `provider-metadata-dns-and-provisioning.md` |
| EC2 NetBSD serial-console test | `provider-hardware-selection-and-boot-matrix.md`, `runner-lifecycle-images-and-reporting.md` |
| EC2/GCE shared DMA writer deadline | `tcg-dma-coherency-and-mediated-dma.md` |
| EFI architecture diagnosis for Azure x64 | `runner-lifecycle-images-and-reporting.md`, `azure-x64-smp-investigation.md` |
| EFI-only GPT validation | `azure-arm64-kvm-and-tcg.md` |
| ENA admin queue alignment and smokedegg guest | `nitro-ena-device.md` |
| ENA completion retry | `nitro-ena-device.md` |
| ENA completion-ring placement | `nitro-ena-device.md` |
| ENA ECN TCP segmentation | `nitro-ena-device.md` |
| ENA mediated-DMA prerequisite | `tcg-dma-coherency-and-mediated-dma.md` |
| ENA rejected-send retry | `nitro-ena-device.md` |
| ENA transmit scheduling across queues | `nitro-ena-device.md` |
| Experimental AP-side idle pump | `azure-x64-smp-investigation.md` |
| Experimental authenticated Azure x64 provisioning verification | `provider-metadata-dns-and-provisioning.md`, `azure-x64-msvm-firmware-and-runner.md` |
| Experimental Azure x64 serial command | `azure-x64-msvm-firmware-and-runner.md` |
| Experimental GCE NVMe persistent disk | `gce-storage-identity-and-nvme.md`, `tcg-dma-coherency-and-mediated-dma.md` |
| Experimental PCI root alongside VMBus | `azure-x64-msvm-firmware-and-runner.md` |
| Experimental shared-memory VMBus bulk I/O | `vmbus-core-channel-lifetime-and-plugin.md` |
| Experimental UEFI ExitBootServices wrapper | `nitro-lapic-handoff-and-uefi-chainloader.md` |
| Explicit legacy GCE networking with provider hardware | `gce-gvnic-device.md`, `provider-hardware-selection-and-boot-matrix.md` |
| Explicit vfio-user interrupt masks | `vfio-user-transport-and-external-msi.md` |
| External idle-wake experiment | `azure-x64-smp-investigation.md` |
| External interrupt delivery with verified amd64 guest | `azure-x64-smp-investigation.md` |
| External MSI reassertion diagnostic | `azure-x64-smp-investigation.md` |
| External MSI request publication | `vfio-user-transport-and-external-msi.md` |
| External PCI transport feasibility under TCG | `vfio-user-transport-and-external-msi.md` |
| External programmable MSI endpoint | `vfio-user-transport-and-external-msi.md` |
| First provider milestone | `runner-lifecycle-images-and-reporting.md` |
| Fixed MSI-X routes for the private worker | `vfio-user-transport-and-external-msi.md` |
| Four-GiB Azure x64 TCG memory | `azure-x64-msvm-firmware-and-runner.md` |
| Four-vCPU ARM64 Nitro guest checks | `nitro-ebs-nvme-device.md`, `provider-hardware-selection-and-boot-matrix.md` |
| GCE cached-image reprovisioning | `provider-metadata-dns-and-provisioning.md` |
| GCE guest gVNIC binding diagnostic | `gce-gvnic-device.md` |
| GCE gVNIC page-list guest coverage | `gce-gvnic-device.md` |
| GCE metadata-address DNS | `provider-metadata-dns-and-provisioning.md` |
| GCE SCSI names through 63 characters | `gce-storage-identity-and-nvme.md` |
| GCE startup-script verification across reboot | `provider-metadata-dns-and-provisioning.md` |
| Generic-device two-vCPU control | `azure-x64-smp-investigation.md` |
| Go vfio-user connection | `vfio-user-transport-and-external-msi.md`, `nitro-ena-device.md`, `nitro-ebs-nvme-device.md` |
| Go-bridged interleaved interrupt control | `azure-x64-smp-investigation.md` |
| GPADL and overlay alias guard | `vmbus-core-channel-lifetime-and-plugin.md` |
| Guest synthetic-timer capability diagnostic | `azure-x64-smp-investigation.md` |
| Guest task dump during the Azure x64 SMP stall | `azure-x64-smp-investigation.md` |
| Guest track-request trace | `storvsp-synthetic-scsi-and-optical.md` |
| Guest-gated deferred MSI diagnostic | `azure-x64-smp-investigation.md` |
| Guest-neutral x64 firmware diagnostic | `azure-x64-msvm-firmware-and-runner.md` |
| gVNIC link change notification | `gce-gvnic-device.md` |
| gVNIC mediated-DMA prerequisite | `tcg-dma-coherency-and-mediated-dma.md` |
| gVNIC partially published transmit chains | `gce-gvnic-device.md` |
| gVNIC queue discovery with limited page budgets | `gce-gvnic-device.md` |
| gVNIC receive-ring page-budget follow-up | `gce-gvnic-device.md` |
| gVNIC rejected-send retry | `gce-gvnic-device.md` |
| gVNIC scheduling after partial TSO | `gce-gvnic-device.md` |
| Heartbeat retry after a lost response | `vmbus-core-channel-lifetime-and-plugin.md` |
| HLT polling and interrupt-return diagnostic | `azure-x64-smp-investigation.md` |
| Host memory callbacks during x64 overlay transitions | `azure-x64-msvm-firmware-and-runner.md` |
| Host-driven synthetic timer pump | `tcg-hyperv-cpu-synic-and-timers.md` |
| Idle poll before synthetic interrupt control | `azure-x64-smp-investigation.md` |
| Implementation checklist | `provider-hardware-selection-and-boot-matrix.md` |
| Independent EBS and ENA same-instance reboot | `nitro-ebs-nvme-device.md`, `nitro-ena-device.md` |
| Independent EBS controller reset interrupt | `nitro-ebs-nvme-device.md` |
| Independent EBS Dataset Management | `nitro-ebs-nvme-device.md` |
| Independent EBS MSI-X vectors | `nitro-ebs-nvme-device.md` |
| Independent EBS per-queue guest I/O | `nitro-ebs-nvme-device.md` |
| Independent EBS queue negotiation | `nitro-ebs-nvme-device.md` |
| Independent EBS vendor performance statistics | `nitro-ebs-nvme-device.md` |
| Independent EBS volatile write cache | `nitro-ebs-nvme-device.md` |
| Independent EBS Write Zeroes | `nitro-ebs-nvme-device.md` |
| Independent EBS Write Zeroes deallocation | `nitro-ebs-nvme-device.md` |
| Independent ENA receive across reset | `nitro-ena-device.md` |
| Independent ENA receive-drop accounting | `nitro-ena-device.md` |
| Independent ENA reset and queued packets | `nitro-ena-device.md` |
| Independent endpoint MSI-X retained pending bits | `vfio-user-transport-and-external-msi.md` |
| Independent gVNIC control endpoint | `gce-gvnic-device.md` |
| Independent gVNIC jumbo guest traffic | `gce-gvnic-device.md` |
| Independent gVNIC network endpoint | `gce-gvnic-device.md` |
| Independent gVNIC no-buffer accounting | `gce-gvnic-device.md` |
| Independent gVNIC reboot and reprovisioning | `gce-gvnic-device.md` |
| Independent gVNIC receive error handling | `gce-gvnic-device.md` |
| Independent gVNIC receive reset boundary | `gce-gvnic-device.md` |
| Independent gVNIC receive-queue traffic | `gce-gvnic-device.md` |
| Independent gVNIC reset and queued packets | `gce-gvnic-device.md` |
| Independent gVNIC statistics registration identity | `gce-gvnic-device.md` |
| Independent gVNIC transmit-queue traffic | `gce-gvnic-device.md` |
| Interleaved BSP and AP interrupt control | `azure-x64-smp-investigation.md` |
| Interrupt instruction-boundary controls | `azure-x64-smp-investigation.md` |
| Isolate the delayed idle ARP probe | `netvsp-rndis-synthetic-nic.md` |
| KVM ARM64 host-timer vCPU adapter | `azure-arm64-kvm-and-tcg.md`, `tcg-hyperv-cpu-synic-and-timers.md` |
| KVM registered-memory remapping experiment | `azure-arm64-kvm-and-tcg.md` |
| Lazy synthetic timers | `tcg-hyperv-cpu-synic-and-timers.md` |
| Linux ENA concurrent TCP and TSO | `nitro-ena-device.md` |
| Linux gVNIC concurrent TCP and TSO | `gce-gvnic-device.md` |
| Linux MSVM root-disk I/O and heartbeat check | `azure-x64-msvm-firmware-and-runner.md` |
| Linux SMP boot without optical media | `azure-x64-smp-investigation.md` |
| Linux x64 MSVM firmware and StorVSP boot | `azure-x64-msvm-firmware-and-runner.md` |
| Linux x86 TCG StorVSP read/write experiment | `storvsp-synthetic-scsi-and-optical.md` |
| Linux x86 TCG StorVSP root experiment | `storvsp-synthetic-scsi-and-optical.md` |
| Linux x86 TCG VMBus diagnostic | `tcg-hyperv-cpu-synic-and-timers.md` |
| Longer idle-pump comparison | `azure-x64-smp-investigation.md` |
| Masked local-timer interrupt control | `azure-x64-smp-investigation.md` |
| Mediated EC2 EBS and ENA | `tcg-dma-coherency-and-mediated-dma.md` |
| Mediated unmap request validation | `tcg-dma-coherency-and-mediated-dma.md` |
| Mixed local-timer and synthetic-interrupt control | `azure-x64-smp-investigation.md` |
| MSVM architectural SynIC reset control | `tcg-hyperv-cpu-synic-and-timers.md` |
| Multi-range VMBus GPADLs | `vmbus-core-channel-lifetime-and-plugin.md` |
| Native GCE guest-agent reboot verification | `provider-metadata-dns-and-provisioning.md` |
| Native synthetic timer pump bridge | `tcg-hyperv-cpu-synic-and-timers.md` |
| Nested NMI during x2APIC diagnostic redirection | `tcg-hyperv-cpu-synic-and-timers.md` |
| NetBSD 11.1 Azure ARM64 installer diagnosis | `azure-arm64-kvm-and-tcg.md` |
| NetBSD 11.1 Azure TCG VMBus live-image check | `azure-x64-msvm-firmware-and-runner.md` |
| NetBSD 11.1 combined EC2 ENA jumbo and TCP workload | `nitro-ena-device.md` |
| NetBSD 11.1 EC2 and GCE TCG live-image checks | `provider-hardware-selection-and-boot-matrix.md` |
| NetBSD 11.1 installer through StorVSP | `storvsp-synthetic-scsi-and-optical.md`, `azure-x64-msvm-firmware-and-runner.md` |
| NetBSD 11.1 live boot from MSVM synthetic devices | `azure-x64-msvm-firmware-and-runner.md` |
| NetBSD 11.1 MSVM firmware with synthetic networking | `azure-x64-msvm-firmware-and-runner.md` |
| NetBSD 11.1 Nitro-like handoff SMP control | `nitro-lapic-handoff-and-uefi-chainloader.md` |
| NetBSD 11.1 x86 through MSVM firmware | `azure-x64-msvm-firmware-and-runner.md` |
| NetBSD ARM64 Azure serial diagnosis in structured results | `runner-lifecycle-images-and-reporting.md`, `azure-arm64-kvm-and-tcg.md` |
| NetBSD ARM64 Azure synthetic boot guest support | `azure-arm64-kvm-and-tcg.md` |
| NetBSD ARM64 Azure-profile NVMe boot check | `azure-arm64-kvm-and-tcg.md` |
| NetBSD ARM64 embedded kernel configuration | `azure-arm64-kvm-and-tcg.md` |
| NetBSD Azure VMBus reboot recheck | `provider-hardware-selection-and-boot-matrix.md`, `azure-x64-msvm-firmware-and-runner.md` |
| NetBSD boot through the Nitro UEFI handoff | `nitro-lapic-handoff-and-uefi-chainloader.md` |
| NetBSD GCE disk and metadata check | `gce-storage-identity-and-nvme.md`, `provider-metadata-dns-and-provisioning.md` |
| NetBSD GCE metadata after reboot | `provider-metadata-dns-and-provisioning.md`, `provider-hardware-selection-and-boot-matrix.md` |
| NetBSD gVNIC attachment diagnostic | `gce-gvnic-device.md` |
| NetBSD independent EBS/ENA restart coverage | `nitro-ena-device.md`, `nitro-ebs-nvme-device.md` |
| NetBSD MSVM root-disk I/O and heartbeat check | `azure-x64-msvm-firmware-and-runner.md` |
| NetBSD MSVM synthetic-network metadata check | `azure-x64-msvm-firmware-and-runner.md` |
| NetBSD Nitro APIC startup observation | `nitro-lapic-handoff-and-uefi-chainloader.md` |
| NetBSD TCG heartbeat polling experiment | `hyperv-integration-services.md` |
| NetBSD VMBus restart echo diagnosis | `vmbus-core-channel-lifetime-and-plugin.md`, `netvsp-rndis-synthetic-nic.md` |
| NetBSD VMBus root with guest metadata verification | `azure-x64-msvm-firmware-and-runner.md` |
| NetBSD x86 TCG NetVSP experiment | `netvsp-rndis-synthetic-nic.md` |
| NetBSD x86 TCG StorVSP experiment | `storvsp-synthetic-scsi-and-optical.md` |
| NetBSD x86 TCG StorVSP root experiment | `storvsp-synthetic-scsi-and-optical.md` |
| NetVSP completion at the request-queue limit | `netvsp-rndis-synthetic-nic.md` |
| NetVSP HALT with occupied receive slots | `netvsp-rndis-synthetic-nic.md` |
| NetVSP idle-wait disconnect handling | `netvsp-rndis-synthetic-nic.md` |
| NetVSP output at the work-pass limit | `netvsp-rndis-synthetic-nic.md`, `azure-x64-smp-investigation.md` |
| NetVSP oversized receive frames | `netvsp-rndis-synthetic-nic.md` |
| NetVSP retryable session teardown | `netvsp-rndis-synthetic-nic.md` |
| Nitro BSP LAPIC trace and controlled ICR experiment | `nitro-lapic-handoff-and-uefi-chainloader.md` |
| Nitro direct-offset APIC instruction fixture | `nitro-lapic-handoff-and-uefi-chainloader.md` |
| Nitro disabled-BSP fixed interrupt fixture | `nitro-lapic-handoff-and-uefi-chainloader.md` |
| Nitro EBS block-device metadata consistency | `nitro-ebs-nvme-device.md`, `provider-metadata-dns-and-provisioning.md` |
| Nitro EBS Identify from an authenticated guest | `nitro-ebs-nvme-device.md` |
| Nitro ENA and GCE device milestones | `nitro-lapic-handoff-and-uefi-chainloader.md`, `nitro-ena-device.md`, `gce-gvnic-device.md`, `tcg-hyperv-cpu-synic-and-timers.md` |
| Nitro fixture ICR readback lifetime | `nitro-lapic-handoff-and-uefi-chainloader.md` |
| Nitro UEFI staging on legacy MBR disks | `nitro-lapic-handoff-and-uefi-chainloader.md` |
| Nitro UEFI vendor loader paths | `nitro-lapic-handoff-and-uefi-chainloader.md` |
| No-NetVSP SMP interrupt snapshot | `azure-x64-smp-investigation.md` |
| NVMe boot with a synthetic resource disk | `azure-x64-msvm-firmware-and-runner.md`, `storvsp-synthetic-scsi-and-optical.md` |
| Offline EC2 and GCE provider disk boots | `provider-hardware-selection-and-boot-matrix.md` |
| One-GiB x64 MSVM firmware diagnostic | `azure-x64-msvm-firmware-and-runner.md` |
| One-shot synthetic timer expiration state | `tcg-hyperv-cpu-synic-and-timers.md` |
| Ordered serial steps in the CLI | `runner-lifecycle-images-and-reporting.md` |
| Overlay rollback failure handling | `azure-x64-msvm-firmware-and-runner.md` |
| Partial-page VMBus GPADL buffers | `vmbus-core-channel-lifetime-and-plugin.md` |
| PLAN.md status snapshot | `provider-hardware-selection-and-boot-matrix.md` |
| Plugin bundle transport capability | `azure-x64-msvm-firmware-and-runner.md` |
| Post-serial guest network verification | `runner-lifecycle-images-and-reporting.md` |
| Private Azure worker mediated writes | `tcg-dma-coherency-and-mediated-dma.md` |
| Private MSI-X BAR reservation | `vfio-user-transport-and-external-msi.md` |
| Private MSI-X readback and expander experiment | `vfio-user-transport-and-external-msi.md` |
| Private MSI-X route rechecks and shutdown ordering | `vfio-user-transport-and-external-msi.md` |
| Private Q35 ECAM interrupt experiment | `vfio-user-transport-and-external-msi.md` |
| Private x64 worker and external MSI experiment | `vfio-user-transport-and-external-msi.md`, `azure-x64-msvm-firmware-and-runner.md` |
| Provider hardware selection in the QEMU runner | `provider-hardware-selection-and-boot-matrix.md` |
| Provider receive reset boundary | `nitro-ena-device.md`, `gce-gvnic-device.md` |
| Provider-device capability preflight | `provider-hardware-selection-and-boot-matrix.md` |
| Published Azure x64 firmware build | `azure-x64-msvm-firmware-and-runner.md` |
| Q35 ECAM motherboard reservation | `vfio-user-transport-and-external-msi.md` |
| Q35 NVMe at 1 GiB | `azure-x64-msvm-firmware-and-runner.md` |
| Q35 NVMe at 6 GiB | `azure-x64-msvm-firmware-and-runner.md` |
| Q35 NVMe at 8 GiB | `azure-x64-msvm-firmware-and-runner.md` |
| Q35 split memory experiment | `azure-x64-msvm-firmware-and-runner.md` |
| QEMU ENA multi-queue scheduling regression | `nitro-ena-device.md` |
| QEMU gVNIC partial-TSO scheduling regression | `gce-gvnic-device.md` |
| Rebuilt Bazel QEMU plugin host | `azure-x64-msvm-firmware-and-runner.md` |
| Recovered later progress notes | `vmbus-core-channel-lifetime-and-plugin.md`, `netvsp-rndis-synthetic-nic.md`, `tcg-hyperv-cpu-synic-and-timers.md` |
| Repeated gVNIC send rejection | `gce-gvnic-device.md` |
| Reusable synthetic timer wake calculation | `tcg-hyperv-cpu-synic-and-timers.md` |
| Reusable x64 firmware configuration | `azure-x64-msvm-firmware-and-runner.md` |
| RNDIS initialization version negotiation | `netvsp-rndis-synthetic-nic.md` |
| Secondary VP partition-wide MSR writes | `azure-x64-smp-investigation.md` |
| Secondary-vCPU partition-wide MSR reads | `azure-x64-smp-investigation.md` |
| Separate UEFI loader handoff and real Linux guest | `nitro-lapic-handoff-and-uefi-chainloader.md` |
| Shared-RAM initramfs capture | `azure-x64-smp-investigation.md` |
| Single-thread TCG idle comparison | `azure-x64-smp-investigation.md` |
| Standalone VHDX image support | `runner-lifecycle-images-and-reporting.md` |
| StorVSP 4 KiB logical-sector foundation | `storvsp-synthetic-scsi-and-optical.md` |
| StorVSP completion at the work-pass limit | `storvsp-synthetic-scsi-and-optical.md`, `azure-x64-smp-investigation.md` |
| StorVSP SCSI control mode page | `storvsp-synthetic-scsi-and-optical.md` |
| StorVSP WRITE(12) | `storvsp-synthetic-scsi-and-optical.md` |
| Sustained Azure x64 VMBus activity | `hyperv-integration-services.md`, `azure-x64-msvm-firmware-and-runner.md` |
| Sustained EC2 ENA keepalives | `nitro-ena-device.md` |
| Sustained GCE guest networking | `gce-gvnic-device.md` |
| Sustained synthetic interrupt control | `azure-x64-smp-investigation.md` |
| Synchronized Go-bridge overlap experiment | `azure-x64-smp-investigation.md` |
| Synthetic timer scheduling boundary | `tcg-hyperv-cpu-synic-and-timers.md` |
| TCG CPU and SynIC milestone | `tcg-hyperv-cpu-synic-and-timers.md` |
| TCG diagnostic network readiness | `netvsp-rndis-synthetic-nic.md` |
| TCG guest boot matrix | `provider-hardware-selection-and-boot-matrix.md` |
| Three-GiB Azure x64 TCG memory | `azure-x64-msvm-firmware-and-runner.md` |
| Timer-aware Azure TCG idle wait | `tcg-hyperv-cpu-synic-and-timers.md` |
| Two-GiB Azure x64 TCG memory | `azure-x64-msvm-firmware-and-runner.md` |
| Two-vCPU Azure boot after work-pass fixes | `azure-x64-smp-investigation.md` |
| Ubuntu ARM64 Azure diagnostic and KVP | `azure-arm64-kvm-and-tcg.md`, `hyperv-integration-services.md` |
| Ubuntu ARM64 TCG provisioning investigation | `azure-arm64-kvm-and-tcg.md`, `provider-metadata-dns-and-provisioning.md` |
| Ubuntu Azure x64 cloud image | `provider-metadata-dns-and-provisioning.md`, `azure-x64-msvm-firmware-and-runner.md` |
| Unmodified NetBSD ARM64 image with Azure NVMe fallback | `azure-arm64-kvm-and-tcg.md` |
| Verified-amd64 SMP interrupt snapshot | `azure-x64-smp-investigation.md` |
| Versioned native NetVSP frame limit | `netvsp-rndis-synthetic-nic.md` |
| VMBus close under control-queue backpressure | `vmbus-core-channel-lifetime-and-plugin.md` |
| VMBus heartbeat during blocked control delivery | `vmbus-core-channel-lifetime-and-plugin.md` |
| VMBus open reply receipt ordering | `vmbus-core-channel-lifetime-and-plugin.md` |
| VMBus plugin failure handling | `vmbus-core-channel-lifetime-and-plugin.md` |
| VMBus service progress with blocked control delivery | `vmbus-core-channel-lifetime-and-plugin.md` |
| Wake-only comparison | `azure-x64-smp-investigation.md` |
| Wall-clock timer host for Go frontends | `tcg-hyperv-cpu-synic-and-timers.md` |
| x2APIC AutoEOI retry | `tcg-hyperv-cpu-synic-and-timers.md`, `azure-x64-smp-investigation.md` |
| x64 NetVSP version-1 receive capacity | `netvsp-rndis-synthetic-nic.md` |
| x86 TCG shared-memory code coherency control | `tcg-dma-coherency-and-mediated-dma.md` |
| x86 TCG x2APIC AutoEOI experiment | `tcg-hyperv-cpu-synic-and-timers.md` |

### Synthesis documents

| Synthesis Document | Consolidates |
|--------------------|--------------|
| `development-history-synthesis.md` | The whole removed journal, coarsely and in topic order; overlaps every source topic document |

No source topic document has yet been folded into a `deep-sleep` synthesis;
all 18 remain standalone source documents.

See [LTM/INDEX.md](LTM/INDEX.md) for the full index.

## 2026-11-29 — distill-memories into canonical docs

Promoted durable LTM knowledge into the canonical agent docs:

- `OVERVIEW.md`: provider-hardware pairing, Azure runner scopes, NetBSD
  driver gaps, and documentation map wording.
- `ARCHITECTURE.md`: a "Runner invariants" subsection, the fixture DNS and
  MTU table, `--provider-hardware` defaults and identity mapping, four device
  transports with vfio-user and mediated-DMA invariants, a new "VMBus,
  Hyper-V, and the Azure Runners" section and a "Nitro Handoff Compatibility"
  section.
- `QUALITY_GATE.md`: layered integration-service claims, the regression vs.
  edge-condition distinction, image-identity recording, qtest diagnostic
  limits, disclosed fixture inputs, and permitted reference sources.

## 2026-11-29 — codebase review

A read-only review of all non-test source, split into seven slices reviewed
in parallel:

- VMBus core and services
- SynIC, Hyper-V CPU and the ARM64 KVM frontend
- Nitro devices
- gVNIC and vfio-user
- QEMU runner, CLI and images
- Azure x64 runner, its c-archive and the VMBus TCG bridge
- network, providers, verification and C shims

Reviewers traced each candidate through its call path and dropped anything an
earlier check prevents or that LTM/TODO already documents. I re-checked the
high and medium findings against the code. Reproducers and fuzz harnesses
live under `.agents-workspace/tmp/review-*/`, outside version control.

Scope:

- No repository file was changed, and no Bazel, QEMU or guest integration
  test ran.
- `go vet` and unit tests passed on every reviewed package, with `-race` on
  most.
- Fuzzing of ENA registers and data path, PRP resolution and NVMe commands
  ran about six minutes in total and found no failure.
- The C fixtures under `internal/qemu/testdata`, other than
  `tcg_plugin_vmbus_probe.c`, were only skimmed.

Nothing critical turned up. No path writes to the user's source image or
firmware templates. Guest-controlled ring, GPA-direct, GPADL, SCSI CDB, NVMe
PRP and command, ENA descriptor and TSO, gVNIC QPL and descriptor, and
vfio-user message parsing is bounded. Network isolation holds: no forwarding
or default route, profile-scoped endpoints, and SSH forwarding bound only to
loopback. SSH host keys are pinned after first contact, and IMDS/metadata
handlers bound their tokens, waiters and bodies.

High:

- SSH "none" authentication can produce a false pass. `internal/verify`
  offers only `ssh.PublicKeys`, but x/crypto tries `none` first. A guest
  sshd that accepts it, such as one with an empty-password account, gets
  `ssh-key-delivery` Passed without the ephemeral key being offered. This
  was reproduced with an x/crypto test server.

Medium, results confirmed by trace and most reproduced:

- The VMBus TCG bridge handles firmware-port I/O without a privilege check
  and selects it by virtual address.
- Guest firmware-log text can forge the runner's KVP, S5 and shutdown
  evidence markers, which are matched as substrings. Combined with the
  previous finding, user-mode guest code could forge a `--verify-kvp` or
  `--verify-shutdown` pass.
- Runner-created reboot and capture disks are format-probed by `qemu-img`,
  so a guest-written header changes the next boot's format and size.
- Time-sync and shutdown timeouts are evaluated before an already-queued
  reply is read, and the timeout fails the whole VMBus adapter.
- A NetVSP receive-buffer revoke with outstanding indications fails the
  whole adapter.
- QEMU is not tied to pouf's lifetime (no process group or parent-death
  signal), and Ctrl-C can be misclassified as Failed or as exit 0.
- On ARM64 KVM, an undeliverable SINT vector faults SynIC permanently, so
  `Partition.Reset` never succeeds and the runner skips cleanup of its temp
  directory and private disk copy.

Low:

- Runner and reporting:
  - fixed 30 s post-run digest limit
  - a report can be `passed` next to an error
  - firmware inputs are not digested, contrary to `ARCHITECTURE.md`
  - the VHDX Required flag is ignored
  - a single QMP timeout is fatal
  - Azure ARM64 EFI preparation uses a hard-coded `/tmp`
  - an endpoint error just before QEMU exits is dropped
  - off-subnet guest packets fail the network
- Nitro:
  - the ENA C ABI and C shim assume 8 queue IDs instead of 16
  - a runt TX frame kills the vfio-user ENA endpoint
  - Identify for an invalid NSID returns success
- GCE:
  - an undersized stats region kills the gVNIC endpoint
  - the gVNIC control peer has no request backpressure
  - GCE metadata reports MTU 1500
- Azure / VMBus:
  - the plugin's instruction-site records grow toward a fatal cap
  - bundle digests are check-then-use
  - a reopen accepts a GPADL pending teardown
  - an unanswered KVP request blocks the queue
  - `docs/VMBUS.md` misstates late heartbeat replies
  - ARM64 recoverable rejections are fatal
  - the patched-QEMU PostMessage handler fetches guest memory twice
- DMA: the mediated guard fences any active write on an unrelated unmap.

All 30 findings are tracked in `TODO.md` with a `(review: <severity>)` tag
and this section as their source. The ones that can produce a false pass
are `ssh-none-auth-false-pass`, `plugin-log-marker-forgery` (together with
`plugin-firmware-io-privilege`), `report-status-with-error` and
`endpoint-error-before-exit`.

## 2026-11-29 — tackle-todos: code-review fixes

### Scope

Resolved the 31 actionable items from the 2026-11-29 codebase review (30
findings plus `readme-ena-queue-pair-claim`):

- Seven parallel agents worked on disjoint file sets. Each confirmed its
  finding against current code, then added a regression test that it checked
  fails without the fix.
- No `TODO`/`FIXME` comments exist in `cmd/`, `internal/` or `contrib/`.
- The 65 deferred items (42 guest-run, 23 design) were not attempted.
- The consolidated list is in `.agents-workspace/tmp/consolidated-todos.md`.

### Verification

Go gate:

- `gofmt -l cmd internal` printed nothing.
- `go vet ./...` and `go test ./...` passed, and each unit ran `-race` on its
  packages.

Bazel:

- 28 test targets passed, including `//:vmbus_tests`, the ENA/gVNIC ABI
  harnesses and `tcg_plugin_device_backends_test`.
- `TestControlPeerBackpressureSurvivesPostedBurst` failed 1 of 4 runs under
  the Bazel sandbox. The cause was kernel socket-buffer dependence in the
  test, not an endpoint defect. The test was made deterministic and then
  passed 10 of 10 runs.
- Built: `//:vmbus_tcg_probe`, `//:msvm_x64_tcg_bundle`,
  `//contrib/qemu:qemu_nitro_tcg` and `//:qemu_hyperv_tcg`.
  - `qemu_nitro_tcg`'s EBS, ENA and gVNIC device probes passed, covering the
    `pouf-ena.c` change.
  - `qemu_hyperv_tcg`'s booted CPU/SynIC probe passed, including SynIC reset
    with a pending message, covering the `pouf-hyperv.c` PostMessage change.

Build environment for the QEMU targets:

- No `bazel` is on `PATH`; the Bazelisk-cached Bazel 8.5.1 binary was used.
- The QEMU builds used the isolated SDK at `/tmp/puffy-qemu-sdk` through
  `--action_env`: `PATH`, `PKG_CONFIG_PATH`, `PKG_CONFIG_SYSROOT_DIR`,
  `QEMU_EXTRA_CFLAGS=-I…/usr/include` and
  `QEMU_EXTRA_LDFLAGS=-L…/usr/lib/aarch64-linux-gnu`.
- The QEMU 8.2.2 builds also needed `PYTHONPATH` for Meson 1.3.2. The QEMU 11
  bundle build must not have it.
- `qemu_hyperv_tcg` also needed `LD_LIBRARY_PATH` pointing to only the
  extracted x86-64 binutils libraries (libbfd, libopcodes, libctf), staged as
  symlinks in `.agents-workspace/tmp/binutils-libs`.

Not run: QEMU guest boots and guest integration tests. Guest-visible
behavior of these fixes is therefore established only by unit, fixture and
device-probe tests.

### Changes by area

Verification and network:

- The verifier detects SSH login without the ephemeral key, for example
  "none" authentication. `ssh-key-delivery` and the reboot, poweroff and
  Azure reopen checks then fail immediately (`ErrKeyNotUsed`).
- Off-subnet guest DNS/DHCP replies are dropped and counted
  (`unroutable_guest_replies`) instead of failing the network.
- DHCP unicasts only to `GuestIP`.

QEMU runner and report:

- QEMU runs in its own process group with `Pdeathsig` (Linux), and a canceled
  run is always inconclusive.
- The post-run digest limit scales with image size.
- A report with an error can no longer be `passed`.
- An endpoint error just before QEMU exits is kept, except a disconnect at a
  normal exit.
- One late QMP reply is tolerated. A persistently slow monitor adds an
  inconclusive `qemu-monitor` check.
- Firmware inputs are digested (`firmware_inputs`, required
  `firmware-unchanged`).
- Azure ARM64 EFI preparation works under the run directory.
- GCE metadata reports the configured MTU.

VMBus services:

- `OpenChannel` rejects a GPADL with a pending teardown or active pins.
- Time sync and shutdown drain queued replies before their deadline, and
  their timeouts no longer fault the adapter. Late replies are validated and
  retired; a power-off timeout is never an acknowledgement.
- A NetVSP receive-buffer revoke with outstanding indications is accepted; it
  abandons them safely.
- A KVP request is abandoned when its caller gives up.
- `docs/VMBUS.md` heartbeat text corrected.

SynIC and Hyper-V CPU:

- `Partition.Reset` removes overlays even after a sink fault.
- The ARM64 KVM frontend rejects SINT vectors its injector cannot deliver
  (`0x50`).
- ARM64 recoverable rejections return Hyper-V statuses (`0x18`, `0x5`).
- The `pouf msvm` runner always removes its private directory, keeping RAM
  mapped when teardown failed.
- `pouf-hyperv.c` routes PostMessage through its own handler table
  (`pouf_hv_set_msg_handler`) with the single validated copy. QEMU's
  production VMBus device stays disabled in that target; enabling it later
  needs a handler registration.

Azure x64 and image:

- `image.InspectFormat` exists, and runner-owned reboot/capture disks are
  inspected as raw. During the coordinator pass, StorVSP raw-disk preparation
  was also switched to re-inspect with the known format, with test
  `TestPrepareRawDiskKeepsInspectedRawFormatDespiteGuestHeader`.
- VHDX rejects unknown Required region and metadata entries.
- The bundle compares the firmware digest with its manifest and loads a
  verified private plugin copy (`plugin_sha256`).
- `pouf msvm-x64` QEMU gets its own process group and `Pdeathsig`.
- Evidence markers match whole lines only, and plugin firmware log text
  carries the `pouf firmware log: ` prefix.
- Plugin firmware-port I/O requires real mode or identity-mapped CPL 0.
- Plugin instruction sites are deduplicated, with an inline fallback when
  the site table is full.

Nitro:

- ENA completion-pending and the C shim flush cover all 16 queue IDs
  through the new `PoufENADoorbellQueue` export.
- TX frames shorter than 14 bytes complete as counted TX drops on both
  transports. The in-process path had the same defect, through the network
  layer's frame check.
- Identify CNS 0 rejects NSIDs other than 1.
- The README ENA probe sentence is corrected.

gVNIC and vfio-user:

- An undersized stats region is skipped and counted.
- The gVNIC control peer always uses request backpressure. Single-socket
  message DMA now fails explicitly; the runner always supplies shared memfd
  RAM for `gvnic-vfio`.
- A mediated write that has not started waits for an unrelated unmap. The
  in-flight fence stays temporal, because the guard cannot map an IOVA lease
  to the guest-physical range that qtest writes.

### Docs and follow-ups

Documentation updated:

- README: report fields and checks, bundle plugin copy, SSH none-auth, ENA
  probe scope.
- `ARCHITECTURE.md` runner invariants.
- `LTM/tcg-dma-coherency-and-mediated-dma.md` fence wording.

Narrower follow-ups were added to `TODO.md`:

- `firmware-digest-chainloader`
- `mediated-endpoint-error-after-exit`
- `ic-timeout-reporting`
- `ena-high-queue-refill-probe`
- `plugin-efi-runtime-port-io`
- `msvmx64-bundle-qemu-digest`

## 2026-11-29 — tackle-todos: full Bazel test sweep

All 33 `tests(//...)` targets passed in one `bazel test` invocation with no
`--action_env` (log: `.agents-workspace/tmp/bazel-alltests.log`). Six of them
ran fresh and 27 came from cache.

- The fresh runs included five targets the earlier tackle-todos batch had not
  covered: `//cmd/pouf:pouf_test`, `//contrib/msvm:firmware_archive_test`,
  `//contrib/msvm:x64_bundle_test`, `//internal/qemu:qemu_test` and
  `//internal/qemu/testdata:arm64_net_backpressure_test`.
- The sixth fresh run was `//internal/gce/gvnicvfio:gvnicvfio_test`, after its
  test became deterministic.

The QEMU target builds recorded in the previous entry were not repeated. No
guest boots were run.

## 2026-11-29 — rename puffy to pouf

The project is now named pouf. This is a clean break: no fallbacks for the
old names. At the user's request, the journal and LTM history were rewritten
along with the code and current docs.

### Scope

- Tracked text files were rewritten `puffy`→`pouf`, `Puffy`→`Pouf`,
  `PUFFY`→`POUF`. That covers:
  - the Go module `pouf`, the Bazel module, `cmd/pouf*` directories, binaries
    and Bazel targets;
  - `POUF_*` environment variables, cgo and C symbols, QEMU device type
    names, and guest markers and paths;
  - `.gitignore`'s `/.pouf/`.
- Fifteen paths were renamed with `git mv`.
- One deliberate exception: the host SDK path `/tmp/puffy-qemu-sdk` stays as
  written, because it names an existing directory.

### Fixed-width fields

The new name is one byte shorter, so fixed-width fields were padded to keep
their size:

- ACPI OEM ID `"POUF  "` (6 bytes) and OEM table ID `"POUFVM  "` (8 bytes)
- FAT OEM name `"POUF    "` and volume label `"POUF EFI   "`
- the Linux ACPI banner marker `"POUF   VMBUS"`
- the NetBSD serial-patch magic `POUFNS01` (8 bytes)

Length-dependent encodings were corrected by hand:

- the RFC 3397 search label `4 pouf` in `internal/network/dhcp.go` and two
  integration-test DNS names;
- `rawdisk_path_test.go`'s prefix slice;
- `strncmp` length 24 in `tcg_plugin_device_backends_test.c`.

### Regenerated fixtures

The regeneration tools were extracted from Ubuntu debs into
`.agents-workspace/tmp/rename-tools`. Before use, they reproduced the
pre-rename fixtures byte for byte. Regenerated:

- the four `.aml` tables, with `iasl` 20230628;
- the three EFI probes, with `nasm` 2.16.01; the 8192 variant uses
  `-DPOUF_HIGH_RAM_8192`;
- the embedded `azure_arm64_acpi_installer.raw.gz`, with native
  `as --defsym POUF_FADT_HV=1` plus `objcopy` and `efidisk.BootDiskARM64`.

`TestAzureARM64InstallerMatchesSource` passes against the new installer.

### Verification

- `gofmt -l` is clean, and `go vet ./...` and `go test ./...` pass.
- All 33 Bazel test targets pass (`.agents-workspace/tmp/bazel-rename-tests.log`).
- No guest boots were run. Integration tests that grep guest output for
  renamed markers are therefore not exercised.
- The QEMU targets were rebuilt from the renamed device sources, with the
  same SDK environment as the tackle-todos entry:
  - `qemu_nitro_tcg`: EBS, ENA and gVNIC probes passed.
  - `qemu_hyperv_tcg`: `POUF_HV_TCG_CPU_PASS`, `POUF_HV_TCG_SYNIC_PASS`,
    `cpu_reset` and `synic_reset_with_pending_message` passed.
  - `//:vmbus_tcg_probe` and `//contrib/msvm:msvm_x64_tcg_bundle` built.

## 2026-11-29 — Overlay milestone 1: internal/network Fabric
- `internal/network` now has `Fabric` (fabric.go): one gVisor services NIC behind an IPv4 router with proxy ARP (provider MAC rules) with up to 64 ports (`Attach`), per-attachment DHCP/DNS/HTTP dispatch (by request remote IP), SSH, probe, errors and counters. `network.New` builds a fabric with one slot-0 attachment flagged legacy.
- Legacy attachments deliberately skip IPv4/ARP source checks (an existing test sends from an off-subnet source), hand every guest frame to the services stack and deliver all services frames to the single port (tests use arbitrary guest MACs), and cancel the whole fabric when the stream ends. Overlay attachments enforce port security and detach alone.
- Pre-existing flake, reproduced on the unmodified HEAD copy (about 2 of 40 under `-race`): `TestMetadataOverEthernetAndInstanceIsolation` times out on its 2 s client deadline. Not caused by the fabric change.
- Not yet done: DHCP chaddr is not tied to the sending port (a port can solicit another lease's offer; the reply still goes only to the chaddr port).

## 2026-11-29 — overlay: EC2 per-MAC metadata bug and two-guest failure analysis

### Scope

- Test: `TestOverlayTwoGuestsIntegration`, two guests (`a`, `b`) on one
  in-process EC2 fabric.
- Guests: Debian 12 ARM64 (`/tmp/puffy-debian12-arm64.qcow2`, cloud-init
  22.4.2), TCG, virtio-net, provisioning verification.
- Both runs failed. These findings come from the kept artifacts of the second
  run (`.agents-workspace/tmp/overlay-arm64-run/`) and from code reading.

### EC2 MAC bug (real overlay bug)

- `internal/provider/ec2/metadata.go` served `mac` and every
  `network/interfaces/macs/<mac>/...` key with the hard-coded one-guest MAC
  `52:54:00:12:34:56`.
- On an overlay, the second attachment has lease MAC `52:54:00:12:34:57`.
  - cloud-init's `DataSourceEc2Local` first fetches metadata over its own
    ephemeral DHCP lease, which works.
  - It then renders the permanent network config from the per-MAC metadata.
    That config matches no interface.
- Observed in instance `a` (slot 1, `10.0.2.16`), from its serial log:
  - cloud-init's net-device table shows `enp0s3 | False` with no address, for
    hardware address `52:54:00:12:34:57`.
  - `systemd-networkd-wait-online` hung.
- `sshd` started and cloud-init finished, but SSH from the host never
  connected. The run ended `inconclusive` on the 12-minute deadline.
- Fabric counters showed normal traffic: 235 frames from the guest, 596 to it,
  1 DHCP offer and ACK, 36 metadata requests, no spoofed or unroutable
  drops. The fabric was not at fault.
- Only slot 0 could ever be fully provisioned on an EC2 overlay. The fabric
  unit tests did not catch it, because none of them runs cloud-init against
  the fixture.
- GCE and Azure fixtures already took the MAC from the runner.

### Fix

- `ec2.Config.MAC` defaults to the old MAC and is validated as a 6-byte
  Ethernet address. The `mac` key and the per-MAC keys use it.
- `internal/qemu/run.go` sets `metadata.MAC = guestMAC`, the lease MAC on an
  overlay and the fixed MAC otherwise.
- Regression test `TestMetadataNetworkInterfaceFollowsMAC`
  (`internal/provider/ec2`) checks:
  - the `mac` key and the per-MAC keys;
  - the MAC listing;
  - that the one-guest MAC is no longer served;
  - that invalid MACs are rejected.

### The other failure: a wrong test expectation, not a guest problem

- In run 1, instance `a` (slot 0, `:56`) failed its first assertion, an IMDSv2
  `instance-id` comparison done with `curl`.
- An earlier claim in this session that `curl` was missing from the image was
  wrong. A disposable raw copy of the image contains `/usr/bin/curl`, `wget`,
  `ping` and `python3`, and the dpkg lists include `curl`, `libcurl4` and
  `iputils-ping`.
- The actual cause:
  - `Run` already assigns a random EC2, GCE or Azure instance ID per run,
    before overlay setup.
  - The overlay hook's derive-from-name ID only applied when the ID was
    empty, so it never ran.
  - The test compared against that derived value.
- Run 2 confirmed it. Instance `b` read `i-704f3728e0bf1335e`, which was its
  run's random ID, while expecting the derived `i-ef46064fc08dfd77b`. The
  runner's own `instance-identity` check passed.
- The derived-ID code was deleted. Random per-run IDs already keep instances
  distinct. The instance name remains the GCE name and the Azure hostname.
- The test now sets an explicit, distinct `InstanceID` per guest.
- Run 1's instance `b` (slot 1) timed out on SSH, which is consistent with the
  MAC bug.

### Harness changes made in response

- `integrationArtifacts(t)` keeps every run directory of a failed integration
  test, under `POUF_TEST_ARTIFACTS` or the system temp dir, and logs the tails
  of the key files.
- `assertions.jsonl` has one record per guest command: exit status, timing
  and bounded output.
- `guest-diagnostics/` is a bounded bundle collected over SSH when a check
  fails after authentication. It is not collected when SSH never
  authenticates, as in this bug.
- `--capture-network` writes a bounded `network.pcap` per guest port,
  recorded before port security.
- The overlay test enables capture and prints the guest's network state to
  the serial console from user-data. That covers the no-SSH case.

### Verification

- **Go:** `gofmt -l`, `go vet ./...` and `go test ./...` pass.
- **Bazel:** all 34 test targets pass.
- **Not yet shown:** the two-guest guest test passing with the fix. A third
  ARM64 run was in progress when this entry was written.

### Result after the fix (ARM64)

`TestOverlayTwoGuestsIntegration` passed in 143 s. Setup:

- Debian 12 ARM64, TCG, 2 vCPUs, virtio-net, EC2 metadata, provisioning
  verification.
- Artifacts are in
  `.agents-workspace/tmp/test-artifacts/TestOverlayTwoGuestsIntegration-20261129T092029Z/`.

Per guest, from `assertions.jsonl` (all exit 0):

- **IMDSv2 `instance-id`:** each guest read its own ID, `a` → `i-0000000000000000a`
  and `b` → `i-0000000000000000b`.
- **Peer DNS:** `getent` resolved the peer's `<name>.pouf.internal` to the
  peer's lease.
- **Peer TCP:** a connection to the peer's port 22 returned the peer's
  OpenSSH banner.
- **Peer ICMP:** `ping` got 3/3 replies.

Further observations:

- `a` held slot 1 (`10.0.2.16`, `52:54:00:12:34:57`) and was fully
  provisioned. That confirms the per-MAC fix in a guest.
- Spoofed and unroutable drops were 0 on both ports.
- Each `network.pcap` was complete: 1601 and 1454 frames, no drops, with
  frame counts equal to received plus sent.

What this does not show:

- other providers, x86-64, KVM, or provider NICs;
- more than two instances;
- the `pouf network` daemon path, which ran no guest.

### Result on x86-64

`TestOverlayTwoGuestsIntegration` also passed for x86-64 guests, in 158 s.

- Variables: `POUF_BOOT_ARCH=amd64` and
  `POUF_OVERLAY_QEMU=bazel-bin/contrib/qemu/qemu_nitro_tcg/bin/qemu-system-x86_64`.
- Image: `/tmp/puffy-debian12-amd64.qcow2`, kernel
  `6.1.0-54-cloud-amd64` (from serial), BIOS boot.
- Emulation: TCG on an ARM64 host, 2 vCPUs, virtio-net.
- Artifacts:
  `.agents-workspace/tmp/test-artifacts/TestOverlayTwoGuestsIntegration-20261129T092320Z/`.

The same four assertions passed for both guests:

- each read its own IMDSv2 `instance-id`;
- the peer's name resolved to its lease;
- the peer's OpenSSH banner arrived over TCP;
- `ping` got 3/3 replies.

Here `b` held slot 1 (`10.0.2.16`, `:57`). The per-MAC fix was therefore
exercised on the other instance than in the ARM64 run. The scope limits are
the same as for the ARM64 run.

## 2026-11-29 — egress, configuration files and kong CLI

### Kong CLI

`pouf` and `pouf-msvm` parse command lines with
github.com/alecthomas/kong v1.17.0 (MIT). Supporting code is in
`internal/clikit`.

- **Flags preserved.** Every flag name and default was kept. This was
  checked against `-h` output captured from the pre-port binary in
  `.agents-workspace/tmp/kong-baseline.txt`.
- **No hidden exits.** Kong's exit hook is replaced, so it never calls
  `os.Exit`, and exit codes are unchanged.
- **Values taken whole.** Repeatable flags use a custom mapper (`clikit.List`)
  that keeps each value verbatim: commas are kept, and leading hyphens are
  allowed.
- **Intentional changes:**
  - single-dash long flags such as `-timeout` are no longer accepted;
  - help goes to stdout;
  - options may follow the image;
  - error wording is kong's.

### Configuration files and profiles

The implementation is in `internal/cliconfig`, and docs/CONFIG.md is the
reference.

- **Formats:** TOML via BurntSushi/toml v1.6.0 (MIT), YAML via
  go.yaml.in/yaml/v3 (MIT/Apache-2.0), and JSON.
- **Precedence:** a kong pre-pass selects the command, `--config` and
  `--profile`, then a `kong.Resolver` supplies values at the lower levels.
  Command-line values therefore always win, and lists are replaced, not
  merged.
- **Fixes made after review:**
  - **Unknown profile names** fail first, with a message listing the
    defined profiles. The first version reported them late, and with the
    preset-only message.
  - **Relative path options** in a file resolve against that file's
    directory, with `~/` expanded. They had been resolved against the
    current directory. `qemu-binary` and `msvm-x64 --qemu` count as paths
    only when they contain a `/`.
- **Smoke test:** a TOML user file with a two-level profile chain resolved as
  documented in `pouf config show`, and the README's example config
  resolved verbatim.

### Egress

The engine is in `internal/network/egress*.go`.

- **Enabling it:** promiscuous services NIC plus TCP and UDP forwarders, only
  when egress is enabled. Bound service listeners keep priority.
- **TCP:** the guest handshake completes only after the host dial succeeds,
  so a refusal reaches the guest as a reset.
- **Policy:** public only, plus allow CIDRs. An always-deny set covers
  loopback, `0/8`, link-local and metadata, `168.63.129.16`, multicast,
  reserved, the overlay subnet and the host's interface addresses.
- **ICMP** is dropped at the router, because a promiscuous gVisor stack would
  answer echo requests for any address and fake reachability.
- **DNS:** non-fixture names are forwarded as raw bytes to upstreams from
  resolv.conf, or to `--egress-dns`, with fallback to TCP on truncation.
- **Wiring:**
  - `--egress`, `--egress-allow` and `--egress-dns` for run and check;
  - rejected on overlay runs, because egress belongs to the overlay;
  - cluster spec fields `egress`, `egress_allow` and `egress_dns`;
  - `pouf network up --egress* --egress-trace`.
- **Evidence:** `egress.jsonl`, per-attachment counters, and the
  `network-services` and `egress` checks state that the run was not
  hermetic.

### Verification

- **Go:** `go vet ./...` and `go test ./...` pass.
- **Bazel:** `bazel test` passes for pouf_test, qemu_test, overlay_test,
  cliconfig_test and msvmcli_test.
- **Not run:**
  - no guest has used egress;
  - no test touched the real internet or DNS. The relays were tested only
    against injected 127.0.0.1 servers.
  - TODO `egress-guest-evidence` tracks this.

## 2026-11-29 — egress guest test

### Scope

- Test: `TestEgressGuestIntegration` (`internal/qemu`).
- One guest: Debian 12 ARM64 (`/tmp/puffy-debian12-arm64.qcow2`), TCG,
  virtio-net, EC2 metadata, provisioning verification.
- Options: `--egress public` and `--capture-network`.
- The test contacts the real internet (`deb.debian.org`). It needs
  `POUF_INTEGRATION=1` and `POUF_TEST_EGRESS=1`.

### First run (passed, with misleading evidence)

The guest saw everything the test asks for:

- DNS forwarding resolved `deb.debian.org` through
  `debian.map.fastlydns.net`.
- An HTTP fetch returned 200 for the bookworm Release file, about 107 KB to
  the guest.
- These destinations were each refused in 0.04 s, with
  `ConnectionRefusedError`:
  - `169.254.170.2`;
  - `168.63.129.16`;
  - `192.168.0.1`;
  - the host address `192.168.10.131`.
- `ping 1.1.1.1` got 0 replies.
- The guest's NTP reached a real server over UDP 123. That is expected with
  egress on.

The evidence was wrong in one respect:

- `egress_denied` was 8, not 4. Four records were UDP to
  `255.255.255.255:68`.
- Cause: the services stack's own broadcast DHCP replies loop back into the
  promiscuous egress stack. The relay attributed them to the guest by
  source, because on the legacy one-guest path an unknown source falls back
  to slot 0. It then denied them.
- Nothing was relayed, but the denial count and the trace were misleading.

### Fix

- `egressState.attachmentFor` now ignores destinations that cannot be guest
  flows (limited broadcast, `10.0.2.255`, multicast), and packets whose
  source is a service address.
- Regression test: `TestEgressIgnoresServicesBroadcasts`.
  - It runs a DHCP exchange on a legacy network with egress enabled, then
    sends a guest UDP broadcast, then a denied unicast as a barrier.
  - It expects exactly one denial and one trace record.
  - With the check disabled it failed with `EgressDenied:2`, from the offer
    and the ACK.

### Second run (passed in 62 s)

- `egress_denied` was 4, `egress_tcp_connections` 1, `egress_udp_flows` 1
  (NTP) and `dns_forwarded` 6.
- The trace held exactly the allowed fetch, the four denials with their
  reasons ("link-local (cloud metadata)", "Azure WireServer", "private range
  192.168.0.0/16 not in allow list", "host interface address") and the NTP
  flow.
- Artifacts are in
  `.agents-workspace/tmp/test-artifacts/TestEgressGuestIntegration-*`.

### Not shown

- egress through an overlay (cluster or daemon);
- x86-64, KVM, GCE or Azure;
- `--egress-allow` in a guest.

### Overlay egress (TestOverlayEgressIntegration)

The test puts two guests on one in-process EC2 overlay with
`Egress: public`, sharing one `egress.jsonl`. It needs `POUF_INTEGRATION=1`
and `POUF_TEST_EGRESS=1`.

It passed on two architectures, both under TCG on the ARM64 host:

- Debian 12 ARM64: 129 s.
- Debian 12 x86-64 (`6.1.0-54-cloud-amd64`, Bazel `qemu_nitro_tcg`
  emulator): 148 s.

In the x86-64 run, each instance:

- fetched the Debian Release file over egress;
- reached its peer's SSH port by name (overlay-internal, not relayed);
- had `169.254.170.2`, `192.168.0.1` and the host address refused within
  5 s.

The shared trace had exactly 1 allowed TCP and 3 denials per instance, each
attributed to `a` or `b`, with reasons "link-local (cloud metadata)",
"private range 192.168.0.0/16 not in allow list" and "host interface
address". It also had 3 allowed UDP flows per instance: NTP, plus DNS
forwarded by the relay to the upstreams.

Still not shown in a guest:

- `--egress-allow`;
- the `pouf network up --egress` daemon path;
- KVM, GCE and Azure.

## 2026-11-29 — E2E harness step 1 (Starlark scenarios, hold mode)

* Added `qemu.RunOptions.Hold` (hold mode): called after provisioning verification and `AssertCommands`, with the verified SSH session open; recorded as the required check `held-session`. Implemented through a new `verify.Options.OnVerified` hook (final boot only, so `--verify-reboot` holds after the reboot). Tests cover validation, the hook ordering and outcome recording over an in-process SSH server; the full `Run` flow with Hold still needs a guest (not exercised here).
* Moved the `pouf run|check` grammar and validation to `internal/vmcli`; `cmd/pouf` and `cluster` use it. A standalone parser (partial schema) lets other binaries reuse profiles and config files.
* Added `internal/e2e` (Starlark harness, preflight, runner), `cmd/pouf-e2e`, `e2e/scenarios/smoke.star` and `docs/E2E.md`. Log-tail helpers moved to the leaf package `internal/e2e/artifacts` (the qemu tests cannot import `internal/e2e`, which imports `internal/qemu`). No guest was booted for any of these tests; `smoke.star` is unrun.

### Starlark harness first real run

`pouf-e2e e2e/scenarios/smoke.star` passed in 63 s.

- **Guest:** Debian 12 ARM64 (`/tmp/puffy-debian12-arm64.qcow2`), TCG,
  EC2 metadata.
- **Preflight:** qemu-system-aarch64, qemu-img and the AAVMF code and vars
  files were all ok.
- **First real-guest evidence for hold mode:** the guest became ready at
  `10.0.2.15`. `vm.sh("uname -m")` returned `aarch64`, and
  `cloud-init status --wait` reported done over the held SSH session.
- **Report:** `ssh-key-delivery`, `cloud-init`, `held-session` and
  `source-unchanged` all passed.
- **Artifacts:** `.agents-workspace/tmp/e2e/smoke-20261129T120008Z/`.
- **Not yet exercised:**
  - overlays and multiple VMs from Starlark;
  - reboot-mode hold;
  - egress scenarios;
  - x86-64.

## 2026-11-29 — Starlark harness step 2: ported scenarios

### Ported

The three Go guest tests from this session are now Starlark scenarios in
`e2e/scenarios/`, and the Go versions were removed:

- `overlay-two-guests.star` replaces `TestOverlayTwoGuestsIntegration`.
  Each guest's IMDS instance ID must match cloud-init's cached ID and differ
  from its peer's. Each guest must also resolve, TCP-connect to and ping its
  peer.
- `egress.star` replaces `TestEgressGuestIntegration`.
- `overlay-egress.star` replaces `TestOverlayEgressIntegration`.

Hold mode removed the `sleep 60` keep-alive hack: peers stay up between
`start()` and `stop()`.

### Harness changes

- The go.starlark.net `json` module is predeclared, so scenarios can read
  `egress.jsonl` with `read_file` and `json.decode`.
- Guest-side Python runs through a shell heredoc helper (`py()`), which
  avoids nested quoting.
- Preflight detected `--egress public` in egress.star's argument list, and
  required `--allow-internet`.

### Results

All runs are Debian 12 under TCG on the ARM64 host.

- **ARM64:**
  - `egress.star`: 62 s.
  - `overlay-egress.star`: 64 s.
  - `overlay-two-guests.star`: 72 s. Its first run failed on the scenario's
    own last line, which read `a.ip` after `stop()`. The harness offers
    `.ip` only while a VM runs, by design.
- **x86-64** (Bazel `qemu_nitro_tcg` emulator, `POUF_QEMU`): all four passed.
  - `smoke.star`: 107 s.
  - `overlay-two-guests.star`: 100 s.
  - `egress.star`: 89 s.
  - `overlay-egress.star`: 102 s.
- **Egress evidence:** both architectures recorded the same denial reasons
  for 169.254.170.2, 168.63.129.16, 192.168.0.1 and the host address, and 1
  allowed fetch plus 3 denials per overlay instance.

### Verification

- **Go:** `go vet` and `go test` pass for internal/qemu and internal/e2e.
- **Bazel:** `bazel test //internal/e2e/... //cmd/pouf-e2e:all
  //internal/qemu:qemu_test` passes.

## 2026-11-30 — Starlark harness step 3: ported the older guest tests

Ported the Go guest tests whose options `pouf check` exposes and that this host can verify:
- **EC2:** `TestEC2ProvisioningIntegration`, `TestEC2RebootIntegration` and `TestEC2ReprovisioningIntegration`.
- **GCE and Azure:** `TestGCEProvisioningIntegration`, `TestAzureProvisioningIntegration`, `TestGCEMetadataUpdatesIntegration`, `TestGCEStartupScriptIntegration` and `TestGCEGuestAgentIntegration`.

They became the eight scenarios `ec2-provisioning`, `ec2-reboot`, `ec2-reprovisioning`, `gce-provisioning`, `azure-provisioning`, `gce-metadata-updates`, `gce-startup-script` and `gce-guest-agent`. The Go originals were deleted. The Azure NVMe tests and the GCE fixture builders stay in Go.

Harness additions:
- **`run(*vms)`:** boots without a hold and waits for completion, without judging the outcome. It enables expected-failure cases, reprovisioning and runs without verification. `vm()` no longer requires a verification mode; `start()` does. `vm.error()` exposes the run error.
- **`vm.metadata_update(update, wait_for_waiters, timeout)`:** a GCE control-socket update. The harness records the socket path through `OnMetadataReady`.
  - With `wait_for_waiters` it polls `ControlStatus` until enough long polls are pending.
  - A first version returned a raw "context deadline exceeded" when the deadline expired inside the status call. That is fixed, and covered by `TestMetadataUpdateTimesOutWithoutWaiters`.
- **New builtins:** `write_file`, confined to the scenario directory; `path_exists`, `file_sha256`, `which` and `ssh_public_key`.
- **`load()`:** resolved relative to the loading file. Shared helpers live in `e2e/scenarios/lib/guest.star` and `lib/provisioning.star`. `--check` follows loads and checks the loaded names. Preflight scans loaded modules.
- **Preflight:**
  - It no longer probes scenarios that certainly skip: those with a top-level literal `require_env` of an unset variable before any `vm`, `overlay`, `start` or `run` call.
  - It no longer probes the default emulator when `--qemu-binary` is computed from something other than `POUF_QEMU`. An existing scan test expected the old default probe and was updated.

Results, TCG on this ARM64 host:
- **Debian 12 ARM64 guests:** all eight scenarios pass.
  - The GCE startup fixture reports runner `Debian 20211116.00-6+b7`; the agent fixture reports the same agent version.
  - The agent scenario's `script-failure` report fails only `gce-startup-script` ("Native runner reported an inline startup-script failure"). All six `gce-agent-*` checks pass.
  - `ec2-provisioning` with `POUF_TEST_NVME=1` also passes.
- **Debian 12 x86-64 guests** (`POUF_BOOT_ARCH=amd64` with the `qemu_nitro_tcg` emulator): the six cloud-init scenarios pass. The GCE fixtures exist only for ARM64.
- **ENA:** `ec2-provisioning` with `POUF_TEST_ENA=1` and `POUF_ENA_QEMU=qemu_nitro_tcg` passes. The scenario now asserts that the guest NIC is bound to `ena` and that QEMU was given `pouf-ena-experimental`. The first ENA run passed before that check existed and showed only that provisioning worked.

The Go tests ran with `-race`; the scenarios run the harness without the race detector.

The Bazel `//internal/qemu:qemu_test` target lists only 11 of the package's 54 test files and none of the integration tests, so deleting them did not change it.

Not ported: see TODO `e2e-port-remaining`. Most remaining tests need custom QEMU builds, plugins or images that are absent here, or unexported runner hooks. The CirrOS network test needs a host listener and a host `ssh` client against a guest without verification.

## 2026-11-30 — tackle-todos: digests, IMDS user data, GCE /32 leases

Four work units were dispatched in parallel. No source `TODO`/`FIXME` comments existed. The guest checks and Bazel were run by the lead, one at a time.

- **`firmware-digest-chainloader` (closed):**
  - `digestFirmwareInputs` (internal/qemu/run.go) now includes a user-supplied `--nitro-uefi-chainloader` as `nitro-uefi-chainloader`.
  - `TestFirmwareInputDigestsCoverNitroChainloader` covers the recorded, changed and deleted cases. It fails without the line.
- **`msvmx64-bundle-qemu-digest` (narrowed):** `pouf msvm-x64` now:
  - opens and digests the QEMU executable, checks it against the bundle manifest, and on Linux starts QEMU from `/proc/self/fd/3`, so a path swap after the digest cannot change what runs. An in-place write between the digest and exec is not prevented;
  - digests the `-L` data directory as a canonical manifest (`pouf-qemu-data-manifest-v1`; bounded to 16384 entries and 2 GiB);
  - re-checks both after the run (`qemu_unchanged`);
  - copies the plugin into a sealed memfd loaded as `/proc/self/fd/4`, and falls back to the run directory, rejecting a `noexec` one.

  New report fields: `qemu_sha256`, `qemu_executed_from`, `qemu_data_sha256`, `qemu_data_entries`, `qemu_unchanged`, `plugin_copy`. The firmware-gated fake-QEMU fixtures in `run_integration_test.go` and `efi_arch_test.go` now create a fake plugin and data directory; they had failed since the plugin copy was added. They still skip here, so the updated fixtures have not run.

  Mechanism check: with system `qemu-system-aarch64` 8.2.2, a probe started QEMU from an inherited descriptor and loaded a TCG plugin from a sealed memfd at `/proc/self/fd/4`. Loading failed with the same `undefined symbol: qemu_plugin_read_memory_hwaddr` error as the path-loaded control, because the plugin targets a newer API. A missing descriptor fails at open instead. So exec through the descriptor and `dlopen` of the memfd work. Plugin initialization and a real x86 bundle run remain unverified; the `qemu_nitro_tcg` build has no plugin interface.
- **`azure-imds-schema` (narrowed): IMDS user data.**
  - `--azure-user-data FILE` (at most 64 KiB, Azure only) is served base64-encoded at `compute/userData` (api-version 2021-01-01 or newer, `format=text`) and as `compute.userData` in the instance JSON.
  - Without the flag the property is `""`, following Microsoft's "missing values are empty strings" rule.
  - `--user-data` stays OVF custom data only.
  - Leaf queries now require `format=text` (400 otherwise), as Microsoft's IMDS documentation states. This applies to every leaf.
  - Guest check: `azure-provisioning.star` on Debian 12 ARM64 TCG passed, and the guest decoded the IMDS user data (`workload-3`). Its `metadata.jsonl` shows cloud-init requested only `/metadata/instance`, so the stricter leaf rule did not affect it.
- **`overlay-gce-slash32` (closed):**
  - `FabricConfig.LeasePrefix` (0 = provider default) gives `gce` overlays a `/32` lease.
  - Option 121 lists `10.0.2.2/32 via 0.0.0.0` first, then the default and the metadata host route.
  - The one-guest network forces `/24`, so its DHCP bytes are unchanged; unit tests compare the raw options.
  - `lease_prefix` was added to overlay snapshots and overlay-mode reports.
  - New scenario `e2e/scenarios/overlay-gce.star`.

  The first ARM64 run failed only on `spoofed_frames_dropped == 1` on each guest. Replaying the port-security check over `network.pcap` showed the dropped frame: an IGMPv3 report from `0.0.0.0` to `224.0.0.22`, sent while the guest briefly had no address during interface reconfiguration. RFC 3376 §4.2.13 permits this source. Port security now accepts `0.0.0.0` IGMP to `224.0.0.0/24`; such frames are still not forwarded. `TestFabricPortSecurity` covers it (accepted to `224.0.0.22`, spoofed to `239.1.2.3` or from a foreign source) and fails without the fix.

  After the fix, `overlay-gce.star` passed on Debian 12 ARM64 and x86-64 TCG: `/32` addresses, default route via the gateway, GCE metadata, peer DNS, SSH banner, ping, gateway-only neighbor entries. The capture showed one `0.0.0.0` IGMP report per guest, not counted as spoofed. `overlay-two-guests.star` (EC2) still passes.

Gate: `gofmt`, `go vet ./...` and `go test ./...` are clean. Bazel `//internal/{vmcli,provider/azure,msvmx64,network,e2e}/...`, `//cmd/pouf:all`, `//cmd/pouf-e2e:all` and `//internal/qemu:qemu_test` pass. `internal/network` has no Bazel test target.

## 2026-11-30 — License: MIT OR Apache-2.0

The project is now dual-licensed `MIT OR Apache-2.0`.
- **License files.** `LICENSE-APACHE` is the canonical apache.org text, SHA-256 `c71d239d…0ab4`, identical to the copies in the OpenTelemetry modules. `LICENSE-MIT` matches kong's MIT body word for word.
- **SPDX headers.** 631 untagged source files got `SPDX-License-Identifier: MIT OR Apache-2.0`: Go, Python, Starlark, Bazel, `.bzl`, shell and the C bridge files. `testdata/` was excluded.
- **Existing tags kept.**
  - GPL-2.0-or-later: the QEMU device models `pouf-heartbeat.c`, `pouf-storvsp.c` and `tcg/pouf-hyperv.{c,h}`, plus `tcg/pouf-synic-test.c`.
  - BSD-3-Clause: `pouf-ena.c` and `pouf-gve.c`.
  - MIT: the `.S` probes.
  - BSD-2-Clause-Patent: the MSVM firmware notice. README assigns that license to `contrib/msvm/*.patch`, which change that firmware.

Why MIT is one of the options: the Go C archives linked into QEMU (`cmd/pouf-vmbus-qemu` and `cmd/pouf-ena-qemu`) depend only on pouf packages, the standard library and `golang.org/x`, according to `go list -deps`. QEMU builds are GPL-2.0 as a whole, which Apache-2.0 alone would conflict with; MIT keeps that code GPL-2.0-compatible. gVisor is Apache-2.0, but it is not linked into QEMU.

Changing `pouf_vmbus.h` and `pouf_ena.h` invalidates the Bazel QEMU builds that compile against them. The next `//:qemu_*` build rebuilds them.

Checks:
- `gofmt`, `go vet ./...` and `go test ./...` are clean.
- `py_compile` passes on all Python files, and `contrib/qemu/build_test.py` passes (14 tests).
- `pouf-e2e --check` passes on every scenario.
- `bazel build --nobuild //...` analyzes every target.
- The Bazel `msvm`, e2e, CLI, msvmx64, vmcli and azure tests pass.

QEMU targets were not rebuilt.

README has a License section. AGENTS.md has a Licensing rule: SPDX headers on new files, and only GPL-2.0-compatible dependencies in the QEMU-linked archives.

## 2026-11-30 — Open TODO decisions

Four open items, done by three agents plus the lead.

- **Bundle license files.** The `pouf msvm-x64` bundle now carries:
  - `LICENSE-MIT` and `LICENSE-APACHE`;
  - QEMU's `COPYING`, `COPYING.LIB` and `LICENSE`, extracted from the same pinned `qemu-11.1.3.tar.xz` that `qemu_plugin_tcg` builds. The packager fails if the built tree's copies differ;
  - a `NOTICE` with the QEMU URL and SHA-256, the pc-bios firmware licenses, the plugin license (MIT OR Apache-2.0, with BSD-3-Clause Go dependencies) and the MSVM license.

  The agent found the bundle's QEMU is stock upstream: pouf's VMBus code is in the separately loaded TCG plugin. Only `//contrib/qemu:qemu` (native KVM VMBus) and the nitro/provider TCG builds link pouf code into QEMU. README "License" was corrected to say exactly that. The packager ran against the real tarball with stub binaries; the bundle itself was not built.
- **`ic-timeout-reporting` → `ic-timeout-abi`.** ARM64 `pouf msvm --verify-shutdown` fails as soon as its shutdown request passes the device's 10 s request timeout, with `shutdown_error` in the result:
  - `shutdown.TrackPowerOff` snapshots the counters when the request is accepted.
  - `PowerOffRequest.Err` compares later state against that snapshot, so negotiation timeouts from before the request are not blamed on it.
  - A late reply stays failed and is counted in `late_replies`.

  Unit tests cover it and fail without the change; no guest run exercised it. x64 still waits for its deadline, because the c-archive snapshot ABI (five slots) lacks the counters. Time-sync has no verify mode, so nothing waits on it.
- **`vfio-user-msix-pba-fidelity` (closed as a documented limit).** README states that QEMU 11.1.3 masks vectors that have an eventfd on its own side, so the backend cannot report their pending bit. Delivery happens on unmask. The backend side stays pinned by `TestPendingBitsInMSIXBAR` (ENA, gVNIC) and `TestIRQRelayPendingBARReads`.
- **`overlay-vfio-and-plugin-mac` (narrowed).**
  - The ENA/gVNIC vfio-user endpoints get the lease MAC.
  - The Azure ARM64 TCG plugin (`arm64_hvc_tcg_probe.c`) gains a `mac=` option. It is passed only for a non-default MAC, so one-guest plugin arguments are byte-identical.
  - No ABI change was needed: `PoufPartitionDevices.mac` already existed.
  - `Normalize` still rejects these paths on overlays. `TestVFIOUserNICEndpointMAC` (12 cases over a real vfio-user socket) and `TestAzureARM64TCGArgsNICMAC` cover the plumbing. The plugin's `mac=` has not run under QEMU.

Gate: `go vet ./...` and `go test ./...` are clean. Bazel built `arm64_hvc_tcg_probe.so` and `arm64_net_backpressure_test`, and 13 Bazel tests pass (qemu, hyperv/*, msvm bundle and firmware tests, msvmx64). A first Bazel invocation with `//contrib/msvm:all` tried to build the QEMU plugin host from source without the documented `--action_env` settings and failed. That was the invocation's fault, not the change's.

## 2026-11-30 — Overlay subnets, fixed IPs and run pinning

Groundwork for the cluster spec v2 and for reproducible runs.

**Overlay addressing** (`internal/network/addressing.go`):
- `FabricConfig.Subnet`, a custom IPv4 subnet from /16 to /28. The gateway is the first host address, the provider's reserved addresses are never leased, and lease MACs are `02:00:a:b:c:d`.
- Reservations: `FabricConfig.Reservations` and `Fabric.Reserve(name, ip)`. With no explicit IP, the next free address is taken in call order, so leases follow reservation order rather than boot timing.
- The subnet and gateway reach DHCP (router, server ID, option 121 next hops), DNS (`gateway.pouf.internal`), services-stack routing, ARP, the egress "never relay own subnet" rule, snapshots, and metadata: EC2 subnet and VPC CIDR keys, GCE gateway and mask, Azure IMDS subnet.
- Wiring: `pouf network up --subnet`, e2e `overlay(subnet=)` and `vm(ip=)`. Overlay VMs reserve when they are defined.
- The default subnet is unchanged byte for byte. Golden SHA-256 digests of DHCP OFFER/ACK, ARP replies and default metadata bodies were computed from a `git archive HEAD` copy and pass against the new code.
- Before this, `pouf cluster` leases were first-come: two `overlay-gce.star` runs gave `a` .16 then .15.

**Run pinning** (`internal/qemu/identity.go`, flags on `pouf run`/`check` and config keys):
- `--seed` derives every provider ID by HMAC-SHA256 over provider, kind and instance name. Without it, a random seed is drawn and recorded in `invocation.seed`.
- `--instance-id`, `--clock` (QEMU `-rtc base=`) and `--image-sha256`; a mismatch fails a required `image-digest` check before QEMU starts.
- New report fields: `identity_source`, `clock`, `invocation.seed`/`seed_source`/`reproduce`.
- `pouf msvm` and `msvm-x64` do not take these options yet.

**Guest results** (Debian 12, TCG):
- `overlay-subnet.star` (EC2 on 172.31.16.0/20: a fixed at .10, b automatic at .4, gateway .1, IMDS `local-ipv4` and `subnet-ipv4-cidr-block`, peer by name) passes on ARM64 and x86-64.
- Regression after the addressing change, all passing on ARM64: smoke, overlay-two-guests, overlay-gce, egress and overlay-egress (both with `--allow-internet`), and ec2-, gce- and azure-provisioning.
- New `reproducible.star` passes on ARM64 and x86-64:
  - IMDS returns the golden seed-derived ID `i-fdb81f22d64e5fa5e`;
  - the system clock and RTC start at the pinned time;
  - a wrong digest is refused before boot.

**Finding:** the first `reproducible.star` run pinned 2026-01-02. The kernel set the clock from the RTC (`rtc-efi: setting system clock to 2026-01-02T03:04:12`), but systemd then logged "System time before build time, advancing clock" and moved it to its build time (2026-04-27). A pinned clock earlier than the guest's systemd build time does not hold. The scenario now pins 2030-01-01 and checks `/sys/class/rtc/rtc0/since_epoch` as well; README "Reproducible runs" documents the floor.

Gate: `go vet ./...` and `go test ./...` are clean. Bazel `//internal/qemu:qemu_test`, `//internal/vmcli/...`, `//internal/e2e/...`, `//cmd/pouf:all` and `//cmd/pouf-e2e:all` pass.

## 2026-11-30 — Cluster spec v1, lockfile and `pouf cluster up`

`pouf cluster` takes `version: 1` specs (new package `internal/clusterspec`).

**Spec contents:**
- Top level: `subnet`, `seed`, `clock`, and `defaults` (image, `image_sha256`, profile, args).
- GCE `project` attributes and SSH keys, merged into every instance's metadata.
- Per instance: `ip`, `identity.instance_id`, `clock`, and inline or file inputs (user data, SSH key, startup script, Azure user data, GCE metadata), each optionally digest-pinned.
- Strict keys, with the error naming the key path. Paths resolve against the spec's directory: `vmcli.ResolveArgPaths` handles path-typed flags inside `args`.
- Every lease is reserved in spec order before boot, and every image is inspected against its pin.

**Lockfile:** every v1 run writes `report_dir/resolved.yaml`, pass or fail. It is a v1 spec with every chosen value explicit, plus a `resolved` block holding version, spec digest, MACs, QEMU, verdict, `hermetic` and `config_files`. Inline inputs are copied; file inputs keep a path plus digest, never their contents.

**Commands:** `pouf cluster up`, `ls` and `down` keep a cluster running, holding verified instances, behind a control socket under `$XDG_RUNTIME_DIR/pouf/clusters/`. Legacy specs (no `version`) are unchanged. The subcommands are dispatched before kong, because one kong node cannot take both a positional SPEC and subcommands without moving the config section.

**Real-guest checks** (Debian 12 ARM64, TCG, GCE overlay on 10.128.0.0/20, seed `lab-1`):
- **Run 1:** everything passed except `web`'s `getent hosts db.pouf.internal`. `db` had finished verifying and powered off two seconds earlier (03:34:38, versus the lookup at 03:34:40), and `Fabric.lookupName` answers only for attached instances. That is a property of run-to-completion clusters, not a bug. docs/OVERLAY.md now says to check cross-instance behavior with `cluster up` or e2e scenarios.
- **Run 2 without the cross-instance asserts, then run 3 from run 2's `resolved.yaml` with `--report-dir`:** both passed. Each instance got the identical IP (web 10.128.0.10 fixed, db 10.128.0.2 automatic), MAC (`02:00:0a:80:00:0a` and `…:02`), GCE instance ID, SMBIOS UUID and serial. The IDs also matched run 1, so the seed derivation is stable across runs.
- **Guest assertions** confirmed:
  - inline user data;
  - the project attribute `team=pouf` and the instance attribute `role`;
  - the `/32` addresses.
- **A lockfile with a wrong `image_sha256`** failed in under a second: "has SHA-256 …, but the spec pins …; no VM was started". No report directory was created.
- **`cluster up`, then `ls`, then `down`:** both instances were verified and held. `ls` showed `web=10.128.0.10,db=10.128.0.2`. `down` stopped them gracefully: both passed with `held-session`, and the reports and lockfile were written.
- **Ordering fix:** "cluster lab is up" was printed just before the last instance's "verified" line, because the announcement came from inside the state update. Each instance's line is now printed before its update. `TestClusterUpLsDown` asserts that the ready line is last, and it fails with the old order.
- **Test fix:** `TestResolveArgPaths` failed only under Bazel, which has no `HOME`. It now sets `HOME` itself.

Gate: `go vet ./...` and `go test ./...` are clean. Bazel tests pass for `//internal/clusterspec`, vmcli, overlay, `//cmd/pouf:all`, `//cmd/pouf-e2e:all`, e2e, `qemu_test` and the providers.

A first malformed-digest probe used 64 zeros, which YAML decodes as a number, and got a decode error. The retry with `f…f` exercised the digest check.

## 2026-11-30 — Cluster follow-ups

The four `cluster-follow-ups` items.

1. **Joinable cluster overlays.**
   - While `pouf cluster up` runs, its in-process fabric is also served through the overlay daemon protocol at `networks/NAME/control.sock`. `overlay.Config` gained `Fabric`, `Cluster` and `Reserved`.
   - `pouf network ls` gained an OWNER column.
   - Outside runs join with `--network overlay:NAME` and get the next free lease after the spec's reservations. The spec's names are refused.
   - `network down` is refused for a cluster's overlay, and a cluster and a daemon of the same name refuse each other.
2. **`arg_digests`.** v1 lockfiles pin every file named by a path-valued option in `defaults.args` and instance `args` (firmware, plugins, `--reprovision-user-data`, `--config`, `--qemu-binary` as a path). A bare `--qemu-binary` name is pinned through the binary the run reported. A mismatch or missing file fails before `report_dir` exists. Specs can also carry the key by hand.
3. **Pins for msvm and msvm-x64.**
   - Shared helpers moved to `internal/repro`; `internal/qemu` wraps them.
   - Both runners take `--seed`, `--instance-id`, `--clock` and `--image-sha256`, also as config keys.
   - The Azure VM ID derives from the seed (golden `cd593f1f-…`).
   - `--clock`: x64 gets QEMU `-rtc base=`, the CMOS RTC; EFI GetTime and time-sync still follow the host through the plugin. ARM64 uses `synic.NewVMClockAt`, which backs EFI GetTime/SetTime and time-sync samples.
   - Not guest-verified.
4. **DNS lifetime (lead).** `Fabric.lookupName` answers from reservation until the overlay closes, including after detach. Addresses are never reused, and cloud DNS keeps stopped instances' names. `TestFabricDNSKeepsReservedAndDetachedNames` fails on the old code.

Guest checks (Debian 12 ARM64, TCG, GCE overlay 10.128.0.0/20):
- **Run to completion with the cross-instance `getent` asserts** that failed earlier today: both instances pass. `db` resolved `web` 5.3 s after `web` had finished and detached (lookup 10:17:17.5, `web` finished 10:17:12.2).
- **`cluster up`:** the banner names the joinable overlay socket. `pouf network ls` shows `lab gce denied db,web cluster`.
- **External join:** a separate `pouf check --network overlay:lab --instance-name extra` joined and got 10.128.0.3, the next free GCE address after .10 (fixed) and .2 (automatic). Inside that guest it resolved `web` and saw its /32 address, and it passed.
- **`cluster down`:** both instances passed with their held sessions. The ready line now comes after both "verified" lines.

Gate: `go vet ./...` and `go test ./...` are clean. 17 Bazel tests pass (repro, qemu, msvmx64, hyperv/*, msvmcli, clusterspec, overlay, `cmd/pouf`, `cmd/pouf-msvm`, `cmd/pouf-e2e`).

## 2026-12-01 — Documentation reorganized under docs/

README.md (2653 lines) was split into a `docs/` tree, and README was rewritten from scratch with only the essentials: what pouf is and its promise, the main capabilities, requirements, a quick start (inspect, EC2/GCE/Azure provisioning checks, a v1 cluster spec and its lockfile), a table of documentation entry points, development commands, and a license summary.

New layout (`docs/index.md` is the map):
- `getting-started.md`.
- `usage/`: running, configuration (formerly `docs/CONFIG.md`), reproducibility, reports, verification (reboot and reprovisioning across providers).
- `providers/`: ec2, gce, azure (including the `msvm`/`msvm-x64` runners and the Azure ARM64 TCG mode).
- `hardware/`: provider-devices, nitro-x86-experiments, vmbus (formerly `docs/VMBUS.md`).
- `networking/`: overlays, egress, overlay-design (formerly `docs/OVERLAY.md`).
- `testing/`: tests (every opt-in integration-test recipe), e2e (formerly `docs/E2E.md`).
- `development/build.md` (formerly `docs/BUILD.md`) and `licensing.md`.

The five existing docs were moved with `git mv`.

The move was verbatim, done by a regenerable script, with two checks:
- **Preservation:** every non-blank, non-heading line of the HEAD README and old docs was found, normalized, in the new tree. The only misses were deliberate cross-reference rewrites and split lines.
- **Links:** 367 relative links in 49 files resolve; the new README's links resolve too.

References to the old paths and README sections were updated in AGENTS.md, `.agents/docs` (not JOURNAL.md), component READMEs, Go and Starlark comments. Older JOURNAL entries keep their old links as history: `docs/BUILD.md` is now `docs/development/build.md`, `docs/OVERLAY.md` is `docs/networking/overlay-design.md`, `docs/E2E.md` is `docs/testing/e2e.md`, `docs/CONFIG.md` is `docs/usage/configuration.md`, `docs/VMBUS.md` is `docs/hardware/vmbus.md`, and README sections are mapped in `docs/index.md`.
