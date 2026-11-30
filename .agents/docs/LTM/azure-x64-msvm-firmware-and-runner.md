# Azure x64 MSVM Firmware and Runner

## Summary

`pouf msvm-x64` is the experimental Azure x64 checker: it boots Microsoft's BSD-2-Clause-Patent MSVM (mu_msvm) UEFI firmware under QEMU TCG with a project-owned bootstrap, the public-plugin VMBus bridge (`//:vmbus_tcg_probe`) and Pouf's StorVSP/NetVSP/integration services, an isolated Azure metadata/WireServer network and a private disk copy. It grew from single-step firmware bring-up probes (SEC, PEI, DXE, BDS, StorVSP boot) into a runner with provisioning, reboot continuation, reprovisioning, an independent VMBus worker, and a Q35 generic-NVMe boot mode. Every result here is TCG, one vCPU unless stated, on a Linux/ARM64 development host; the private two-vCPU path is documented in [azure-x64-smp-investigation](./azure-x64-smp-investigation.md).

## Key Facts

- Public runner scope: one TCG vCPU; QEMU `-cpu max,hypervisor=on,x2apic=off`; memory default 1024 MiB, or 2048 MiB with `--nvme-boot` or `--independent-worker`. Accepted sizes are 1024, 2048, 3072, 4096, 6144 and 8192 MiB; 6144 and 8192 require Q35 NVMe boot.
- Diagnostic inputs that remain in the shipped path: forced synthetic-timer CPUID capability, pre-enabled SynIC (the pinned firmware never enables SCONTROL from its zero reset value), bounded idle pumping, and RAM-content overlays. See [tcg-hyperv-cpu-synic-and-timers](./tcg-hyperv-cpu-synic-and-timers.md).
- MSVM x64 expects the VMM to place the image at guest physical `0x100000` and enter SEC in 64-bit mode with the boot firmware volume in RBP, not through the reset vector. Pouf parses the volume (`InspectMSVMX64Firmware`) rather than relying on build offsets.
- The firmware-service ports are `0x28` (selector) and `0x2c` (data), 32-bit. `BiosConfigBootFinalize` asks the VMM to set up MTRRs; the bootstrap instead preinitializes and reads back MTRRs and the configuration claims `MtrrsInitializedAtLoad`.
- Firmware: `//:msvm_x64_firmware` downloads Microsoft's v26.0.50 x64 release and verifies archive and extracted SHA-256. `//:msvm_x64_tcg_bundle` composes the pinned x86-64 QEMU plugin host, VMBus plugin, firmware and notice; `--bundle DIR` checks manifest digests (accidental-mix detection, not authentication).
- Q35 NVMe boot requires MCFG and a PCIe BAR-aperture configuration record that match a real ECAM mapping; the PC machine path never exposed PCI Root Bridge I/O or NVMe Pass-Through to the firmware.
- `--nvme-boot` presents the Azure NVMe model and namespace number with generic QEMU PCI identity and behavior; it is not a complete Azure NVMe device, and there is no MANA.
- Reboot is whole-VM continuation (fresh QEMU/VMBus instance with the same Azure VM ID and synchronized disks), up to three restarts; in-process VM reset is not implemented.

## Details

### Firmware bring-up sequence (diagnostic `TestTCGPluginMSVMX64SECEntry`)

Each step added an opt-in environment variable on top of the previous ones; all ran single-vCPU under TCG on the ARM64 host.

| Step | Variable(s) | Observation |
|---|---|---|
| Source build | | Pinned mu_msvm x64 RELEASE built with CLANGPDB and the legacy C DXE core; 6 MiB artifact SHA-256 `31dd43f20d75ad27160e3cf03c4033e151a6ff8ff4dcc6d527e960656502ccd7`; parser returned `BootFV=0x6e0000`, `SECImageBase=0x6e0064`, `SECEntry=0x6e02c4` for that build only. |
| Port probe | (`TestTCGPluginMSVMFirmwarePorts`) | Real-mode and long-mode fixtures read NFIT size and watchdog resolution via `0x28`/`0x2c` and registered a generation-ID address the host wrote. |
| SEC entry | none / `POUF_TEST_MSVM_X64_CONFIG=1` | Without a platform blob, PEI reported a malformed structure-count header (control). With a synthetic single-CPU 64 MiB config, it reached `BiosConfigBootFinalize`. |
| Preinitialized MTRRs | `POUF_TEST_MSVM_X64_PREINIT_MTRRS=1` | Fixed MTRRs: first 640 KiB WB, VGA/ROM UC; variable MTRR first 64 MiB WB; default UC; legacy PIC disabled. SEC and PEI passed, permanent memory installed, `DxeIpl.efi` loaded. Leaving the PIC enabled triple-faulted on a legacy timer interrupt. |
| Hyper-V frontend | `POUF_TEST_MSVM_X64_HYPERV=1` | Firmware maps the hypercall page, reports missing hypervisor features (synthetic timers), tears it down and reaches BDS without VMBus. |
| Timer probe | `POUF_TEST_MSVM_X64_TIMER_PROBE=1` | Forced timer CPUID bit: firmware disarms, then configures lazy periodic STIMER0 `0x1000e`, stopping before arming a 100,000-tick (10 ms) count. |
| Timer expire | `POUF_TEST_MSVM_X64_TIMER_EXPIRE=1` | With SCONTROL zero the firmware waits forever; with SynIC pre-enabled the timer posts a timer-expired message to SINT1. |
| Timer deliver | `POUF_TEST_MSVM_X64_TIMER_DELIVER=1` | Vector `0x40` injected, seen in ISR, fixture AutoEOI, firmware clears the SINT1 slot. |
| Continue | `POUF_TEST_MSVM_X64_CONTINUE=1` | VMBus contact, StorVSP channel open, reads of a zero-filled disk while handling periodic timers. |
| Boot disk | `POUF_TEST_MSVM_X64_BOOT_DISK=<raw GPT>` | x86-64 Debian 12: firmware selects the ESP, loads fallback `BOOTX64.EFI`, shim opens `grubx64.efi` via StorVSP. An AArch64 image was read but no x86 loader was found. |
| EFI handoff | `POUF_TEST_MSVM_X64_EFI_PROBE=1`, `POUF_TEST_MSVM_X64_EFI_EXIT=1` | Project-owned EFI program on GPT/FAT16 runs from StorVSP, obtains the memory map, calls `ExitBootServices`, then writes a success marker; an undersized-map control takes a distinct failure path. |

- Native service boundary: the x86 volatile platform assembles NVRAM, generation ID, clock, crypto and watchdog behind `0x28`/`0x2c`. Boot finalization validates physical-address width and calls an explicit owner callback (rejected when absent). The C archive's x86 firmware-service handle requires the owner to serialize access, poll at the watchdog deadline even while idle, quiesce before close and recreate on reset. NVRAM is volatile; secure boot and authenticated variables are absent.
- Storage starvation fix: the fixture's single pending-interrupt slot let the 10 ms periodic timer (aligned with the 10 ms pump throttle) repeatedly take the slot; a prompt retry after AutoEOI frees it.
- Firmware log: validated up to the firmware's 4 MiB Advanced Logger buffer with a bounded trailing window. The diagnostic acknowledges the diagnostics and event-log callbacks without processing the event log.
- The diagnostic plugin validates the SEC entry once per QEMU process: after handoff, unrelated guest code can execute at the SEC entry's virtual address and falsely mismatch the boot-volume register.

### First guest boots through firmware

- NetBSD 11.1 amd64 (official install image, SHA-512 `77f6257a4d303a8e9409e5521587ff0cdc36a9d26e0a4d3776bca8c5bff4b108e928c24f2dbd354cd1b9fd35725dff3beaab4be6fb3013826ca9f687be167062`): with 256 MiB, COM1 console, forced timer CPUID and pre-enabled SynIC, the installer menu displayed, `ExitBootServices` passed, the kernel configured SynIC and replied to heartbeats (`POUF_TEST_MSVM_X64_NETBSD=1`).
- Installer through StorVSP (`POUF_TEST_MSVM_X64_NETBSD_INSTALL=1`): a sector-validated patch to the private copy adds `/EFI/NETBSD/boot.cfg` with `consdev=com0,115200`, `timeout=0`, `menu=Install NetBSD:boot`. The kernel attached `hvs0`, found `sd0`, mounted FFS root on `dk1` and reached the terminal-type prompt.
- `POUF_TEST_MSVM_X64_NETBSD_NETWORK=1` adds NetVSP: `hvn0` attached and the host saw the backend open (driver attachment only). With `vmport=off` correctly applied to the MSVM invocation, the guest attached `hyperv0` and not `vmt0`.
- `POUF_TEST_MSVM_X64_NETBSD_LIVE=1`: a five-sector test-only EFI patch selects COM1 on the live image copy; QEMU's default NIC is disabled with NetVSP. Booted from StorVSP, mounted FFS root, identified Hyper-V, DHCP, serial login. `POUF_TEST_MSVM_X64_NETBSD_METADATA=1` adds gateway ping and IMDS VM-ID verification; a further step writes, `sync`s and reads back a root-filesystem file and requires host-observed StorVSP writes, a synthetic-timer callback and at least three heartbeat replies.
- Linux (`POUF_TEST_MSVM_X64_LINUX=1`): Debian 12 amd64 cloud image booted from StorVSP with Hyper-V and `hv_storvsc` discovery, ext4 root on `sda1` and serial login (256 MiB). Linux mode passes legitimate timer MSR writes through the partition rather than firmware-only values.
- `POUF_TEST_MSVM_X64_LINUX_NETWORK=1`: the image has no persistent network config, so the test copies the first GPT partition, uses `debugfs` to add a MAC-matched systemd-networkd file and a bounded metadata probe service, and writes it back only to the disposable disk (needs `sfdisk` and `debugfs`). A mode-0600 file was unreadable by networkd; 0644 worked. The root-disk check flushes file and directory, reads back in-guest, and re-verifies the file from the backing disk with `debugfs` after QEMU exits. `POUF_TEST_MSVM_PLUGIN_LOG` saves the full plugin log.
- Before firmware boot existed, a virtio-boot plugin diagnostic used up to 16 ordered serial prompt/input steps to select the StorVSP root at the NetBSD 10.2 boot prompt and then check gateway ping and the Azure VM ID over NetVSP; `POUF_BOOT_NETBSD_VMBUS_ROOT_DEVICE` selects an `sd0` partition or GPT wedge (for NetBSD 11.1, `dk1` on synthetic `sd0`; `dk3` was the duplicate virtio disk and dropped to a read-only maintenance shell).
- Guest-neutral firmware mode avoids Linux/NetBSD-specific progress exits; Debian 12 and NetBSD 11.1 both booted in it. Timer MSR handlers now leave unprivileged reads and writes to normal CPU fault handling; a Linux user-mode check verifies both fault.

### Memory sizing

| Machine | Sizes (MiB) | Layout and evidence |
|---|---|---|
| PC diagnostic | 64, 256 (`POUF_TEST_MSVM_X64_RAM256=1`), 1024 (`POUF_TEST_MSVM_X64_RAM1024=1`) | Separately assembled bootstraps with matching identity maps, MTRRs, firmware RAM map, plugin RAM bounds and QEMU RAM. 1 GiB: Debian reported 1,043,196 KiB, NetBSD 1,018 MiB; both passed storage, DHCP, IMDS, heartbeats. 64 and 256 MiB both stopped at shim opening GRUB in the early disk probe. |
| PC runner | 1024 (default), 2048, 3072, 4096 | 2 GiB adds a second page directory and MTRR (Debian 2,091,772 KiB, page above 1 GiB writable; NetBSD 2,042 MiB). 3 GiB stays below the PCI MMIO aperture: five page-table pages away from boot sector/stack, separate 2 GiB and 1 GiB WB MTRRs, QEMU RAM through `0xbfffffff` (`POUF_TEST_MSVM_X64_RAM3072=1`; NetBSD 3066 MB). 4 GiB: 3 GiB low, 3-4 GiB PCI hole uncached and unmapped, 1 GiB at 4-5 GiB, three variable MTRRs, three firmware memory ranges, plugin rejects DMA across either hole edge (`POUF_TEST_MSVM_X64_RAM4096=1`; NetBSD 4090 MB; Debian wrote/read a page above 4 GiB). |
| Q35 NVMe | 1024, 2048, 3072, 4096, 6144, 8192 | 1/2 GiB keep RAM below the ECAM window; 3/4 GiB place 2 GiB low and the rest above 4 GiB; 6 GiB is 2 GiB low plus 4..8 GiB; 8 GiB is 2 GiB low plus 4..10 GiB with separate 4 GiB and 2 GiB WB MTRRs (four-sector bootstrap). Split bootstraps check the CPU physical-address width before entering firmware. |

- The x64 configuration is generated by `BuildMSVMX64PCConfig` from explicit firmware size, RAM size, EFI GUID, entropy, serial console and verified-MTRR flag; it rejects unsupported layouts and zero identity or entropy. The owner must generate per-boot entropy and match the actual hardware and MTRR state. Bootstrap images are embedded and built by `BuildMSVMX64PCBootstrap` / `BuildMSVMX64Q35ProbeBootstrap`, which check layout bounds, patch the SEC entry and return a private copy.
- High-RAM evidence on Q35: EFI applications allocated, wrote, read and freed a page at 7.5 GiB (6 GiB layout; first page at 8 GiB unavailable) and at 9.5 GiB (8 GiB layout; page at 10 GiB rejected). Debian 12 passed authenticated provisioning at 3, 4, 6 and 8 GiB with a guest page above 4 GiB (above 5 GiB for public 4 GiB) and VMBus plugin reads/writes above 4 GiB. These do not show a Linux allocation above 7 GiB or 9 GiB.
- A Debian attempt to find a page above 7 GiB at 6 GiB ended with QEMU receiving SIGKILL during the larger allocation; the reason was not established. A 33-bit physical-address CPU control was rejected by QEMU before the bootstrap ran, so it does not test the width guard. The NetBSD 8 GiB run preceded the width guard.
- The 6144 and 8192 MiB options need a freshly rebuilt `//:vmbus_tcg_probe`; an older plugin build does not support them.

### Runner (`pouf msvm-x64`)

- Combines the Bazel-built QEMU plugin host and VMBus plugin with inspected firmware, packaged bootstrap, securely generated firmware identity/entropy, an isolated Azure metadata network and a private converted raw disk held by an exclusive external-process lease until QEMU stops. JSON reports scope, CPU/memory, VM ID, firmware and source digests, serial match and network counters.
- `--serial-send-after` / `--serial-send` are ordered; the final literal assertion is armed only after all inputs are sent; output observation and input writes are synchronized; the result counts completed steps. Serial capture no longer embeds a buffer whose `ReadFrom` could bypass prompt detection.
- Azure identity: OVF media are generated and attached by default (`--user-data`, `--ssh-key`, `--admin-user`, `--provisioning-media=false`; requires `xorriso`); firmware config carries the VM ID as system serial and the Azure chassis asset tag plus matching UUID. Without these identity records, Debian fell back to `DataSourceNone`. See [provider-metadata-dns-and-provisioning](./provider-metadata-dns-and-provisioning.md) and [storvsp-synthetic-scsi-and-optical](./storvsp-synthetic-scsi-and-optical.md).
- Failure reporting: the plugin failure marker is retained across split writes and log truncation; the first failure line is kept separately from the rolling log. A plugin failure, nonzero QEMU exit, or termination by a signal other than the runner's own success-triggered SIGKILL fails the run even after the serial marker. A foreign SIGKILL after the completion gate is indistinguishable from the runner's own. Linux controls reject kernel invalid-opcode, panic, BUG, protection-fault and oops markers before completion.
- Heartbeat evidence: the runner records host-monotonic heartbeat reply count and span separately from its bounded log (for example NetBSD 11.1 83 replies over 164 s, Debian 12 71 over 140 s with seven metadata requests each); see [hyperv-integration-services](./hyperv-integration-services.md).
- `--verify-provisioning` generates a one-run SSH key and requires authenticated current-boot cloud-init and Azure identity evidence, guest assertions, fabric Ready, DHCP and metadata activity; a serial marker is optional.
- Guest results through the runner (all source images preserved):
  - Debian 12 and NetBSD 11.1: serial login from StorVSP, NetVSP DHCP/metadata, OVF custom data; Debian completed Azure cloud-init via `DataSourceAzure` with metadata and WireServer.
  - Ubuntu 22.04 Azure amd64 release 20261109 (SHA-256 `0045bcd697fbadfcbd212c9773ff59e52dc754bdd45b497390a9aa016e7cb0a2`, VHD converted to qcow2 and checked with `qemu-img compare`): completed cloud-init and user data, KVP negotiation and a post-serial echo in about 379 s (five-minute deadline was too short). The Azure Linux Agent requested compute metadata with API `2018-02-01` and `Metadata: True`; one run observed 110 heartbeat replies.
  - Ubuntu authenticated verification: one run timed out at 12 minutes with cloud-init stuck after the network stage; snapshots showed `snapd.seeded.service` active, an LXD install hook and a long-running 4096-bit RSA key generation. A later run passed after 639.57 s. The cause of the slow seeding is not proven and one success does not establish repeatability.
- Disk and lifecycle:
  - `--disk-size-mib` grows the private raw disk only before a VMBus storage lease or path lease is active; shrinking and non-sector-aligned sizes are rejected; `guest_disk_size_bytes` is reported. Partition and filesystem growth are guest operations.
  - Without reboot continuation, the runner monitors QMP during disk growth and reports `guest_reboot_requested` plus an unsupported-reset error, distinguishing guest reset from host shutdown, power-off and hibernation.
  - `--allow-guest-reboot` waits for QEMU exit on guest reset, releases the lease, syncs and transfers the private disk, and starts a fresh QEMU/VMBus instance with the same VM ID; three restarts allowed. Authenticated provisioning across reboot retains the generated SSH key, pins the guest host key and keeps the Azure fabric fixture (recreating it timed out because the guest sends no new Ready). Fabric counters span boots; network counters are for the final boot. Transport interruptions are accepted only with an observed reset (30 s window).
  - Resource disk (`--resource-disk-mib`) is retained and synchronized across restarts and removed at the end. Verified shutdown after continuation requires QEMU to exit on reset; a stalled QEMU after reset is bounded and rejected.
  - `--verify-reprovisioning`: first instance verified with a generated key, acknowledged Hyper-V shutdown, OS disk captured only after exit and lease release; second VM uses a fresh VM ID, SSH key, fabric fixture and resource disk and must show current-boot cloud-init, matching metadata and SMBIOS identities and distinct VM and boot IDs. The prior key is used only to diagnose a stale cached instance. Pouf does not clean guest caches or assert key revocation.
  - Results: NetBSD 11.1 grew its root, rebooted twice, kept a resource-disk marker and VM ID, and powered off via PM S5 (also rechecked later on the single-vCPU runner without the worker). Debian 12 rebooted during provisioning, read back its resource marker, acknowledged shutdown, and passed reprovisioning with a 4 GiB OS disk. An identity assertion initially failed because it read the root-only SMBIOS UUID as the unprivileged user.

### Build artifacts and bundle

- `//:vmbus_tcg_probe` builds the plugin against the Bazel VMBus archive; tests accept it via `POUF_PLUGIN_VMBUS_LIBRARY`.
- `//:qemu_plugin_tcg` (x86-64 guests, QEMU 11.1.3) and `//:qemu_plugin_arm64_tcg` build the plugin hosts. A rebuild with an external SDK (Ninja 1.11.1, Meson 1.11.1; later `/tmp/puffy-qemu-sdk` with explicit `PATH`, `PKG_CONFIG_PATH`, `PKG_CONFIG_SYSROOT_DIR`, `QEMU_EXTRA_CFLAGS`, `QEMU_EXTRA_LDFLAGS`, `LD_LIBRARY_PATH`) produces a binary with a runtime search path into that SDK. An older Meson on `PYTHONPATH` can shadow the compatible one. See [docs/development/build.md](../../../docs/development/build.md).
- `--bundle DIR` rejects mixing with explicit artifact paths. The bundle manifest also records whether the executable advertises `vfio-user-pci` (a transport capability, not device evidence); both x64 and ARM64 bundles reported it consistently.

### Independent single-vCPU worker

- `--independent-worker`: one TCG vCPU, 2048 MiB, synthetic storage; shared-RAM I/O path, independent VMBus pump, acknowledgment dispatcher and direct qtest MSI writes; no diagnostic PCI MSI-X device; cannot combine with NVMe boot; off by default; Linux hosts only (rejected before image preparation elsewhere).
- Evidence gate: worker started and at least one qtest write completed; `external_interrupt_writes` counts writes, not guest acceptance. A serial marker alone cannot report an inactive worker as success.
- Sustained results: Debian 12 seven metadata requests and 76 heartbeats over about 150 s; NetBSD 11.1 seven requests and 78 heartbeats over about 154 s plus further boots at roughly 9,755-9,917 qtest writes each.
- Reboot continuation with the worker requires, per boot, shared-RAM atomics, shared-RAM I/O, worker activity and one successful qtest interrupt write. Bridge and shared RAM are recreated per QEMU process; peer disconnect around exit is accepted only with a correlated reset. A normal reset-time interrupt-channel closure was initially treated as failure and fixed.
- Channel shutdown ordering: parent cancellation no longer closes an accepted worker-memory connection while QEMU is alive; on a write error the service stops QEMU and waits for its exit. qtest interrupt commands accept only an exact success acknowledgment; malformed responses, I/O errors or cancellation mid-exchange close the shared stream before its lease is reused.
- NetVSP reopen: a `hv_netvsc` unbind/rebind timeout came from GPADL teardown requested while the VSP still held pins (post-message status `0xb`); teardown now waits for pins to close. Debian then passed five, and later ten, reopen cycles (`POUF_TEST_MSVM_X64_LINUX_REOPEN_COUNT` 1..10). Details are in [netvsp-rndis-synthetic-nic](./netvsp-rndis-synthetic-nic.md) and [vmbus-core-channel-lifetime-and-plugin](./vmbus-core-channel-lifetime-and-plugin.md).
- Private two-vCPU predecessor (not public): the plugin's AutoEOI requests reach the dispatcher over a nonblocking Unix packet channel; after kernel start a host worker ticks VMBus independently of idle callbacks and a separate endpoint injects each MSI, holding the route until the plugin acknowledges. qtest programs a fixed PCI MSI route that is not synchronized with guest PCI configuration. The worker must be the sole tick owner after handoff (a concurrent vCPU-owned pump made VMBus timestamps go backward); executable hypercall-overlay writes use the vCPU-context memory API. An early Debian 12 boot reached serial login with 30,227 external MSI deliveries; a stronger repeat hit an invalid opcode at a 57-bit high-half hypercall address until the alias guard covered it. Debian 12 then passed cloud-init three times and NetBSD 11.1 passed its network and metadata checks, with both CPUs online. See [azure-x64-smp-investigation](./azure-x64-smp-investigation.md) and [vfio-user-transport-and-external-msi](./vfio-user-transport-and-external-msi.md).
- Unexplained, non-recurring failures: one NetBSD boot failed with a VMBus plugin error after 715 qtest writes (reason not captured); one NetBSD second `hvn0` restart got `No route to host`. `POUF_TEST_MSVM_X64_TRACE_ARP=1` provides a bounded nonblocking host-boundary ARP trace; a recorded frame toward the guest is not proof the NIC delivered it.

### Overlay safety in the private plugin

- Host RAM read, write and 32-bit atomic callbacks are serialized against SynIC, hypercall and VP-assist overlay content transitions.
- A new overlay is rejected if another owner already uses that guest page; SynIC message and event pages of the same VP may swap in one atomic transition; rejected transitions leave state unchanged.
- The SynIC message-page address is published atomically after a successful transition; failed transitions keep the prior address.
- If restoring a page after a failed transition also fails, the plugin reports a fatal error and rejects further host memory and overlay callbacks while the runner stops QEMU. Hypercall rollback restores the live page contents including guest writes.
- None of this quiesces guest vCPUs or device DMA, pins pages across callbacks, or provides real mappings or write protection.

### PCI root, Q35 and NVMe

- Generic QEMU Azure profile (not MSVM): BIOS NVMe boots are inconclusive because Azure NVMe requires generation-2 UEFI. `--profile azure --root-device azure-nvme` uses the newer QEMU's NVMe `model` property for `MSFT NVMe Accelerator v1.0` and namespace 1, checking capabilities first. Debian 12 amd64 completed authenticated UEFI provisioning; NetBSD 11.1 ARM64 booted from it with virtio networking; Ubuntu 22.04 resolved `/dev/disk/azure/os` but cloud-init failed on the missing KVP pool.
- PC machine with a separate 4 MiB NVMe probe beside the StorVSP root (`POUF_TEST_MSVM_X64_NVME_PROBE=1`): Debian saw no PCI root until a test-only SSDT (`internal/msvmx64/testdata/pci_root_probe.asl`, `POUF_TEST_MSVM_X64_NVME_PCI_ACPI`) was supplied, then saw the NVMe model and namespace while still provisioning via VMBus. Ubuntu with the probe negotiated KVP including a host set/delete exchange but did not finish cloud-init in ten minutes and reported missing legacy PCI INTx routing.
- Split-root experiment (`POUF_TEST_MSVM_X64_NVME_ROOT=1`, requires `sgdisk`): changes the root partition GUID only on the StorVSP copy so Linux mounts `/` from `nvme0n1`; the first run booted the PC BIOS instead of the bootstrap until the bootstrap floppy was prioritized. Firmware and GRUB still read StorVSP, so this is not firmware NVMe boot. Assumes root is GPT partition 1 selected by PARTUUID.
- Direct-boot control (`POUF_TEST_MSVM_X64_NVME_DIRECT=1`) on PC stayed in firmware. An EFI `LocateProtocol` probe reported `EFI_NOT_FOUND` for PCI Root Bridge I/O and NVMe Pass-Through, with and without the SSDT, while finding Loaded Image.
- mu_msvm's PCI host bridge requires an MCFG replacement table and a matching PCIe BAR-aperture record; `MSVMPCIeAperture` serialization rejects invalid ranges and bus ranges not covered by MCFG.
- Q35 (`POUF_TEST_MSVM_X64_Q35_PCIE_PROBE=1`): SeaBIOS-initialized ECAM at `0xb0000000..0xbfffffff`, a dedicated bootstrap maps the PCI hole uncached, matching MCFG and aperture records are passed. The EFI probe reports `POUF_EFI_R1_N1_L1_DONE`, and an EFI application on NVMe boots with only a blank StorVSP disk. Debian 12 then booted directly from NVMe and passed authenticated provisioning with root on `nvme0n1`.
- For 3 GiB and above, QEMU's firmware otherwise places the NVMe BAR above the described aperture, so the runner pins the controller and assigns its BAR to a checked low-MMIO slot. The serial-only Q35 runner disables QEMU's automatic devices and pins the controller at `00:02.0` at every size; Debian verified no PCI graphics adapter.
- Second UART: MSVM advertises it, so Q35 creates it with a sink backend; NetBSD attaches `com1` as `ns16550a`. NetBSD's other hardware-detection warning remains.
- NetBSD 11.1 on Q35 NVMe attaches `ld0` at `nvme0`, `boot device: ld0`, `root on dk1`. First-boot fontconfig (`fc-cache`) is slow under TCG: uninterrupted runs took 774 s (before the second UART), 794 s (private config with second UART) and 785 s (final public default). Many checks instead use `POUF_TEST_MSVM_X64_NETBSD_FONTCONFIG_INTERRUPT=1`, which is not evidence of uninterrupted boot. The same image via StorVSP on the PC machine passed in 104 s.
- Public `--nvme-boot`: Q35 layout, defaults to 2 GiB and one vCPU, embeds the project-owned PCI root table, reports `nvme_boot`. Accepted sizes grew from 2048 to 1024, 3072, 4096, 6144 and 8192.
- Resource-disk topologies: the blank synthetic OS-disk placeholder must not be identified by Azure utilities as the OS disk. The VMBus plugin can offer a resource disk without the placeholder; the public NVMe mode uses that resource-only topology when a resource disk is requested and offers no synthetic disk otherwise. Debian, NetBSD and Ubuntu passed with no placeholder; Ubuntu's `/dev/disk/azure/os` resolved to NVMe (`/dev/nvme0n1`) and its resource link to the 256 MiB synthetic disk, per Microsoft's azure-vm-utils disk-identification guide.

### Specification and reference sources

- Microsoft [Azure NVMe overview](https://learn.microsoft.com/en-us/azure/virtual-machines/nvme-overview): the generic QEMU NVMe controller does not model Azure NVMe identity.
- [UEFI 2.11 PCI bus support protocols](https://uefi.org/specs/UEFI/2.11/14_Protocols_PCI_Bus_Support.html): used by the PCI root probe.
- BSD-licensed MSVM firmware [BiosInterface.h](https://github.com/microsoft/mu_msvm/blob/main/MsvmPkg/Include/BiosInterface.h): encoding of the PCI apertures serialized by the x64 configuration builder.

## Files

- `internal/msvmx64/run.go`: runner configuration, memory/mode validation, QEMU arguments, JSON result.
- `internal/msvmx64/bundle.go`, `internal/msvmx64/provision.go`, `internal/msvmx64/reprovision.go`, `internal/msvmx64/shutdown.go`, `internal/msvmx64/external_msi_linux.go`, `internal/msvmx64/efi_arch.go`: bundle checks, provisioning, reprovisioning, shutdown classification, qtest MSI bridge, EFI architecture detection.
- `internal/msvmx64/pci_root_q35.aml`, `internal/msvmx64/q35_ecam_reservation.aml`, `internal/msvmx64/q35_msi_reservation.aml`: embedded PCI root and Q35 ACPI tables.
- `internal/msvmx64/testdata/pci_root_probe.asl`, `internal/msvmx64/testdata/q35_ecam_reservation.asl`, `internal/msvmx64/testdata/q35_msi_reservation.asl`: project-owned ASL sources.
- `internal/msvmx64/testdata/efi_pci_nvme_probe.asm`, `internal/msvmx64/testdata/efi_high_ram_probe.asm`: EFI protocol and high-RAM probes.
- `internal/hyperv/synic/msvm_x64_firmware.go`, `internal/hyperv/synic/msvm_x64_config.go`, `internal/hyperv/synic/msvm_x64_bootstrap.go`, `internal/hyperv/synic/msvm_x64_bootstrap/*.bin`, `internal/hyperv/synic/msvm_x64_platform.go`, `internal/hyperv/synic/msvm_firmware_io.go`: firmware inspection, configuration builder (including `MSVMPCIeAperture`), bootstrap images and firmware services.
- `internal/qemu/testdata/tcg_plugin_msvm_sec_mtrr_probe.asm`, `internal/qemu/testdata/tcg_plugin_msvm_sec_probe.asm`, `internal/qemu/testdata/tcg_plugin_msvm_io_probe.asm`, `internal/qemu/testdata/tcg_plugin_msvm_io_long_probe.asm`, `internal/qemu/testdata/tcg_plugin_msvm_efi_exit_probe.asm`: bootstrap and firmware-probe sources (bootstrap variants via `-DPOUF_RAM_<n>` and Q35 defines).
- `internal/qemu/testdata/tcg_plugin_vmbus_probe.c`: VMBus plugin.
- `cmd/pouf-vmbus-qemu/firmware_x64.go`: x86 firmware-service C ABI.
- `contrib/msvm/firmware.bzl`, `contrib/msvm/bundle.bzl`, `contrib/msvm/extract_firmware.py`, `contrib/msvm/package_x64_bundle.py`, `contrib/qemu/plugin_build.py`: firmware download, bundle packaging, plugin host build and manifest.
- `cmd/pouf/main.go`, `internal/msvmcli/cli.go`: `msvm-x64` options.
- `internal/qemu/config.go`: generic Azure profile `azure-nvme` root device.

## Test Coverage

- `internal/qemu/tcg_plugin_integration_test.go`: `TestTCGPluginMSVMX64SECEntry` (bring-up variables in the table plus `POUF_TEST_MSVM_X64_NETBSD*`, `POUF_TEST_MSVM_X64_LINUX*`, `POUF_TEST_MSVM_PLUGIN_LOG`), `TestTCGPluginMSVMFirmwarePorts`, `TestMSVMX64PackagedBootstrapMatchesFixtures`, `TestMSVMX64HighMemoryBootstrapAssembly`. `POUF_TEST_NASM` checks fixtures against assembly.
- `internal/msvmx64/run_integration_test.go`: `TestGuestBoot`, `TestAzureCloudInit`, `TestAzureAuthenticatedProvisioning`, `TestAzureAgentIMDS`, `TestGuestRebootContinuation`, `TestGuestResetDuringDiskGrowth`, `TestFirmwarePCIAndNVMeProtocols` (`POUF_TEST_MSVM_X64_EFI_PCI_PROBE=1`, `POUF_TEST_MSVM_X64_Q35_PCIE_PROBE=1`, `POUF_TEST_MSVM_X64_Q35_NVME_EFI_DIRECT=1`; `POUF_TEST_IASL` checks the ASL), `TestQ35UpperRAMFirmware` (`POUF_TEST_MSVM_X64_HIGH_RAM_EFI=1`, `POUF_TEST_MSVM_X64_Q35_MEMORY_MIB=8192`), `TestQ35SecondUART` (`POUF_TEST_MSVM_X64_Q35_NETBSD_UART_IMAGE`), `TestPublicNVMeBootEFI`, `TestNVMeEFIWithoutSyntheticDisk`, `TestNetBSDNVMeRootCheck`.
- Further variables: `POUF_TEST_MSVM_X64_RAM3072`, `POUF_TEST_MSVM_X64_RAM4096`, `POUF_TEST_MSVM_X64_NVME_PROBE`, `POUF_TEST_MSVM_X64_NVME_PCI_ACPI`, `POUF_TEST_MSVM_X64_NVME_ROOT`, `POUF_TEST_MSVM_X64_NVME_DIRECT`, `POUF_TEST_MSVM_X64_NETBSD_NVME_DIRECT`, `POUF_TEST_MSVM_X64_NETBSD_FONTCONFIG_STATUS`, `POUF_TEST_MSVM_X64_NETBSD_FONTCONFIG_INTERRUPT`, `POUF_TEST_MSVM_X64_GUEST_TIMEOUT`, `POUF_TEST_MSVM_SERIAL_LOG`, `POUF_TEST_MSVM_X64_LINUX_REOPEN_COUNT`, `POUF_TEST_MSVM_X64_LINUX_CHANNEL_REOPEN`, `POUF_TEST_MSVM_X64_TRACE_ARP`.
- Fake-QEMU and lifecycle tests: `TestRunnerRejectsPluginFailureAfterSerial`, `TestRunnerRejectsMissingIndependentWorkerEvidence`, `TestRunnerRejectsResetWithoutIndependentWorkerEvidence`, `TestRunnerRebootContinuation`, `TestRunnerExpandedDiskResetMonitor`, `TestRunnerRebootRejectsStalledQEMU`, `TestRunnerNVMeResourceDoesNotExposeSyntheticBootDisk`, `TestRunnerNVMeOnlyDoesNotExposeSyntheticBootDisk`, `TestRunnerResourceDiskIsPrivateAndRemoved`, `TestLinuxKernelFaultDetection`.
- Bundle: `contrib/msvm/test_x64_bundle.sh`, `contrib/msvm/test_extract_firmware.sh`, `internal/msvmx64/bundle_test.go`.
- `pouf msvm-x64 --memory-mib`: 1024 (default), 2048, 3072, 4096 on PC; Q35 `--nvme-boot` (default 2048) also accepts 1024, 3072, 4096, 6144 and 8192. `--bundle DIR` selects the `//:msvm_x64_tcg_bundle` artifacts and checks manifest digests; it cannot be mixed with explicit artifact paths.
- PCI root probe: compile `internal/msvmx64/testdata/pci_root_probe.asl` with `iasl`, then set `POUF_TEST_MSVM_X64_NVME_PROBE=1` and `POUF_TEST_MSVM_X64_NVME_PCI_ACPI=<file>.aml`. Q35 tests default to the checked-in SSDT; an explicit `POUF_TEST_MSVM_X64_NVME_PCI_ACPI` overrides it. Run `go test -v ./internal/msvmx64 -run TestFirmwarePCIAndNVMeProtocols`.
- `POUF_TEST_MSVM_X64_NETBSD_NVME_DIRECT=1` adds a wedge-aware NVMe root check to the interactive NetBSD test; `POUF_TEST_MSVM_X64_NETBSD_FONTCONFIG_STATUS=1` sends status requests during the slow fontconfig step.
- `POUF_TEST_MSVM_X64_LINUX_REOPEN_COUNT` (1 through 10) with `POUF_TEST_MSVM_X64_LINUX_CHANNEL_REOPEN=1`; it can be combined with the private SMP direct-MSI probe and `POUF_TEST_MSVM_X64_SMP_IO=1`.

## Pitfalls

- Firmware addresses (`0x6e02c4` and so on) belong to one source build; always parse the volume.
- Leaving the legacy PIC enabled before SEC triple-faults the firmware on a timer interrupt.
- The pinned firmware does not enable SCONTROL; without the pre-enabled SynIC fixture it waits forever for VMBus.
- An OS-visible NVMe controller via SSDT is not evidence that firmware can boot from NVMe; check UEFI protocol availability.
- On the PC machine the BIOS may boot first unless the bootstrap floppy is prioritized.
- NetBSD first-boot font-cache generation on Q35 takes about 13 minutes under TCG; use `POUF_TEST_MSVM_X64_GUEST_TIMEOUT` rather than declaring a hang, and do not count interrupted runs as uninterrupted boots. NetBSD does not support `mount -p`.
- Ubuntu first boot under TCG can exceed ten to twelve minutes due to snap seeding.
- Debian images lack persistent network configuration; metadata checks inject a networkd file (mode 0644) into the disposable copy only.
- Plugin host binaries depend on the build host's SDK libraries; a bundle manifest is not a signature.
- qtest MSI writes are not a production interrupt API, and overlays do not quiesce DMA.

## Sources

- `## NetBSD VMBus root with guest metadata verification`
- `## Azure x86 MSVM firmware prerequisites`
- `## Azure x86 SEC firmware layout validation`
- `## Azure x86 firmware native service boundary`
- `## Azure x86 TCG firmware-port instruction probe`
- `## Azure x86 TCG MSVM SEC handoff diagnostic`
- `## Azure x86 SEC with preinitialized test MTRRs`
- `## Azure x86 firmware Hyper-V feature boundary`
- `## Azure x86 firmware timer expiration probe`
- `## Azure x86 firmware timer interrupt probe`
- `## Azure x86 firmware StorVSP read under TCG`
- `## Azure x86 firmware disk-image probe`
- `## Azure x86 firmware memory-size control`
- `## Azure x86 EFI boot-services handoff`
- `## NetBSD 11.1 x86 through MSVM firmware`
- `## NetBSD 11.1 installer through StorVSP`
- `## NetBSD 11.1 Azure TCG VMBus live-image check`
- `## NetBSD 11.1 MSVM firmware with synthetic networking`
- `## NetBSD 11.1 live boot from MSVM synthetic devices`
- `## NetBSD MSVM synthetic-network metadata check`
- `## NetBSD MSVM root-disk I/O and heartbeat check`
- `## Linux x64 MSVM firmware and StorVSP boot`
- `## Linux MSVM root-disk I/O and heartbeat check`
- `## One-GiB x64 MSVM firmware diagnostic`
- `## Reusable x64 firmware configuration`
- `## Bazel-built x64 VMBus diagnostic plugin`
- `## Guest-neutral x64 firmware diagnostic`
- `## Experimental Azure x64 serial command`
- `## Two-GiB Azure x64 TCG memory`
- `## Azure x64 OVF media and cloud-init`
- `## Azure x64 runner failure reporting`
- `## Three-GiB Azure x64 TCG memory`
- `## Four-GiB Azure x64 TCG memory`
- `## Sustained Azure x64 VMBus activity`
- `## Published Azure x64 firmware build`
- `## Ubuntu Azure x64 cloud image`
- `## Experimental authenticated Azure x64 provisioning verification`
- `## Azure NVMe firmware compatibility reporting`
- `## Rebuilt Bazel QEMU plugin host`
- `## Azure NVMe accelerator model`
- `## Experimental PCI root alongside VMBus`
- `## NVMe boot with a synthetic resource disk`
- `## Q35 NVMe at 1 GiB`
- `## Q35 split memory experiment`
- `## Q35 NVMe at 6 GiB`
- `## Q35 NVMe at 8 GiB`
- `## Private x64 worker and external MSI experiment`
- `## Host memory callbacks during x64 overlay transitions`
- `## Azure x64 overlay collision validation`
- `## Plugin bundle transport capability`
- `## Overlay rollback failure handling`
- `### Azure x64 TCG artifact bundle`
- `### Azure x64 independent single-vCPU worker`
- `### Disposable guest disk capacity`
- `### Azure worker channel shutdown ordering`
- `### Azure qtest stream failure handling and bundle rebuild`
- `### NetBSD Azure VMBus reboot recheck`
