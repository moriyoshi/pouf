# License

pouf is dual-licensed under the [MIT License](../LICENSE-MIT) or the
[Apache License 2.0](../LICENSE-APACHE), at your option
(`SPDX-License-Identifier: MIT OR Apache-2.0`). Unless you explicitly state
otherwise, any contribution you intentionally submit for inclusion in pouf is
dual-licensed in the same way, without any additional terms or conditions.

Some files carry a different license in their SPDX header:

| Files | License |
| --- | --- |
| `contrib/qemu/pouf-heartbeat.c`, `pouf-storvsp.c`, `tcg/pouf-hyperv.c`, `tcg/pouf-hyperv.h`, `tcg/pouf-synic-test.c` (QEMU device models built into QEMU) | GPL-2.0-or-later |
| `contrib/qemu/pouf-ena.c`, `pouf-gve.c` | BSD-3-Clause |
| `contrib/qemu/*.S`, `contrib/qemu/tcg/probe.S` | MIT |
| `contrib/msvm/*.patch` (changes to Microsoft's MSVM firmware) | BSD-2-Clause-Patent, the license of that firmware ([LICENSE.msvm](../contrib/msvm/LICENSE.msvm)) |

Files without an SPDX header, including the fixtures under `testdata/`, are
covered by the dual license.

The QEMU builds produced by Bazel (`//:qemu_*` and the `pouf msvm-x64`
bundle) contain QEMU, so each is distributed under QEMU's GPL-2.0 as a whole.
Anyone who distributes those binaries must make the corresponding source
available. How pouf code reaches each build:

- The native KVM VMBus QEMU (`//contrib/qemu:qemu`) links the VMBus Go
  archive (`cmd/pouf-vmbus-qemu`) and the GPL-2.0-or-later device models.
- `qemu_nitro_tcg`, `qemu_gce_tcg` and `qemu_provider_arm64_tcg` link the
  ENA/gVNIC Go archive (`cmd/pouf-ena-qemu`) and the BSD-3-Clause device models.
- The plugin builds (`qemu_plugin_tcg`, `qemu_plugin_arm64_tcg`) and the
  msvm-x64 bundle are unmodified upstream QEMU. pouf's VMBus code is in a
  separately loaded TCG plugin. The bundle ships QEMU's license texts and a
  `NOTICE` naming the exact QEMU source archive.

The Go archives use only pouf's own packages, the Go standard library and
`golang.org/x` (BSD-3-Clause), so under the MIT option they are
GPL-2.0-compatible. The `pouf` CLI itself does not link QEMU. Its third-party
dependencies are permissively licensed: gVisor (Apache-2.0), go.starlark.net
(BSD-3-Clause), kong (MIT), BurntSushi/toml (MIT), go.yaml.in/yaml (MIT and
Apache-2.0), insomniacslk/dhcp (BSD-3-Clause) and golang.org/x (BSD-3-Clause).
