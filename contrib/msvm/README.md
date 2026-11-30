# Experimental ARM64 MSVM firmware conduit

`standard-smccc.patch` applies to Microsoft `mu_msvm` commit
`e40f28cf73aa58eac627a107375f4e00223f0470` (release `v26.0.50`,
BSD-2-Clause-Patent). It adapts the GNU-style ARM64 firmware assembly to the
Hyper-V SMCCC `HVC #0` convention, including the fast register-call inputs and
outputs. The alternative `.masm` assembler sources are not changed or tested.
This firmware is for Pouf's experimental ARM64 KVM test frontend; it has not
been validated on other hypervisors. As an alternative to building firmware,
the runner supports a digest-pinned published release through an explicit
private-copy compatibility path. `bazel build //:msvm_arm64_firmware` fetches
and checks that release and includes the firmware license notice. See the [runner instructions](../../cmd/pouf-msvm/README.md).

Starting from that exact checkout, with its required pinned submodules and
Microsoft's documented Stuart/EDK II build prerequisites installed:

```sh
git apply /path/to/pouf/contrib/msvm/standard-smccc.patch
stuart_setup -c MsvmPkg/PlatformBuild.py TOOL_CHAIN_TAG=CLANGPDB
stuart_update -c MsvmPkg/PlatformBuild.py TOOL_CHAIN_TAG=CLANGPDB
stuart_build -c MsvmPkg/PlatformBuild.py TOOL_CHAIN_TAG=CLANGPDB TARGET=RELEASE BUILD_ARCH=AARCH64 'BLD_*_USE_LEGACY_C_CORE=TRUE'
```

The resulting `Build/MsvmAARCH64/RELEASE_CLANGPDB/FV/MSVM.fd` can be supplied
to `TestKVMMSVMARM64StandardSMCCCProvisioning` with
`POUF_TEST_MSVM_STANDARD_SMCCC_PROBE=1`. The caller must supply a suitably
built image. See [docs/hardware/vmbus.md](../../docs/hardware/vmbus.md) for the remaining test
variables and scope.

The experimental frontend dispatches a bounded subset of Hyper-V calls. It does not yet provide complete hypercall authorization or general legacy
hypercall interception. Preserve upstream license notices and follow upstream
build and redistribution requirements when using or distributing the firmware.

The separate `legacy-smccc.patch` preserves the older experiment that sends
legacy control values as KVM function IDs. It is mutually exclusive with
`standard-smccc.patch`; new work should use the standard conduit above.

## X64 firmware investigation

`bazel build //:msvm_x64_firmware` fetches the pinned Microsoft v26.0.50 x64
`RELEASE_CLANGPDB` archive, verifies the archive and firmware digests, and
extracts `bazel-bin/contrib/msvm/msvm_x64_firmware/MSVM.fd` along with its
license notice. NetBSD 11.1 has booted with this released image using the
experimental x64 frontend and accessed Azure metadata through NetVSP. Debian
12 also completed Azure cloud-init with DHCP, metadata and WireServer requests;
its KVP device was present but KVP negotiation was not observed in that run.

The same source checkout can also build the x64 firmware by changing `BUILD_ARCH` to
`X64` in the build command above. A local `RELEASE_CLANGPDB` build produced a
6 MiB `Build/MsvmX64/RELEASE_CLANGPDB/FV/MSVM.fd`. The experimental
`pouf msvm-x64` command uses a project bootstrap to provide the SEC entry
state and emulates a subset of the firmware services. It can attach StorVSP,
NetVSP and read-only Azure OVF media using the public-plugin TCG experiment.
It remains a single-vCPU diagnostic with bounded idle handling, not a complete
Azure VMM. `//:msvm_x64_tcg_bundle` adds pouf's license texts, QEMU's
`COPYING`, `COPYING.LIB` and `LICENSE` extracted from the pinned QEMU source
archive, and a `NOTICE` listing each component's license and source. See the [command instructions](../../docs/providers/azure.md#pouf-msvm-x64-x64-tcg) and
the [Azure x64 runner notes](../../.agents/docs/LTM/azure-x64-msvm-firmware-and-runner.md) for evidence and remaining limitations.
