# SPDX-License-Identifier: MIT OR Apache-2.0

"""Local foreign build of the pinned QEMU source with declared bridge inputs."""

load("@bazel_tools//tools/build_defs/cc:action_names.bzl", "ACTION_NAMES")
load("@bazel_tools//tools/cpp:toolchain_utils.bzl", "find_cpp_toolchain")
load("@rules_cc//cc/common:cc_common.bzl", "cc_common")

def _qemu_build_impl(ctx):
    cc = find_cpp_toolchain(ctx)
    features = cc_common.configure_features(
        ctx = ctx,
        cc_toolchain = cc,
        requested_features = ctx.features,
        unsupported_features = ctx.disabled_features,
    )
    bundle = ctx.actions.declare_directory(ctx.label.name)
    args = ctx.actions.args()
    args.add(ctx.file._builder)
    args.add("--source", ctx.file.source)
    args.add("--output", bundle.path)
    args.add("--acceleration", ctx.attr.acceleration)
    args.add("--jobs", ctx.attr.jobs)
    args.add("--cc", cc_common.get_tool_for_action(
        feature_configuration = features,
        action_name = ACTION_NAMES.c_compile,
    ))
    args.add("--cxx", cc_common.get_tool_for_action(
        feature_configuration = features,
        action_name = ACTION_NAMES.cpp_compile,
    ))
    args.add("--ar", cc_common.get_tool_for_action(
        feature_configuration = features,
        action_name = ACTION_NAMES.cpp_link_static_library,
    ))
    inputs = [ctx.file._builder, ctx.file.source]
    if ctx.attr.arm64:
        if ctx.attr.acceleration != "tcg" or not ctx.attr.nitro_ebs or ctx.attr.api_check or ctx.attr.tcg_hyperv:
            fail("ARM64 provider bundle requires standalone TCG and Nitro devices")
        args.add("--arm64")
    if ctx.attr.acceleration == "kvm" or ctx.attr.api_check:
        if not ctx.file.archive or not ctx.file.archive_header:
            fail("the VMBus build/API check requires the Go archive and generated header")
        args.add("--archive", ctx.file.archive)
        args.add("--archive-header", ctx.file.archive_header)
        args.add("--installer", ctx.file._installer)
        args.add("--abi-header", ctx.file._abi_header)
        args.add("--heartbeat", ctx.file._heartbeat)
        args.add("--storage", ctx.file._storage)
        inputs.extend([
            ctx.file.archive,
            ctx.file.archive_header,
            ctx.file._installer,
            ctx.file._abi_header,
            ctx.file._heartbeat,
            ctx.file._storage,
        ])
    if ctx.attr.api_check:
        args.add("--api-check")
        args.add("--checker", ctx.file._checker)
        inputs.append(ctx.file._checker)
    if ctx.attr.nitro_ebs:
        if not ctx.file.ena_archive or not ctx.file.ena_archive_header:
            fail("nitro build requires ENA archive and header")
        args.add("--ena-archive", ctx.file.ena_archive)
        args.add("--ena-archive-header", ctx.file.ena_archive_header)
        args.add("--ena-source", ctx.file._ena_source)
        args.add("--ena-abi-header", ctx.file._ena_abi_header)
        args.add("--ena-probe", ctx.file._ena_probe)
        args.add("--gve-source", ctx.file._gve_source)
        args.add("--gve-probe", ctx.file._gve_probe)
        inputs.extend([ctx.file.ena_archive, ctx.file.ena_archive_header, ctx.file._ena_source, ctx.file._ena_abi_header, ctx.file._ena_probe, ctx.file._gve_source, ctx.file._gve_probe])
        args.add("--nitro-ebs-patcher", ctx.file._nitro_ebs_patcher)
        args.add("--nitro-ebs-probe", ctx.file._nitro_ebs_probe)
        inputs.extend([ctx.file._nitro_ebs_patcher, ctx.file._nitro_ebs_probe])
    if ctx.attr.tcg_hyperv:
        if ctx.attr.acceleration != "tcg" or ctx.attr.api_check:
            fail("the CPU bootstrap requires a standalone TCG executable build")
        args.add("--tcg-hyperv")
        for flag, file in [
            ("--tcg-patcher", ctx.file._tcg_patcher),
            ("--tcg-implementation", ctx.file._tcg_implementation),
            ("--tcg-header", ctx.file._tcg_header),
            ("--tcg-fixture", ctx.file._tcg_fixture),
            ("--tcg-probe", ctx.file._tcg_probe),
            ("--tcg-probe-source", ctx.file._tcg_probe_source),
        ]:
            args.add(flag, file)
            inputs.append(file)
    ctx.actions.run_shell(
        inputs = depset(inputs, transitive = [cc.all_files]),
        outputs = [bundle],
        arguments = [args],
        command = 'exec python3 "$@"',
        mnemonic = "PoufQemuBuild",
        progress_message = "Building QEMU 8.2.2 (" + ctx.attr.acceleration + ") for %{label}",
        use_default_shell_env = True,
        # Meson/Ninja, pkg-config and system development libraries are host
        # prerequisites. Never publish these host-dependent outputs remotely.
        execution_requirements = {"local": "1"},
    )
    return [DefaultInfo(files = depset([bundle]))]

qemu_build = rule(
    implementation = _qemu_build_impl,
    attrs = {
        "source": attr.label(default = "@qemu_source//file", allow_single_file = True),
        "acceleration": attr.string(values = ["kvm", "tcg"], mandatory = True),
        "archive": attr.label(allow_single_file = True, cfg = "exec"),
        "archive_header": attr.label(allow_single_file = True, cfg = "exec"),
        "jobs": attr.int(default = 8),
        "api_check": attr.bool(default = False),
        "tcg_hyperv": attr.bool(default = False),
        "nitro_ebs": attr.bool(default = False),
        "arm64": attr.bool(default = False),
        "ena_archive": attr.label(allow_single_file = True, cfg = "exec"),
        "ena_archive_header": attr.label(allow_single_file = True, cfg = "exec"),
        "_ena_source": attr.label(default = ":pouf-ena.c", allow_single_file = True),
        "_ena_probe": attr.label(default = ":test-pouf-ena.py", allow_single_file = True),
        "_gve_source": attr.label(default = ":pouf-gve.c", allow_single_file = True),
        "_gve_probe": attr.label(default = ":test-pouf-gve.py", allow_single_file = True),
        "_ena_abi_header": attr.label(default = "//cmd/pouf-ena-qemu:pouf_ena.h", allow_single_file = True),
        "_nitro_ebs_patcher": attr.label(default = ":nitro-ebs.py", allow_single_file = True),
        "_nitro_ebs_probe": attr.label(default = ":test-nitro-ebs.py", allow_single_file = True),
        "_tcg_patcher": attr.label(default = "//contrib/qemu/tcg:apply.py", allow_single_file = True),
        "_tcg_implementation": attr.label(default = "//contrib/qemu/tcg:pouf-hyperv.c", allow_single_file = True),
        "_tcg_fixture": attr.label(default = "//contrib/qemu/tcg:pouf-synic-test.c", allow_single_file = True),
        "_tcg_header": attr.label(default = "//contrib/qemu/tcg:pouf-hyperv.h", allow_single_file = True),
        "_tcg_probe": attr.label(default = "//contrib/qemu/tcg:probe.py", allow_single_file = True),
        "_tcg_probe_source": attr.label(default = "//contrib/qemu/tcg:probe.S", allow_single_file = True),
        "_checker": attr.label(default = ":check-build.py", allow_single_file = True),
        "_builder": attr.label(default = ":build.py", allow_single_file = True),
        "_installer": attr.label(default = ":install.py", allow_single_file = True),
        "_abi_header": attr.label(default = "//cmd/pouf-vmbus-qemu:pouf_vmbus.h", allow_single_file = True),
        "_heartbeat": attr.label(default = ":pouf-heartbeat.c", allow_single_file = True),
        "_storage": attr.label(default = ":pouf-storvsp.c", allow_single_file = True),
    },
    fragments = ["cpp"],
    toolchains = ["@bazel_tools//tools/cpp:toolchain_type"],
)

def _qemu_plugin_build_impl(ctx):
    cc = find_cpp_toolchain(ctx)
    features = cc_common.configure_features(
        ctx = ctx,
        cc_toolchain = cc,
        requested_features = ctx.features,
        unsupported_features = ctx.disabled_features,
    )
    output = ctx.actions.declare_directory(ctx.label.name)
    args = ctx.actions.args()
    args.add(ctx.file._builder)
    args.add("--source", ctx.file.source)
    args.add("--output", output.path)
    args.add("--target", ctx.attr.guest_arch)
    args.add("--jobs", ctx.attr.jobs)
    args.add("--cc", cc_common.get_tool_for_action(
        feature_configuration = features,
        action_name = ACTION_NAMES.c_compile,
    ))
    args.add("--cxx", cc_common.get_tool_for_action(
        feature_configuration = features,
        action_name = ACTION_NAMES.cpp_compile,
    ))
    args.add("--ar", cc_common.get_tool_for_action(
        feature_configuration = features,
        action_name = ACTION_NAMES.cpp_link_static_library,
    ))
    ctx.actions.run_shell(
        inputs = depset([ctx.file._builder, ctx.file.source], transitive = [cc.all_files]),
        outputs = [output],
        arguments = [args],
        command = 'exec python3 "$@"',
        mnemonic = "PoufQemuPluginBuild",
        progress_message = "Building experimental QEMU 11.1.3 plugin host for %{label}",
        use_default_shell_env = True,
        execution_requirements = {"local": "1"},
    )
    return [DefaultInfo(files = depset([output]))]

qemu_plugin_build = rule(
    implementation = _qemu_plugin_build_impl,
    attrs = {
        "source": attr.label(default = "@qemu_plugin_source//file", allow_single_file = True),
        "jobs": attr.int(default = 8),
        "guest_arch": attr.string(default = "x86_64", values = ["x86_64", "aarch64"]),
        "_builder": attr.label(default = ":plugin_build.py", allow_single_file = True),
    },
    fragments = ["cpp"],
    toolchains = ["@bazel_tools//tools/cpp:toolchain_type"],
)
