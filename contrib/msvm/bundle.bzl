# SPDX-License-Identifier: MIT OR Apache-2.0

"""Compose the experimental Azure x64 runner's pinned artifacts."""

def _msvm_x64_bundle_impl(ctx):
    firmware = None
    notice = None
    for item in ctx.files.firmware:
        if item.basename == "MSVM.fd":
            firmware = item
        elif item.basename == "LICENSE":
            notice = item
    if firmware == None or notice == None:
        fail("firmware target must provide MSVM.fd and LICENSE")
    output = ctx.actions.declare_directory(ctx.label.name)
    args = ctx.actions.args()
    args.add(ctx.file._builder)
    args.add(ctx.file.qemu.path)
    args.add(ctx.file.plugin)
    args.add(firmware)
    args.add(notice)
    args.add(ctx.file.qemu_source)
    args.add(ctx.file._license_mit)
    args.add(ctx.file._license_apache)
    args.add(output.path)
    ctx.actions.run_shell(
        inputs = [
            ctx.file._builder,
            ctx.file.qemu,
            ctx.file.plugin,
            firmware,
            notice,
            ctx.file.qemu_source,
            ctx.file._license_mit,
            ctx.file._license_apache,
        ],
        outputs = [output],
        arguments = [args],
        command = 'exec python3 "$@"',
        mnemonic = "PoufMSVMX64Bundle",
        progress_message = "Packaging experimental Azure x64 TCG artifacts",
        use_default_shell_env = True,
        execution_requirements = {"local": "1"},
    )
    return [DefaultInfo(files = depset([output]))]

msvm_x64_bundle = rule(
    implementation = _msvm_x64_bundle_impl,
    attrs = {
        "qemu": attr.label(mandatory = True, allow_single_file = True),
        "plugin": attr.label(mandatory = True, allow_single_file = True),
        "firmware": attr.label(mandatory = True, allow_files = True),
        # The source archive `qemu` was built from; only its license files
        # are read, so this adds no QEMU build input.
        "qemu_source": attr.label(default = "@qemu_plugin_source//file", allow_single_file = True),
        "_license_mit": attr.label(default = "//:LICENSE-MIT", allow_single_file = True),
        "_license_apache": attr.label(default = "//:LICENSE-APACHE", allow_single_file = True),
        "_builder": attr.label(default = ":package_x64_bundle.py", allow_single_file = True),
    },
)
