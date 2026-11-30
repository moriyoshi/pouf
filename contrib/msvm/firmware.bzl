# SPDX-License-Identifier: MIT OR Apache-2.0

"""Extract a verified MSVM firmware release and its redistribution notice."""

def _firmware_impl(ctx):
    firmware = ctx.actions.declare_file(ctx.label.name + "/MSVM.fd")
    notice = ctx.actions.declare_file(ctx.label.name + "/LICENSE")
    args = ctx.actions.args()
    args.add(ctx.file._extractor)
    args.add(ctx.file.archive)
    args.add(firmware)
    args.add(ctx.file._notice)
    args.add(notice)
    args.add(ctx.attr.arch)
    ctx.actions.run_shell(
        inputs = [ctx.file.archive, ctx.file._extractor, ctx.file._notice],
        outputs = [firmware, notice],
        arguments = [args],
        command = 'exec python3 "$@"',
        mnemonic = "PoufMSVMFirmware",
        progress_message = "Verifying and extracting the pinned MSVM firmware",
        use_default_shell_env = True,
    )
    return [DefaultInfo(files = depset([firmware, notice]))]

msvm_firmware = rule(
    implementation = _firmware_impl,
    attrs = {
        "archive": attr.label(default = "@msvm_arm64_release//file", allow_single_file = True),
        "arch": attr.string(default = "arm64", values = ["arm64", "x64"]),
        "_extractor": attr.label(default = ":extract_firmware.py", allow_single_file = True),
        "_notice": attr.label(default = ":LICENSE.msvm", allow_single_file = True),
    },
)
