# SPDX-License-Identifier: MIT OR Apache-2.0

"""Select this archive's generated C header from its transitive exports."""

def _cgo_header_impl(ctx):
    exports = ctx.attr.archive[OutputGroupInfo].cgo_exports.to_list()
    suffix = "/%s_/_cgo_install.h" % ctx.attr.archive.label.name
    matches = [f for f in exports if f.path.endswith(suffix)]
    if len(matches) != 1:
        fail("expected exactly one generated header for %s, got %s" % (ctx.attr.archive.label, matches))
    return [DefaultInfo(files = depset(matches))]

cgo_header = rule(
    implementation = _cgo_header_impl,
    attrs = {"archive": attr.label(mandatory = True, providers = [OutputGroupInfo])},
)
