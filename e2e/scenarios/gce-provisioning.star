# SPDX-License-Identifier: MIT OR Apache-2.0

# GCE provisioning: the GCE profile's local DNS (metadata.google.internal) and
# metadata server, cloud-init, user data, a caller-supplied SSH key and a
# serial marker, verified over the authenticated SSH session; a workload that
# exits 7 must produce a failed report. Ported from
# TestGCEProvisioningIntegration.
#
# Environment: POUF_CLOUD_INIT_IMAGE, POUF_CLOUD_INIT_USER (required),
# POUF_BOOT_ARCH, POUF_QEMU (optional), as in smoke.star.
#
# Evidence: GCE metadata and profile, TCG, the chosen image and ISA.

load("lib/provisioning.star", "provisioning_pair", "assert_provisioning")

image = require_env("POUF_CLOUD_INIT_IMAGE")
user = require_env("POUF_CLOUD_INIT_USER")

ok, bad = provisioning_pair(image, user, "POUF_GCE_USER_DATA_READY", profile = "gce")
for r in assert_provisioning(ok, bad):
    assert_eq(r["scope"], "gce-provisioning", "scope")
    assert_eq(r["profile"], "gce", "profile")
    assert_eq(r["machine_identity"]["provider"], "gce", "machine identity provider")
    assert_true(r["network"]["dns_queries"] > 0 and r["network"]["metadata_requests"] > 0,
                "GCE discovery did not exercise local DNS and metadata")
log("GCE profile, local DNS and metadata, cloud-init, user data, serial marker, source preservation passed; workload failure reported as failed")
