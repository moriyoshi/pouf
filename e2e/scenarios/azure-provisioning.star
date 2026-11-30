# SPDX-License-Identifier: MIT OR Apache-2.0

# Azure provisioning: Azure chassis detection, the optical OVF provisioning
# media, IMDS and the WireServer fabric Ready report, cloud-init, user data
# (OVF custom data), a caller-supplied SSH key and a serial marker, verified
# over the authenticated SSH session; a workload that exits 7 must produce a
# failed report. Both VMs also get separate IMDS user data (--azure-user-data)
# that a guest command fetches from compute/userData and decodes. Ported from
# TestAzureProvisioningIntegration. Needs xorriso to build the provisioning
# media.
#
# Environment: POUF_CLOUD_INIT_IMAGE, POUF_CLOUD_INIT_USER (required),
# POUF_BOOT_ARCH, POUF_QEMU (optional), as in smoke.star.
#
# Evidence: the generic QEMU Azure profile (not MSVM or Hyper-V devices),
# TCG, the chosen image and ISA.

load("lib/provisioning.star", "provisioning_pair", "assert_provisioning")
load("lib/guest.star", "checks", "file", "py")

image = require_env("POUF_CLOUD_INIT_IMAGE")
user = require_env("POUF_CLOUD_INIT_USER")
if not which("xorriso"):
    skip("xorriso not installed (needed for the Azure provisioning media)")

# IMDS user data is a VM property apart from custom data: IMDS serves it
# base64-encoded and only with format=text on the leaf.
IMDS_USER_DATA = "pouf-azure-imds-user-data-ok"
imds_user_data = file("imds-user-data", IMDS_USER_DATA)
fetch_user_data = py("""import base64, urllib.request
req = urllib.request.Request("http://169.254.169.254/metadata/instance/compute/userData?api-version=2025-04-07&format=text", headers={"Metadata": "true"})
body = urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=10).read()
assert base64.b64decode(body, validate=True) == b"%s", body
""" % IMDS_USER_DATA)

ok, bad = provisioning_pair(image, user, "POUF_AZURE_USER_DATA_READY", profile = "azure",
                            extra = ["--azure-user-data", imds_user_data], extra_commands = [fetch_user_data])
reports = assert_provisioning(ok, bad, extra_checks = ["azure-fabric-ready", "azure-provisioning-media", "azure-detection"])
for r in reports:
    assert_eq(r["scope"], "azure-provisioning", "scope")
    assert_true(r.get("provisioning_media", "") != "" and r.get("provisioning_media_sha256", "") != "", "provisioning media evidence")
    assert_true(r.get("azure_fabric", {}).get("ready_reports", 0) > 0, "no fabric Ready report")
    assert_true(r["network"].get("wire_server_requests", 0) > 0 and r["network"]["metadata_requests"] > 0,
                "missing Azure network request counters")
assert_eq(checks(reports[0]).get("workload-3"), "passed", "IMDS user data was not served or did not decode to the supplied text")
log("Azure detection, optical OVF, IMDS and fabric Ready, cloud-init, custom data, IMDS user data, serial marker, source preservation passed; workload failure reported as failed")
