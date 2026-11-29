# Azure provisioning: Azure chassis detection, the optical OVF provisioning
# media, IMDS and the WireServer fabric Ready report, cloud-init, user data,
# a caller-supplied SSH key and a serial marker, verified over the
# authenticated SSH session; a workload that exits 7 must produce a failed
# report. Ported from TestAzureProvisioningIntegration. Needs xorriso to
# build the provisioning media.
#
# Environment: POUF_CLOUD_INIT_IMAGE, POUF_CLOUD_INIT_USER (required),
# POUF_BOOT_ARCH, POUF_QEMU (optional), as in smoke.star.
#
# Evidence: the generic QEMU Azure profile (not MSVM or Hyper-V devices),
# TCG, the chosen image and ISA.

load("lib/provisioning.star", "provisioning_pair", "assert_provisioning")

image = require_env("POUF_CLOUD_INIT_IMAGE")
user = require_env("POUF_CLOUD_INIT_USER")
if not which("xorriso"):
    skip("xorriso not installed (needed for the Azure provisioning media)")

ok, bad = provisioning_pair(image, user, "POUF_AZURE_USER_DATA_READY", profile = "azure")
for r in assert_provisioning(ok, bad, extra_checks = ["azure-fabric-ready", "azure-provisioning-media", "azure-detection"]):
    assert_eq(r["scope"], "azure-provisioning", "scope")
    assert_true(r.get("provisioning_media", "") != "" and r.get("provisioning_media_sha256", "") != "", "provisioning media evidence")
    assert_true(r.get("azure_fabric", {}).get("ready_reports", 0) > 0, "no fabric Ready report")
    assert_true(r["network"].get("wire_server_requests", 0) > 0 and r["network"]["metadata_requests"] > 0,
                "missing Azure network request counters")
log("Azure detection, optical OVF, IMDS and fabric Ready, cloud-init, user data, serial marker, source preservation passed; workload failure reported as failed")
