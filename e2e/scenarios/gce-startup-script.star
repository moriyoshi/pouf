# SPDX-License-Identifier: MIT OR Apache-2.0

# GCE startup scripts through the guest's native runner (the
# google-startup-scripts service of a prepared fixture image), verified with
# cloud-init provisioning. Three runs: an instance startup-script that
# succeeds; one that exits 7 after printing a forged success line, which must
# fail (legacy runners report unit success even then, so the verdict must come
# from the journal); and a project-level startup-script as the fallback.
# Ported from TestGCEStartupScriptIntegration. The fixture is built by
# TestPrepareGCEStartupFixture (docs/testing/tests.md "GCE startup scripts").
#
# Environment:
#   POUF_GCE_STARTUP_IMAGE  the prepared fixture image (required)
#   POUF_CLOUD_INIT_USER    its login account (required)
#   POUF_BOOT_ARCH, POUF_QEMU as in smoke.star
#
# Evidence: GCE metadata and profile, TCG, the fixture's runner version.

load("lib/guest.star", "guest_args", "file", "assert_run")

image = require_env("POUF_GCE_STARTUP_IMAGE")
user = require_env("POUF_CLOUD_INIT_USER")

SCRIPT = "#!/bin/sh\nset -eu\nprintf native > /var/tmp/pouf-native-startup\n"
FAILING = SCRIPT + "# A forwarded line must not forge the runner outcome.\necho 'startup-script exit status 0'\nexit 7\n"

def startup_vm(name, script, project = False):
    args = ["--verify-provisioning", "--verify-startup-script", "--profile", "gce",
            "--assert-command", 'test "$(cat /var/tmp/pouf-native-startup)" = native'] + guest_args(user)
    if project:
        args += ["--gce-metadata", file("gce-metadata.json", json.encode({"project_attributes": {"startup-script": script}}))]
    else:
        args += ["--startup-script", file("startup.sh", script)]
    return vm(name, image, args = args)

cases = [
    (startup_vm("success", SCRIPT), "passed"),
    (startup_vm("script-failure", FAILING), "failed"),
    (startup_vm("project-fallback", SCRIPT, project = True), "passed"),
]
run(cases[0][0], cases[1][0], cases[2][0])

for guest, want in cases:
    r = assert_run(guest, want)
    assert_eq(r["scope"], "gce-startup-script", guest.name + ": scope")
    assert_true(r.get("startup_script_sha256", "") != "" and r.get("startup_script_evidence", "") != "", guest.name + ": startup evidence missing")
    raw = read_file(guest.dir + "/" + r["startup_script_evidence"])
    e = json.decode(raw)
    assert_eq(e["boot_id"], r["boots"][0]["boot_id"], guest.name + ": evidence from another boot")
    assert_true(e["invocation_id"] != "" and e["journal_complete"], guest.name + ": incomplete native evidence")
    if want == "failed":
        # The unit succeeds; the failure is only in the journal.
        assert_eq(e["exit_status"], 0, guest.name + ": unit exit status")
        assert_true(len(e.get("failures", [])) > 0, guest.name + ": the native failure evidence was lost")
    assert_true("printf native" not in raw, guest.name + ": the startup script contents leaked into evidence")
    log(guest.name + ": " + r["status"] + ", unit exit " + str(e["exit_status"]) + ", runner " + e.get("runner_version", ""))
