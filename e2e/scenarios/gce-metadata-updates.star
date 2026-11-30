# SPDX-License-Identifier: MIT OR Apache-2.0

# GCE metadata updates while the guest runs: a guest long poll
# (wait_for_change with the last ETag) must observe a host-controlled update
# of an instance attribute, a project attribute and the tags as one atomic
# change. The update is sent through the run's metadata control socket once
# the guest's poll is pending; afterwards the socket must be removed and the
# audit log must record the change without attribute names or values.
# Ported from TestGCEMetadataUpdatesIntegration.
#
# Environment: POUF_CLOUD_INIT_IMAGE, POUF_CLOUD_INIT_USER (required),
# POUF_BOOT_ARCH, POUF_QEMU (optional), as in smoke.star.
#
# Evidence: GCE metadata and profile, TCG, the chosen image and ISA.

load("lib/guest.star", "guest_args", "file")

image = require_env("POUF_CLOUD_INIT_IMAGE")
user = require_env("POUF_CLOUD_INIT_USER")

g = vm("updates", image, args = [
    "--verify-provisioning", "--profile", "gce",
    "--user-data", file("user-data", "#cloud-config\npackage_update: false\npackage_upgrade: false\n"),
    "--gce-metadata", file("gce-metadata.json", json.encode({"instance_attributes": {"watch": "before"}})),
] + guest_args(user))
start(g)

WATCH = """import json
from urllib.request import Request, urlopen
base = "http://metadata.google.internal/computeMetadata/v1/"
def get(path):
    with urlopen(Request(base + path, headers={"Metadata-Flavor": "Google"}), timeout=50) as response:
        return response.read(), response.headers["ETag"]
body, etag = get("instance/attributes/watch")
assert body == b"before", body
body, fresh = get("instance/attributes/watch?wait_for_change=true&last_etag=" + etag + "&timeout_sec=40")
assert body == b"after" and fresh != etag, (body, fresh, etag)
tree = json.loads(get("?recursive=true")[0])
assert tree["project"]["attributes"]["revision"] == "changed", tree["project"]
assert tree["instance"]["tags"] == ["updated"], tree["instance"]["tags"]
print("POUF_METADATA_UPDATED")
"""
# Start the watcher in the background, detached from the SSH session.
r = g.sh("cat > /var/tmp/pouf-watch.py <<'POUF_PY'\n" + WATCH + "POUF_PY\n" +
         "setsid python3 /var/tmp/pouf-watch.py > /var/tmp/pouf-watch.out 2>&1 < /dev/null &")
assert_eq(r["code"], 0, "starting the watcher: " + r["stderr"])

ack = g.metadata_update({
    "instance_attributes": {"watch": "after"},
    "project_attributes": {"revision": "changed"},
    "tags": ["updated"],
}, wait_for_waiters = 1, timeout = 60)
assert_true(ack["changed"], "the update was not a change")
assert_eq(ack["updates"], 1, "update count")

r = g.sh("for i in $(seq 120); do grep -q POUF_METADATA_UPDATED /var/tmp/pouf-watch.out && exit 0; " +
         "pgrep -f pouf-watch.py >/dev/null || break; sleep 0.5; done; cat /var/tmp/pouf-watch.out; exit 1", timeout = 90)
assert_eq(r["code"], 0, "the guest did not observe the update: " + r["stdout"])
stop(g)

rep = g.report()
assert_eq(rep.get("metadata_updates", 0), 1, "metadata_updates")
sock = rep.get("metadata_control_socket", "")
assert_true(sock != "", "no metadata control socket recorded")
assert_true(not path_exists(sock), "the metadata control socket leaked: " + sock)
audit = read_file(g.dir + "/metadata-updates.jsonl")
assert_contains(audit, '"changed":true', "audit log")
for secret in ["watch", "after"]:
    assert_true(secret not in audit, "the audit log contains attribute data: " + secret)
log("guest observed the host update through an ETag long poll; socket removed; audit has no attribute data")
