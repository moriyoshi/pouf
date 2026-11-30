# SPDX-License-Identifier: MIT OR Apache-2.0

# The GCE guest agent alone (cloud-init inactive) on a prepared agent-only
# fixture: account and key delivery by the agent, native startup scripts and
# a runtime project ssh-keys update picked up through the agent's metadata
# watch. Three runs:
#   native-account-and-startup  agent account, key and startup script; passes
#   script-failure              the startup script exits 7; must fail
#   native-key-update           held: the scenario sends a project ssh-keys
#                               update once the agent's long poll is pending
#                               and waits for the agent to install the key
# Ported from TestGCEGuestAgentIntegration. The fixture is built by
# TestPrepareGCEAgentFixture (docs/testing/tests.md "GCE guest agent").
#
# Environment:
#   POUF_GCE_AGENT_IMAGE  the agent-only fixture image (required)
#   POUF_GCE_AGENT_USER   the account the agent creates (default poufagent)
#   POUF_BOOT_ARCH, POUF_QEMU as in smoke.star
#
# Evidence: GCE metadata and profile, TCG, the fixture's agent version.

load("lib/guest.star", "guest_args", "file", "py", "checks", "assert_run")

image = require_env("POUF_GCE_AGENT_IMAGE")
user = getenv("POUF_GCE_AGENT_USER", "poufagent")

SCRIPT = "#!/bin/sh\nset -eu\nprintf native-agent > /var/tmp/pouf-agent-startup\n"
NO_CLOUD_INIT = "test ! -e /run/cloud-init/status.json"

def agent_vm(name, script = ""):
    args = ["--verify-guest-agent", "--profile", "gce", "--assert-command", NO_CLOUD_INIT] + guest_args(user)
    if script:
        args += ["--verify-startup-script", "--startup-script", file("startup.sh", script),
                 "--assert-command", 'test "$(cat /var/tmp/pouf-agent-startup)" = native-agent']
    return vm(name, image, args = args)

startup = agent_vm("native-account-and-startup", SCRIPT)
failing = agent_vm("script-failure", SCRIPT + "echo 'startup-script exit status 0'\nexit 7\n")
update = agent_vm("native-key-update")

# Hold the key-update guest while the other two run to completion.
start(update)
run(startup, failing)

new_key = ssh_public_key()
ack = update.metadata_update({"project_attributes": {"ssh-keys": user + ":" + new_key}}, wait_for_waiters = 1, timeout = 120)
assert_true(ack["changed"] and ack["updates"] == 1, "unexpected update acknowledgement: " + str(ack))
installed = update.sh(py("""import pathlib, time
expected = %r
for attempt in range(300):
    lines = (pathlib.Path.home() / ".ssh/authorized_keys").read_text().splitlines()
    if any(i > 0 and lines[i-1] == "# Added by Google" and line == expected for i, line in enumerate(lines)):
        break
    time.sleep(0.1)
else:
    raise SystemExit("agent did not install the updated metadata key")
""" % new_key), timeout = 60)
assert_eq(installed["code"], 0, "key update: " + installed["stderr"])
stop(update)

for guest, want in [(startup, "passed"), (failing, "failed"), (update, "passed")]:
    r = assert_run(guest, want)
    assert_true(r["scope"].startswith("gce-guest-agent"), guest.name + ": scope " + r["scope"])
    assert_true(r.get("guest_evidence", "") == "" and r.get("guest_agent_evidence", "") != "",
                guest.name + ": native verification used cloud-init evidence")
    e = json.decode(read_file(guest.dir + "/" + r["guest_agent_evidence"]))
    assert_true(e["cloud_init_checked"] and not e["cloud_init_ran"], guest.name + ": cloud-init state")
    assert_true(e["managed_key"] and e["agent_process"], guest.name + ": agent key or process evidence")
    assert_eq(e["instance_id"], r["instance_id"], guest.name + ": evidence instance ID")
    assert_eq(e["boot_id"], r["boots"][0]["boot_id"], guest.name + ": evidence boot ID")
    agent_checks = {n: st for n, st in checks(r).items() if n.startswith("gce-agent-")}
    assert_true(len(agent_checks) > 0, guest.name + ": no gce-agent checks")
    for n, st in agent_checks.items():
        assert_eq(st, "passed", guest.name + ": " + n)
    if guest == failing:
        # The failure must come from the startup script, not the agent.
        se = json.decode(read_file(guest.dir + "/" + r["startup_script_evidence"]))
        assert_true(len(se.get("failures", [])) > 0, guest.name + ": no startup-script failure recorded")
    log(guest.name + ": " + r["status"] + ", agent " + e.get("agent_version", "") + ", " + str(len(agent_checks)) + " agent checks passed")
assert_eq(update.report().get("metadata_updates", 0), 1, "runtime agent update evidence missing")
