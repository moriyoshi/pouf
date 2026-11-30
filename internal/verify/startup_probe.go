// SPDX-License-Identifier: MIT OR Apache-2.0

package verify

// This probe only reads unit properties and selected records from the current
// boot. It neither starts the service nor installs/modifies guest software.
const nativeProbePrelude = `import json, os, pathlib, re, selectors, subprocess, time
def text(path):
    try: return pathlib.Path(path).read_text().strip()
    except OSError: return ""
def capture(args, limit=524288):
    proc = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    sel = selectors.DefaultSelector()
    deadline = time.monotonic() + 5
    chunks, size, complete = [], 0, True
    try:
        sel.register(proc.stdout, selectors.EVENT_READ)
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not sel.select(remaining):
                complete = False
                break
            chunk = os.read(proc.stdout.fileno(), min(65536, limit + 1 - size))
            if not chunk: break
            chunks.append(chunk)
            size += len(chunk)
            if size > limit:
                complete = False
                break
        if complete:
            try: proc.wait(timeout=max(0.01, deadline-time.monotonic()))
            except subprocess.TimeoutExpired: complete = False
        return b"".join(chunks).decode("utf-8", "replace"), proc.returncode, complete
    finally:
        sel.close()
        proc.stdout.close()
        if proc.poll() is None: proc.kill()
        proc.wait()
def number(value):
    try: return max(0, int(value or 0))
    except (TypeError, ValueError): return 0
`

const startupProbe = nativeProbePrelude + `e = {
    "boot_id": text("/proc/sys/kernel/random/boot_id"),
    "found_script": False, "finished": False, "successes": 0,
    "failures": [], "journal_complete": False,
}
try:
    properties = ["LoadState", "UnitFileState", "ActiveState", "SubState", "Result", "InvocationID", "ExecMainPID", "ExecMainStartTimestampMonotonic", "ExecMainExitTimestampMonotonic", "ExecMainCode", "ExecMainStatus", "ExecStart"]
    output, code, complete = capture(["systemctl", "show", "google-startup-scripts.service", "--no-pager", "--property="+",".join(properties)], 65536)
    props = dict(line.split("=",1) for line in output.splitlines() if "=" in line)
    if not complete or (code != 0 and "LoadState" not in props):
        e["probe_error"] = "systemctl evidence unavailable"
    e.update({
        "load_state": props.get("LoadState",""), "unit_file_state": props.get("UnitFileState",""),
        "active_state": props.get("ActiveState",""), "sub_state": props.get("SubState",""),
        "service_result": props.get("Result",""), "invocation_id": props.get("InvocationID",""),
        "pid": number(props.get("ExecMainPID")), "start_us": number(props.get("ExecMainStartTimestampMonotonic")),
        "exit_us": number(props.get("ExecMainExitTimestampMonotonic")),
        "exit_code": number(props.get("ExecMainCode")), "exit_status": number(props.get("ExecMainStatus")),
    })
    runner = re.search(r"path=(/[^; ]*/google_metadata_script_runner)\s*;\s*argv\[\]=\1 startup\s*;", props.get("ExecStart",""))
    e["runner_command"] = bool(runner)
    e["runner_path"] = runner.group(1) if runner else ""
    if runner and e["pid"] > 0 and e["start_us"] > 0:
        fields = "MESSAGE,_PID,_BOOT_ID,_SYSTEMD_INVOCATION_ID,__MONOTONIC_TIMESTAMP"
        output, code, complete = capture(["journalctl", "--boot=0", "--unit=google-startup-scripts.service", "--output=json", "--all", "--no-pager", "--lines=512", "--output-fields="+fields])
        e["journal_complete"] = complete and code == 0
        invocations, records = set(), []
        for line in output.splitlines():
            try: record = json.loads(line)
            except ValueError:
                e["journal_complete"] = False
                continue
            invocation = record.get("_SYSTEMD_INVOCATION_ID","")
            if (record.get("_BOOT_ID") != e["boot_id"].replace("-","") or
                number(record.get("_PID")) != e["pid"] or
                number(record.get("__MONOTONIC_TIMESTAMP")) < e["start_us"] or
                not re.fullmatch(r"[0-9a-f]{32}", invocation)):
                continue
            invocations.add(invocation)
            records.append(record)
        if not e["invocation_id"] and len(invocations) == 1:
            e["invocation_id"] = next(iter(invocations))
        for record in records:
            if record.get("_SYSTEMD_INVOCATION_ID") != e["invocation_id"]: continue
            message = record.get("MESSAGE","")
            if not isinstance(message,str): continue
            if message == "Found startup-script in metadata.": e["found_script"] = True
            elif message == "Finished running startup scripts.": e["finished"] = True
            elif message == "startup-script exit status 0": e["successes"] += 1
            elif message.startswith("startup-script ") or message.startswith('Script "startup-script" failed with error:'):
                e["failures"].append(message[:512])
            elif message.startswith("Starting startup scripts (version ") and message.endswith(")."):
                e["runner_version"] = message[len("Starting startup scripts (version "):-2][:128]
        e["failures"] = e["failures"][:20]
except (OSError, ValueError, subprocess.SubprocessError):
    e["probe_error"] = "native service or journal probe unavailable"
print(json.dumps(e))
`
