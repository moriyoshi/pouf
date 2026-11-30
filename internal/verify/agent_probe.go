// SPDX-License-Identifier: MIT OR Apache-2.0

package verify

// The selected native instance-ID state and managed-key marker are the legacy
// direct agent's interface. No cloud-init cache or private key material is read.
const agentProbe = nativeProbePrelude + `
import base64, configparser, hashlib, pwd, socket, sys
def limited(path,limit):
    try:
        with open(path,"rb") as stream: data=stream.read(limit+1)
        return data[:limit],len(data)<=limit
    except OSError: return b"",False
e = {
    "boot_id": text("/proc/sys/kernel/random/boot_id"),
    "hostname": socket.gethostname(),
    "manufacturer": text("/sys/class/dmi/id/sys_vendor"),
    "product": text("/sys/class/dmi/id/product_name"),
    "uuid": text("/sys/class/dmi/id/product_uuid"),
    "cloud_init_checked": False, "cloud_init_ran": False, "managed_key": False, "key_file_complete": False,
}
try:
    props_list=["LoadState","UnitFileState","ActiveState","SubState","Type","Result","InvocationID","MainPID","ExecMainStartTimestampMonotonic","ExecStart"]
    output,code,complete=capture(["systemctl","show","google-guest-agent.service","--no-pager","--property="+",".join(props_list)],65536)
    props=dict(line.split("=",1) for line in output.splitlines() if "=" in line)
    if not complete or (code!=0 and "LoadState" not in props): e["probe_error"]="agent unit properties unavailable"
    e.update({
        "load_state":props.get("LoadState",""),"unit_file_state":props.get("UnitFileState",""),
        "active_state":props.get("ActiveState",""),"sub_state":props.get("SubState",""),
        "service_type":props.get("Type",""),"service_result":props.get("Result",""),
        "invocation_id":props.get("InvocationID",""),"pid":number(props.get("MainPID")),
        "start_us":number(props.get("ExecMainStartTimestampMonotonic")),
    })
    command=re.search(r"path=(/[^; ]*/google_guest_agent)\s*;\s*argv\[\]=\1\s*;",props.get("ExecStart",""))
    e["agent_command"]=bool(command)
    try:
        actual=os.readlink("/proc/"+str(e["pid"])+"/exe")
        e["agent_process"]=bool(command) and actual==os.path.realpath(command.group(1))
    except OSError: e["agent_process"]=False
    ci_units=["cloud-init-local.service","cloud-init.service","cloud-config.service","cloud-final.service"]
    output,code,complete=capture(["systemctl","show"]+ci_units+["--no-pager","--property=Id,LoadState,ExecMainStartTimestampMonotonic,ActiveState"],65536)
    states={}
    for block in output.strip().split("\n\n"):
        state=dict(line.split("=",1) for line in block.splitlines() if "=" in line)
        if "Id" in state: states[state["Id"]]=state
    e["cloud_init_checked"]=complete and all(
        unit in states and all(key in states[unit] for key in ("LoadState","ActiveState","ExecMainStartTimestampMonotonic"))
        for unit in ci_units)
    if not e["cloud_init_checked"]: e["probe_error"]="cloud-init unit evidence unavailable"
    for state in states.values():
        if number(state.get("ExecMainStartTimestampMonotonic"))>0 or state.get("ActiveState") in ("active","activating","reloading"):
            e["cloud_init_ran"]=True
    config=configparser.ConfigParser(interpolation=None,strict=False)
    content,complete=limited("/etc/default/instance_configs.cfg",65536)
    if not complete and content: e["probe_error"]="instance config exceeds probe limit"
    if content:
        try: config.read_string(content.decode("utf-8"))
        except (ValueError,UnicodeError,configparser.Error): e["probe_error"]="instance config is not supported"
    state_dir=config.get("Instance","instance_id_dir",fallback="/etc")
    e["instance_id_path"]=str(pathlib.Path(state_dir)/"google_instance_id")
    raw,complete=limited(e["instance_id_path"],64)
    instance_id=raw.decode("ascii","replace").strip()
    e["instance_id"]=instance_id if complete and re.fullmatch(r"[1-9][0-9]{0,19}",instance_id) else ""
    home=pwd.getpwnam(sys.argv[1]).pw_dir
    raw,complete=limited(str(pathlib.Path(home)/".ssh/authorized_keys"),65536)
    e["key_file_complete"]=complete
    lines=raw.decode("utf-8","replace").splitlines()
    for i,line in enumerate(lines):
        if i==0 or lines[i-1].strip()!="# Added by Google": continue
        fields=line.split()
        if len(fields)<2: continue
        try: blob=base64.b64decode(fields[1],validate=True)
        except ValueError: continue
        fingerprint="SHA256:"+base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
        if fingerprint==sys.argv[2]: e["managed_key"]=True
    # Version is diagnostic only; a journal may have rolled over.
    try:
        fields="MESSAGE,_BOOT_ID,_PID,_SYSTEMD_INVOCATION_ID"
        output,code,complete=capture(["journalctl","--boot=0","--unit=google-guest-agent.service","--output=json","--all","--no-pager","--lines=256","--output-fields="+fields])
        if complete and code==0:
            for line in output.splitlines():
                try: record=json.loads(line)
                except ValueError: continue
                if (record.get("_BOOT_ID")!=e["boot_id"].replace("-","") or number(record.get("_PID"))!=e["pid"] or record.get("_SYSTEMD_INVOCATION_ID")!=e["invocation_id"]): continue
                message=record.get("MESSAGE","")
                if isinstance(message,str) and message.startswith("GCE Agent Started (version ") and message.endswith(")"):
                    e["agent_version"]=message[len("GCE Agent Started (version "):-1][:128]
    except (OSError,ValueError,subprocess.SubprocessError): pass
except (OSError,ValueError,KeyError,subprocess.SubprocessError):
    e["probe_error"]="native guest-agent evidence unavailable"
print(json.dumps(e))
`
