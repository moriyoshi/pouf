// SPDX-License-Identifier: MIT OR Apache-2.0

package verify

import (
	"context"
	"errors"
	"fmt"

	"golang.org/x/crypto/ssh"
)

// This verifies the bounded legacy goal-state fallback only. It does not
// establish extension execution, guest-agent updates, or certificate support.
func verifyAzureAgentGoalState(ctx context.Context, client *ssh.Client, opts Options) error {
	if opts.Identity == nil || opts.Identity.Provider != "azure" || opts.InstanceID == "" {
		return errors.New("Azure agent verification requires an Azure instance identity")
	}
	const probe = `import subprocess,sys,time,xml.etree.ElementTree as ET
deadline=time.monotonic()+45
while time.monotonic() < deadline:
    try:
        doc=ET.parse("/var/lib/waagent/SharedConfig.xml").getroot()
        deployment=doc.find("Deployment")
        active=any(subprocess.run(["systemctl","is-active","--quiet",unit],timeout=3).returncode == 0 for unit in ("walinuxagent.service","waagent.service"))
        if doc.tag == "SharedConfig" and deployment is not None and deployment.get("name") == sys.argv[1] and active:
            sys.exit(0)
    except (OSError, ET.ParseError, subprocess.TimeoutExpired):
        pass
    time.sleep(1)
sys.exit(1)`
	if _, _, err := command(ctx, client, "sudo -n python3 -c "+quote(probe)+" "+quote(opts.InstanceID)); err != nil {
		return fmt.Errorf("Azure agent goal-state check: %w", err)
	}
	return nil
}
