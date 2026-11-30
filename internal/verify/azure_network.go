// SPDX-License-Identifier: MIT OR Apache-2.0

package verify

import (
	"context"
	"errors"
	"fmt"
	"time"

	"golang.org/x/crypto/ssh"
)

// verifyAzureNetworkReopen exercises the single synthetic NIC exposed by the
// MSVM runner. It checks a fresh connection rather than relying on the SSH
// session that issued the link cycle. The first host key is still TOFU.
func verifyAzureNetworkReopen(ctx context.Context, client *ssh.Client, opts Options, bootID, fingerprint string) error {
	if opts.Identity == nil || opts.Identity.Provider != "azure" || opts.InstanceID == "" || bootID == "" || fingerprint == "" {
		return errors.New("Azure NIC reopen requires a verified guest identity")
	}
	const cycle = `sudo -n sh -c 'iface=$(ls /sys/bus/vmbus/drivers/hv_netvsc/fdb1d8c1-1111-2222-3333-123456789abc/net); test -n "$iface" && ip link set "$iface" down && ip link set "$iface" up'`
	if _, _, err := command(ctx, client, cycle); err != nil {
		return fmt.Errorf("cycle Azure synthetic NIC: %w", err)
	}
	opts.ExpectedHostKeyFingerprint = fingerprint
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		fresh, _, err := connect(ctx, opts)
		if err == nil {
			defer fresh.Close()
			stop := context.AfterFunc(ctx, func() { _ = fresh.Close() })
			defer stop()
			const probe = `import json,sys,urllib.request; r=urllib.request.Request("http://169.254.169.254/metadata/instance?api-version=2021-02-01",headers={"Metadata":"true"}); d=json.load(urllib.request.urlopen(r,timeout=5)); sys.exit(0 if d["compute"]["vmId"] == sys.argv[1] and open("/proc/sys/kernel/random/boot_id").read().strip() == sys.argv[2] else 1)`
			_, _, err = command(ctx, fresh, "python3 -c "+quote(probe)+" "+quote(opts.InstanceID)+" "+quote(bootID))
			if err != nil {
				return fmt.Errorf("post-reopen Azure identity: %w", err)
			}
			return nil
		}
		if sshAuthDefect(err) {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}
