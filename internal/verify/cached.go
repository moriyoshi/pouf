// SPDX-License-Identifier: MIT OR Apache-2.0

package verify

import (
	"context"
	"encoding/json"
	"strings"
	"time"
)

// diagnoseCachedState uses the prior instance key only to diagnose a completed
// boot that retained the old instance identity. It can never satisfy key
// delivery or execute workload assertions for the new instance.
func diagnoseCachedState(ctx context.Context, opts Options) (*Evidence, string) {
	if opts.PreviousSigner == nil || opts.PreviousInstanceID == "" || opts.Identity == nil {
		return nil, ""
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	previous := opts
	previous.Signer = opts.PreviousSigner
	client, fingerprint, err := connect(ctx, previous)
	if err != nil {
		return nil, ""
	}
	defer client.Close()
	stop := context.AfterFunc(ctx, func() { _ = client.Close() })
	defer stop()
	data, _, err := command(ctx, client, probeCommand())
	if err != nil {
		return nil, ""
	}
	var e Evidence
	if json.Unmarshal(data, &e) != nil || !e.CurrentBoot || !e.Complete ||
		e.InstanceID != opts.PreviousInstanceID || e.InstanceID == opts.InstanceID ||
		!strings.EqualFold(e.UUID, opts.Identity.UUID) || e.Manufacturer != opts.Identity.Manufacturer ||
		((opts.Identity.Provider == "gce" || opts.Identity.Provider == "azure") && e.Product != opts.Identity.Product) ||
		!bootIDPattern.MatchString(e.BootID) {
		return nil, ""
	}
	return &e, fingerprint
}
