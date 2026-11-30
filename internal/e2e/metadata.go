// SPDX-License-Identifier: MIT OR Apache-2.0

package e2e

import (
	"bytes"
	"context"
	"fmt"
	"time"

	starlarkjson "go.starlark.net/lib/json"
	"go.starlark.net/starlark"

	"pouf/internal/provider/gce"
)

// bMetadataUpdate implements vm.metadata_update(update, wait_for_waiters=0,
// timeout=60): send a GCE metadata update through the run's control socket
// while the guest is held. update is a dict in the --gce-metadata format
// (instance_attributes, project_attributes, tags; a None attribute value
// deletes the attribute). With wait_for_waiters=N the update is sent only
// once at least N guest long polls (wait_for_change) are pending, so a guest
// waiting for a change observes it as one. Returns {"changed", "updates",
// "waiters"} from the acknowledgement.
func (v *vmValue) bMetadataUpdate(args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var update starlark.Value
	waiters := 0
	var timeoutV starlark.Value = starlark.MakeInt(60)
	if err := starlark.UnpackArgs("vm.metadata_update", args, kwargs, "update", &update, "wait_for_waiters?", &waiters, "timeout?", &timeoutV); err != nil {
		return nil, err
	}
	if _, ok := update.(*starlark.Dict); !ok {
		return nil, fmt.Errorf("vm.metadata_update: update must be a dict, got %s", update.Type())
	}
	if waiters < 0 {
		return nil, fmt.Errorf("vm.metadata_update: wait_for_waiters must not be negative")
	}
	secs, ok := starlark.AsFloat(timeoutV)
	if !ok || secs <= 0 {
		return nil, fmt.Errorf("vm.metadata_update: timeout must be a positive number of seconds, got %s", timeoutV)
	}
	if _, err := v.guest("metadata_update()"); err != nil {
		return nil, err
	}
	if v.metadataSocket == "" {
		return nil, fmt.Errorf("vm %q: metadata_update() needs GCE metadata (--metadata gce or --profile gce); this run has no metadata control socket", v.name)
	}
	encoded, err := starlark.Call(&starlark.Thread{Name: "metadata_update"}, starlarkjson.Module.Members["encode"], starlark.Tuple{update}, nil)
	if err != nil {
		return nil, fmt.Errorf("vm.metadata_update: %w", err)
	}
	decoded, err := gce.DecodeUpdate(bytes.NewReader([]byte(string(encoded.(starlark.String)))))
	if err != nil {
		return nil, fmt.Errorf("vm.metadata_update: %w", err)
	}
	parent := v.holdCtx
	if parent == nil {
		parent = v.h.ctx
	}
	ctx, cancel := context.WithTimeout(parent, time.Duration(secs*float64(time.Second)))
	defer cancel()
	if waiters > 0 {
		tick := time.NewTicker(20 * time.Millisecond)
		defer tick.Stop()
		pending := 0
		timedOut := func() error {
			if parent.Err() == nil {
				return fmt.Errorf("vm %q: metadata_update: %d of %d long polls pending after %gs", v.name, pending, waiters, secs)
			}
			return parent.Err()
		}
		for {
			status, err := gce.ControlStatus(ctx, v.metadataSocket)
			if err != nil {
				if ctx.Err() != nil {
					return nil, timedOut()
				}
				return nil, fmt.Errorf("vm %q: metadata control status: %w", v.name, err)
			}
			pending = status.Waiters
			if pending >= waiters {
				break
			}
			select {
			case <-ctx.Done():
				return nil, timedOut()
			case <-v.done:
				return nil, fmt.Errorf("vm %q: the guest is no longer running (its run ended: %s)", v.name, v.describe())
			case <-tick.C:
			}
		}
	}
	result, err := gce.SendUpdate(ctx, v.metadataSocket, decoded)
	if err != nil {
		return nil, fmt.Errorf("vm %q: metadata update: %w", v.name, err)
	}
	d := starlark.NewDict(3)
	_ = d.SetKey(starlark.String("changed"), starlark.Bool(result.Changed))
	_ = d.SetKey(starlark.String("updates"), starlark.MakeUint64(result.Updates))
	_ = d.SetKey(starlark.String("waiters"), starlark.MakeInt(result.Waiters))
	return d, nil
}
