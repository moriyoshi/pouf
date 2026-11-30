// SPDX-License-Identifier: MIT OR Apache-2.0

package verify

import (
	"context"
	"errors"
	"fmt"

	"golang.org/x/crypto/ssh"
)

func verifyAzureKVPExchange(ctx context.Context, client *ssh.Client, opts Options) error {
	if opts.Identity == nil || opts.Identity.Provider != "azure" || opts.InstanceID == "" || opts.SetAzureKVP == nil || opts.DeleteAzureKVP == nil || opts.EnumerateAzureKVP == nil {
		return errors.New("Azure KVP verification requires an Azure instance and KVP service")
	}
	key, value := "pouf."+opts.InstanceID, opts.InstanceID
	if err := opts.SetAzureKVP(ctx, key, value); err != nil {
		return fmt.Errorf("KVP set: %w", err)
	}
	const probe = `import sys
from pathlib import Path
data=Path("/var/lib/hyperv/.kvp_pool_0").read_bytes()
key,value,expected=sys.argv[1:]
if len(data) % 2560:
    sys.exit(1)
records=[data[i:i+2560] for i in range(0,len(data),2560)]
matches=[r for r in records if r[:512].split(b"\0",1)[0] == key.encode()]
if expected == "present":
    sys.exit(not any(r[512:].split(b"\0",1)[0] == value.encode() for r in matches))
sys.exit(bool(matches))`
	check := func(expected string) error {
		_, _, err := command(ctx, client, "sudo -n python3 -c "+quote(probe)+" "+quote(key)+" "+quote(value)+" "+quote(expected))
		return err
	}
	readErr := check("present")
	if readErr == nil && opts.GetAzureKVP != nil {
		readErr = verifyAzureKVPGet(ctx, opts.GetAzureKVP, key, value)
	}
	if readErr == nil {
		found := false
		for i := uint32(0); i < 256; i++ {
			guestKey, guestValue, err := opts.EnumerateAzureKVP(ctx, 0, i)
			if err != nil {
				readErr = fmt.Errorf("KVP enumeration index %d: %w", i, err)
				break
			}
			if guestKey == key {
				if guestValue != value {
					readErr = errors.New("KVP enumerated value differs")
				}
				found = true
				break
			}
		}
		if readErr == nil && !found {
			readErr = errors.New("KVP key not found within enumeration limit")
		}
	}
	if readErr == nil && opts.LookupAzureKVP != nil {
		got, found, err := opts.LookupAzureKVP(ctx, 0, key)
		if err != nil {
			readErr = fmt.Errorf("KVP lookup: %w", err)
		} else if !found || got != value {
			readErr = errors.New("KVP lookup did not return the expected value")
		}
	}
	deleteErr := opts.DeleteAzureKVP(ctx, key)
	if readErr != nil || deleteErr != nil {
		return fmt.Errorf("KVP guest read or delete: %w", errors.Join(readErr, deleteErr))
	}
	if err := check("absent"); err != nil {
		return fmt.Errorf("KVP guest delete readback: %w", err)
	}
	if opts.LookupAzureKVP != nil {
		_, found, err := opts.LookupAzureKVP(ctx, 0, key)
		if err != nil {
			return fmt.Errorf("KVP lookup after delete: %w", err)
		}
		if found {
			return errors.New("KVP lookup found a deleted key")
		}
	}
	guestKey, _, err := opts.EnumerateAzureKVP(ctx, 2, 0)
	if err != nil {
		return fmt.Errorf("KVP guest automatic pool: %w", err)
	}
	if guestKey == "" {
		return errors.New("empty KVP automatic pool key")
	}
	return nil
}

func verifyAzureKVPGet(ctx context.Context, get func(context.Context, uint8, string) (string, error), key, value string) error {
	got, err := get(ctx, 0, key)
	var getErr error
	if err != nil {
		getErr = fmt.Errorf("KVP get: %w", err)
	} else if got != value {
		getErr = fmt.Errorf("KVP retrieved value differs (got %d bytes, expected %d)", len(got), len(value))
	}
	// The key is instance-unique and was never created. A successful GET
	// of this name is not evidence of a functioning lookup operation.
	if _, err := get(ctx, 0, key+".missing"); err == nil {
		getErr = errors.Join(getErr, errors.New("KVP get reported success for a missing key"))
	} else {
		var status interface{ KVPStatus() uint32 }
		if !errors.As(err, &status) || status.KVPStatus() != 0x80070103 {
			getErr = errors.Join(getErr, fmt.Errorf("missing-key KVP get returned unexpected error: %w", err))
		} else if getErr != nil {
			getErr = errors.Join(getErr, fmt.Errorf("missing-key KVP get returned: %w", err))
		}
	}
	return getErr
}
