// SPDX-License-Identifier: MIT OR Apache-2.0

package gce

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strconv"

	"pouf/internal/provider"
)

// ParseID accepts canonical, nonzero unsigned decimal IDs without rounding.
func ParseID(id string) (uint64, error) {
	n, err := strconv.ParseUint(id, 10, 64)
	if err != nil || n == 0 || strconv.FormatUint(n, 10) != id {
		return 0, fmt.Errorf("GCE ID must be a nonzero unsigned decimal integer")
	}
	return n, nil
}

func NewIdentity(instanceID string) (*provider.Identity, error) {
	if _, err := ParseID(instanceID); err != nil {
		return nil, err
	}
	sum := sha256.Sum256([]byte("pouf/gce/" + instanceID))
	id := sum[:16]
	id[6] = (id[6] & 0x0f) | 0x40
	id[8] = (id[8] & 0x3f) | 0x80
	raw := hex.EncodeToString(id)
	uuid := raw[:8] + "-" + raw[8:12] + "-" + raw[12:16] + "-" + raw[16:20] + "-" + raw[20:]
	return &provider.Identity{Provider: "gce", InstanceID: instanceID, Manufacturer: "Google", Product: "Google Compute Engine", Serial: "GoogleCloud-" + uuid, UUID: uuid}, nil
}
