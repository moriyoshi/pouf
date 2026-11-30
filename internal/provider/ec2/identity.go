// SPDX-License-Identifier: MIT OR Apache-2.0

package ec2

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"

	"pouf/internal/provider"
)

var instanceIDPattern = regexp.MustCompile(`^i-[0-9a-f]{8,17}$`)

// Identity provides cloud-init's documented EC2 identification signals. It is
// synthetic platform identity, not an AWS attestation or a Nitro device model.
type Identity = provider.Identity

func NewIdentity(instanceID string) (*Identity, error) {
	if !instanceIDPattern.MatchString(instanceID) {
		return nil, fmt.Errorf("EC2 instance ID must be i- followed by 8 to 17 lowercase hexadecimal digits")
	}
	sum := sha256.Sum256([]byte("pouf/ec2/" + instanceID))
	id := sum[:16]
	id[0] = 0xec
	id[1] = 0x20 | (id[1] & 0x0f)
	id[6] = (id[6] & 0x0f) | 0x40
	id[8] = (id[8] & 0x3f) | 0x80
	raw := hex.EncodeToString(id)
	uuid := raw[:8] + "-" + raw[8:12] + "-" + raw[12:16] + "-" + raw[16:20] + "-" + raw[20:]
	return &Identity{Provider: "ec2", InstanceID: instanceID, Manufacturer: "Amazon EC2", Product: "pouf.local", Serial: uuid, UUID: uuid}, nil
}
