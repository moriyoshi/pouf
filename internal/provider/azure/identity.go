// SPDX-License-Identifier: MIT OR Apache-2.0

// Package azure supplies a bounded synthetic Azure cloud-init environment.
package azure

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"regexp"

	"pouf/internal/provider"
)

const ChassisAssetTag = "7783-7084-3265-9085-8269-3286-77"
const ProductVersion = "Hyper-V UEFI Release v4.1"
const WireServerIP = "168.63.129.16"

var uuidPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

func NewID() (string, error) {
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return "", err
	}
	id[6] = (id[6] & 15) | 0x40
	id[8] = (id[8] & 63) | 0x80
	raw := hex.EncodeToString(id[:])
	return raw[:8] + "-" + raw[8:12] + "-" + raw[12:16] + "-" + raw[16:20] + "-" + raw[20:], nil
}
func NewIdentity(id string) (*provider.Identity, error) {
	if !uuidPattern.MatchString(id) {
		return nil, fmt.Errorf("Azure VM ID must be a canonical lowercase UUID")
	}
	return &provider.Identity{Provider: "azure", InstanceID: id, UUID: id, Serial: id, Manufacturer: "Microsoft Corporation", Product: "Virtual Machine", ProductVersion: ProductVersion, ChassisAssetTag: ChassisAssetTag}, nil
}
