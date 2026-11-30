// SPDX-License-Identifier: MIT OR Apache-2.0

// Package provider defines evidence shared by synthetic machine profiles.
package provider

// Identity describes synthetic SMBIOS signals, never provider attestation.
type Identity struct {
	ChassisAssetTag string `json:"chassis_asset_tag,omitempty"`
	Provider        string `json:"provider"`
	InstanceID      string `json:"instance_id"`
	Manufacturer    string `json:"manufacturer"`
	Product         string `json:"product"`
	ProductVersion  string `json:"product_version,omitempty"`
	Serial          string `json:"serial"`
	UUID            string `json:"uuid"`
}

// Values are constructed by a provider, with fixed strings or validated IDs.
func (i *Identity) Args() []string {
	version := i.ProductVersion
	if version == "" {
		version = "1.0"
	}
	args := []string{"-uuid", i.UUID, "-smbios", "type=1,manufacturer=" + i.Manufacturer + ",product=" + i.Product + ",version=" + version + ",serial=" + i.Serial + ",uuid=" + i.UUID}
	if i.ChassisAssetTag != "" {
		args = append(args, "-smbios", "type=3,manufacturer="+i.Manufacturer+",asset="+i.ChassisAssetTag)
	}
	return args
}
