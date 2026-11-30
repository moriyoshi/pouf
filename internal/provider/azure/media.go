// SPDX-License-Identifier: MIT OR Apache-2.0

package azure

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/xml"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// OVF uses Azure's actual provisioning namespaces and no passwords. Public keys
// are supplied through IMDS, avoiding unsupported certificate transport.
func (s *Service) OVF() []byte {
	escape := func(value string) string {
		var b bytes.Buffer
		_ = xml.EscapeText(&b, []byte(value))
		return b.String()
	}
	c := s.config
	return []byte(fmt.Sprintf(`<?xml version="1.0" encoding="utf-8"?>
<Environment xmlns="http://schemas.dmtf.org/ovf/environment/1" xmlns:wa="http://schemas.microsoft.com/windowsazure">
<wa:ProvisioningSection><wa:Version>1.0</wa:Version><wa:LinuxProvisioningConfigurationSet>
<wa:ConfigurationSetType>LinuxProvisioningConfiguration</wa:ConfigurationSetType>
<wa:HostName>%s</wa:HostName><wa:UserName>%s</wa:UserName><wa:DisableSshPasswordAuthentication>true</wa:DisableSshPasswordAuthentication>
<wa:CustomData>%s</wa:CustomData>
</wa:LinuxProvisioningConfigurationSet></wa:ProvisioningSection>
<wa:PlatformSettingsSection><wa:Version>1.0</wa:Version><wa:PlatformSettings><wa:PreprovisionedVm>false</wa:PreprovisionedVm><wa:ProvisionGuestAgent>true</wa:ProvisionGuestAgent></wa:PlatformSettings></wa:PlatformSettingsSection>
</Environment>`, escape(c.Hostname), escape(c.AdminUser), base64.StdEncoding.EncodeToString(c.UserData)))
}

// WriteMedia produces a private ISO with exactly ovf-env.xml at its root.
// xorriso uses explicit source/destination mapping; input paths never become
// graft-point expressions or shell commands.
func (s *Service) WriteMedia(ctx context.Context, dir string) (string, error) {
	tool, err := exec.LookPath("xorriso")
	if err != nil {
		return "", fmt.Errorf("Azure provisioning media requires xorriso: %w", err)
	}
	ovf := filepath.Join(dir, "ovf-env.xml")
	f, err := os.OpenFile(ovf, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return "", err
	}
	_, writeErr := f.Write(s.OVF())
	closeErr := f.Close()
	if writeErr != nil {
		return "", writeErr
	}
	if closeErr != nil {
		return "", closeErr
	}
	iso := filepath.Join(dir, "provisioning.iso")
	if _, err := os.Lstat(iso); !os.IsNotExist(err) {
		return "", fmt.Errorf("provisioning ISO destination must not exist")
	}
	cmd := exec.CommandContext(ctx, tool, "-outdev", iso, "-volid", "AZURE_OVF", "-map", ovf, "/ovf-env.xml", "-commit")
	cmd.Dir = dir
	output, err := cmd.CombinedOutput()
	if err != nil {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		if len(output) > 4096 {
			output = output[:4096]
		}
		return "", fmt.Errorf("create Azure ISO: %w: %s", err, strings.TrimSpace(string(output)))
	}
	if err := os.Chmod(iso, 0600); err != nil {
		return "", err
	}
	return iso, nil
}
