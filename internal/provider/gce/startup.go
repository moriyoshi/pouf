// SPDX-License-Identifier: MIT OR Apache-2.0

package gce

import (
	"errors"
	"unicode/utf8"
)

const MaxStartupScriptBytes = 256 * 1024

// StartupScript selects the inline script the native runner will see.
// URL scripts require remote downloads and are outside the verified subset.
func StartupScript(c Config) (string, error) {
	for _, scope := range []map[string]*string{c.Initial.InstanceAttributes, c.Initial.ProjectAttributes} {
		if value := scope["startup-script-url"]; value != nil && *value != "" {
			return "", errors.New("startup-script verification supports inline scripts; startup-script-url is unsupported")
		}
	}
	for _, scope := range []map[string]*string{c.Initial.InstanceAttributes, c.Initial.ProjectAttributes} {
		if value := scope["startup-script"]; value != nil && *value != "" {
			if !utf8.ValidString(*value) || len(*value) > MaxStartupScriptBytes {
				return "", errors.New("inline startup script must be UTF-8 and at most 256 KiB")
			}
			return *value, nil
		}
	}
	return "", errors.New("startup-script verification requires a nonempty startup-script attribute or --startup-script file")
}
