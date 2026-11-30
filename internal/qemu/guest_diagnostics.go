// SPDX-License-Identifier: MIT OR Apache-2.0

package qemu

import (
	"bufio"
	"io"
	"os"
	"path/filepath"
	"regexp"

	"pouf/internal/report"
)

// NetBSD identifies an unattached PCI function by vendor and product. This is
// observed guest output, not a claim about other kernels or loadable drivers.
var unconfiguredGVNIC = regexp.MustCompile(`(?i)^(?:\[[ 0-9.]+\][ \t]*)?(?:pci[0-9]+:[ \t]*)?vendor[ \t]+(?:0x)?1ae0[ \t]+product[ \t]+(?:0x)?0042\b[^\r\n]{0,512}\bnot configured\b`)

func recordGuestDeviceDiagnostics(cfg Config, r *report.Report) {
	if cfg.Profile != "gce" || cfg.Network == "none" || (cfg.NetworkDevice != "gvnic" && cfg.NetworkDevice != "gvnic-vfio") {
		return
	}
	f, err := os.Open(filepath.Join(r.Directory, "serial.log"))
	if err != nil {
		return
	}
	defer f.Close()
	// The serial capture itself is capped at 64 MiB. Keep per-line memory
	// bounded and treat unreadable or truncated output as no observation.
	scanner := bufio.NewScanner(io.LimitReader(f, 64<<20))
	scanner.Buffer(make([]byte, 4096), 1<<20)
	for scanner.Scan() {
		if unconfiguredGVNIC.Match(scanner.Bytes()) {
			r.Add("gce-gvnic-binding", report.Unsupported, false,
				"Guest serial reports the Google Ethernet PCI device as not configured. This guest did not bind gVNIC at that point; a compatible GCE first- or second-generation configuration can use --network-device virtio. Custom or loadable drivers may differ.")
			return
		}
	}
}
