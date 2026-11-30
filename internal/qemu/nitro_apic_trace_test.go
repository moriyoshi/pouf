// SPDX-License-Identifier: MIT OR Apache-2.0

package qemu

import (
	"fmt"
	"strings"
	"testing"
)

// nitroAPICStartupEvidence finds a sampled BSP SVR-enable, INIT, SIPI
// sequence before the trace site limit. Memory callbacks observe completed
// writes and subsequent register reads; they are not an atomic APIC trace.
func nitroAPICStartupEvidence(log []byte) (string, error) {
	var enabled bool
	var initValue uint32
	for _, line := range strings.Split(string(log), "\n") {
		if strings.Contains(line, "pouf APIC trace site limit reached") {
			return "", fmt.Errorf("trace limit preceded a complete startup sequence")
		}
		var vp uint32
		var pc, addr uint64
		var value, svr uint32
		var readResult, svrResult int
		n, _ := fmt.Sscanf(line, "pouf APIC write vp=%d pc=%x addr=%x value=%x read=%d svr=%x svr_read=%d", &vp, &pc, &addr, &value, &readResult, &svr, &svrResult)
		if n != 7 || vp != 0 || readResult != 0 || svrResult != 0 {
			continue
		}
		if addr == 0xfee000f0 {
			enabled = value&0x100 != 0 && svr&0x100 != 0
			continue
		}
		if addr != 0xfee00300 {
			continue
		}
		mode := (value >> 8) & 7
		if mode != 5 && mode != 6 {
			continue
		}
		if !enabled || svr&0x100 == 0 {
			return "", fmt.Errorf("startup ICR observed before a sampled enabled BSP SVR")
		}
		if mode == 5 {
			initValue = value
		} else if initValue != 0 {
			return fmt.Sprintf("enabled SVR=%#x INIT=%#x SIPI=%#x", svr, initValue, value), nil
		}
	}
	return "", fmt.Errorf("incomplete sampled SVR, INIT and SIPI sequence")
}

func TestNitroAPICStartupEvidence(t *testing.T) {
	svr := "pouf APIC write vp=0 pc=ffffffff8058a32e addr=fee000f0 value=000001ef read=0 svr=000001ef svr_read=0 bytes=90\n"
	init := "pouf APIC write vp=0 pc=ffffffff8058b118 addr=fee00300 value=00004500 read=0 svr=000001ef svr_read=0 bytes=90\n"
	sipi := "pouf APIC write vp=0 pc=ffffffff8058b28d addr=fee00300 value=00004602 read=0 svr=000001ef svr_read=0 bytes=90\n"
	limit := "pouf APIC trace site limit reached\n"
	for _, tc := range []struct {
		name, log string
		want      bool
	}{
		{"complete", svr + init + sipi, true},
		{"limit after evidence", svr + init + sipi + limit, true},
		{"limit before evidence", svr + init + limit + sipi, false},
		{"no enable", init + sipi, false},
		{"no init", svr + sipi, false},
		{"failed read", svr + strings.Replace(init, "read=0", "read=-1", 1) + sipi, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := nitroAPICStartupEvidence([]byte(tc.log))
			if (err == nil) != tc.want {
				t.Fatalf("evidence error: %v", err)
			}
		})
	}
}
