// SPDX-License-Identifier: MIT OR Apache-2.0

package msvmx64

import (
	"errors"
	"fmt"
	"net"
	"testing"
)

func TestShutdownQMPEventClassification(t *testing.T) {
	for _, tc := range []struct {
		name, events string
		ok           bool
		reset        bool
	}{
		{"poweroff", `{"event":"SHUTDOWN","data":{"guest":true,"reason":"guest-shutdown"}}`, true, false},
		{"reset", `{"event":"SHUTDOWN","data":{"guest":true,"reason":"guest-reset"}}`, false, true},
		{"host-reset", `{"event":"SHUTDOWN","data":{"guest":false,"reason":"guest-reset"}}`, false, false},
		{"host", `{"event":"SHUTDOWN","data":{"guest":false,"reason":"host-signal"}}`, false, false},
		{"hibernate", `{"event":"SUSPEND_DISK"}` + "\n" + `{"event":"SHUTDOWN","data":{"guest":true,"reason":"guest-shutdown"}}`, false, false},
		{"panic", `{"event":"GUEST_PANICKED"}` + "\n" + `{"event":"SHUTDOWN","data":{"guest":true,"reason":"guest-shutdown"}}`, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, server := net.Pipe()
			defer client.Close()
			go func() {
				defer server.Close()
				_, _ = fmt.Fprintln(server, `{"QMP":{"version":{}}}`)
				var b [256]byte
				_, _ = server.Read(b[:])
				_, _ = fmt.Fprintln(server, `{"return":{},"id":1}`)
				_, _ = fmt.Fprintln(server, tc.events)
			}()
			if err := readShutdownQMP(client); (err == nil) != tc.ok || errors.Is(err, errGuestReset) != tc.reset {
				t.Fatalf("shutdown event: %v", err)
			}
		})
	}
}
