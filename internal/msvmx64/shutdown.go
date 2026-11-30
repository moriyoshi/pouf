// SPDX-License-Identifier: MIT OR Apache-2.0

package msvmx64

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
)

var errQMPStoppedForPM = errors.New("QMP stopped after emulated PM power-off")
var errGuestReset = errors.New("guest requested a reboot; Azure x64 reset is not supported")

// readShutdownQMP completes the monitor handshake and waits for a terminal
// event. Guest reset and hibernation are not ordinary guest power-off.
func readShutdownQMP(conn net.Conn) error {
	dec, enc := json.NewDecoder(conn), json.NewEncoder(conn)
	var greeting struct {
		QMP json.RawMessage `json:"QMP"`
	}
	if err := dec.Decode(&greeting); err != nil || len(greeting.QMP) == 0 {
		return fmt.Errorf("QMP greeting: %w", errors.Join(err, errors.New("invalid or missing greeting")))
	}
	if err := enc.Encode(map[string]any{"execute": "qmp_capabilities", "id": 1}); err != nil {
		return err
	}
	ready, suspended := false, false
	for {
		var msg struct {
			Event  string          `json:"event"`
			ID     int             `json:"id"`
			Return json.RawMessage `json:"return"`
			Error  json.RawMessage `json:"error"`
			Data   struct {
				Guest  bool   `json:"guest"`
				Reason string `json:"reason"`
			} `json:"data"`
		}
		if err := dec.Decode(&msg); err != nil {
			return fmt.Errorf("QMP monitor: %w", err)
		}
		if msg.ID == 1 {
			if len(msg.Error) != 0 || len(msg.Return) == 0 {
				return errors.New("QMP capability negotiation failed")
			}
			ready = true
		}
		if msg.Event == "SUSPEND_DISK" || msg.Event == "SUSPEND" || msg.Event == "GUEST_PANICKED" || msg.Event == "GUEST_CRASHLOADED" {
			suspended = true
		}
		if msg.Event == "SHUTDOWN" {
			if ready && !suspended && msg.Data.Guest && msg.Data.Reason == "guest-reset" {
				return errGuestReset
			}
			if !ready || suspended || !msg.Data.Guest || msg.Data.Reason != "guest-shutdown" {
				return fmt.Errorf("unexpected QMP shutdown: guest=%t reason=%q suspended=%t", msg.Data.Guest, msg.Data.Reason, suspended)
			}
			return nil
		}
	}
}
