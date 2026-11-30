// SPDX-License-Identifier: MIT OR Apache-2.0

// Package overlay implements the `pouf network` daemon and the client that
// lets a run join it. See docs/networking/overlay-design.md "Overlay daemon".
//
// Wire protocol: every connection to the control socket starts with one
// newline-delimited JSON request (at most maxLine bytes, read within
// handshakeTimeout). The request's Op selects the connection's role:
//
//	status    one reply, then close
//	down      one reply, then the daemon stops (refused for a cluster's overlay)
//	session   reply with the lease, then a long-lived stream: the client sends
//	          "start" lines, the daemon sends event lines. Closing the stream
//	          detaches the port; it is the lease.
//	snapshot  one reply with the session's current snapshot
//	ssh       reply, then raw bytes spliced to the guest's port 22
//	wait      reply once the attachment's WaitGuest returns
//
// Frames do not use the control socket: the daemon attaches each port with a
// Unix socket in its runtime directory and the run relays QEMU's
// length-prefixed frame stream to it byte for byte.
package overlay

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	"pouf/internal/network"
)

const (
	// maxLine bounds one JSON message.
	maxLine = 64 << 10
	// handshakeTimeout bounds a peer's first request line.
	handshakeTimeout = 5 * time.Second
	// serviceHeader tells the run which of its handlers a proxied guest
	// request is for. The daemon always overwrites it.
	serviceHeader = "X-Pouf-Service"

	opStatus   = "status"
	opDown     = "down"
	opSession  = "session"
	opStart    = "start"
	opSnapshot = "snapshot"
	opSSH      = "ssh"
	opWait     = "wait"

	eventStarted = "started"
	eventError   = "error"
	eventARP     = "arp"
)

// request is a client-to-daemon message.
type request struct {
	Op string `json:"op"`
	// Session identifies a session for snapshot, ssh and wait.
	Session string `json:"session,omitempty"`

	// session
	Instance       string `json:"instance,omitempty"`
	Provider       string `json:"provider,omitempty"`
	MTU            uint16 `json:"mtu,omitempty"`
	ServicesSocket string `json:"services_socket,omitempty"`
	ObserveARP     bool   `json:"observe_arp,omitempty"`

	// start: which services the run offers
	Metadata   bool `json:"metadata,omitempty"`
	WireServer bool `json:"wire_server,omitempty"`
	HostPlugin bool `json:"host_plugin,omitempty"`
}

// message is a daemon-to-client message: a reply or a session event.
type message struct {
	OK    bool   `json:"ok,omitempty"`
	Error string `json:"error,omitempty"`
	Event string `json:"event,omitempty"`

	Session  string            `json:"session,omitempty"`
	IP       string            `json:"ip,omitempty"`
	MAC      string            `json:"mac,omitempty"`
	Port     string            `json:"port,omitempty"` // frame socket of the attachment
	Snapshot *network.Snapshot `json:"snapshot,omitempty"`
	ARP      *network.ARPEvent `json:"arp,omitempty"`
	Status   *Status           `json:"status,omitempty"`
}

// Status is a daemon's answer to a status request.
type Status struct {
	Name     string                 `json:"name"`
	Provider string                 `json:"provider"` // "none" when there is no provider
	MTU      uint16                 `json:"mtu"`
	PID      int                    `json:"pid"`
	Socket   string                 `json:"socket"`
	Egress   string                 `json:"egress"`            // "denied" or the egress label
	Cluster  string                 `json:"cluster,omitempty"` // the owning `pouf cluster up`; empty for `pouf network up`
	Fabric   network.FabricSnapshot `json:"fabric"`
}

// Instances lists the names of the attached instances.
func (s Status) Instances() []string {
	var names []string
	for _, a := range s.Fabric.Attachments {
		if a.Attached {
			names = append(names, a.Name)
		}
	}
	return names
}

// readLine reads one newline-terminated line without buffering past it, so
// raw bytes that follow a handshake stay in the connection.
func readLine(r io.Reader) ([]byte, error) {
	var line []byte
	var b [1]byte
	for {
		if _, err := io.ReadFull(r, b[:]); err != nil {
			if err == io.EOF && len(line) > 0 {
				err = io.ErrUnexpectedEOF
			}
			return nil, err
		}
		if b[0] == '\n' {
			return line, nil
		}
		if len(line) >= maxLine {
			return nil, errors.New("overlay message too long")
		}
		line = append(line, b[0])
	}
}

func readJSON(r io.Reader, v any) error {
	line, err := readLine(r)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(line, v); err != nil {
		return fmt.Errorf("overlay message: %w", err)
	}
	return nil
}

func writeJSON(w io.Writer, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	data = append(data, '\n')
	_, err = w.Write(data)
	return err
}

func newID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b[:])
}

// normProvider maps the run's "none" and the empty string to the fabric's "".
func normProvider(p string) string {
	if p == "none" {
		return ""
	}
	return p
}

// splice copies both ways until both directions end, half-closing where the
// connection supports it.
func splice(a, b net.Conn) {
	done := make(chan struct{}, 2)
	cp := func(dst, src net.Conn) {
		_, _ = io.Copy(dst, src)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		} else {
			_ = dst.Close()
		}
		done <- struct{}{}
	}
	go cp(a, b)
	go cp(b, a)
	<-done
	<-done
	_ = a.Close()
	_ = b.Close()
}

// relay copies frames both ways and closes both ends when either direction ends.
// A non-nil capture records the frames of both directions; a is the QEMU side.
func relay(a, b net.Conn, capture *network.PcapWriter) {
	done := make(chan struct{}, 2)
	cp := func(dst, src net.Conn) {
		var r io.Reader = src
		if capture != nil {
			// The tap parses the stream framing itself and never fails.
			r = io.TeeReader(src, capture.StreamTap())
		}
		_, _ = io.Copy(dst, r)
		done <- struct{}{}
	}
	go cp(a, b)
	go cp(b, a)
	<-done
	_ = a.Close()
	_ = b.Close()
	<-done
}
