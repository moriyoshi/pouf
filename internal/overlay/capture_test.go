// SPDX-License-Identifier: MIT OR Apache-2.0

package overlay

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"testing"

	"pouf/internal/network"
)

func TestRelayCaptureRecordsBothDirections(t *testing.T) {
	qemuEnd, relayQ := net.Pipe()
	daemonEnd, relayD := net.Pipe()
	var pcap bytes.Buffer
	pw := network.NewPcapWriter(&pcap, 0)
	done := make(chan struct{})
	go func() { relay(relayQ, relayD, pw); close(done) }()

	toDaemon := append(bytes.Repeat([]byte{0xff}, 6), 0x02, 0, 0, 0, 0, 1, 0x88, 0xb5, 1)
	toGuest := append([]byte{0x02, 0, 0, 0, 0, 1}, 0x02, 0, 0, 0, 0, 2, 0x88, 0xb5, 2)
	send := func(c net.Conn, f []byte) {
		if _, err := c.Write(binary.BigEndian.AppendUint32(nil, uint32(len(f)))); err != nil {
			t.Error(err)
		}
		if _, err := c.Write(f); err != nil {
			t.Error(err)
		}
	}
	recv := func(c net.Conn, f []byte) {
		got := make([]byte, 4+len(f))
		if _, err := io.ReadFull(c, got); err != nil || !bytes.Equal(got[4:], f) {
			t.Errorf("relayed frame: %v", err)
		}
	}
	go send(qemuEnd, toDaemon)
	recv(daemonEnd, toDaemon)
	go send(daemonEnd, toGuest)
	recv(qemuEnd, toGuest)
	_ = qemuEnd.Close()
	_ = daemonEnd.Close()
	<-done

	b := pcap.Bytes()
	if !bytes.Contains(b, toDaemon) || !bytes.Contains(b, toGuest) {
		t.Fatalf("capture lacks a direction (%d bytes)", len(b))
	}
	if s := pw.Stats(); s.Frames != 2 || s.Error != "" {
		t.Fatalf("stats: %+v", s)
	}
}
