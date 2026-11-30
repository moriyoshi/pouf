// SPDX-License-Identifier: MIT OR Apache-2.0

package qemu

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"pouf/internal/network"
)

func TestCaptureNetworkConfigValidation(t *testing.T) {
	base := Config{Arch: "amd64", Boot: "bios", Accel: "tcg", MemoryMiB: 128, CPUs: 1, CaptureNetwork: true}
	for _, mode := range []string{"", "isolated", "overlay:lab"} {
		c := base
		c.Network = mode
		if mode != "" && strings.HasPrefix(mode, "overlay") {
			c.InstanceName = "web-1"
		}
		got, err := c.Normalize()
		if err != nil || !got.CaptureNetwork {
			t.Errorf("network %q: %+v %v", mode, got, err)
		}
	}
	none := base
	none.Network = "none"
	if _, err := none.Normalize(); err == nil || !strings.Contains(err.Error(), "--capture-network") {
		t.Fatalf("capture with --network none: %v", err)
	}
	data, err := json.Marshal(Config{})
	if err != nil || bytes.Contains(data, []byte("capture_network")) {
		t.Fatalf("zero config JSON mentions capture: %s %v", data, err)
	}
	if data, _ := json.Marshal(Config{CaptureNetwork: true}); !bytes.Contains(data, []byte(`"capture_network":true`)) {
		t.Fatalf("config JSON: %s", data)
	}
}

func TestCaptureReservationPropagatesToFabricAttachment(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	f, err := network.NewFabric(ctx, network.FabricConfig{Name: "lab", Provider: "ec2", Metadata: true})
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var pcap bytes.Buffer
	pw := network.NewPcapWriter(&pcap, 0)
	sock := filepath.Join(t.TempDir(), "a.sock")
	lease, err := FabricAttacher(f).Reserve(ctx, NetworkReservation{
		Overlay: "lab", InstanceName: "a", Provider: "ec2", SocketPath: sock, Capture: pw,
	})
	if err != nil {
		t.Fatal(err)
	}
	guest, err := lease.Start(ctx, NetworkHandlers{})
	if err != nil {
		t.Fatal(err)
	}
	defer guest.Close()
	conn, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	// A frame with a foreign source MAC: port security drops it, capture keeps it.
	frame := append(bytes.Repeat([]byte{0xff}, 6), 0x02, 0, 0, 0, 0, 0x99, 0x88, 0xb5, 1, 2, 3, 4)
	msg := binary.BigEndian.AppendUint32(nil, uint32(len(frame)))
	if _, err := conn.Write(append(msg, frame...)); err != nil {
		t.Fatal(err)
	}
	until := time.Now().Add(10 * time.Second)
	for guest.Snapshot().CaptureFrames == 0 && time.Now().Before(until) {
		time.Sleep(time.Millisecond)
	}
	s := guest.Snapshot()
	if s.CaptureFrames != 1 || s.CaptureBytes != uint64(24+16+len(frame)) || s.SpoofedFramesDropped != 1 {
		t.Fatalf("snapshot: %+v", s)
	}
	if !bytes.Contains(pcap.Bytes(), frame) {
		t.Fatal("frame missing from capture")
	}
	if got := networkCaptureDetail(s); !strings.Contains(got, "1 Ethernet frames") || strings.Contains(got, "not recorded") || strings.Contains(got, "write error") {
		t.Fatalf("detail: %s", got)
	}
	if got := networkCaptureDetail(network.Snapshot{CaptureFrames: 3, CaptureDropped: 2, CaptureError: "disk full"}); !strings.Contains(got, "2 frames were not recorded") || !strings.Contains(got, "disk full") {
		t.Fatalf("detail: %s", got)
	}
}
