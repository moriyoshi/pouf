// SPDX-License-Identifier: MIT OR Apache-2.0

package synic

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestMSVMCrypto(t *testing.T) {
	m := &testRAM{data: make([]byte, 1024)}
	c, err := NewMSVMCrypto(m)
	if err != nil {
		t.Fatal(err)
	}
	c.random = bytes.NewReader([]byte{1, 2, 3, 4, 5, 6, 7, 8})
	p := m.data[32:]
	binary.LittleEndian.PutUint32(p, 5)
	binary.LittleEndian.PutUint64(p[12:], 256)
	binary.LittleEndian.PutUint32(p[20:], 8)
	call := func() uint64 {
		t.Helper()
		if err := c.HandleDescriptor(32); err != nil {
			t.Fatal(err)
		}
		return binary.LittleEndian.Uint64(p[4:])
	}
	if got := call(); got != nvSuccess || !bytes.Equal(m.data[256:264], []byte{1, 2, 3, 4, 5, 6, 7, 8}) {
		t.Fatalf("random: %d %x", got, m.data[256:264])
	}
	if got := call(); got != nvDevice {
		t.Fatalf("entropy exhaustion: %d", got)
	}
	binary.LittleEndian.PutUint32(p[20:], 9)
	if got := call(); got != nvInvalid {
		t.Fatalf("oversize: %d", got)
	}
	binary.LittleEndian.PutUint32(p, 0)
	if got := call(); got != nvDevice {
		t.Fatalf("unsupported: %d", got)
	}
	if err := c.HandleDescriptor(1020); err == nil {
		t.Fatal("invalid descriptor accepted")
	}
	if _, err := NewMSVMCrypto(nil); err == nil {
		t.Fatal("nil memory accepted")
	}
}
