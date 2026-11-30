// SPDX-License-Identifier: MIT OR Apache-2.0

// Package vmbus implements a bounded VMBus protocol engine. It does not create
// a Hyper-V transport: a VMM adapter must provide guest RAM, hypercall routing,
// SynIC message/event delivery, and ACPI/CPU discovery. See docs/hardware/vmbus.md.
package vmbus

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

const (
	PageSize            = 4096 // Hyper-V pages, independent of the guest kernel page size.
	MaxPayload          = 240
	Version             = uint32(3 << 16) // Windows 8.1 protocol; newer versions are rejected.
	MessageSINT         = 2
	ControlConnectionID = 1
	MaxChannels         = 32
	MaxGPADLs           = 64
	MaxGPADLPages       = 4096
	MaxTotalPages       = 8192
	MaxPacketSize       = 64 * 1024

	OfferChannel       uint32 = 1
	RescindOffer       uint32 = 2
	RequestOffers      uint32 = 3
	AllOffersDelivered uint32 = 4
	OpenChannel        uint32 = 5
	OpenResult         uint32 = 6
	CloseChannel       uint32 = 7
	GPADLHeader        uint32 = 8
	GPADLBody          uint32 = 9
	GPADLCreated       uint32 = 10
	GPADLTeardown      uint32 = 11
	GPADLTorndown      uint32 = 12
	RelIDReleased      uint32 = 13
	InitiateContact    uint32 = 14
	VersionResponse    uint32 = 15
	Unload             uint32 = 16
	UnloadResponse     uint32 = 17

	PacketInband        uint16 = 6
	PacketTransferPage  uint16 = 7
	PacketGPADirect     uint16 = 9
	PacketCompletion    uint16 = 11
	CompletionRequested uint16 = 1
)

type Status uint16

const (
	Success               Status = 0
	InvalidHypercallInput Status = 3
	InvalidParameter      Status = 5
	InsufficientMemory    Status = 11
	InvalidPortID         Status = 17
	InvalidConnectionID   Status = 18
	InsufficientBuffers   Status = 19
)
const openFailed = uint32(0xc000000d) // STATUS_INVALID_PARAMETER, not HV_STATUS.

var (
	ErrClosed            = errors.New("VMBus channel is not open")
	ErrEmpty             = errors.New("VMBus ring is empty")
	ErrFull              = errors.New("VMBus ring is full")
	ErrCorrupt           = errors.New("invalid VMBus ring data")
	ErrUnsupportedPacket = errors.New("VMBus packet type is not implemented")
)

var le = binary.LittleEndian

// GUID is stored in Hyper-V's wire byte order, with the first three UUID fields
// little endian. It must not be serialized as an RFC 4122 byte array.
type GUID [16]byte

func ParseGUID(text string) (GUID, error) {
	var g GUID
	if len(text) != 36 || text[8] != '-' || text[13] != '-' || text[18] != '-' || text[23] != '-' {
		return g, fmt.Errorf("invalid GUID %q", text)
	}
	raw, err := hex.DecodeString(strings.ReplaceAll(text, "-", ""))
	if err != nil {
		return g, err
	}
	if len(raw) != len(g) {
		return g, fmt.Errorf("invalid GUID %q", text)
	}
	copy(g[:], raw)
	reverse(g[0:4])
	reverse(g[4:6])
	reverse(g[6:8])
	return g, nil
}
func (g GUID) String() string {
	raw := g
	reverse(raw[0:4])
	reverse(raw[4:6])
	reverse(raw[6:8])
	h := hex.EncodeToString(raw[:])
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}
func reverse(data []byte) {
	for i, j := 0, len(data)-1; i < j; i, j = i+1, j-1 {
		data[i], data[j] = data[j], data[i]
	}
}

// Message is a host->guest SynIC message (type 1), to be queued by the VMM.
// Payload is owned by the caller. A busy SynIC slot must never discard it.
type Message struct {
	VP      uint32
	SINT    uint8
	Type    uint32
	Payload []byte
}

// Event requests setting the channel's event flag before injecting its SINT.
type Event struct {
	VP   uint32
	SINT uint8
	Flag uint16
}

// Offer deliberately has no default device GUID: offering a known GUID requires
// a VSP that actually implements that device. IDs are assigned in slice order.
type Offer struct {
	Type, Instance GUID
	UserData       [120]byte
}

// Memory addresses are GPAs, never host pointers. The adapter must validate RAM
// ranges (excluding ROM and MMIO), keep mappings stable until Reset/teardown,
// and supply naturally aligned atomic, sequentially consistent 32-bit accesses.
// Sequential consistency is needed for the ring interrupt/flow-control races.
// Methods must return errors for invalid ranges and must not call back into Bus.
type Memory interface {
	Validate(gpa uint64, size uint64) error
	Read(gpa uint64, dst []byte) error
	Write(gpa uint64, src []byte) error
	Load32(gpa uint64) (uint32, error)
	Store32(gpa uint64, value uint32) error
}

func message(kind uint32, size int) []byte {
	p := make([]byte, size)
	le.PutUint32(p, kind)
	return p
}
func validMessage(p []byte) bool {
	return len(p) >= 8 && len(p) <= MaxPayload && le.Uint32(p[4:8]) == 0
}
