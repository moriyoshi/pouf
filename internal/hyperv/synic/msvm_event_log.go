// SPDX-License-Identifier: MIT OR Apache-2.0

package synic

import (
	"encoding/binary"
	"errors"
	"fmt"

	"pouf/internal/hyperv/vmbus"
)

// MSVMFirmwareEvent is an event channel entry. Payload is copied from guest RAM.
type MSVMFirmwareEvent struct {
	Producer, CorrelationID [16]byte
	Created, Committed      uint64
	ID, Flags               uint32
	Payload                 []byte
}
type MSVMFirmwareEventChannel struct {
	Channel                   [16]byte
	EventsWritten, EventsLost uint32
	Events                    []MSVMFirmwareEvent
}

// ReadMSVMFirmwareEventChannel reads and validates the firmware's bounded event
// channel. An event's payload is opaque so callers can interpret known event IDs.
func ReadMSVMFirmwareEventChannel(memory vmbus.Memory, gpa uint64) (MSVMFirmwareEventChannel, error) {
	var result MSVMFirmwareEventChannel
	if memory == nil || gpa > ^uint64(0)-28 {
		return result, errors.New("invalid firmware event channel address")
	}
	var h [28]byte
	if err := memory.Read(gpa, h[:]); err != nil {
		return result, err
	}
	copy(result.Channel[:], h[:16])
	result.EventsWritten = binary.LittleEndian.Uint32(h[16:])
	result.EventsLost = binary.LittleEndian.Uint32(h[20:])
	size := binary.LittleEndian.Uint32(h[24:])
	if size < 64 || size > 16*1024 || uint64(size) > ^uint64(0)-(gpa+28) {
		return result, errors.New("invalid firmware event channel size")
	}
	data := make([]byte, size)
	if err := memory.Read(gpa+28, data); err != nil {
		return result, err
	}
	for len(data) > 0 {
		if len(data) < 64 {
			return result, errors.New("truncated firmware event descriptor")
		}
		headerSize := binary.LittleEndian.Uint32(data[56:])
		payloadSize := binary.LittleEndian.Uint32(data[60:])
		if headerSize < 64 || uint64(headerSize)+uint64(payloadSize) > uint64(len(data)) {
			return result, fmt.Errorf("invalid firmware event sizes %d, %d", headerSize, payloadSize)
		}
		var event MSVMFirmwareEvent
		copy(event.Producer[:], data[:16])
		copy(event.CorrelationID[:], data[16:32])
		event.Created = binary.LittleEndian.Uint64(data[32:])
		event.Committed = binary.LittleEndian.Uint64(data[40:])
		event.ID = binary.LittleEndian.Uint32(data[48:])
		event.Flags = binary.LittleEndian.Uint32(data[52:])
		event.Payload = append([]byte(nil), data[headerSize:headerSize+payloadSize]...)
		result.Events = append(result.Events, event)
		data = data[headerSize+payloadSize:]
	}
	return result, nil
}

// BootDeviceStatus returns the firmware boot event status and extended EFI
// status. ok is false for other events or a malformed boot-event payload.
func (e MSVMFirmwareEvent) BootDeviceStatus() (status uint32, extended uint64, ok bool) {
	if e.ID != 1 || len(e.Payload) < 24 {
		return 0, 0, false
	}
	pathSize := binary.LittleEndian.Uint32(e.Payload[20:])
	if uint64(pathSize) > uint64(len(e.Payload)-24) {
		return 0, 0, false
	}
	return binary.LittleEndian.Uint32(e.Payload), binary.LittleEndian.Uint64(e.Payload[8:]), true
}
