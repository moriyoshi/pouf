// SPDX-License-Identifier: MIT OR Apache-2.0

package ena

// Wire reference: DPDK ENA definitions, BSD-3-Clause:
// https://github.com/DPDK/dpdk/blob/main/drivers/net/ena/base/ena_defs/ena_admin_defs.h

import (
	"encoding/binary"
	"errors"
)

const (
	MaxMTU = 9001
	// DefaultNetworkMTU preserves the isolated network's existing default.
	DefaultNetworkMTU      = 9000
	AdminDescriptorSize    = 64
	AdminCompletionSize    = 64
	AdminStatusUnsupported = 3
	AdminStatusMalformed   = 4
)

var (
	ErrAdminSize  = errors.New("ENA admin descriptor must be 64 bytes")
	ErrAdminPhase = errors.New("ENA admin descriptor is not owned by the device")
)

// AdminCompletion handles the common ENA administrative descriptor.
// No commands are implemented yet; syntactically valid commands receive the
// unsupported status. The caller owns DMA, queue consumption and interrupts.
// A phase mismatch is not a command and must not consume the submission.
func AdminCompletion(request []byte, submissionPhase bool, consumedHead uint16, completionPhase bool) ([AdminCompletionSize]byte, error) {
	var completion [AdminCompletionSize]byte
	if len(request) != AdminDescriptorSize {
		return completion, ErrAdminSize
	}
	if (request[3]&1 != 0) != submissionPhase {
		return completion, ErrAdminPhase
	}
	id := binary.LittleEndian.Uint16(request[:2])
	status := byte(AdminStatusUnsupported)
	// The command ID is 12 bits and flag bits 3..7 are reserved.
	// Control-buffer modes are passed through as unsupported for now.
	if id&0xf000 != 0 || request[3]&0xf8 != 0 {
		status = AdminStatusMalformed
	}
	binary.LittleEndian.PutUint16(completion[:2], id&0x0fff)
	completion[2] = status
	if completionPhase {
		completion[3] = 1
	}
	binary.LittleEndian.PutUint16(completion[6:8], consumedHead)
	return completion, nil
}

// AdminDevice provides the experimental device-attributes feature.
// It advertises no packet processing, queue configuration or offloads.
type AdminDevice struct {
	mac [6]byte
}

// NewAdminDevice creates immutable attributes for a unicast network address.
func NewAdminDevice(mac [6]byte) (*AdminDevice, error) {
	if mac == [6]byte{} || mac[0]&1 != 0 {
		return nil, errors.New("ENA MAC address must be nonzero and unicast")
	}
	return &AdminDevice{mac: mac}, nil
}

// Complete handles device-attribute discovery after common validation.
func (d *AdminDevice) Complete(request []byte, submissionPhase bool, consumedHead uint16, completionPhase bool) ([AdminCompletionSize]byte, error) {
	completion, err := AdminCompletion(request, submissionPhase, consumedHead, completionPhase)
	if err != nil || completion[2] != AdminStatusUnsupported {
		return completion, err
	}
	// Queue creation is decoded but remains unavailable until the PCI
	// transport and packet paths can honor it.
	if request[2] == 1 || request[2] == 3 {
		var queueErr error
		if request[2] == 1 {
			_, queueErr = ParseCreateSQ(request)
		} else {
			_, queueErr = ParseCreateCQ(request)
		}
		if queueErr != nil {
			completion[2] = AdminStatusMalformed
		}
		return completion, nil
	}
	// GET_FEATURE's inline common feature descriptor begins at byte 16.
	// Control-buffer requests are deliberately unsupported.
	if request[2] != 8 || request[17] != 1 || request[3]&6 != 0 {
		return completion, nil
	}
	if request[16]&^byte(3) != 0 || request[19] != 0 {
		completion[2] = AdminStatusMalformed
		return completion, nil
	}
	completion[2] = 0
	binary.LittleEndian.PutUint32(completion[16:20], 1<<1)
	binary.LittleEndian.PutUint32(completion[24:28], 48)
	binary.LittleEndian.PutUint32(completion[28:32], 48)
	copy(completion[32:38], d.mac[:])
	binary.LittleEndian.PutUint32(completion[40:44], MaxMTU)
	return completion, nil
}
