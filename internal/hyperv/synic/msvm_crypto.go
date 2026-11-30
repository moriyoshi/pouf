// SPDX-License-Identifier: MIT OR Apache-2.0

package synic

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"

	"pouf/internal/hyperv/vmbus"
)

// MSVMCrypto implements the MSVM firmware random-number command. Other,
// deprecated firmware crypto operations are reported as device errors.
type MSVMCrypto struct {
	memory vmbus.Memory
	random io.Reader
}

// NewMSVMCrypto uses the host cryptographic random source.
func NewMSVMCrypto(memory vmbus.Memory) (*MSVMCrypto, error) {
	if memory == nil {
		return nil, errors.New("MSVM crypto requires guest memory")
	}
	return &MSVMCrypto{memory: memory, random: rand.Reader}, nil
}

// HandleDescriptor completes the firmware command, writing its status last.
func (c *MSVMCrypto) HandleDescriptor(gpa uint64) error {
	var desc [12]byte
	if err := c.memory.Read(gpa, desc[:]); err != nil {
		return err
	}
	if gpa > ^uint64(0)-24 {
		return errors.New("crypto descriptor address overflow")
	}
	status := nvDevice
	if binary.LittleEndian.Uint32(desc[:]) == 5 {
		var p [12]byte
		if err := c.memory.Read(gpa+12, p[:]); err == nil {
			size := binary.LittleEndian.Uint32(p[8:])
			if size > 8 {
				status = nvInvalid
			} else {
				var data [8]byte
				if _, err := io.ReadFull(c.random, data[:size]); err == nil {
					if err := c.memory.Write(binary.LittleEndian.Uint64(p[:]), data[:size]); err == nil {
						status = nvSuccess
					}
				}
			}
		}
	}
	var result [8]byte
	binary.LittleEndian.PutUint64(result[:], status)
	return c.memory.Write(gpa+4, result[:])
}
