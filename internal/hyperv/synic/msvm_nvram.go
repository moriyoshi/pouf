// SPDX-License-Identifier: MIT OR Apache-2.0

package synic

import (
	"encoding/binary"
	"errors"
	"sort"
	"sync"

	"pouf/internal/hyperv/vmbus"
)

// MSVMNVRAM implements the MSVM firmware variable-service descriptor protocol.
// Its store is explicitly in-memory: even variables marked nonvolatile disappear
// when this object is discarded. It does not implement authenticated variables or
// secure boot and must not be used as a security boundary.
type MSVMNVRAM struct {
	mu      sync.Mutex
	memory  vmbus.Memory
	vars    map[nvramKey]nvramValue
	runtime bool
	bytes   int
}
type nvramKey struct {
	vendor [16]byte
	name   string
}
type nvramValue struct {
	attrs uint32
	data  []byte
}

const (
	nvSuccess     uint64 = 0
	nvInvalid     uint64 = 2
	nvUnsupported uint64 = 3
	nvSmall       uint64 = 5
	nvDevice      uint64 = 7
	nvResources   uint64 = 9
	nvNotFound    uint64 = 14
)
const (
	nvMaxName  = 1024
	nvMaxData  = 1 << 20
	nvMaxStore = 4 << 20
	nvMaxVars  = 1024
)

// NewMSVMInMemoryNVRAM creates a disposable store; callers must opt in to its
// lack of persistence by choosing this constructor.
func NewMSVMInMemoryNVRAM(memory vmbus.Memory) (*MSVMNVRAM, error) {
	if memory == nil {
		return nil, errors.New("nil NVRAM guest memory")
	}
	return &MSVMNVRAM{memory: memory, vars: make(map[nvramKey]nvramValue)}, nil
}

// HandleDescriptor processes a firmware request at gpa and writes the EFI
// status last. An error means that the status could not be written to guest RAM.
func (n *MSVMNVRAM) HandleDescriptor(gpa uint64) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	var desc [12]byte
	if err := n.memory.Read(gpa, desc[:]); err != nil {
		return err
	}
	if gpa > ^uint64(0)-56 {
		return errors.New("NVRAM descriptor address overflow")
	}
	status, err := n.handle(binary.LittleEndian.Uint32(desc[:4]), gpa+12)
	if err != nil {
		status = nvDevice
	}
	var out [8]byte
	binary.LittleEndian.PutUint64(out[:], status)
	return n.memory.Write(gpa+4, out[:])
}

func (n *MSVMNVRAM) handle(cmd uint32, gpa uint64) (uint64, error) {
	switch cmd {
	case 4:
		return nvUnsupported, nil
	case 5:
		var p [8]byte
		if err := n.memory.Read(gpa, p[:]); err != nil {
			return 0, err
		}
		n.runtime = true
		return nvSuccess, nil
	case 6:
		var p [16]byte
		if err := n.memory.Read(gpa, p[:]); err != nil {
			return 0, err
		}
		size := binary.LittleEndian.Uint32(p[12:])
		if size > nvMaxData || size%2 != 0 {
			return nvInvalid, nil
		}
		data := make([]byte, size)
		if err := n.memory.Read(binary.LittleEndian.Uint64(p[4:]), data); err != nil {
			return 0, err
		}
		return nvSuccess, nil
	case 0, 1, 2, 3:
	default:
		return nvUnsupported, nil
	}
	var p [44]byte
	if err := n.memory.Read(gpa, p[:]); err != nil {
		return 0, err
	}
	attrs := binary.LittleEndian.Uint32(p[0:])
	nameAddr := binary.LittleEndian.Uint64(p[4:])
	nameSize := binary.LittleEndian.Uint32(p[12:])
	var vendor [16]byte
	copy(vendor[:], p[16:32])
	dataAddr := binary.LittleEndian.Uint64(p[32:])
	dataSize := binary.LittleEndian.Uint32(p[40:])
	var key nvramKey
	if cmd != 2 {
		if nameAddr == 0 || nameSize < 2 || nameSize > nvMaxName || nameSize%2 != 0 {
			return nvInvalid, nil
		}
		name := make([]byte, nameSize)
		if err := n.memory.Read(nameAddr, name); err != nil {
			return 0, err
		}
		// GetNextVariable receives the buffer capacity, which can exceed the
		// current name length. Only the first terminated name is input.
		end := -1
		for i := 0; i < len(name); i += 2 {
			if name[i] == 0 && name[i+1] == 0 {
				end = i + 2
				break
			}
		}
		if end < 0 || (cmd != 3 && end != len(name)) {
			return nvInvalid, nil
		}
		key = nvramKey{vendor, string(name[:end])}
	}
	switch cmd {
	case 0:
		v, ok := n.vars[key]
		if !ok || (n.runtime && v.attrs&4 == 0) {
			return nvNotFound, nil
		}
		binary.LittleEndian.PutUint32(p[0:], v.attrs)
		binary.LittleEndian.PutUint32(p[40:], uint32(len(v.data)))
		if dataAddr == 0 && dataSize != 0 {
			return nvInvalid, nil
		}
		status := nvSuccess
		if uint64(dataSize) < uint64(len(v.data)) {
			status = nvSmall
		} else if len(v.data) > 0 {
			if err := n.memory.Write(dataAddr, v.data); err != nil {
				return 0, err
			}
		}
		if err := n.memory.Write(gpa, p[:]); err != nil {
			return 0, err
		}
		return status, nil
	case 1:
		if len(key.name) == 2 || attrs&4 != 0 && attrs&2 == 0 {
			return nvInvalid, nil
		}
		if attrs & ^uint32(7) != 0 {
			return nvUnsupported, nil
		}
		old, exists := n.vars[key]
		if n.runtime && (!exists || old.attrs&5 != 5 || (dataSize != 0 && attrs&5 != 5)) {
			return nvInvalid, nil
		}
		if dataSize == 0 || attrs&6 == 0 {
			if !exists {
				return nvNotFound, nil
			}
			delete(n.vars, key)
			n.bytes -= len(old.data) + len(key.name)
			return nvSuccess, nil
		}
		if exists && old.attrs != attrs {
			return nvInvalid, nil
		}
		if dataAddr == 0 || dataSize > nvMaxData {
			return nvInvalid, nil
		}
		data := make([]byte, dataSize)
		if err := n.memory.Read(dataAddr, data); err != nil {
			return 0, err
		}
		newBytes := n.bytes + len(data) + len(key.name)
		if exists {
			newBytes -= len(old.data) + len(key.name)
		}
		if newBytes > nvMaxStore || (!exists && len(n.vars) >= nvMaxVars) {
			return nvResources, nil
		}
		n.vars[key] = nvramValue{attrs, data}
		n.bytes = newBytes
		return nvSuccess, nil
	case 2, 3:
		keys := make([]nvramKey, 0, len(n.vars))
		for k, v := range n.vars {
			if !n.runtime || v.attrs&4 != 0 {
				keys = append(keys, k)
			}
		}
		sort.Slice(keys, func(i, j int) bool {
			if keys[i].vendor != keys[j].vendor {
				return string(keys[i].vendor[:]) < string(keys[j].vendor[:])
			}
			return keys[i].name < keys[j].name
		})
		index := 0
		if cmd == 3 && key.name != "\x00\x00" {
			index = -1
			for i, k := range keys {
				if k == key {
					index = i + 1
					break
				}
			}
			if index < 0 {
				return nvInvalid, nil
			}
		}
		if index >= len(keys) {
			return nvNotFound, nil
		}
		next := keys[index]
		binary.LittleEndian.PutUint32(p[12:], uint32(len(next.name)))
		if uint64(nameSize) < uint64(len(next.name)) {
			if err := n.memory.Write(gpa, p[:]); err != nil {
				return 0, err
			}
			return nvSmall, nil
		}
		if nameAddr == 0 {
			return nvInvalid, nil
		}
		if err := n.memory.Write(nameAddr, []byte(next.name)); err != nil {
			return 0, err
		}
		copy(p[16:32], next.vendor[:])
		if err := n.memory.Write(gpa, p[:]); err != nil {
			return 0, err
		}
		return nvSuccess, nil
	}
	panic("unreachable")
}
