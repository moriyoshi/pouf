// SPDX-License-Identifier: MIT OR Apache-2.0

package netvsp

import (
	"fmt"

	"pouf/internal/hyperv/vmbus"
)

// VMBusMapper binds an NVSP instance to one open channel generation. The
// owner must stop processing the channel and call NVSP.Reset on close, rescind,
// unload or partition reset before constructing a mapper for the next open.
type VMBusMapper struct {
	Bus        *vmbus.Bus
	Channel    uint32
	Generation uint64
}

func (m VMBusMapper) Acquire(handle uint32) (Mapping, error) {
	if m.Bus == nil {
		return nil, fmt.Errorf("NVSP VMBus mapper has no bus")
	}
	return m.Bus.PinGPADL(m.Channel, handle, m.Generation)
}
