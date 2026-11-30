// SPDX-License-Identifier: MIT OR Apache-2.0

package synic

// Hyper-V feature discovery:
// https://learn.microsoft.com/en-us/virtualization/hyper-v-on-windows/tlfs/feature-discovery
// https://learn.microsoft.com/en-us/virtualization/hyper-v-on-windows/tlfs/datatypes/hv_partition_privilege_mask

// X64CPUID returns the bounded Hv#1 leaves for a fully configured x64
// partition. The frontend must implement CPUID interception and set the
// hypervisor-present bit in architectural CPUID leaf 1. It must also implement
// the corresponding instruction, MSR, page, IRQ and scheduling contracts.
// The synthetic version is a compatibility identity, not host attestation.
// Timers are deliberately not advertised: frontend scheduling and idle behavior are not established.
func (p *Partition) X64CPUID(generation uint64, vp, leaf uint32) ([4]uint32, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	var result [4]uint32
	if err := p.check(generation); err != nil {
		return result, err
	}
	if vp >= p.vpCount || p.overlay == nil || p.assist == nil || p.sink.overlay == nil || p.referenceCounter == nil {
		return result, ErrConfig
	}
	if _, ok := p.sink.injector.(AutoEOIInjector); !ok {
		return result, ErrConfig
	}
	switch leaf {
	case 0x40000000:
		result = [4]uint32{0x40000005, 0x7263694d, 0x666f736f, 0x76482074}
	case 0x40000001:
		result[0] = 0x31237648
	case 0x40000002:
		result = [4]uint32{17763, 10 << 16, 0, 0}
	case 0x40000003:
		// Reference count, SynIC, hypercall MSRs and VP index; PostMessage
		// and SignalEvent. No APIC-assist, timer, or unsupported privileges.
		result = [4]uint32{0x66, 0x30, 0, 0}
	case 0x40000004:
		result[1] = ^uint32(0) // never notify the hypervisor of spinlocks
	case 0x40000005:
		result[0] = p.vpCount // no CPU hotplug in this partition
	}
	return result, nil
}
