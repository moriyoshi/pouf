// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux && arm64

package synic

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"time"
)

// ErrKVMUnhandledExit requires the owner to resolve and acknowledge an exit
// before entering the vCPU again.
var ErrKVMUnhandledExit = errors.New("unhandled KVM exit must be resolved")

type KVMARM64StepKind uint8

const (
	KVMARM64StepPolled KVMARM64StepKind = iota
	KVMARM64StepHandled
	KVMARM64StepUnhandled
)

const (
	KVMARM64ExitSystemEvent     uint32 = 24
	KVMARM64SystemEventPowerOff uint32 = 1
)

// KVMARM64Step describes one stopped-vCPU event. Reason is valid for handled
// and unhandled KVM exits; the owner must inspect unhandled exits and stop or
// handle them before calling Step again.
type KVMARM64Step struct {
	Kind            KVMARM64StepKind
	Reason          uint32
	VP              uint32
	SystemEvent     uint32
	SystemEventData []uint64
}

// KVM's documented system-event exit identifies guest shutdown separately
// from reset, crash and hibernation. Data is copied before the next KVM_RUN.
func decodeKVMSystemEvent(run []byte) (uint32, []uint64, error) {
	if len(run) < 40 {
		return 0, nil, ErrConfig
	}
	kind, count := binary.LittleEndian.Uint32(run[32:36]), binary.LittleEndian.Uint32(run[36:40])
	if count > 16 || uint64(40)+uint64(count)*8 > uint64(len(run)) {
		return 0, nil, ErrConfig
	}
	data := make([]uint64, count)
	for i := range data {
		data[i] = binary.LittleEndian.Uint64(run[40+i*8:])
	}
	return kind, data, nil
}

// KVMARM64Frontend serially schedules vCPUs and joins their event pumps, Hyper-V hypercall
// handling, and MMIO routing. The owner must serialize Step with all device,
// mapping and vCPU operations and satisfy KVMARM64HyperV's translation and
// authorization requirements. It must handle all unhandled exits, stop on
// errors, and close this frontend before closing the Hyper-V runtime or machine.
// It does not own devices, firmware, VM time, reset or VM lifecycle.
type KVMARM64Frontend struct {
	hyperv             *KVMARM64HyperV
	bus                *KVMARM64MMIOBus
	pumps              []*KVMARM64EventPump
	nextVP             uint32
	stepsOnVP          uint32
	now                func() time.Time
	pollDevices        func() error
	pollInterval       time.Duration
	lastPoll           time.Time
	deferScheduledPoll bool
	closed             bool
	pending            bool
	failure            error
}

// NewKVMARM64Frontend starts a periodic wakeup to poll device work. now must
// return the VM's appropriate device-clock time. pollDevices must service all
// non-SynIC devices, including watchdog and serial deadlines. Neither callback
// may reenter f. Both run on the stopped-vCPU thread.
func NewKVMARM64Frontend(h *KVMARM64HyperV, bus *KVMARM64MMIOBus, interval time.Duration, now func() time.Time, pollDevices func() error) (*KVMARM64Frontend, error) {
	if h == nil || h.closed || h.machine == nil || h.machine.closed || bus == nil || now == nil || pollDevices == nil {
		return nil, ErrConfig
	}
	f := &KVMARM64Frontend{hyperv: h, bus: bus, now: now, pollDevices: pollDevices, pollInterval: interval, lastPoll: time.Now()}
	for _, vcpu := range h.machine.VCPUs {
		pump, err := newKVMARM64EventPump(vcpu, h.machine.Quiescer, interval, f.poll, len(h.machine.VCPUs) > 1)
		if err != nil {
			for _, created := range f.pumps {
				_ = created.Close()
			}
			return nil, err
		}
		f.pumps = append(f.pumps, pump)
	}
	return f, nil
}

func (f *KVMARM64Frontend) poll() error {
	if err := f.hyperv.Tick(f.now()); err != nil {
		return err
	}
	if err := f.pollDevices(); err != nil {
		return err
	}
	f.lastPoll = time.Now()
	return nil
}

// Step enters KVM at most once. A handled MMIO or hypercall exit is completed
// when KVM is next entered; the owner must preserve the run mapping meanwhile.
// Any error can leave device or vCPU state partially updated and is fatal to
// this VM execution. Context cancellation is bounded by the polling interval.
func (f *KVMARM64Frontend) Step(ctx context.Context) (KVMARM64Step, error) {
	if f == nil || ctx == nil || f.closed || f.hyperv.closed || f.hyperv.machine.closed {
		return KVMARM64Step{}, ErrConfig
	}
	if f.failure != nil {
		return KVMARM64Step{}, fmt.Errorf("frontend stopped after prior error: %w", f.failure)
	}
	if f.pending {
		return KVMARM64Step{}, ErrKVMUnhandledExit
	}
	if err := ctx.Err(); err != nil {
		return KVMARM64Step{}, err
	}
	// The periodic signal can coincide with an ordinary exit, or occur
	// between entries when only-running kicks are used. Check elapsed host
	// time on the owner thread so such exits cannot starve device polling.
	if f.deferScheduledPoll {
		// Even if polling itself takes longer than the interval, give a VP
		// an execution opportunity before another owner-side deadline poll.
		f.deferScheduledPoll = false
	} else if time.Since(f.lastPoll) >= f.pollInterval {
		if err := f.poll(); err != nil {
			f.failure = fmt.Errorf("scheduled device poll: %w", err)
			return KVMARM64Step{}, f.failure
		}
		f.deferScheduledPoll = true
		return KVMARM64Step{Kind: KVMARM64StepPolled, VP: f.nextVP}, nil
	}
	vp := f.nextVP
	// A short batch avoids waiting on an idle vCPU after every byte of
	// console MMIO, while still scheduling each VP at bounded intervals.
	f.stepsOnVP++
	if f.stepsOnVP == 32 {
		f.stepsOnVP = 0
		f.nextVP = (vp + 1) % uint32(len(f.pumps))
	}
	exited, err := f.pumps[vp].RunOnce(ctx)
	if err != nil {
		f.failure = err
		return KVMARM64Step{}, err
	}
	if !exited {
		// A periodic wake means the VP used its execution slice or was
		// idle. Give the next VP a turn rather than waiting through the
		// remainder of a batch of idle polls.
		f.stepsOnVP = 0
		f.nextVP = (vp + 1) % uint32(len(f.pumps))
		return KVMARM64Step{Kind: KVMARM64StepPolled, VP: vp}, nil
	}
	reason := binary.LittleEndian.Uint32(f.hyperv.vps[vp].run[8:12])
	result := KVMARM64Step{Kind: KVMARM64StepHandled, Reason: reason, VP: vp}
	if reason == KVMARM64ExitSystemEvent {
		var err error
		result.SystemEvent, result.SystemEventData, err = decodeKVMSystemEvent(f.hyperv.vps[vp].run)
		if err != nil {
			f.failure = fmt.Errorf("invalid KVM system event: %w", err)
			return result, f.failure
		}
	}
	switch reason {
	case kvmHypercallExit:
		if err := f.hyperv.HandleSMCCCFor(vp); err != nil {
			f.failure = fmt.Errorf("SMCCC exit: %w", err)
			return result, f.failure
		}
		if err := f.poll(); err != nil {
			f.failure = fmt.Errorf("hypercall device poll: %w", err)
			return result, f.failure
		}
	case 6:
		handled, err := f.bus.Dispatch(f.hyperv.vps[vp].run)
		if err != nil {
			f.failure = err
			return result, err
		}
		if !handled {
			result.Kind = KVMARM64StepUnhandled
		}
	default:
		result.Kind = KVMARM64StepUnhandled
	}
	if result.Kind == KVMARM64StepUnhandled {
		f.pending = true
	}
	return result, nil
}

// AcknowledgeUnhandled permits re-entry after the owner has fully handled the
// reported exit, including writing the response into the borrowed KVM mapping
// when required. It does not handle or validate that response itself. For a
// terminal exit, close the frontend instead of acknowledging it.
func (f *KVMARM64Frontend) AcknowledgeUnhandled() error {
	if f == nil || f.closed || f.failure != nil || !f.pending {
		return ErrConfig
	}
	f.pending = false
	return nil
}

// Close stops the wakeup worker after the run loop has stopped. It does not
// close the runtime or machine, which must be torn down separately.
func (f *KVMARM64Frontend) Close() error {
	if f == nil {
		return ErrConfig
	}
	if f.closed {
		return nil
	}
	var result error
	allClosed := true
	for _, pump := range f.pumps {
		result = errors.Join(result, pump.Close())
		allClosed = allClosed && pump.closed.Load()
	}
	f.closed = allClosed
	return result
}
