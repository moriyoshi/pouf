// SPDX-License-Identifier: MIT OR Apache-2.0

package qemu

import (
	"os"
	"sync"
)

// processFence allows a device worker to stop and wait for the QEMU process
// even if it reports a failure before the runner finishes publishing the PID.
type processFence struct {
	mu       sync.Mutex
	ready    chan struct{}
	exited   chan struct{}
	process  *os.Process
	bound    bool
	exitOnce sync.Once
}

func newProcessFence() *processFence {
	return &processFence{ready: make(chan struct{}), exited: make(chan struct{})}
}
func (f *processFence) bind(process *os.Process) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.bound {
		panic("process fence already resolved")
	}
	f.process = process
	f.bound = true
	close(f.ready)
}
func (f *processFence) markExited() { f.exitOnce.Do(func() { close(f.exited) }) }
func (f *processFence) abandon() {
	f.mu.Lock()
	if !f.bound {
		f.bound = true
		close(f.ready)
		f.mu.Unlock()
		f.markExited()
		return
	}
	f.mu.Unlock()
}
func (f *processFence) stop() {
	<-f.ready
	f.mu.Lock()
	process := f.process
	f.mu.Unlock()
	if process != nil {
		_ = process.Kill()
	}
	<-f.exited
}
