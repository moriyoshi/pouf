// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux && cgo

package main

import (
	"errors"
	"testing"
)

func TestNativeKVPCompletionAndErrors(t *testing.T) {
	for _, failure := range []error{nil, errors.New("guest rejected request")} {
		cancelled := false
		req := &nativeKVPRequest{token: 42, cancel: func() { cancelled = true }, done: make(chan error, 1)}
		inst := &nativePartition{kvpRequest: req}
		if done, err := inst.pollKVPRequest(43); err == nil || done {
			t.Fatal("wrong request token accepted")
		}
		if done, err := inst.pollKVPRequest(42); err != nil || done {
			t.Fatal("pending request reported complete")
		}
		req.done <- failure
		done, err := inst.pollKVPRequest(42)
		if !done || !errors.Is(err, failure) || !cancelled || inst.kvpRequest != nil {
			t.Fatalf("completion=%v error=%v cancelled=%v", done, err, cancelled)
		}
		if done, err := inst.pollKVPRequest(42); err == nil || done {
			t.Fatal("completed token reused")
		}
	}
}
