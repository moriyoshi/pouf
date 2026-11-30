// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux && cgo

package main

/*
#include "pouf_vmbus.h"
*/
import "C"

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
	"unsafe"

	"pouf/internal/hyperv/vmbus"
)

type nativeKVPRequest struct {
	token  uint64
	cancel context.CancelFunc
	done   chan error
}

// Called under the partition lock. The worker only waits on KVP or context;
// cancellation does not wait for guest progress or use partition callbacks.
func (inst *nativePartition) cancelKVPRequest() {
	if inst.kvpRequest != nil {
		inst.kvpRequest.cancel()
		<-inst.kvpRequest.done
		inst.kvpRequest = nil
	}
}

func (inst *nativePartition) pollKVPRequest(token uint64) (bool, error) {
	if inst.kvpRequest == nil || token != inst.kvpRequest.token {
		return false, errors.New("invalid KVP request token")
	}
	select {
	case err := <-inst.kvpRequest.done:
		inst.kvpRequest.cancel()
		inst.kvpRequest = nil
		if err != nil {
			return true, fmt.Errorf("KVP request: %w", err)
		}
		return true, nil
	default:
		return false, nil
	}
}

func nativeKVPText(p *C.char, size C.size_t, maxWords int, allowEmpty bool) (string, error) {
	if uint64(size) > 4096 || (size != 0 && p == nil) {
		return "", errors.New("invalid KVP input buffer")
	}
	var data []byte
	if size != 0 {
		data = C.GoBytes(unsafe.Pointer(p), C.int(size))
	}
	value := string(data)
	if (!allowEmpty && value == "") || !utf8.ValidString(value) || strings.IndexByte(value, 0) >= 0 || len(utf16.Encode([]rune(value)))+1 > maxWords {
		return "", errors.New("invalid KVP UTF-8 string or length")
	}
	return value, nil
}

//export PoufPartitionKVPBegin
func PoufPartitionKVPBegin(handle C.uint64_t, generation C.uint64_t, operation C.uint32_t, key *C.char, keySize C.size_t, value *C.char, valueSize C.size_t, token *C.uint64_t, errbuf *C.char, errcap C.size_t) C.int {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	return partitionInstanceAccess(handle, errbuf, errcap, func(inst *nativePartition) error {
		if token == nil || inst.kvp == nil || (operation != C.POUF_KVP_SET && operation != C.POUF_KVP_DELETE) {
			return errors.New("invalid KVP operation or partition")
		}
		if inst.p.Snapshot().Generation != uint64(generation) {
			return vmbus.ErrStaleGeneration
		}
		if inst.kvpRequest != nil {
			return errors.New("KVP request already pending")
		}
		k, err := nativeKVPText(key, keySize, 256, false)
		if err != nil {
			return err
		}
		v, err := nativeKVPText(value, valueSize, 1024, true)
		if err != nil || (operation == C.POUF_KVP_DELETE && valueSize != 0) {
			return errors.New("invalid KVP value")
		}
		if inst.nextKVPToken == ^uint64(0) {
			return errors.New("KVP request tokens exhausted")
		}
		inst.nextKVPToken++
		ctx, cancel := context.WithCancel(context.Background())
		req := &nativeKVPRequest{token: inst.nextKVPToken, cancel: cancel, done: make(chan error, 1)}
		inst.kvpRequest = req
		*token = C.uint64_t(req.token)
		device := inst.kvp
		go func() {
			if operation == C.POUF_KVP_SET {
				req.done <- device.Set(ctx, k, v)
			} else {
				req.done <- device.Delete(ctx, k)
			}
		}()
		return nil
	})
}

//export PoufPartitionKVPPoll
func PoufPartitionKVPPoll(handle C.uint64_t, token C.uint64_t, complete *C.uint32_t, errbuf *C.char, errcap C.size_t) C.int {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	return partitionInstanceAccess(handle, errbuf, errcap, func(inst *nativePartition) error {
		if complete == nil {
			return errors.New("missing KVP completion output")
		}
		done, err := inst.pollKVPRequest(uint64(token))
		if done {
			*complete = 1
		} else if err == nil {
			*complete = 0
		}
		return err
	})
}

//export PoufPartitionKVPCancel
func PoufPartitionKVPCancel(handle C.uint64_t, token C.uint64_t, errbuf *C.char, errcap C.size_t) C.int {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	return partitionInstanceAccess(handle, errbuf, errcap, func(inst *nativePartition) error {
		if inst.kvpRequest == nil || uint64(token) != inst.kvpRequest.token {
			return errors.New("invalid KVP request token")
		}
		inst.cancelKVPRequest()
		return nil
	})
}
