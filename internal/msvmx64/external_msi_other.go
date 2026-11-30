// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build !linux

package msvmx64

import (
	"context"
	"errors"
)

type externalMSIBridge struct{}

func startExternalMSIBridge(context.Context, string, context.CancelFunc, bool, bool, bool, <-chan struct{}) (*externalMSIBridge, []string, string, error) {
	return nil, nil, "", errors.New("external MSI diagnostic requires Linux")
}
func (*externalMSIBridge) Err() error        { return nil }
func (*externalMSIBridge) Delivered() uint64 { return 0 }
func (*externalMSIBridge) Routes() uint64    { return 0 }
func (*externalMSIBridge) Close()            {}

func (*externalMSIBridge) startWorkerMemory(context.Context, string, context.CancelFunc, <-chan struct{}, <-chan struct{}) error {
	return errors.New("worker memory diagnostic requires Linux")
}

func (*externalMSIBridge) MemoryWrites() uint64 { return 0 }
