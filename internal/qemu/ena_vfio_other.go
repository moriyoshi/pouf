// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build !linux

package qemu

import (
	"context"
	"errors"
)

type enaVFIOEndpoint struct{}

func startENAVFIO(context.Context, string, [6]byte) (*enaVFIOEndpoint, error) {
	return nil, errors.New("ENA vfio-user requires Linux")
}
func startENAMediated(context.Context, string, [6]byte, func()) (*enaVFIOEndpoint, error) {
	return nil, errors.New("mediated ENA requires Linux")
}
func startENAMediatedShared(context.Context, string, [6]byte, *ebsVFIOEndpoint, func()) (*enaVFIOEndpoint, error) {
	return nil, errors.New("mediated ENA requires Linux")
}
func (*enaVFIOEndpoint) Errors() <-chan error { return nil }
func (*enaVFIOEndpoint) Close()               {}
