// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build !linux

package qemu

import (
	"context"
	"errors"
)

type gvnicVFIOEndpoint struct{}

func startGVNICVFIO(context.Context, string, int, func(uint32)) (*gvnicVFIOEndpoint, error) {
	return nil, errors.New("gVNIC vfio-user requires Linux")
}
func startGVNICMediated(context.Context, string, int, func()) (*gvnicVFIOEndpoint, error) {
	return nil, errors.New("mediated gVNIC requires Linux")
}
func startGVNICMediatedShared(context.Context, string, int, *ebsVFIOEndpoint, func()) (*gvnicVFIOEndpoint, error) {
	return nil, errors.New("mediated gVNIC requires Linux")
}
func (*gvnicVFIOEndpoint) Errors() <-chan error { return nil }
func (*gvnicVFIOEndpoint) Close()               {}
