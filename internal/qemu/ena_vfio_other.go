// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build !linux

package qemu

import (
	"context"
	"errors"
)

type enaVFIOEndpoint struct{}

func startENAVFIO(context.Context, string) (*enaVFIOEndpoint, error) {
	return nil, errors.New("ENA vfio-user requires Linux")
}
func startENAMediated(context.Context, string, func()) (*enaVFIOEndpoint, error) {
	return nil, errors.New("mediated ENA requires Linux")
}
func startENAMediatedShared(context.Context, string, *ebsVFIOEndpoint, func()) (*enaVFIOEndpoint, error) {
	return nil, errors.New("mediated ENA requires Linux")
}
func (*enaVFIOEndpoint) Errors() <-chan error { return nil }
func (*enaVFIOEndpoint) Close()               {}
