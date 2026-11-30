// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build !linux

package qemu

import (
	"context"
	"errors"
)

type ebsVFIOEndpoint struct{}

func startEBSVFIO(context.Context, string, string, string, func(byte, uint32, uint64), func(uint16, byte, uint32, uint64, uint16)) (*ebsVFIOEndpoint, error) {
	return nil, errors.New("EBS vfio-user requires Linux")
}
func startGCENVMeVFIO(context.Context, string, string, string) (*ebsVFIOEndpoint, error) {
	return nil, errors.New("GCE NVMe vfio-user requires Linux")
}
func startGCENVMeMediated(context.Context, string, string, string, func()) (*ebsVFIOEndpoint, error) {
	return nil, errors.New("mediated GCE NVMe requires Linux")
}
func startEBSMediated(context.Context, string, string, string, func()) (*ebsVFIOEndpoint, error) {
	return nil, errors.New("mediated EBS requires Linux")
}
func (*ebsVFIOEndpoint) Errors() <-chan error { return nil }
func (*ebsVFIOEndpoint) Close()               {}
