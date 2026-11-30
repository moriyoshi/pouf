// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build !linux || !arm64

package msvmcli

import (
	"context"
	"errors"
	"io"
)

func boot(context.Context, options, io.Writer) (any, error) {
	return nil, errors.New("experimental MSVM backend requires Linux/ARM64 KVM")
}
