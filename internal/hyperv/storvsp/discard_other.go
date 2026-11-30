// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build !linux

package storvsp

import (
	"errors"
	"os"
)

func punchHole(_ *os.File, _, _ int64) error {
	return errors.New("sparse disk discard is unavailable on this host")
}
