// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build !linux

package msvmx64

import (
	"errors"
	"os"
	"os/exec"
)

// runQEMU runs QEMU without Linux process-group or parent-death settings.
// The VMBus plugin and this runner are supported only on Linux.
func runQEMU(cmd *exec.Cmd) error { return cmd.Run() }

// Without /proc, QEMU is started by path and the plugin is copied into the
// private run directory.
func inheritedFDPath(int) string { return "" }

func procFDUsable(*os.File) bool { return false }

var errNotSealable = errors.New("memory file sealing is unavailable")

func newSealableFile(string) (*os.File, error) { return nil, errNotSealable }

func sealFile(*os.File) error { return errNotSealable }

func dirNoexec(string) bool { return false }
