// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build !unix

package qemu

import "os/exec"

func startQEMU(cmd *exec.Cmd, exited func(error)) error {
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() { exited(cmd.Wait()) }()
	return nil
}
