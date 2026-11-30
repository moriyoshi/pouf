// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux && arm64

package msvmcli

import (
	"context"
	"fmt"
	"io"
	"os"

	"pouf/internal/hyperv/msvm"
	"pouf/internal/provider/azure"
)

func boot(ctx context.Context, opts options, serial io.Writer) (any, error) {
	var data []byte
	if opts.userData != "" {
		f, err := os.Open(opts.userData)
		if err != nil {
			return nil, err
		}
		data, err = io.ReadAll(io.LimitReader(f, 65537))
		closeErr := f.Close()
		if err != nil {
			return nil, err
		}
		if closeErr != nil {
			return nil, closeErr
		}
		if len(data) > 65536 {
			return nil, fmt.Errorf("user data exceeds 64 KiB")
		}
	}
	result, err := msvm.Run(ctx, msvm.Config{Image: opts.image, Firmware: opts.firmware, ReleasedFirmwareCompat: opts.releasedFirmwareCompat, TempRoot: opts.tempRoot, MemoryMiB: opts.memory, DiskSizeMiB: opts.diskSizeMiB, ResourceDiskMiB: opts.resourceDiskMiB, CPUs: opts.cpus, ExpectSerial: opts.marker, Serial: serial, SerialConsole: opts.serialConsole, SerialInputAfter: opts.serialSendAfter, SerialInput: []byte(opts.serialSend), SerialInputDelay: opts.serialSendDelay, VerifyProvisioning: opts.verifyProvisioning, VerifyNetworkReopen: opts.verifyNetworkReopen, VerifyGuestNetwork: opts.verifyGuestNetwork, VerifyAgentGoalState: opts.verifyAgentGoalState, VerifyKVPExchange: opts.verifyKVPExchange, VerifyStorageIO: opts.verifyStorageIO, VerifyShutdown: opts.verifyShutdown, TimeSync: opts.timeSync, AssertCommands: opts.commands, Seed: opts.pins.Seed, InstanceID: opts.pins.InstanceID, Clock: opts.pins.Clock, ImageSHA256: opts.pins.ImageSHA256, Azure: azure.Config{UserData: data, AdminUser: opts.sshUser}})
	return result, err
}
