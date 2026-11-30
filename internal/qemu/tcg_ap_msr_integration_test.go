// SPDX-License-Identifier: MIT OR Apache-2.0

package qemu

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

// These bounded guests check AP CPUID, MSR and byte I/O in flat and
// conventional segmented real mode, not general SMP safety.
func TestTCGAPPartitionMSRReads(t *testing.T) {
	qemu, firmware, plugin := os.Getenv("POUF_PLUGIN_QEMU"), os.Getenv("POUF_PLUGIN_FIRMWARE"), os.Getenv("POUF_PLUGIN_VMBUS_LIBRARY")
	if qemu == "" || firmware == "" || plugin == "" {
		t.Skip("set POUF_PLUGIN_QEMU, POUF_PLUGIN_FIRMWARE and POUF_PLUGIN_VMBUS_LIBRARY")
	}
	for _, tc := range []struct {
		name, image             string
		segmented, cpuid, wrmsr bool
		ioMode                  int
	}{
		{"flat", "testdata/tcg_plugin_ap_global_msr.bin", false, false, false, 0},
		{"segmented", "testdata/tcg_plugin_ap_global_msr_segmented.bin", true, false, false, 0},
		{"segmented_cpuid", "testdata/tcg_plugin_ap_segment_cpuid.bin", true, true, false, 0},
		{"segmented_wrmsr", "testdata/tcg_plugin_ap_segment_wrmsr.bin", true, false, true, 0},
		{"shared_wrmsr", "testdata/tcg_plugin_ap_shared_wrmsr.bin", false, false, false, 0},
		{"segmented_shared_wrmsr", "testdata/tcg_plugin_ap_shared_wrmsr_segmented.bin", true, false, false, 0},
		{"long_shared_wrmsr", "testdata/tcg_plugin_ap_shared_long.bin", false, false, false, 0},
		{"segmented_out", "testdata/tcg_plugin_ap_segment_io1.bin", true, false, false, 1},
		{"segmented_in", "testdata/tcg_plugin_ap_segment_io2.bin", true, false, false, 2},
		{"segmented_io", "testdata/tcg_plugin_ap_segment_io3.bin", true, false, false, 3},
		{"segmented_io4", "testdata/tcg_plugin_ap_segment_io4.bin", true, false, false, 4},
		{"segmented_io5", "testdata/tcg_plugin_ap_segment_io5.bin", true, false, false, 5},
		{"segmented_io6", "testdata/tcg_plugin_ap_segment_io6.bin", true, false, false, 6},
		{"segmented_io7", "testdata/tcg_plugin_ap_segment_io7.bin", true, false, false, 7},
	} {
		t.Run(tc.name, func(t *testing.T) {
			contents, err := os.ReadFile(tc.image)
			if err != nil || len(contents) != 1536 || contents[510] != 0x55 || contents[511] != 0xaa {
				t.Fatalf("invalid AP MSR guest: %v", err)
			}
			if nasm := os.Getenv("POUF_TEST_NASM"); nasm != "" {
				output := filepath.Join(t.TempDir(), "guest.bin")
				args := []string{"-f", "bin", "-Dtimer_oneshot=1"}
				if tc.segmented {
					args = append(args, "-Dsegmented=1")
				}
				if tc.cpuid {
					args = append(args, "-Dap_cpuid=1")
				}
				if tc.wrmsr {
					args = append(args, "-Dap_wrmsr=1")
				}
				if tc.name == "shared_wrmsr" || tc.name == "segmented_shared_wrmsr" {
					args = append(args, "-Dap_shared_wrmsr=1")
				}
				if tc.name == "long_shared_wrmsr" {
					args = append(args, "-Dap_shared_long=1")
				}
				if tc.ioMode != 0 {
					args = append(args, "-Dap_io="+strconv.Itoa(tc.ioMode))
				}
				args = append(args, "-o", output, "testdata/tcg_plugin_ap_global_msr.asm")
				if out, err := exec.Command(nasm, args...).CombinedOutput(); err != nil {
					t.Fatalf("assemble AP MSR guest: %v\n%s", err, out)
				}
				built, err := os.ReadFile(output)
				if err != nil || !bytes.Equal(contents, built) {
					t.Fatalf("AP MSR guest differs from source: %v", err)
				}
			}
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			args := []string{"-machine", "pc", "-accel", "tcg,thread=multi", "-smp", "2", "-m", "64", "-L", firmware,
				"-display", "none", "-serial", "none", "-monitor", "none", "-no-reboot",
				"-drive", "file=" + tc.image + ",if=floppy,format=raw,readonly=on", "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
				"-plugin", plugin + ",page=on,guest=on,sec-entry=0x100000,sec-fv=0x100000,firmware-hyperv=on,firmware-timer-probe=on,firmware-timer-expire=on,idle-pump=on,firmware-timer-deliver=on,firmware-continue=on,firmware-boot=on,firmware-guest=on,smp-probe=on", "-d", "plugin"}
			out, err := exec.CommandContext(ctx, qemu, args...).CombinedOutput()
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() != 91 {
				t.Fatalf("AP MSR guest did not complete: %v, context: %v\n%s", err, ctx.Err(), out)
			}
		})
	}
}
