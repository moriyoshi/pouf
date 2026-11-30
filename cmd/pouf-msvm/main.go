// SPDX-License-Identifier: MIT OR Apache-2.0

// pouf-msvm is a standalone entry point for the experimental Azure ARM64 check.
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"pouf/internal/msvmcli"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := msvmcli.Run(ctx, os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "pouf-msvm:", err)
		switch {
		case errors.Is(err, context.DeadlineExceeded):
			os.Exit(124)
		case errors.Is(err, context.Canceled):
			os.Exit(130)
		default:
			os.Exit(1)
		}
	}
}
