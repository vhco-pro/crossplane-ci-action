package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/vhco-pro/crossplane-ci-action/internal/ci"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err := ci.Run(ctx, ci.FromEnv())
	stop()
	if err != nil {
		fmt.Fprintln(os.Stderr, "crossplane-ci:", err)
		os.Exit(1)
	}
}
