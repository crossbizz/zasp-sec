//go:build siteworker

package main

import (
	"errors"
	"flag"
	"os"
	"testing"

	"github.com/zasp-ai/zasp-sec/services/platform/authorization"
	"github.com/zasp-ai/zasp-sec/services/platform/runtimeservices"
)

func TestSiteProjectorOnlyReconcilesThePendingQueue(t *testing.T) {
	arguments, flags := os.Args, flag.CommandLine
	t.Cleanup(func() { os.Args, flag.CommandLine = arguments, flags })
	t.Setenv("ZASP_RUNTIME_SERVICES_ENABLED", "false")
	for _, test := range []struct {
		args []string
		want error
	}{
		{[]string{"-mode", "reconcile", "-limit", "20", "-timeout", "1m"}, runtimeservices.ErrConfiguration},
		{[]string{"-mode", "watch", "-limit", "20", "-poll-interval", "5s"}, runtimeservices.ErrConfiguration},
		{[]string{"-mode", "watch", "-organization", "pid_80000001-0000-4000-8000-000000000001"}, authorization.ErrInvalid},
		{[]string{"-mode", "configure"}, authorization.ErrInvalid},
		{[]string{"-mode", "configure", "-organization", "pid_80000001-0000-4000-8000-000000000001", "-repair"}, authorization.ErrInvalid},
		{[]string{"-mode", "reconcile", "-organization", "pid_80000001-0000-4000-8000-000000000001"}, authorization.ErrInvalid},
	} {
		flag.CommandLine = flag.NewFlagSet("projector", flag.ContinueOnError)
		os.Args = append([]string{"projector"}, test.args...)
		if err := run(); !errors.Is(err, test.want) {
			t.Fatalf("arguments %v: got %v, want %v", test.args, err, test.want)
		}
	}
}
