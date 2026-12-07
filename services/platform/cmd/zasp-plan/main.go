// Command zasp-plan inspects and applies organization plan grants with the
// platform operator's database identity.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/domain"
	"github.com/zasp-ai/zasp-sec/services/platform/orgplan"
	"github.com/zasp-ai/zasp-sec/services/platform/runtimepostgres"
)

type options struct {
	command string
	timeout time.Duration
	grant   orgplan.GrantUpdate
}

func parseOptions(args []string) (options, error) {
	if len(args) == 0 || args[0] != "show" && args[0] != "set" {
		return options{}, orgplan.ErrInvalid
	}
	parsed := options{command: args[0]}
	flags := flag.NewFlagSet("zasp-plan", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	flags.StringVar(&parsed.grant.OrganizationID, "organization-id", "", "product organization ID")
	flags.DurationVar(&parsed.timeout, "timeout", time.Minute, "deadline (5s..5m)")
	var tier, start, end, transitionUntil string
	if parsed.command == "set" {
		parsed.grant.Overrides = make(map[string]int)
		flags.StringVar(&tier, "tier", "", "free, startup or enterprise")
		flags.StringVar(&start, "starts-at", "", "term start in RFC3339")
		flags.StringVar(&end, "ends-at", "", "term end in RFC3339")
		flags.StringVar(&transitionUntil, "transition-until", "", "contracted expiry transition end in RFC3339")
		flags.StringVar(&parsed.grant.Reference, "reference", "", "order or invoice reference")
		flags.StringVar(&parsed.grant.Reason, "reason", "", "audit reason")
		flags.Int64Var(&parsed.grant.ExpectedRevision, "expected-revision", -1, "latest organization plan revision")
		flags.BoolVar(&parsed.grant.ReplaceCurrent, "replace-current", false, "apply an immediate cutover")
		flags.Func("override", "named Enterprise override in NAME=INTEGER format", func(value string) error {
			name, number, found := strings.Cut(value, "=")
			amount, err := strconv.ParseInt(number, 10, 32)
			_, duplicate := parsed.grant.Overrides[name]
			if !found || name == "" || duplicate || err != nil || amount <= 0 {
				return orgplan.ErrInvalid
			}
			parsed.grant.Overrides[name] = int(amount)
			return nil
		})
	}
	if err := flags.Parse(args[1:]); err != nil || flags.NArg() != 0 ||
		parsed.timeout < 5*time.Second || parsed.timeout > 5*time.Minute {
		return options{}, orgplan.ErrInvalid
	}
	if _, err := domain.ParseProductID(parsed.grant.OrganizationID); err != nil {
		return options{}, orgplan.ErrInvalid
	}
	if parsed.command == "show" {
		return parsed, nil
	}
	parsed.grant.Tier = orgplan.Tier(tier)
	if parsed.grant.ExpectedRevision < 0 || strings.TrimSpace(parsed.grant.Reason) == "" {
		return options{}, orgplan.ErrInvalid
	}
	switch parsed.grant.Tier {
	case orgplan.Free:
		if end != "" || transitionUntil != "" || len(parsed.grant.Overrides) != 0 {
			return options{}, orgplan.ErrInvalid
		}
	case orgplan.Startup, orgplan.Enterprise:
		if start == "" || end == "" || strings.TrimSpace(parsed.grant.Reference) == "" ||
			parsed.grant.Tier == orgplan.Startup && len(parsed.grant.Overrides) != 0 {
			return options{}, orgplan.ErrInvalid
		}
	default:
		return options{}, orgplan.ErrInvalid
	}
	var err error
	if parsed.grant.StartsAt, err = optionalTime(start); err != nil {
		return options{}, err
	}
	if parsed.grant.EndsAt, err = optionalTime(end); err != nil {
		return options{}, err
	}
	if parsed.grant.TransitionUntil, err = optionalTime(transitionUntil); err != nil {
		return options{}, err
	}
	return parsed, nil
}

func optionalTime(input string) (*time.Time, error) {
	if input == "" {
		return nil, nil
	}
	parsed, err := time.Parse(time.RFC3339, input)
	if err != nil {
		return nil, orgplan.ErrInvalid
	}
	return &parsed, nil
}

func run(ctx context.Context, args []string, getenv func(string) string, output io.Writer) error {
	parsed, err := parseOptions(args)
	if err != nil {
		return err
	}
	dsn, err := runtimepostgres.OperatorDSN(getenv)
	if err != nil {
		return orgplan.ErrDatabase
	}
	ctx, cancel := context.WithTimeout(ctx, parsed.timeout)
	defer cancel()
	database, err := runtimepostgres.Connect(ctx, dsn)
	if err != nil {
		return orgplan.ErrDatabase
	}
	defer func() { _ = database.Close(context.WithoutCancel(ctx)) }()
	var result json.RawMessage
	if parsed.command == "show" {
		result, err = orgplan.Show(ctx, database, parsed.grant.OrganizationID)
	} else {
		result, err = orgplan.Set(ctx, database, parsed.grant)
	}
	if err != nil {
		return err
	}
	if err := json.NewEncoder(output).Encode(result); err != nil {
		return orgplan.ErrDatabase
	}
	return nil
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Getenv, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
