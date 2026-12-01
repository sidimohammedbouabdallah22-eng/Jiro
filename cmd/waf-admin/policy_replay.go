package main

import (
	"context"
	"errors"
	"flag"
	"os"
	"os/signal"

	"github.com/sidimohammedbouabdallah22-eng/Jiro/internal/gateway"
)

func runPolicyReplay(args []string) error {
	flags := flag.NewFlagSet("policy-replay", flag.ContinueOnError)
	baseline := flags.String("baseline", "", "Existing active policy JSON or a saved copy")
	candidate := flags.String("candidate", "", "Draft policy JSON based on the active revision")
	corpus := flags.String("corpus", "", "Version 1 JSON file containing sanitized fixtures")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if flags.NArg() != 0 || *baseline == "" || *candidate == "" || *corpus == "" {
		return errors.New("policy-replay requires -baseline, -candidate and -corpus")
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()
	report, err := gateway.ReplayPolicies(ctx, *baseline, *candidate, *corpus)
	result := response{Operation: "policy-replay"}
	if err == nil {
		result.Result = report
	}
	return writeResponse(result, err)
}
