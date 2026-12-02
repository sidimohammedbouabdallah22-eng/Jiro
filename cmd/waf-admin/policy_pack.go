package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"

	"github.com/sidimohammedbouabdallah22-eng/Jiro/internal/gateway"
)

func runPolicyPack(args []string) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprintln(os.Stdout, "Usage: waf-admin policy-pack compatibility|sign|inspect|draft [flags]")
		return nil
	}
	command := args[0]
	flags := flag.NewFlagSet("policy-pack "+command, flag.ContinueOnError)
	var manifest, key, pack, trust, baseline, application string
	switch command {
	case "compatibility":
	case "sign":
		flags.StringVar(&manifest, "manifest", "", "Unsigned declarative manifest JSON")
		flags.StringVar(&key, "key", "", "Publisher's PKCS#8 Ed25519 private key PEM")
	case "inspect", "draft":
		flags.StringVar(&pack, "pack", "", "Signed policy pack JSON")
		flags.StringVar(&trust, "trust-key", "", "Independently trusted Ed25519 public key PEM")
		if command == "draft" {
			flags.StringVar(&baseline, "baseline", "", "Exported active policy JSON")
			flags.StringVar(&application, "application", "", "Exact application ID authorized by the pack")
		}
	default:
		return fmt.Errorf("unknown policy-pack command %q", command)
	}
	if err := flags.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("unexpected positional arguments")
	}
	var output any
	var err error
	switch command {
	case "compatibility":
		output, err = gateway.CurrentPolicyPackCompatibility()
	case "sign":
		if manifest == "" || key == "" {
			return errors.New("sign requires -manifest and -key")
		}
		output, err = gateway.SignPolicyPack(manifest, key)
	case "inspect":
		if pack == "" || trust == "" {
			return errors.New("inspect requires -pack and -trust-key")
		}
		output, err = gateway.VerifyPolicyPack(pack, trust)
	case "draft":
		if pack == "" || trust == "" || baseline == "" || application == "" {
			return errors.New("draft requires -pack, -trust-key, -baseline and -application")
		}
		output, err = gateway.DraftPolicyPack(pack, trust, baseline, application)
	}
	if err != nil {
		return err
	}
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	return encoder.Encode(output)
}
