package main

import (
	"strings"
	"testing"
)

func TestResourceFlagsAreRestrictedToRehearsal(t *testing.T) {
	for _, command := range []string{"backup", "restore", "inspect", "verify", "audit-export", "audit-archive", "audit-archive-verify"} {
		err := run([]string{command, "-buffer-mib", "321"})
		if err == nil || !strings.Contains(err.Error(), "not valid") {
			t.Fatalf("%s accepted resource flag: %v", command, err)
		}
	}
	for _, command := range []string{"upgrade-check", "rollback"} {
		args := []string{command, "-backup", "unused", "-buffer-mib", "9223372036854775807"}
		if command == "upgrade-check" {
			args = append(args, "-candidate", "unused")
		} else {
			args = append(args, "-out", "unused")
		}
		err := run(args)
		if err == nil || !strings.Contains(err.Error(), "buffer-mib") {
			t.Fatalf("%s accepted overflowing MiB: %v", command, err)
		}
	}
}
