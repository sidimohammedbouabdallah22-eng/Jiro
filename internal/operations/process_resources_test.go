package operations

import (
	"context"
	"fmt"
	"github.com/sidimohammedbouabdallah22-eng/Jiro/internal/gateway"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func TestProcessResourcesRejectInvalidExplicitSettings(t *testing.T) {
	for _, mutate := range []func(*ProcessResources){
		func(r *ProcessResources) { r.BufferMiB = 1 << 62 }, func(r *ProcessResources) { r.BufferMiB = 0 },
		func(r *ProcessResources) { r.MaxConcurrent = 0 }, func(r *ProcessResources) { r.MaxConnections = 4097 },
		func(r *ProcessResources) { r.BodyTimeout = 0 }, func(r *ProcessResources) { r.RequestTimeout = 11 * time.Minute },
	} {
		r := DefaultProcessResources()
		mutate(&r)
		if r.validate() == nil {
			t.Fatalf("accepted invalid resources: %+v", r)
		}
	}
}

func TestExplicitResourceProbePreservesCheckpoint(t *testing.T) {
	ctx := context.Background()
	p := simpleState(t, false)
	resources := DefaultProcessResources()
	resources.BufferMiB = 321
	g, err := gateway.NewWithOptions(p.Policy, gateway.Options{Resources: resources.limits()})
	if err != nil {
		t.Fatal(err)
	}
	legacy := g.Config()
	apps := make([]gateway.Application, 8)
	for i := range apps {
		apps[i] = gateway.ApplicationFromConfig(legacy, []string{fmt.Sprintf("app%d.test", i)})
		apps[i].ApplicationID = fmt.Sprintf("app%d", i)
		apps[i].Name = fmt.Sprintf("App %d", i)
		apps[i].Policy.RequestLimit = 10 << 20
		apps[i].Policy.InspectResponse = false
	}
	if _, err = g.Apply(gateway.Config{SchemaVersion: 2, Revision: legacy.Revision, Applications: apps}, false); err != nil {
		g.Close(ctx)
		t.Fatal(err)
	}
	g.Close(ctx)
	backup := filepath.Join(t.TempDir(), "checkpoint")
	before, err := Backup(ctx, BackupOptions{Paths: p, Destination: backup})
	if err != nil {
		t.Fatal(err)
	}
	before, err = Verify(ctx, backup)
	if err != nil {
		t.Fatal(err)
	}
	probe := func(r ProcessResources) (CheckReport, error) {
		root := filepath.Join(t.TempDir(), "copy")
		if _, err := Restore(ctx, backup, root); err != nil {
			t.Fatal(err)
		}
		paths := pathsUnder(root, before.Paths)
		if err := prepareProbe(root, paths); err != nil {
			t.Fatal(err)
		}
		return ProbeWithResources(ctx, paths, r)
	}
	if _, err = probe(DefaultProcessResources()); err == nil {
		t.Fatal("default 256 MiB unexpectedly admitted eight 10 MiB applications")
	}
	report, err := probe(resources)
	if err != nil || !report.Compatible || report.Resources == nil || *report.Resources != resources {
		t.Fatalf("explicit resource probe: %+v %v", report, err)
	}
	candidate := os.Getenv("OPENWAF_RECOVERY_CANDIDATE")
	if candidate != "" {
		if _, err = UpgradeCheck(ctx, backup, candidate); err == nil {
			t.Fatal("subprocess ignored default limits")
		}
		report, err = UpgradeCheckWithResources(ctx, backup, candidate, resources)
		if err != nil || !report.Compatible || report.Resources == nil || *report.Resources != resources {
			t.Fatalf("explicit subprocess rehearsal: %+v %v", report, err)
		}
		rollback, err := RollbackWithResources(ctx, backup, filepath.Join(t.TempDir(), "rollback"), candidate, resources)
		if err != nil || !rollback.Prepared {
			t.Fatalf("explicit rollback: %+v %v", rollback, err)
		}
	}
	after, err := Verify(ctx, backup)
	if err != nil || !reflect.DeepEqual(before, after) {
		t.Fatalf("immutable checkpoint changed: %v", err)
	}
}
