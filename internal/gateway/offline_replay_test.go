package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func TestOfflineReplayComparesRequestAndResponseWithoutDialing(t *testing.T) {
	var upstreamRequests atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		upstreamRequests.Add(1)
	}))
	defer upstream.Close()
	leaf := Defaults()
	leaf.Upstream = upstream.URL
	leaf.InspectResponse = true
	const requestRule = `SecRule ARGS:category "@streq office" "id:10001,phase:2,deny,status:403,log,msg:'Fixture category'"`
	const responseRule = `SecRule RESPONSE_BODY "@contains fixture-internal-note" "id:10002,phase:4,deny,status:403,log,msg:'Fixture internal note'"`
	leaf.CustomRules = requestRule + "\n" + responseRule
	leaf.PathAccessRules = []PathAccessRule{{ID: "private", Match: "exact", Path: "/private", Method: "*", Action: "deny_log"}}
	baseline := Config{SchemaVersion: 2, Revision: 3, Applications: []Application{ApplicationFromConfig(leaf, []string{"shop.test"})}}
	baseline.Applications[0].TrafficControls = &TrafficControls{RequestsPerSecond: 1, Burst: 1}
	candidate := baseline.clone()
	candidate.Applications[0].Policy.CustomRules = responseRule

	const corpus = `{"version":1,"fixtures":[
		{"id":"catalog","host":"shop.test","method":"POST","target":"/catalog","headers":{"Content-Type":["application/x-www-form-urlencoded"]},"body":"category=office","expected":"allowed"},
		{"id":"private","host":"shop.test","method":"GET","target":"/private","expected":"blocked"},
		{"id":"response","host":"shop.test","method":"GET","target":"/preview","response":{"status":200,"headers":{"Content-Type":["text/plain"]},"body":"fixture-internal-note"},"expected":"blocked"},
		{"id":"unmapped","host":"other.test","method":"GET","target":"/","expected":"allowed"},
		{"id":"upstream-status","host":"shop.test","method":"GET","target":"/missing","response":{"status":404},"expected":"allowed"}
	]}`
	dir := t.TempDir()
	baselinePath := filepath.Join(dir, "baseline.json")
	candidatePath := filepath.Join(dir, "candidate.json")
	corpusPath := filepath.Join(dir, "corpus.json")
	for path, value := range map[string]any{baselinePath: baseline, candidatePath: candidate} {
		data, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(corpusPath, []byte(corpus), 0600); err != nil {
		t.Fatal(err)
	}
	report, err := ReplayPolicies(context.Background(), baselinePath, candidatePath, corpusPath)
	if err != nil {
		t.Fatal(err)
	}
	if report.Changed != 1 || report.SuppliedResponses != 2 || report.Labeled != 5 ||
		report.BaselineAccuracy != (replayAccuracy{Correct: 3, FalseRefusals: 1, Inconclusive: 1}) ||
		report.CandidateAccuracy != (replayAccuracy{Correct: 4, Inconclusive: 1}) {
		t.Fatalf("unexpected result: %+v", report.Results)
	}
	if report.Results[0].Baseline.Interrupted != 10001 || report.Results[0].Candidate.Status != 204 ||
		report.Results[1].Candidate.AccessRule != "private" || report.Results[2].Candidate.Interrupted != 10002 ||
		report.Results[3].Candidate.Status != 421 || report.Results[4].Candidate.Source != "upstream" {
		t.Fatalf("incorrect policy decisions: %+v", report.Results)
	}
	if report.Baseline.Revision != 3 || report.Baseline.SHA256 == report.Candidate.SHA256 ||
		len(report.CRSSHA256) != 64 || len(report.CorpusSHA256) != 64 || report.Engine == "" {
		t.Fatalf("incomplete provenance: %+v", report)
	}
	encoded, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"category=office", "fixture-internal-note", "/catalog", upstream.URL} {
		if bytes.Contains(encoded, []byte(secret)) {
			t.Fatal("fixture input or upstream URL was included in the report")
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil || upstreamRequests.Load() != 0 || len(entries) != 3 {
		t.Fatalf("replay performed upstream or deployment state I/O: requests=%d files=%d", upstreamRequests.Load(), len(entries))
	}
}

func TestOfflineReplayRejectsUnsafeCorpus(t *testing.T) {
	corpusPath := filepath.Join(t.TempDir(), "corpus.json")
	for name, data := range map[string]string{
		"credential header": `{"version":1,"fixtures":[{"id":"one","host":"shop.test","method":"GET","target":"/","headers":{"Authorization":["private"]}}]}`,
		"absolute target":   `{"version":1,"fixtures":[{"id":"one","host":"shop.test","method":"GET","target":"https://example.invalid/"}]}`,
		"duplicate IDs":     `{"version":1,"fixtures":[{"id":"one","host":"shop.test","method":"GET","target":"/"},{"id":"one","host":"shop.test","method":"GET","target":"/"}]}`,
		"oversized input":   strings.Repeat(" ", maxReplayCorpusBytes+1),
	} {
		t.Run(name, func(t *testing.T) {
			if err := os.WriteFile(corpusPath, []byte(data), 0600); err != nil {
				t.Fatal(err)
			}
			_, err := ReplayPolicies(context.Background(), "", "", corpusPath)
			if err == nil || strings.Contains(err.Error(), "policy 1") || strings.Contains(err.Error(), "private") {
				t.Fatalf("invalid corpus reached policy work or leaked values: %v", err)
			}
		})
	}
}
