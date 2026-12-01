package gateway

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"time"

	crs "github.com/corazawaf/coraza-coreruleset/crs/v4"
	"github.com/sidimohammedbouabdallah22-eng/Jiro/internal/engineinfo"
	"golang.org/x/net/http/httpguts"
)

const maxReplayCorpusBytes = 1 << 20

var replayID = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$`)

type replayFixture struct {
	ID       string          `json:"id"`
	Expected string          `json:"expected,omitempty"`
	Host     string          `json:"host"`
	Method   string          `json:"method"`
	Target   string          `json:"target"`
	Headers  http.Header     `json:"headers,omitempty"`
	Body     string          `json:"body,omitempty"`
	Response *replayResponse `json:"response,omitempty"`
}

type replayResponse struct {
	Status  int         `json:"status"`
	Headers http.Header `json:"headers,omitempty"`
	Body    string      `json:"body,omitempty"`
}

type offlineReplayRequest struct {
	response     replayResponse
	event        Event
	interruption int
}

func (r *offlineReplayRequest) RoundTrip(request *http.Request) (*http.Response, error) {
	if request.Body != nil {
		_ = request.Body.Close()
	}
	return &http.Response{
		StatusCode: r.response.Status, Header: r.response.Headers.Clone(),
		Body: io.NopCloser(strings.NewReader(r.response.Body)), ContentLength: int64(len(r.response.Body)),
		Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1,
	}, nil
}

type replayPolicy struct {
	Revision uint64 `json:"revision"`
	SHA256   string `json:"sha256"`
}

type replayRule struct {
	ID    int `json:"id"`
	Phase int `json:"phase"`
}

type replayDecision struct {
	Application string       `json:"application,omitempty"`
	Action      string       `json:"action"`
	Status      int          `json:"status"`
	Source      string       `json:"status_source"`
	Reason      string       `json:"reason,omitempty"`
	Interrupted int          `json:"interrupting_rule,omitempty"`
	AccessRule  string       `json:"access_rule,omitempty"`
	Rules       []replayRule `json:"matched_rules"`
	Truncated   bool         `json:"matches_truncated,omitempty"`
}

type replayComparison struct {
	ID        string         `json:"id"`
	Expected  string         `json:"expected,omitempty"`
	Changed   bool           `json:"changed"`
	Baseline  replayDecision `json:"baseline"`
	Candidate replayDecision `json:"candidate"`
}

type replayAccuracy struct {
	Correct       int `json:"correct"`
	FalseRefusals int `json:"false_refusals"`
	FalsePermits  int `json:"false_permits"`
	Inconclusive  int `json:"inconclusive"`
}

type OfflineReplayReport struct {
	EvaluatedAt       time.Time          `json:"evaluated_at"`
	Baseline          replayPolicy       `json:"baseline_policy"`
	Candidate         replayPolicy       `json:"candidate_policy"`
	Engine            string             `json:"engine"`
	CRSVersion        string             `json:"crs_version"`
	CRSSHA256         string             `json:"crs_sha256"`
	CorpusSHA256      string             `json:"corpus_sha256"`
	Labeled           int                `json:"labeled_fixtures"`
	SuppliedResponses int                `json:"supplied_responses"`
	Changed           int                `json:"changed_fixtures"`
	BaselineAccuracy  replayAccuracy     `json:"baseline_accuracy"`
	CandidateAccuracy replayAccuracy     `json:"candidate_accuracy"`
	CoverageGaps      []string           `json:"coverage_gaps"`
	Results           []replayComparison `json:"results"`
}

// ReplayPolicies compares two local policy documents without opening an
// upstream connection, binding a listener, or writing deployment state.
func ReplayPolicies(ctx context.Context, baselinePath, candidatePath, corpusPath string) (OfflineReplayReport, error) {
	report := OfflineReplayReport{EvaluatedAt: time.Now().UTC()}
	corpus, err := readReplayFile(corpusPath, maxReplayCorpusBytes)
	if err != nil {
		return report, fmt.Errorf("corpus: %w", err)
	}
	var document struct {
		Version  int             `json:"version"`
		Fixtures []replayFixture `json:"fixtures"`
	}
	if err = decodeReplayJSON(corpus, &document); err != nil {
		return report, errors.New("invalid replay corpus JSON")
	}
	if document.Version != 1 || len(document.Fixtures) < 1 || len(document.Fixtures) > 64 {
		return report, errors.New("replay corpus requires version 1 and 1–64 fixtures")
	}
	seen := make(map[string]bool, len(document.Fixtures))
	for i := range document.Fixtures {
		f := &document.Fixtures[i]
		if !replayID.MatchString(f.ID) || seen[f.ID] {
			return report, fmt.Errorf("fixture %d requires a distinct safe ID", i+1)
		}
		seen[f.ID] = true
		if err := f.validate(); err != nil {
			return report, fmt.Errorf("fixture %s: %w", f.ID, err)
		}
	}
	configs := make([]Config, 2)
	for i, path := range []string{baselinePath, candidatePath} {
		configs[i] = Defaults()
		data, err := readReplayFile(path, maxDeploymentBytes*4)
		if err != nil {
			return report, fmt.Errorf("policy %d: %w", i+1, err)
		}
		if err := decodeReplayJSON(data, &configs[i]); err != nil {
			return report, fmt.Errorf("policy %d is invalid JSON", i+1)
		}
		for _, application := range configs[i].ApplicationList() {
			if hasExternalReplayOperators(application.Policy.CustomRules) {
				return report, fmt.Errorf("policy %d uses an external inspection operator", i+1)
			}
		}
	}
	if configs[0].Revision != configs[1].Revision {
		return report, errors.New("candidate base revision must match the baseline revision")
	}
	report.Baseline = replayPolicy{configs[0].Revision, policyDigest(configs[0])}
	report.Candidate = replayPolicy{configs[1].Revision, policyDigest(configs[1])}
	report.CorpusSHA256 = fmt.Sprintf("%x", sha256.Sum256(corpus))
	report.Engine, report.CRSVersion = engineinfo.Version(), crs.Version
	report.CRSSHA256, err = replayCRSDigest()
	if err != nil {
		return report, err
	}
	report.CoverageGaps = []string{
		"Only supplied request fixtures and synthetic responses are evaluated.",
		"TLS, trusted proxies, live client addresses, temporary blocks, rate limits, concurrency and upstream health are outside replay coverage.",
	}
	gateways := make([]*Gateway, 2)
	for i, policy := range configs {
		if err := ctx.Err(); err != nil {
			return report, err
		}
		deployment, err := buildRuntime(policy, compile)
		if err != nil {
			return report, fmt.Errorf("policy %d did not compile: %w", i+1, err)
		}
		defer closeRuntime(deployment)
		g := &Gateway{proxyTrust: &proxyTrust{}, shutdown: ctx, budget: &resourceBudget{limits: (ResourceLimits{}).defaults()}}
		g.active.Store(deployment)
		gateways[i] = g
	}
	for _, f := range document.Fixtures {
		if err := ctx.Err(); err != nil {
			return report, err
		}
		baseline, err := evaluateReplayFixture(ctx, gateways[0], f)
		if err != nil {
			return report, err
		}
		candidate, err := evaluateReplayFixture(ctx, gateways[1], f)
		if err != nil {
			return report, err
		}
		if f.Response != nil {
			report.SuppliedResponses++
		}
		if f.Expected != "" {
			report.Labeled++
			report.BaselineAccuracy.count(f.Expected, baseline)
			report.CandidateAccuracy.count(f.Expected, candidate)
		}
		changed := !reflect.DeepEqual(baseline, candidate)
		if changed {
			report.Changed++
		}
		report.Results = append(report.Results, replayComparison{f.ID, f.Expected, changed, baseline, candidate})
	}
	return report, ctx.Err()
}

func readReplayFile(path string, limit int64) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > limit {
		return nil, errors.New("expected a bounded regular file")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	stat, err := f.Stat()
	if err != nil || !stat.Mode().IsRegular() || stat.Size() > limit {
		return nil, errors.New("expected a bounded regular file")
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(data)) > limit {
		return nil, errors.New("file could not be read within its size limit")
	}
	return data, nil
}

func decodeReplayJSON(data []byte, target any) error {
	if !bytes.HasPrefix(bytes.TrimSpace(data), []byte("{")) {
		return errors.New("expected a JSON object")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return errors.New("expected one JSON value")
	}
	return nil
}

func replayCRSDigest() (string, error) {
	hash := sha256.New()
	err := fs.WalkDir(crs.FS, ".", func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		data, err := fs.ReadFile(crs.FS, path)
		if err != nil {
			return err
		}
		if strings.HasSuffix(path, ".conf") && hasExternalReplayOperators(string(data)) {
			return errors.New("embedded CRS uses an external inspection operator")
		}
		fmt.Fprintf(hash, "%s\x00%x\n", path, sha256.Sum256(data))
		return nil
	})
	return hex.EncodeToString(hash.Sum(nil)), err
}

func hasExternalReplayOperators(rules string) bool {
	// Check conservatively even if the marker appears in a rule argument or
	// comment. These operators perform DNS lookups or start external programs.
	rules = strings.ToLower(strings.ReplaceAll(rules, "\\", ""))
	return strings.Contains(rules, "@rbl") || strings.Contains(rules, "@inspectfile")
}

func (f *replayFixture) validate() error {
	if f.Expected != "" && f.Expected != "allowed" && f.Expected != "blocked" {
		return errors.New("expected must be allowed or blocked")
	}
	switch f.Method {
	case "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS":
	default:
		return errors.New("unsupported fixture method")
	}
	if _, _, err := requestAuthority(f.Host); err != nil {
		return errors.New("invalid fixture host")
	}
	if _, err := url.ParseRequestURI(f.Target); err != nil || len(f.Target) > 2048 ||
		!strings.HasPrefix(f.Target, "/") || strings.HasPrefix(f.Target, "//") ||
		strings.ContainsAny(f.Target, " #\t\r\n") {
		return errors.New("target must be a bounded origin-form path")
	}
	if len(f.Body) > 64<<10 || !validReplayHeaders(f.Headers) {
		return errors.New("request body or headers exceed fixture limits")
	}
	if f.Response != nil && (f.Response.Status < 200 || f.Response.Status > 599 || len(f.Response.Body) > 64<<10 || !validReplayHeaders(f.Response.Headers)) {
		return errors.New("invalid synthetic response")
	}
	return nil
}

func validReplayHeaders(headers http.Header) bool {
	if len(headers) > 12 {
		return false
	}
	for name, values := range headers {
		switch strings.ToLower(name) {
		case "accept", "accept-language", "content-type", "user-agent":
		default:
			return false
		}
		if name != http.CanonicalHeaderKey(name) || len(values) == 0 || len(values) > 4 {
			return false
		}
		for _, value := range values {
			if len(value) > 512 || !httpguts.ValidHeaderFieldValue(value) {
				return false
			}
		}
	}
	return true
}

func evaluateReplayFixture(ctx context.Context, g *Gateway, f replayFixture) (replayDecision, error) {
	request, err := http.NewRequestWithContext(ctx, f.Method, f.Target, strings.NewReader(f.Body))
	if err != nil {
		return replayDecision{}, fmt.Errorf("fixture %s could not be constructed", f.ID)
	}
	request.Host, request.RequestURI, request.RemoteAddr = f.Host, f.Target, "192.0.2.10:51234"
	request.Header = f.Headers.Clone()
	if request.Header == nil {
		request.Header = make(http.Header)
	}
	// net/http handles framing separately, but preserves Content-Length in
	// request headers when receiving a known-length non-empty body.
	if f.Body != "" {
		request.Header.Set("Content-Length", fmt.Sprint(len(f.Body)))
	}
	replay := offlineReplayRequest{response: replayResponse{Status: 204}}
	if f.Response != nil {
		replay.response = *f.Response
	}
	recorder := httptest.NewRecorder()
	g.serveRequest(recorder, request, &replay)
	event := replay.event
	if event.Action == "" {
		return replayDecision{}, fmt.Errorf("fixture %s produced no policy decision", f.ID)
	}
	decision := replayDecision{Application: event.ApplicationID, Action: event.Action, Status: recorder.Code,
		Source: event.StatusSource, Reason: event.Reason, Interrupted: replay.interruption,
		AccessRule: event.AccessRuleID, Rules: []replayRule{}, Truncated: event.Truncated}
	seen := map[replayRule]bool{}
	for _, match := range event.Matches {
		rule := replayRule{match.ID, match.Phase}
		if !seen[rule] {
			decision.Rules = append(decision.Rules, rule)
			seen[rule] = true
		}
	}
	sort.Slice(decision.Rules, func(i, j int) bool {
		a, b := decision.Rules[i], decision.Rules[j]
		if a.Phase != b.Phase {
			return a.Phase < b.Phase
		}
		return a.ID < b.ID
	})
	return decision, nil
}

func (a *replayAccuracy) count(expected string, decision replayDecision) {
	switch {
	case decision.Action == "blocked" && expected == "allowed":
		a.FalseRefusals++
	case decision.Action == "blocked":
		a.Correct++
	case decision.Source != "upstream":
		a.Inconclusive++
	case expected == "blocked":
		a.FalsePermits++
	default:
		a.Correct++
	}
}
