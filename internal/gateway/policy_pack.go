package gateway

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"unicode"

	crs "github.com/corazawaf/coraza-coreruleset/crs/v4"
	"github.com/sidimohammedbouabdallah22-eng/Jiro/internal/engineinfo"
)

const policyPackDomain = "jiro-policy-pack/v1\x00"
const packPathDeny = "path-access:deny"

var packName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,23}$`)

type PolicyPackCompatibility struct {
	Engine     string `json:"engine"`
	CRSVersion string `json:"crs_version"`
	CRSSHA256  string `json:"crs_sha256"`
}

type policyPackPath struct {
	Name   string `json:"name"`
	Match  string `json:"match"`
	Path   string `json:"path"`
	Method string `json:"method"`
}

type policyPackManifest struct {
	Format      int                     `json:"format"`
	ID          string                  `json:"id"`
	Version     uint32                  `json:"version"`
	Application string                  `json:"application"`
	Summary     string                  `json:"summary"`
	Requires    PolicyPackCompatibility `json:"requires"`
	Permissions []string                `json:"permissions"`
	PathDenies  []policyPackPath        `json:"path_denies"`
}

type PolicyPackEnvelope struct {
	Payload   []byte `json:"payload"`
	Signature []byte `json:"signature"`
}

type VerifiedPolicyPack struct {
	Manifest     policyPackManifest `json:"manifest"`
	SignerSHA256 string             `json:"signer_sha256"`
	PackSHA256   string             `json:"pack_sha256"`
	PathRules    []PathAccessRule   `json:"draft_path_rules"`
}

func CurrentPolicyPackCompatibility() (PolicyPackCompatibility, error) {
	digest, err := replayCRSDigest()
	return PolicyPackCompatibility{engineinfo.Version(), crs.Version, digest}, err
}

func SignPolicyPack(manifestPath, keyPath string) (PolicyPackEnvelope, error) {
	manifestRaw, err := readReplayFile(manifestPath, 16<<10)
	if err != nil {
		return PolicyPackEnvelope{}, err
	}
	var manifest policyPackManifest
	if err := decodeReplayJSON(manifestRaw, &manifest); err != nil {
		return PolicyPackEnvelope{}, errors.New("invalid policy pack manifest JSON")
	}
	if _, err := manifest.rules(); err != nil {
		return PolicyPackEnvelope{}, err
	}
	keyPEM, err := readPackPEM(keyPath, "PRIVATE KEY")
	if err != nil {
		return PolicyPackEnvelope{}, err
	}
	key, err := x509.ParsePKCS8PrivateKey(keyPEM)
	private, ok := key.(ed25519.PrivateKey)
	if err != nil || !ok {
		return PolicyPackEnvelope{}, errors.New("expected a PKCS#8 Ed25519 private key")
	}
	payload, err := json.Marshal(manifest)
	if err != nil {
		return PolicyPackEnvelope{}, err
	}
	return PolicyPackEnvelope{Payload: payload, Signature: ed25519.Sign(private, packMessage(payload))}, nil
}

func VerifyPolicyPack(packPath, trustPath string) (VerifiedPolicyPack, error) {
	raw, err := readReplayFile(packPath, 32<<10)
	if err != nil {
		return VerifiedPolicyPack{}, err
	}
	trust, err := readReplayFile(trustPath, 4096)
	if err != nil {
		return VerifiedPolicyPack{}, err
	}
	return verifyPolicyPack(raw, trust)
}

func verifyPolicyPack(raw, trust []byte) (VerifiedPolicyPack, error) {
	if len(raw) > 32<<10 || len(trust) > 4096 {
		return VerifiedPolicyPack{}, errors.New("policy pack or trusted key exceeds its size limit")
	}
	var envelope PolicyPackEnvelope
	if err := decodeReplayJSON(raw, &envelope); err != nil || len(envelope.Payload) == 0 ||
		len(envelope.Payload) > 16<<10 || len(envelope.Signature) != ed25519.SignatureSize {
		return VerifiedPolicyPack{}, errors.New("invalid signed policy pack envelope")
	}
	keyPEM, err := decodePackPEM(trust, "PUBLIC KEY")
	if err != nil {
		return VerifiedPolicyPack{}, err
	}
	key, err := x509.ParsePKIXPublicKey(keyPEM)
	public, ok := key.(ed25519.PublicKey)
	if err != nil || !ok {
		return VerifiedPolicyPack{}, errors.New("expected an Ed25519 trusted public key")
	}
	if !ed25519.Verify(public, packMessage(envelope.Payload), envelope.Signature) {
		return VerifiedPolicyPack{}, errors.New("policy pack signature does not match the trusted key")
	}
	var manifest policyPackManifest
	if err := decodeReplayJSON(envelope.Payload, &manifest); err != nil {
		return VerifiedPolicyPack{}, errors.New("invalid signed policy pack manifest")
	}
	canonical, err := json.Marshal(manifest)
	if err != nil || !bytes.Equal(canonical, envelope.Payload) {
		return VerifiedPolicyPack{}, errors.New("policy pack manifest is not in canonical form")
	}
	rules, err := manifest.rules()
	if err != nil {
		return VerifiedPolicyPack{}, err
	}
	current, err := CurrentPolicyPackCompatibility()
	if err != nil {
		return VerifiedPolicyPack{}, err
	}
	if manifest.Requires != current {
		return VerifiedPolicyPack{}, errors.New("policy pack requires a different Coraza build or CRS")
	}
	return VerifiedPolicyPack{
		Manifest: manifest, PathRules: rules, SignerSHA256: fmt.Sprintf("%x", sha256.Sum256(keyPEM)),
		PackSHA256: fmt.Sprintf("%x", sha256.Sum256(raw)),
	}, nil
}

func DraftPolicyPack(packPath, trustPath, baselinePath, application string) (Config, error) {
	pack, err := VerifyPolicyPack(packPath, trustPath)
	if err != nil {
		return Config{}, err
	}
	data, err := readReplayFile(baselinePath, maxDeploymentBytes*4)
	if err != nil {
		return Config{}, err
	}
	var baseline Config
	if err := decodeReplayJSON(data, &baseline); err != nil {
		return Config{}, errors.New("invalid baseline policy JSON")
	}
	return draftPolicyPack(baseline, pack, application)
}

func draftPolicyPack(baseline Config, pack VerifiedPolicyPack, application string) (Config, error) {
	draft, _, err := changePolicyPack(baseline, pack, application)
	return draft, err
}

func changePolicyPack(baseline Config, pack VerifiedPolicyPack, application string) (Config, string, error) {
	if pack.Manifest.Application != application {
		return Config{}, "", errors.New("policy pack is signed for a different application ID")
	}
	draft := baseline.clone()
	if draft.SchemaVersion != 2 {
		return Config{}, "", errors.New("policy packs require a hostname-routed deployment")
	}
	if err := draft.Validate(); err != nil {
		return Config{}, "", err
	}
	for i := range draft.Applications {
		app := &draft.Applications[i]
		if app.ApplicationID != application {
			continue
		}
		next := InstalledPolicyPack{Manifest: pack.Manifest, SignerSHA256: pack.SignerSHA256, PackSHA256: pack.PackSHA256, Enabled: true}
		for j, previous := range app.PolicyPacks {
			if previous.Manifest.ID != next.Manifest.ID {
				continue
			}
			if previous.SignerSHA256 != next.SignerSHA256 {
				return Config{}, "", errors.New("policy pack upgrade requires the originally trusted signer")
			}
			operation := "upgrade"
			switch {
			case next.Manifest.Version > previous.Manifest.Version:
			case !previous.Enabled && next.Manifest.Version == previous.Manifest.Version && next.PackSHA256 == previous.PackSHA256:
				operation = "enable"
			default:
				return Config{}, "", errors.New("use a newer pack version, or re-enable the exact disabled pack")
			}
			app.PolicyPacks[j] = next
			return draft, operation, draft.Validate()
		}
		app.PolicyPacks = append(app.PolicyPacks, next)
		return draft, "install", draft.Validate()
	}
	return Config{}, "", errors.New("the signed application ID is absent from the baseline")
}

func (m policyPackManifest) rules() ([]PathAccessRule, error) {
	if m.Format != 1 || !packName.MatchString(m.ID) || m.Version == 0 || !identifier.MatchString(m.Application) {
		return nil, errors.New("policy pack requires format 1, a valid ID, positive version and a specific application ID")
	}
	if strings.TrimSpace(m.Summary) == "" || len(m.Summary) > 160 || strings.ContainsFunc(m.Summary, unicode.IsControl) {
		return nil, errors.New("policy pack summary must have 1–160 bytes of text")
	}
	if m.Requires.Engine == "" || m.Requires.Engine == "unknown" || m.Requires.CRSVersion == "" || !policySHA256(m.Requires.CRSSHA256) {
		return nil, errors.New("policy pack requires exact Coraza and CRS compatibility identifiers")
	}
	if len(m.Permissions) != 1 || m.Permissions[0] != packPathDeny || len(m.PathDenies) < 1 || len(m.PathDenies) > 8 {
		return nil, errors.New("format 1 requires path-access:deny and 1–8 path denies")
	}
	rules := make([]PathAccessRule, 0, len(m.PathDenies))
	for _, deny := range m.PathDenies {
		if !packName.MatchString(deny.Name) || deny.Path == "/" {
			return nil, errors.New("policy pack denies require a valid name and a non-root path")
		}
		rule := PathAccessRule{ID: "pack_" + m.ID + "_" + deny.Name, Match: deny.Match, Path: deny.Path,
			Method: deny.Method, Action: pathDenyLog}
		for _, earlier := range rules {
			if packRulesOverlap(earlier, rule) {
				return nil, errors.New("policy pack path denies overlap")
			}
		}
		rules = append(rules, rule)
	}
	return rules, validatePathAccessRules(rules)
}

func packRulesOverlap(a, b PathAccessRule) bool {
	if a.Method != b.Method && a.Method != "*" && b.Method != "*" {
		return false
	}
	includes := func(rule PathAccessRule, path string) bool {
		return rule.Path == path || (rule.Match == "prefix" && (rule.Path == "/" || strings.HasPrefix(path, rule.Path+"/")))
	}
	return includes(a, b.Path) || includes(b, a.Path)
}

func readPackPEM(path, pemType string) ([]byte, error) {
	data, err := readReplayFile(path, 4096)
	if err != nil {
		return nil, err
	}
	return decodePackPEM(data, pemType)
}

func decodePackPEM(data []byte, pemType string) ([]byte, error) {
	if !bytes.HasPrefix(bytes.TrimSpace(data), []byte("-----BEGIN "+pemType+"-----")) {
		return nil, fmt.Errorf("expected one %s PEM block", pemType)
	}
	block, rest := pem.Decode(data)
	if block == nil || block.Type != pemType || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return nil, fmt.Errorf("expected one %s PEM block", pemType)
	}
	return block.Bytes, nil
}

func packMessage(payload []byte) []byte {
	return append([]byte(policyPackDomain), payload...)
}
