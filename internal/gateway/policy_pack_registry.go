package gateway

import (
	"errors"
	"fmt"
	"reflect"
	"slices"
)

// InstalledPolicyPack is committed alongside its application and restored
// with the same policy revision. The manifest owns its generated rules.
type InstalledPolicyPack struct {
	Manifest     policyPackManifest `json:"manifest"`
	SignerSHA256 string             `json:"signer_sha256"`
	PackSHA256   string             `json:"pack_sha256"`
	Enabled      bool               `json:"enabled"`
}

func clonePolicyPacks(packs []InstalledPolicyPack) []InstalledPolicyPack {
	copyOfPacks := append([]InstalledPolicyPack(nil), packs...)
	for i := range copyOfPacks {
		m := &copyOfPacks[i].Manifest
		m.Permissions = append([]string(nil), m.Permissions...)
		m.PathDenies = append([]policyPackPath(nil), m.PathDenies...)
	}
	return copyOfPacks
}

func (a Application) effectivePathAccess() []PathAccessRule {
	rules := append([]PathAccessRule(nil), a.Policy.PathAccessRules...)
	for _, pack := range a.PolicyPacks {
		if pack.Enabled {
			pathRules, _ := pack.Manifest.rules() // Validated before runtime construction.
			rules = append(rules, pathRules...)
		}
	}
	return rules
}

func (a Application) validatePolicyPacks() error {
	if len(a.PolicyPacks) > 8 {
		return errors.New("at most eight policy packs are retained per application")
	}
	seen := map[string]bool{}
	effective := append([]PathAccessRule(nil), a.Policy.PathAccessRules...)
	for _, pack := range a.PolicyPacks {
		if seen[pack.Manifest.ID] || pack.Manifest.Application != a.ApplicationID ||
			!policySHA256(pack.SignerSHA256) || !policySHA256(pack.PackSHA256) {
			return errors.New("invalid or duplicate installed policy pack")
		}
		seen[pack.Manifest.ID] = true
		rules, err := pack.Manifest.rules()
		if err != nil {
			return err
		}
		if !pack.Enabled {
			continue
		}
		for _, rule := range rules {
			for _, current := range effective {
				if rule.ID == current.ID {
					return fmt.Errorf("policy pack rule ID %s already exists", rule.ID)
				}
				if packRulesOverlap(current, rule) {
					return fmt.Errorf("policy pack rule %s overlaps existing rule %s", rule.ID, current.ID)
				}
			}
			effective = append(effective, rule)
		}
	}
	return validatePathAccessRules(effective)
}

func hasInstalledPolicyPacks(c Config) bool {
	for _, app := range c.Applications {
		if len(app.PolicyPacks) != 0 {
			return true
		}
	}
	return false
}

func policyPackRegistryChanged(active, candidate Config) bool {
	prior := map[string][]InstalledPolicyPack{}
	for _, app := range active.Applications {
		prior[app.ApplicationID] = app.PolicyPacks
	}
	for _, app := range candidate.Applications {
		if !slices.EqualFunc(prior[app.ApplicationID], app.PolicyPacks, func(left, right InstalledPolicyPack) bool {
			return reflect.DeepEqual(left, right)
		}) {
			return true
		}
		delete(prior, app.ApplicationID)
	}
	// An application can be removed once its packs are disabled.
	for _, packs := range prior {
		for _, pack := range packs {
			if pack.Enabled {
				return true
			}
		}
	}
	return false
}

func disablePolicyPack(active Config, application, id string) (Config, error) {
	draft := active.clone()
	for i := range draft.Applications {
		app := &draft.Applications[i]
		if app.ApplicationID != application {
			continue
		}
		for j := range app.PolicyPacks {
			pack := &app.PolicyPacks[j]
			if pack.Manifest.ID == id && pack.Enabled {
				pack.Enabled = false
				return draft, draft.Validate()
			}
		}
	}
	return Config{}, errors.New("enabled policy pack not found on the selected application")
}
