package secrets

import (
	"encoding/base64"
	"net/url"
	"regexp"
	"sort"
	"strings"
)

type secretVariant struct {
	label   string
	variant string
	needle  string
}

type patternRule struct {
	label string
	re    *regexp.Regexp
}

var builtinPatterns = []patternRule{
	{label: "PRIVATE_KEY", re: regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)},
	{label: "PRIVATE_KEY_HEADER", re: regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----`)},
	{label: "AWS_ACCESS_KEY", re: regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)},
	{label: "GITHUB_TOKEN", re: regexp.MustCompile(`\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b`)},
	{label: "GITHUB_PAT", re: regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{22,}\b`)},
	{label: "STRIPE_SECRET", re: regexp.MustCompile(`\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b`)},
	{label: "STRIPE_WEBHOOK", re: regexp.MustCompile(`\bwhsec_[A-Za-z0-9]{20,}\b`)},
	{label: "ANTHROPIC_KEY", re: regexp.MustCompile(`\bsk-ant-[A-Za-z0-9_-]{20,}\b`)},
	{label: "OPENAI_KEY", re: regexp.MustCompile(`\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{24,}\b`)},
	{label: "SLACK_TOKEN", re: regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9-]{10,}\b`)},
	{label: "GOOGLE_API_KEY", re: regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}\b`)},
}

// Redactor scrubs injected secrets (raw, base64, URL-encoded) and common credential
// patterns from text before it reaches the coding agent or LLM context.
type Redactor struct {
	variants []secretVariant
	patterns []patternRule
}

// NewRedactor builds a Redactor for a map of envVarName -> secretValue.
func NewRedactor(injected map[string]string) *Redactor {
	var variants []secretVariant
	for label, val := range injected {
		if len(val) < 6 {
			continue
		}
		variants = append(variants, secretVariant{
			label:   label,
			variant: "raw",
			needle:  val,
		})
		if b64 := base64.StdEncoding.EncodeToString([]byte(val)); len(b64) >= 8 && b64 != val {
			variants = append(variants, secretVariant{
				label:   label,
				variant: "base64",
				needle:  b64,
			})
		}
		if rawB64 := base64.RawStdEncoding.EncodeToString([]byte(val)); len(rawB64) >= 8 && rawB64 != val {
			variants = append(variants, secretVariant{
				label:   label,
				variant: "base64",
				needle:  rawB64,
			})
		}
		if escaped := url.QueryEscape(val); escaped != val && len(escaped) >= 8 {
			variants = append(variants, secretVariant{
				label:   label,
				variant: "urlencoded",
				needle:  escaped,
			})
		}
	}
	// Replace longer matches first so raw tokens take precedence over substrings.
	sort.Slice(variants, func(i, j int) bool {
		if len(variants[i].needle) != len(variants[j].needle) {
			return len(variants[i].needle) > len(variants[j].needle)
		}
		return variants[i].label < variants[j].label
	})

	return &Redactor{
		variants: variants,
		patterns: builtinPatterns,
	}
}

// Redact replaces any matched secrets with [REDACTED:agent-cage:<LABEL>] and returns
// the deduplicated list of triggered labels.
func (r *Redactor) Redact(input string) (string, []string) {
	if r == nil || input == "" {
		return input, nil
	}
	out := input
	hitSet := map[string]struct{}{}

	for _, v := range r.variants {
		if strings.Contains(out, v.needle) {
			tag := "[REDACTED:agent-cage:" + v.label + "]"
			out = strings.ReplaceAll(out, v.needle, tag)
			hitKey := v.label
			if v.variant != "raw" {
				hitKey = v.label + "(" + v.variant + ")"
			}
			hitSet[hitKey] = struct{}{}
		}
	}

	for _, p := range r.patterns {
		if p.re.MatchString(out) {
			tag := "[REDACTED:agent-cage:" + p.label + "]"
			out = p.re.ReplaceAllString(out, tag)
			hitSet[p.label] = struct{}{}
		}
	}

	if len(hitSet) == 0 {
		return out, nil
	}
	hits := make([]string, 0, len(hitSet))
	for h := range hitSet {
		hits = append(hits, h)
	}
	sort.Strings(hits)
	return out, hits
}
