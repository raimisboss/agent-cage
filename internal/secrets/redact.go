package secrets

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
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
	addVariant := func(label, variant, needle string, minLen int) {
		if len(needle) < minLen {
			return
		}
		variants = append(variants, secretVariant{
			label:   label,
			variant: variant,
			needle:  needle,
		})
	}
	for label, val := range injected {
		if len(val) < 6 {
			continue
		}
		seenNeedles := map[string]bool{val: true}
		addUnique := func(variant, needle string, minLen int) {
			if seenNeedles[needle] || len(needle) < minLen {
				return
			}
			seenNeedles[needle] = true
			addVariant(label, variant, needle, minLen)
		}

		addVariant(label, "raw", val, 6)
		addUnique("base64", base64.StdEncoding.EncodeToString([]byte(val)), 8)
		addUnique("base64", base64.RawStdEncoding.EncodeToString([]byte(val)), 8)
		addUnique("base64url", base64.URLEncoding.EncodeToString([]byte(val)), 8)
		addUnique("base64url", base64.RawURLEncoding.EncodeToString([]byte(val)), 8)
		addUnique("urlencoded", url.QueryEscape(val), 8)
		addUnique("urlencoded", url.PathEscape(val), 8)
		hexLower := hex.EncodeToString([]byte(val))
		addUnique("hex", hexLower, 12)
		addUnique("hex", strings.ToUpper(hexLower), 12)
		if jEsc := jsonEscapeInner(val, true); jEsc != "" {
			addUnique("json", jEsc, 6)
		}
		if jEscNoHTML := jsonEscapeInner(val, false); jEscNoHTML != "" {
			addUnique("json", jEscNoHTML, 6)
			if strings.Contains(jEscNoHTML, "/") {
				addUnique("json", strings.ReplaceAll(jEscNoHTML, "/", `\/`), 6)
			}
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

func jsonEscapeInner(s string, escapeHTML bool) string {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(escapeHTML)
	if err := enc.Encode(s); err != nil {
		return ""
	}
	out := strings.TrimSpace(buf.String())
	if len(out) >= 2 && out[0] == '"' && out[len(out)-1] == '"' {
		return out[1 : len(out)-1]
	}
	return ""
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

// RedactJSONMessage decodes a JSON wire message, redacts all decoded string values, numbers
// and map keys (defeating JSON unicode/slash escape obfuscation like \u0067hp_...), and
// re-marshals when any secret was found. Falls back to wire-level Redact for non-JSON.
// A line that is not valid JSON never comes out as valid JSON.
func (r *Redactor) RedactJSONMessage(raw string) (string, []string) {
	if r == nil || raw == "" {
		return raw, nil
	}
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.UseNumber()
	var doc any
	if err := dec.Decode(&doc); err != nil {
		return r.redactInvalid(raw)
	}

	// Re-encoding keeps only the first value, so mark anything dropped after it. Without the
	// marker a line that was not valid JSON would become valid.
	trailing := ""
	if !json.Valid([]byte(raw)) {
		switch doc.(type) {
		case map[string]any, []any:
			trailing = " [agent-cage: trailing data removed]"
		default:
			return r.redactInvalid(raw)
		}
	}

	hitSet := map[string]struct{}{}
	changed := false
	cleaned := r.redactValue(doc, hitSet, &changed)
	if !changed && trailing == "" {
		return raw, nil
	}

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(cleaned); err != nil {
		return r.Redact(raw)
	}
	hits := make([]string, 0, len(hitSet))
	for h := range hitSet {
		hits = append(hits, h)
	}
	sort.Strings(hits)
	return strings.TrimRight(buf.String(), "\n") + trailing, hits
}

// redactInvalid redacts a line that is not valid JSON and keeps it that way: replacing a
// secret can remove the very characters that broke it.
func (r *Redactor) redactInvalid(raw string) (string, []string) {
	out, hits := r.Redact(raw)
	if len(hits) > 0 && !json.Valid([]byte(raw)) && json.Valid([]byte(out)) {
		out += " [agent-cage: line was not valid JSON]"
	}
	return out, hits
}

func (r *Redactor) redactValue(v any, hitSet map[string]struct{}, changed *bool) any {
	switch val := v.(type) {
	case string:
		out, hits := r.Redact(val)
		if len(hits) > 0 {
			*changed = true
			for _, h := range hits {
				hitSet[h] = struct{}{}
			}
		}
		return out
	case json.Number:
		// A digits-only secret may be sent as a number.
		out, hits := r.Redact(val.String())
		if len(hits) == 0 {
			return val
		}
		*changed = true
		for _, h := range hits {
			hitSet[h] = struct{}{}
		}
		return out
	case []any:
		for i, item := range val {
			val[i] = r.redactValue(item, hitSet, changed)
		}
		return val
	case map[string]any:
		out := make(map[string]any, len(val))
		for k, elem := range val {
			ck, khits := r.Redact(k)
			if len(khits) > 0 {
				*changed = true
				for _, h := range khits {
					hitSet[h] = struct{}{}
				}
			}
			out[ck] = r.redactValue(elem, hitSet, changed)
		}
		return out
	default:
		return v
	}
}
