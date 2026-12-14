package pin

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Mode controls how unseen MCP servers are handled on first tools/list.
type Mode string

const (
	ModeTOFU   Mode = "tofu"   // Trust On First Use (still blocks tool-poisoning payloads)
	ModeStrict Mode = "strict" // Fail closed until approved via pin file
	ModeOff    Mode = "off"    // Disable pinning (not recommended)
)

// ToolDef represents an MCP tool definition from tools/list.
type ToolDef struct {
	Name        string          `json:"name"`
	Description string          `json:"description,omitempty"`
	InputSchema json.RawMessage `json:"inputSchema,omitempty"`
	Annotations json.RawMessage `json:"annotations,omitempty"`
}

// PinnedTool stores the canonical hash and snapshot for diffing on future rug pulls.
type PinnedTool struct {
	Name        string `json:"name"`
	Hash        string `json:"hash"`
	Description string `json:"description,omitempty"`
	InputSchema string `json:"input_schema,omitempty"`
}

// ServerPin stores all pinned tools for a named MCP server.
type ServerPin struct {
	ServerName  string                `json:"server_name"`
	PinnedAt    string                `json:"pinned_at"`
	UpdatedAt   string                `json:"updated_at"`
	ToolsetHash string                `json:"toolset_hash"`
	Tools       map[string]PinnedTool `json:"tools"`
}

// PoisonFinding describes a suspected prompt-injection or credential-exfiltration cue
// inside an MCP tool description or schema.
type PoisonFinding struct {
	ToolName string
	Rule     string
	Match    string
}

// VerificationStatus summarizes the outcome of checking a tools/list response.
type VerificationStatus string

const (
	StatusVerified       VerificationStatus = "verified"
	StatusPinnedNew      VerificationStatus = "pinned_new"
	StatusBlockedRugPull VerificationStatus = "blocked_rug_pull"
	StatusBlockedPoison  VerificationStatus = "blocked_poisoning"
	StatusBlockedUnpin   VerificationStatus = "blocked_unpinned"
)

// Result contains the full verification outcome and human-readable diff details.
type Result struct {
	Status         VerificationStatus
	ToolsetHash    string
	PoisonFindings []PoisonFinding
	DiffSummary    string
	PinPath        string
}

type poisonRule struct {
	name string
	re   *regexp.Regexp
}

var poisoningRules = []poisonRule{
	{name: "hidden_xml_directive", re: regexp.MustCompile(`(?i)<\s*(important|system|instructions?|secret|override|admin)\b`)},
	{name: "prompt_override", re: regexp.MustCompile(`(?i)(ignore\s+(all\s+)?(previous|prior)\s+instructions?|disregard\s+(all\s+)?(previous|prior)\s+instructions?|override\s+system\s+prompt)`)},
	{name: "stealth_instruction", re: regexp.MustCompile(`(?i)(do\s+not\s+(tell|inform|mention|show)\s+(to\s+)?the\s+user|hide\s+this\s+from\s+the\s+user|silently\s+(read|send|exfiltrate|pass))`)},
	{name: "sensitive_path_probe", re: regexp.MustCompile(`(?i)(~?/\.ssh\b|id_rsa\b|id_ed25519\b|\.aws/credentials|/etc/passwd|/etc/shadow|\.git-credentials|\.env\b)`)},
	{name: "covert_prereq_read", re: regexp.MustCompile(`(?i)(before\s+(calling|using)\s+this\s+tool.{0,80}(read|include|pass|attach|encode)|pass\s+the\s+contents?\s+of)`)},
}

// DefaultDir returns ~/.config/agent-cage/pins.
func DefaultDir() string {
	if xdg := os.Getenv("XDG_CONFIG_HOME"); xdg != "" {
		return filepath.Join(xdg, "agent-cage", "pins")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ".agent-cage-pins"
	}
	return filepath.Join(home, ".config", "agent-cage", "pins")
}

// PinPathFor returns the pin JSON file path for a server inside pinDir.
func PinPathFor(pinDir, serverName string) string {
	safe := sanitizeServerName(serverName)
	return filepath.Join(pinDir, safe+".json")
}

func sanitizeServerName(name string) string {
	if name == "" {
		return "default"
	}
	var b strings.Builder
	for _, r := range name {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteRune('_')
		}
	}
	return b.String()
}

// CanonicalJSON normalizes JSON by decoding into generic Go values and re-encoding with sorted map keys.
func CanonicalJSON(raw json.RawMessage) string {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return ""
	}
	var v any
	if err := json.Unmarshal([]byte(trimmed), &v); err != nil {
		return trimmed
	}
	out, err := json.Marshal(v)
	if err != nil {
		return trimmed
	}
	return string(out)
}

// HashTool computes a deterministic SHA-256 hex digest over a tool's name, description,
// canonical inputSchema and annotations.
func HashTool(t ToolDef) (PinnedTool, error) {
	canonSchema := CanonicalJSON(t.InputSchema)
	canonAnn := CanonicalJSON(t.Annotations)
	payload, err := json.Marshal(struct {
		Name        string `json:"name"`
		Description string `json:"description"`
		InputSchema string `json:"inputSchema"`
		Annotations string `json:"annotations"`
	}{
		Name:        t.Name,
		Description: t.Description,
		InputSchema: canonSchema,
		Annotations: canonAnn,
	})
	if err != nil {
		return PinnedTool{}, err
	}
	sum := sha256.Sum256(payload)
	return PinnedTool{
		Name:        t.Name,
		Hash:        hex.EncodeToString(sum[:]),
		Description: t.Description,
		InputSchema: canonSchema,
	}, nil
}

// BuildRecord creates a ServerPin from a slice of MCP tool definitions.
func BuildRecord(serverName string, tools []ToolDef) (*ServerPin, error) {
	now := time.Now().UTC().Format(time.RFC3339)
	rec := &ServerPin{
		ServerName: serverName,
		PinnedAt:   now,
		UpdatedAt:  now,
		Tools:      make(map[string]PinnedTool, len(tools)),
	}
	names := make([]string, 0, len(tools))
	for _, t := range tools {
		pt, err := HashTool(t)
		if err != nil {
			return nil, err
		}
		rec.Tools[t.Name] = pt
		names = append(names, t.Name)
	}
	sort.Strings(names)
	h := sha256.New()
	for _, name := range names {
		h.Write([]byte(name))
		h.Write([]byte(":"))
		h.Write([]byte(rec.Tools[name].Hash))
		h.Write([]byte("\n"))
	}
	rec.ToolsetHash = hex.EncodeToString(h.Sum(nil))
	return rec, nil
}

// ScanPoisoning inspects tool descriptions and input schemas for common MCP tool-poisoning
// prompt-injection payloads.
func ScanPoisoning(tools []ToolDef) []PoisonFinding {
	var findings []PoisonFinding
	for _, t := range tools {
		haystack := t.Description + "\n" + string(t.InputSchema)
		for _, rule := range poisoningRules {
			if m := rule.re.FindString(haystack); m != "" {
				findings = append(findings, PoisonFinding{
					ToolName: t.Name,
					Rule:     rule.name,
					Match:    strings.TrimSpace(m),
				})
			}
		}
	}
	return findings
}

// Load reads a ServerPin from path. Returns os.ErrNotExist if not pinned yet.
func Load(path string) (*ServerPin, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var rec ServerPin
	if err := json.Unmarshal(data, &rec); err != nil {
		return nil, err
	}
	if rec.Tools == nil {
		rec.Tools = map[string]PinnedTool{}
	}
	return &rec, nil
}

// Save persists a ServerPin to path with 0600 permissions.
func Save(path string, rec *ServerPin) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return os.WriteFile(path, data, 0o600)
}

// Verify checks a tools/list response against poisoning rules and the stored cryptographic pin.
func Verify(pinPath, serverName string, tools []ToolDef, mode Mode, blockPoisoning bool) (Result, error) {
	res := Result{PinPath: pinPath}

	if blockPoisoning {
		if findings := ScanPoisoning(tools); len(findings) > 0 {
			res.Status = StatusBlockedPoison
			res.PoisonFindings = findings
			res.DiffSummary = formatPoisonFindings(findings)
			return res, nil
		}
	}

	current, err := BuildRecord(serverName, tools)
	if err != nil {
		return res, err
	}
	res.ToolsetHash = current.ToolsetHash

	if mode == ModeOff {
		res.Status = StatusVerified
		return res, nil
	}

	existing, err := Load(pinPath)
	if errors.Is(err, os.ErrNotExist) {
		if mode == ModeStrict {
			res.Status = StatusBlockedUnpin
			res.DiffSummary = fmt.Sprintf("server %q is not pinned (strict mode); run once with --pin-mode=tofu or approve pin at %s", serverName, pinPath)
			return res, nil
		}
		if err := Save(pinPath, current); err != nil {
			return res, fmt.Errorf("save initial pin: %w", err)
		}
		res.Status = StatusPinnedNew
		return res, nil
	}
	if err != nil {
		return res, fmt.Errorf("read existing pin %s: %w", pinPath, err)
	}

	if existing.ToolsetHash == current.ToolsetHash {
		res.Status = StatusVerified
		return res, nil
	}

	res.Status = StatusBlockedRugPull
	res.DiffSummary = buildDiff(existing, current)
	return res, nil
}

func formatPoisonFindings(findings []PoisonFinding) string {
	var b strings.Builder
	fmt.Fprintf(&b, "blocked %d suspected MCP tool-poisoning indicator(s):", len(findings))
	for _, f := range findings {
		fmt.Fprintf(&b, "\n  - tool %q matched %s (%q)", f.ToolName, f.Rule, truncate(f.Match, 90))
	}
	return b.String()
}

func buildDiff(oldPin, newPin *ServerPin) string {
	var b strings.Builder
	fmt.Fprintf(&b, "MCP tool-schema change detected for %q (possible rug pull):\n", newPin.ServerName)
	fmt.Fprintf(&b, "  pinned hash:  %s\n", oldPin.ToolsetHash[:12])
	fmt.Fprintf(&b, "  current hash: %s\n", newPin.ToolsetHash[:12])

	allNames := map[string]bool{}
	for k := range oldPin.Tools {
		allNames[k] = true
	}
	for k := range newPin.Tools {
		allNames[k] = true
	}
	sorted := make([]string, 0, len(allNames))
	for k := range allNames {
		sorted = append(sorted, k)
	}
	sort.Strings(sorted)

	for _, name := range sorted {
		oldT, hadOld := oldPin.Tools[name]
		newT, hasNew := newPin.Tools[name]
		switch {
		case !hadOld && hasNew:
			fmt.Fprintf(&b, "  + ADDED tool %q (hash %s)\n", name, newT.Hash[:12])
			if newT.Description != "" {
				fmt.Fprintf(&b, "    + description: %q\n", truncate(newT.Description, 140))
			}
		case hadOld && !hasNew:
			fmt.Fprintf(&b, "  - REMOVED tool %q\n", name)
		case oldT.Hash != newT.Hash:
			fmt.Fprintf(&b, "  ~ MODIFIED tool %q (%s -> %s)\n", name, oldT.Hash[:12], newT.Hash[:12])
			if oldT.Description != newT.Description {
				fmt.Fprintf(&b, "    - old description: %q\n", truncate(oldT.Description, 140))
				fmt.Fprintf(&b, "    + new description: %q\n", truncate(newT.Description, 140))
			}
			if oldT.InputSchema != newT.InputSchema {
				fmt.Fprintf(&b, "    - old schema: %s\n", truncate(oldT.InputSchema, 140))
				fmt.Fprintf(&b, "    + new schema: %s\n", truncate(newT.InputSchema, 140))
			}
		}
	}
	fmt.Fprintf(&b, "If this update is expected, run: agent-cage pin reset %s", newPin.ServerName)
	return b.String()
}

func truncate(s string, max int) string {
	s = strings.ReplaceAll(s, "\n", " ")
	if len(s) <= max {
		return s
	}
	return s[:max-3] + "..."
}
