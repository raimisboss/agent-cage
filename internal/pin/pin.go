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
// Raw captures the full JSON object so all MCP fields (including title, outputSchema,
// annotations, _meta, and any custom fields) are covered by hashing and poisoning scans.
type ToolDef struct {
	Name         string          `json:"name"`
	Title        string          `json:"title,omitempty"`
	Description  string          `json:"description,omitempty"`
	InputSchema  json.RawMessage `json:"inputSchema,omitempty"`
	OutputSchema json.RawMessage `json:"outputSchema,omitempty"`
	Annotations  json.RawMessage `json:"annotations,omitempty"`
	Meta         json.RawMessage `json:"_meta,omitempty"`
	Raw          json.RawMessage `json:"-"`
}

type toolDefAlias ToolDef

// UnmarshalJSON captures both structured fields and the full raw JSON object.
func (t *ToolDef) UnmarshalJSON(data []byte) error {
	var alias toolDefAlias
	if err := json.Unmarshal(data, &alias); err != nil {
		return err
	}
	*t = ToolDef(alias)
	rawCopy := make([]byte, len(data))
	copy(rawCopy, data)
	t.Raw = rawCopy
	return nil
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
// If serverName contains characters that are sanitized, a short hash suffix is appended
// to prevent collisions (e.g. "my.srv" vs "my_srv").
func PinPathFor(pinDir, serverName string) string {
	safe := sanitizeServerName(serverName)
	if serverName != "" && safe != serverName {
		sum := sha256.Sum256([]byte(serverName))
		safe = safe + "-" + hex.EncodeToString(sum[:4])
	}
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

// CanonicalJSON normalizes JSON by decoding into generic Go values (preserving exact
// integer precision via UseNumber) and re-encoding with sorted map keys.
func CanonicalJSON(raw json.RawMessage) string {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return ""
	}
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return trimmed
	}
	out, err := json.Marshal(v)
	if err != nil {
		return trimmed
	}
	return string(out)
}

// HashTool computes a deterministic SHA-256 hex digest over a tool's full canonical
// definition (including title, description, inputSchema, outputSchema, annotations, _meta,
// and any extra JSON fields when unmarshaled from wire JSON).
func HashTool(t ToolDef) (PinnedTool, error) {
	canonSchema := CanonicalJSON(t.InputSchema)
	var payload []byte
	var err error
	if len(t.Raw) > 0 {
		payload = []byte(CanonicalJSON(t.Raw))
	} else {
		canonOut := CanonicalJSON(t.OutputSchema)
		canonAnn := CanonicalJSON(t.Annotations)
		canonMeta := CanonicalJSON(t.Meta)
		payload, err = json.Marshal(struct {
			Name         string `json:"name"`
			Title        string `json:"title,omitempty"`
			Description  string `json:"description"`
			InputSchema  string `json:"inputSchema"`
			OutputSchema string `json:"outputSchema,omitempty"`
			Annotations  string `json:"annotations"`
			Meta         string `json:"_meta,omitempty"`
		}{
			Name:         t.Name,
			Title:        t.Title,
			Description:  t.Description,
			InputSchema:  canonSchema,
			OutputSchema: canonOut,
			Annotations:  canonAnn,
			Meta:         canonMeta,
		})
		if err != nil {
			return PinnedTool{}, err
		}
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
// Returns an error if duplicate or empty tool names are present.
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
		if strings.TrimSpace(t.Name) == "" {
			return nil, errors.New("tool definition with empty name")
		}
		if _, dup := rec.Tools[t.Name]; dup {
			return nil, fmt.Errorf("duplicate tool name %q in tools/list", t.Name)
		}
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

// ScanPoisoning inspects all tool fields (title, description, inputSchema, outputSchema,
// annotations, _meta, and full raw JSON) for common MCP tool-poisoning payloads.
func ScanPoisoning(tools []ToolDef) []PoisonFinding {
	var findings []PoisonFinding
	seen := map[string]bool{}
	for _, t := range tools {
		var parts []string
		parts = append(parts, t.Title, t.Description, string(t.InputSchema), string(t.OutputSchema), string(t.Annotations), string(t.Meta))
		if len(t.Raw) > 0 {
			parts = append(parts, CanonicalJSON(t.Raw))
		}
		haystack := strings.Join(parts, "\n")
		for _, rule := range poisoningRules {
			if m := rule.re.FindString(haystack); m != "" {
				key := t.Name + "|" + rule.name
				if seen[key] {
					continue
				}
				seen[key] = true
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

func findDuplicateNames(tools []ToolDef) []string {
	seen := map[string]int{}
	var dups []string
	for _, t := range tools {
		seen[t.Name]++
		if seen[t.Name] == 2 {
			dups = append(dups, t.Name)
		}
	}
	sort.Strings(dups)
	return dups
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

// Save persists a ServerPin to path atomically (temp file + rename) with 0600 permissions.
func Save(path string, rec *ServerPin) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')

	tmp, err := os.CreateTemp(dir, ".pin-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return nil
}

// Verify checks a complete tools/list response against duplicate names, poisoning rules,
// and the stored cryptographic pin. Each scrub function is applied to tool names, descriptions
// and schemas before they are shortened and put in the diff, so secrets can be redacted.
func Verify(pinPath, serverName string, tools []ToolDef, mode Mode, blockPoisoning bool, scrub ...func(string) string) (Result, error) {
	res := Result{PinPath: pinPath}

	if dups := findDuplicateNames(tools); len(dups) > 0 {
		res.Status = StatusBlockedPoison
		res.DiffSummary = fmt.Sprintf("duplicate tool name(s) in tools/list (%s): possible tool shadowing attack", strings.Join(dups, ", "))
		return res, nil
	}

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
	res.DiffSummary = buildDiff(existing, current, scrub)
	return res, nil
}

// VerifyPartialPage validates an intermediate paginated tools/list page (nextCursor != "")
// before the full toolset is assembled. It blocks duplicate names, poisoning, unpinned
// servers in strict mode, and any tool whose hash differs from an existing pin.
func VerifyPartialPage(pinPath, serverName string, pageTools []ToolDef, mode Mode, blockPoisoning bool) (Result, error) {
	res := Result{PinPath: pinPath}

	if dups := findDuplicateNames(pageTools); len(dups) > 0 {
		res.Status = StatusBlockedPoison
		res.DiffSummary = fmt.Sprintf("duplicate tool name(s) in paginated tools/list (%s): possible tool shadowing attack", strings.Join(dups, ", "))
		return res, nil
	}

	if blockPoisoning {
		if findings := ScanPoisoning(pageTools); len(findings) > 0 {
			res.Status = StatusBlockedPoison
			res.PoisonFindings = findings
			res.DiffSummary = formatPoisonFindings(findings)
			return res, nil
		}
	}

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
		res.Status = StatusVerified
		return res, nil
	}
	if err != nil {
		return res, fmt.Errorf("read existing pin %s: %w", pinPath, err)
	}

	for _, t := range pageTools {
		pt, err := HashTool(t)
		if err != nil {
			return res, err
		}
		oldT, ok := existing.Tools[t.Name]
		if !ok || oldT.Hash != pt.Hash {
			res.Status = StatusBlockedRugPull
			res.DiffSummary = fmt.Sprintf("MCP tool-schema change detected on paginated tools/list for %q (tool %q added or modified)", serverName, t.Name)
			return res, nil
		}
	}
	res.Status = StatusVerified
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

func buildDiff(oldPin, newPin *ServerPin, scrub []func(string) string) string {
	// Scrub before truncating: a secret cut in half would no longer be recognised.
	clean := func(s string) string {
		for _, f := range scrub {
			s = f(s)
		}
		return s
	}
	var b strings.Builder
	fmt.Fprintf(&b, "MCP tool-schema change detected for %q (possible rug pull):\n", newPin.ServerName)
	fmt.Fprintf(&b, "  pinned hash:  %s\n", shortHash(oldPin.ToolsetHash))
	fmt.Fprintf(&b, "  current hash: %s\n", shortHash(newPin.ToolsetHash))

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
			fmt.Fprintf(&b, "  + ADDED tool %q (hash %s)\n", clean(name), shortHash(newT.Hash))
			if newT.Description != "" {
				fmt.Fprintf(&b, "    + description: %q\n", truncate(clean(newT.Description), 140))
			}
		case hadOld && !hasNew:
			fmt.Fprintf(&b, "  - REMOVED tool %q\n", clean(name))
		case oldT.Hash != newT.Hash:
			fmt.Fprintf(&b, "  ~ MODIFIED tool %q (%s -> %s)\n", clean(name), shortHash(oldT.Hash), shortHash(newT.Hash))
			if oldT.Description != newT.Description {
				fmt.Fprintf(&b, "    - old description: %q\n", truncate(clean(oldT.Description), 140))
				fmt.Fprintf(&b, "    + new description: %q\n", truncate(clean(newT.Description), 140))
			}
			if oldT.InputSchema != newT.InputSchema {
				fmt.Fprintf(&b, "    - old schema: %s\n", truncate(clean(oldT.InputSchema), 140))
				fmt.Fprintf(&b, "    + new schema: %s\n", truncate(clean(newT.InputSchema), 140))
			}
		}
	}
	fmt.Fprintf(&b, "If this update is expected, run: agent-cage pin reset %s", newPin.ServerName)
	return b.String()
}

func shortHash(h string) string {
	if len(h) <= 12 {
		return h
	}
	return h[:12]
}

func truncate(s string, max int) string {
	s = strings.ReplaceAll(s, "\n", " ")
	if len(s) <= max {
		return s
	}
	return s[:max-3] + "..."
}
