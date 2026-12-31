package auditcfg

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/raimisboss/agent-cage/internal/sandbox"
	"github.com/raimisboss/agent-cage/internal/secrets"
)

// Severity ranks audit findings.
type Severity string

const (
	SeverityCritical Severity = "CRITICAL"
	SeverityHigh     Severity = "HIGH"
	SeverityMedium   Severity = "MEDIUM"
	SeverityInfo     Severity = "INFO"
)

// Finding describes a single actionable security issue in a local AI coding setup.
type Finding struct {
	Severity Severity `json:"severity"`
	Category string   `json:"category"`
	Source   string   `json:"source"`
	Server   string   `json:"server,omitempty"`
	Message  string   `json:"message"`
	Fix      string   `json:"fix,omitempty"`
}

// Report aggregates all findings across scanned config and ignore files.
type Report struct {
	CheckedConfigs []string  `json:"checked_configs"`
	Findings       []Finding `json:"findings"`
	Counts         struct {
		Critical int `json:"critical"`
		High     int `json:"high"`
		Medium   int `json:"medium"`
		Info     int `json:"info"`
	} `json:"counts"`
}

// Options controls what Run scans.
type Options struct {
	ProjectDir string
	HomeDir    string
	RepoOnly   bool
}

type rawMCPServer struct {
	Command string            `json:"command"`
	Args    []string          `json:"args"`
	Env     map[string]string `json:"env"`
	URL     string            `json:"url"`
	Headers map[string]string `json:"headers"`
}

var sensitiveKeySegments = map[string]bool{
	"TOKEN":         true,
	"SECRET":        true,
	"SECRETS":       true,
	"APIKEY":        true,
	"PASSWORD":      true,
	"PASSWD":        true,
	"PAT":           true,
	"AUTH":          true,
	"AUTHORIZATION": true,
	"CREDENTIAL":    true,
	"CREDENTIALS":   true,
	"BEARER":        true,
	"JWT":           true,
}

var sensitiveKeyPhrases = []string{
	"API_KEY",
	"PRIVATE_KEY",
	"ACCESS_KEY",
	"SECRET_KEY",
	"SIGNING_KEY",
	"MASTER_KEY",
}

var sensitiveKeySuffixes = []string{
	"TOKEN",
	"SECRET",
	"PASSWORD",
	"PASSWD",
	"APIKEY",
}

// Run audits project and (optionally) user-level AI coding configs and ignore files.
func Run(opts Options) Report {
	var rep Report
	if opts.ProjectDir == "" {
		opts.ProjectDir, _ = os.Getwd()
	}
	if opts.HomeDir == "" {
		opts.HomeDir, _ = os.UserHomeDir()
	}

	var configPaths []string
	if opts.ProjectDir != "" {
		configPaths = append(configPaths,
			filepath.Join(opts.ProjectDir, ".mcp.json"),
			filepath.Join(opts.ProjectDir, ".cursor", "mcp.json"),
			filepath.Join(opts.ProjectDir, ".vscode", "mcp.json"),
			filepath.Join(opts.ProjectDir, ".codex", "config.toml"),
		)
	}
	if !opts.RepoOnly && opts.HomeDir != "" {
		configPaths = append(configPaths,
			filepath.Join(opts.HomeDir, ".claude.json"),
			filepath.Join(opts.HomeDir, ".claude", "settings.json"),
			filepath.Join(opts.HomeDir, ".claude", "settings.local.json"),
			filepath.Join(opts.HomeDir, ".cursor", "mcp.json"),
			filepath.Join(opts.HomeDir, ".codex", "config.toml"),
			filepath.Join(opts.HomeDir, ".gemini", "settings.json"),
			filepath.Join(opts.HomeDir, ".gemini", "config", "mcp_config.json"),
			filepath.Join(opts.HomeDir, ".gemini", "antigravity", "mcp_config.json"),
			filepath.Join(opts.HomeDir, ".codeium", "windsurf", "mcp_config.json"),
			filepath.Join(opts.HomeDir, "Library", "Application Support", "Claude", "claude_desktop_config.json"),
			filepath.Join(opts.HomeDir, ".config", "Claude", "claude_desktop_config.json"),
			filepath.Join(opts.HomeDir, "Library", "Application Support", "Code", "User", "mcp.json"),
			filepath.Join(opts.HomeDir, ".config", "Code", "User", "mcp.json"),
		)
	}

	redactor := secrets.NewRedactor(nil)

	for _, p := range configPaths {
		data, err := os.ReadFile(p)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			rep.Findings = append(rep.Findings, Finding{
				Severity: SeverityInfo,
				Category: "config_unreadable",
				Source:   p,
				Message:  fmt.Sprintf("config file exists or is restricted and could not be read: %v", err),
				Fix:      "check file permissions or re-run `agent-cage audit` outside a restricted sandbox",
			})
			continue
		}
		rep.CheckedConfigs = append(rep.CheckedConfigs, p)
		if strings.HasSuffix(strings.ToLower(p), ".toml") {
			auditTOMLConfigFile(p, data, redactor, &rep)
		} else {
			auditMCPConfigFile(p, data, redactor, &rep)
		}
	}

	if opts.ProjectDir != "" {
		auditRepoIgnoreFiles(opts.ProjectDir, &rep)
	}

	sort.SliceStable(rep.Findings, func(i, j int) bool {
		return severityRank(rep.Findings[i].Severity) < severityRank(rep.Findings[j].Severity)
	})
	for _, f := range rep.Findings {
		switch f.Severity {
		case SeverityCritical:
			rep.Counts.Critical++
		case SeverityHigh:
			rep.Counts.High++
		case SeverityMedium:
			rep.Counts.Medium++
		default:
			rep.Counts.Info++
		}
	}
	return rep
}

func auditMCPConfigFile(path string, data []byte, redactor *secrets.Redactor, rep *Report) {
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(data, &doc); err != nil {
		rep.Findings = append(rep.Findings, Finding{
			Severity: SeverityInfo,
			Category: "config_parse",
			Source:   path,
			Message:  fmt.Sprintf("could not parse JSON: %v", err),
		})
		return
	}

	serverMaps := []map[string]rawMCPServer{}
	for _, topKey := range []string{"mcpServers", "servers"} {
		if raw, ok := doc[topKey]; ok {
			var m map[string]rawMCPServer
			if err := json.Unmarshal(raw, &m); err == nil && len(m) > 0 {
				serverMaps = append(serverMaps, m)
			}
		}
	}

	// Claude Code's ~/.claude.json also stores per-project mcpServers under "projects".
	if rawProjects, ok := doc["projects"]; ok {
		var projects map[string]struct {
			MCPServers map[string]rawMCPServer `json:"mcpServers"`
		}
		if err := json.Unmarshal(rawProjects, &projects); err == nil {
			for _, proj := range projects {
				if len(proj.MCPServers) > 0 {
					serverMaps = append(serverMaps, proj.MCPServers)
				}
			}
		}
	}

	for _, m := range serverMaps {
		names := make([]string, 0, len(m))
		for n := range m {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, name := range names {
			srv := m[name]
			auditServer(path, name, srv, redactor, rep)
		}
	}
}

// serverAddress returns the scheme and host of a server URL, for use in a finding. The user
// name, password, path and query string are left out, because any of them can hold a
// credential.
func serverAddress(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "address omitted"
	}
	return strings.ToLower(u.Scheme) + "://" + u.Host
}

// safeCommandLine returns a server's program name and command line for use in a finding.
// It never repeats arguments, because any of them can hold a secret in a form that no
// pattern recognises. Some configs put the whole command line in the command field, so only
// its first word is used unless the field names an existing file.
func safeCommandLine(command string, args []string) (program, line string) {
	hasArgs := len(args) > 0
	if fields := strings.Fields(command); len(fields) > 1 {
		if _, err := os.Stat(command); err != nil {
			command, hasArgs = fields[0], true
		}
	}
	// An assignment such as TOKEN=value or an address can hold a secret too.
	if strings.ContainsAny(command, "=@") || strings.Contains(command, "://") {
		return "command omitted", "<original command>"
	}
	line = shellQuote(command)
	if hasArgs {
		line += " <original arguments>"
	}
	return filepath.Base(command), line
}

func auditServer(configPath, name string, srv rawMCPServer, redactor *secrets.Redactor, rep *Report) {
	// 1. Check plaintext secrets in env map.
	envKeys := make([]string, 0, len(srv.Env))
	for k := range srv.Env {
		envKeys = append(envKeys, k)
	}
	sort.Strings(envKeys)
	for _, k := range envKeys {
		val := strings.TrimSpace(srv.Env[k])
		if val == "" || isPlaceholderRef(val) {
			continue
		}
		_, patternHits := redactor.Redact(val)
		if len(patternHits) > 0 || looksLikeSecretKeyName(k) {
			secretAlias := strings.ToLower(strings.ReplaceAll(name+"-"+k, "_", "-"))
			rep.Findings = append(rep.Findings, Finding{
				Severity: SeverityCritical,
				Category: "plaintext_secret",
				Source:   configPath,
				Server:   name,
				Message:  fmt.Sprintf("plaintext secret in env.%s (value omitted)", k),
				Fix:      fmt.Sprintf("store in OS keychain (`agent-cage secret set %s`) and pass `--secret %s=%s`", secretAlias, k, secretAlias),
			})
		}
	}

	// 2. Check plaintext secrets embedded in CLI args.
	for _, arg := range srv.Args {
		if isPlaceholderRef(arg) {
			continue
		}
		if _, hits := redactor.Redact(arg); len(hits) > 0 {
			rep.Findings = append(rep.Findings, Finding{
				Severity: SeverityCritical,
				Category: "plaintext_secret_arg",
				Source:   configPath,
				Server:   name,
				Message:  fmt.Sprintf("credential pattern [%s] embedded directly in server args", strings.Join(hits, ", ")),
				Fix:      "remove raw tokens from MCP config args and inject via `agent-cage secret set` + `--secret`",
			})
		}
	}

	// 3. Check plaintext secrets in HTTP headers & insecure remote URLs.
	headerKeys := make([]string, 0, len(srv.Headers))
	for hk := range srv.Headers {
		headerKeys = append(headerKeys, hk)
	}
	sort.Strings(headerKeys)
	for _, hk := range headerKeys {
		hv := srv.Headers[hk]
		if strings.TrimSpace(hv) == "" || isPlaceholderRef(hv) {
			continue
		}
		_, hits := redactor.Redact(hv)
		if len(hits) > 0 || looksLikeSecretKeyName(hk) {
			rep.Findings = append(rep.Findings, Finding{
				Severity: SeverityCritical,
				Category: "plaintext_header_secret",
				Source:   configPath,
				Server:   name,
				Message:  fmt.Sprintf("plaintext credential in headers.%s (value omitted)", hk),
				Fix:      "move static auth headers out of plaintext MCP configs or use OAuth/keychain injection",
			})
		}
	}
	if srv.URL != "" && strings.HasPrefix(strings.ToLower(srv.URL), "http://") &&
		!strings.Contains(srv.URL, "localhost") && !strings.Contains(srv.URL, "127.0.0.1") {
		rep.Findings = append(rep.Findings, Finding{
			Severity: SeverityMedium,
			Category: "insecure_transport",
			Source:   configPath,
			Server:   name,
			Message:  fmt.Sprintf("remote MCP server uses unencrypted HTTP (%s)", serverAddress(srv.URL)),
			Fix:      "switch remote MCP endpoint to HTTPS",
		})
	}

	// 4. Check whether local STDIO MCP server is wrapped in agent-cage.
	if srv.Command != "" {
		base := filepath.Base(srv.Command)
		if base != "agent-cage" {
			program, line := safeCommandLine(srv.Command, srv.Args)
			rep.Findings = append(rep.Findings, Finding{
				Severity: SeverityHigh,
				Category: "unsandboxed_mcp",
				Source:   configPath,
				Server:   name,
				Message:  fmt.Sprintf("local STDIO MCP server (%s) runs unsandboxed with full host user permissions and unpinned tool schemas", program),
				Fix:      fmt.Sprintf("agent-cage wrap --name %s --allow-dir . -- %s", shellQuote(name), line),
			})
		}
	}
}

// auditTOMLConfigFile parses Codex-style TOML [mcp_servers.<name>] tables without
// external dependencies and runs the standard server security checks on each entry.
func auditTOMLConfigFile(path string, data []byte, redactor *secrets.Redactor, rep *Report) {
	servers := parseTOMLMCPServers(string(data))
	if len(servers) == 0 {
		return
	}
	names := make([]string, 0, len(servers))
	for n := range servers {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, name := range names {
		auditServer(path, name, *servers[name], redactor, rep)
	}
}

func parseTOMLMCPServers(content string) map[string]*rawMCPServer {
	servers := map[string]*rawMCPServer{}
	getServer := func(name string) *rawMCPServer {
		s, ok := servers[name]
		if !ok {
			s = &rawMCPServer{
				Env:     map[string]string{},
				Headers: map[string]string{},
			}
			servers[name] = s
		}
		return s
	}

	var curServer string
	var curSub string // "", "env", "headers"

	lines := strings.Split(content, "\n")
	for i := 0; i < len(lines); i++ {
		line := strings.TrimSpace(stripTOMLComment(lines[i]))
		if line == "" {
			continue
		}

		// Table header: [mcp_servers.<name>] or [mcp_servers.<name>.env]
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			curServer = ""
			curSub = ""
			if strings.HasPrefix(line, "[[") {
				continue
			}
			inner := strings.TrimSpace(line[1 : len(line)-1])
			parts := splitTOMLTablePath(inner)
			if len(parts) >= 2 && (parts[0] == "mcp_servers" || parts[0] == "mcpServers") {
				curServer = parts[1]
				_ = getServer(curServer)
				if len(parts) == 3 {
					switch parts[2] {
					case "env":
						curSub = "env"
					case "http_headers", "headers":
						curSub = "headers"
					default:
						curServer = ""
					}
				} else if len(parts) > 3 {
					curServer = ""
				}
			}
			continue
		}

		if curServer == "" {
			continue
		}

		k, v, ok := splitTOMLKeyValue(line)
		if !ok {
			continue
		}

		// Join multi-line arrays ([...]) or inline tables ({...}).
		if (strings.HasPrefix(v, "[") && !hasBalancedBrackets(v, '[', ']')) ||
			(strings.HasPrefix(v, "{") && !hasBalancedBrackets(v, '{', '}')) {
			var sb strings.Builder
			sb.WriteString(v)
			openCh, closeCh := byte('['), byte(']')
			if strings.HasPrefix(v, "{") {
				openCh, closeCh = '{', '}'
			}
			for i+1 < len(lines) && !hasBalancedBrackets(sb.String(), openCh, closeCh) {
				i++
				next := strings.TrimSpace(stripTOMLComment(lines[i]))
				if next != "" {
					sb.WriteByte(' ')
					sb.WriteString(next)
				}
			}
			v = sb.String()
		}

		srv := getServer(curServer)
		switch curSub {
		case "env":
			if val, ok := parseTOMLString(v); ok {
				srv.Env[k] = val
			}
		case "headers":
			if val, ok := parseTOMLString(v); ok {
				srv.Headers[k] = val
			}
		default:
			switch k {
			case "command":
				if val, ok := parseTOMLString(v); ok {
					srv.Command = val
				}
			case "url":
				if val, ok := parseTOMLString(v); ok {
					srv.URL = val
				}
			case "args":
				srv.Args = parseTOMLStringArray(v)
			case "env":
				for ek, ev := range parseTOMLInlineTable(v) {
					srv.Env[ek] = ev
				}
			case "http_headers", "headers":
				for hk, hv := range parseTOMLInlineTable(v) {
					srv.Headers[hk] = hv
				}
			}
		}
	}
	return servers
}

func stripTOMLComment(s string) string {
	inDouble := false
	inSingle := false
	escaped := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if escaped {
			escaped = false
			continue
		}
		if inDouble {
			if c == '\\' {
				escaped = true
			} else if c == '"' {
				inDouble = false
			}
			continue
		}
		if inSingle {
			if c == '\'' {
				inSingle = false
			}
			continue
		}
		switch c {
		case '"':
			inDouble = true
		case '\'':
			inSingle = true
		case '#':
			return s[:i]
		}
	}
	return s
}

func splitTOMLTablePath(s string) []string {
	var parts []string
	var cur strings.Builder
	inDouble := false
	inSingle := false
	escaped := false
	flush := func() {
		p := strings.TrimSpace(cur.String())
		if p != "" {
			if unq, ok := parseTOMLString(p); ok {
				p = unq
			}
			parts = append(parts, p)
		}
		cur.Reset()
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if escaped {
			cur.WriteByte(c)
			escaped = false
			continue
		}
		if inDouble {
			cur.WriteByte(c)
			if c == '\\' {
				escaped = true
			} else if c == '"' {
				inDouble = false
			}
			continue
		}
		if inSingle {
			cur.WriteByte(c)
			if c == '\'' {
				inSingle = false
			}
			continue
		}
		switch c {
		case '"':
			inDouble = true
			cur.WriteByte(c)
		case '\'':
			inSingle = true
			cur.WriteByte(c)
		case '.':
			flush()
		default:
			cur.WriteByte(c)
		}
	}
	flush()
	return parts
}

func splitTOMLKeyValue(line string) (string, string, bool) {
	inDouble := false
	inSingle := false
	escaped := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if escaped {
			escaped = false
			continue
		}
		if inDouble {
			if c == '\\' {
				escaped = true
			} else if c == '"' {
				inDouble = false
			}
			continue
		}
		if inSingle {
			if c == '\'' {
				inSingle = false
			}
			continue
		}
		switch c {
		case '"':
			inDouble = true
		case '\'':
			inSingle = true
		case '=':
			k := strings.TrimSpace(line[:i])
			v := strings.TrimSpace(line[i+1:])
			if unq, ok := parseTOMLString(k); ok {
				k = unq
			}
			if k == "" {
				return "", "", false
			}
			return k, v, true
		}
	}
	return "", "", false
}

func hasBalancedBrackets(s string, openCh, closeCh byte) bool {
	depth := 0
	inDouble := false
	inSingle := false
	escaped := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if escaped {
			escaped = false
			continue
		}
		if inDouble {
			if c == '\\' {
				escaped = true
			} else if c == '"' {
				inDouble = false
			}
			continue
		}
		if inSingle {
			if c == '\'' {
				inSingle = false
			}
			continue
		}
		switch c {
		case '"':
			inDouble = true
		case '\'':
			inSingle = true
		case openCh:
			depth++
		case closeCh:
			depth--
		}
	}
	return depth <= 0
}

func parseTOMLString(v string) (string, bool) {
	v = strings.TrimSpace(v)
	if len(v) >= 2 && v[0] == '"' && v[len(v)-1] == '"' {
		if unq, err := strconv.Unquote(v); err == nil {
			return unq, true
		}
		return v[1 : len(v)-1], true
	}
	if len(v) >= 2 && v[0] == '\'' && v[len(v)-1] == '\'' {
		return v[1 : len(v)-1], true
	}
	return "", false
}

func splitTOMLTopLevel(s string, sep byte) []string {
	var parts []string
	var cur strings.Builder
	inDouble := false
	inSingle := false
	escaped := false
	depth := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if escaped {
			cur.WriteByte(c)
			escaped = false
			continue
		}
		if inDouble {
			cur.WriteByte(c)
			if c == '\\' {
				escaped = true
			} else if c == '"' {
				inDouble = false
			}
			continue
		}
		if inSingle {
			cur.WriteByte(c)
			if c == '\'' {
				inSingle = false
			}
			continue
		}
		switch c {
		case '"':
			inDouble = true
			cur.WriteByte(c)
		case '\'':
			inSingle = true
			cur.WriteByte(c)
		case '[', '{':
			depth++
			cur.WriteByte(c)
		case ']', '}':
			depth--
			cur.WriteByte(c)
		default:
			if c == sep && depth == 0 {
				parts = append(parts, cur.String())
				cur.Reset()
			} else {
				cur.WriteByte(c)
			}
		}
	}
	if cur.Len() > 0 {
		parts = append(parts, cur.String())
	}
	return parts
}

func parseTOMLStringArray(v string) []string {
	v = strings.TrimSpace(v)
	if !strings.HasPrefix(v, "[") || !strings.HasSuffix(v, "]") {
		return nil
	}
	inner := strings.TrimSpace(v[1 : len(v)-1])
	if inner == "" {
		return nil
	}
	var out []string
	for _, item := range splitTOMLTopLevel(inner, ',') {
		if s, ok := parseTOMLString(item); ok {
			out = append(out, s)
		}
	}
	return out
}

func parseTOMLInlineTable(v string) map[string]string {
	v = strings.TrimSpace(v)
	out := map[string]string{}
	if !strings.HasPrefix(v, "{") || !strings.HasSuffix(v, "}") {
		return out
	}
	inner := strings.TrimSpace(v[1 : len(v)-1])
	if inner == "" {
		return out
	}
	for _, item := range splitTOMLTopLevel(inner, ',') {
		k, rawVal, ok := splitTOMLKeyValue(strings.TrimSpace(item))
		if !ok {
			continue
		}
		if s, ok := parseTOMLString(rawVal); ok {
			out[k] = s
		}
	}
	return out
}

func auditRepoIgnoreFiles(projectDir string, rep *Report) {
	entries, err := os.ReadDir(projectDir)
	if err != nil {
		return
	}
	var present []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		if isSensitiveProjectFile(e.Name()) {
			present = append(present, e.Name())
		}
	}
	sort.Strings(present)
	if len(present) == 0 {
		return
	}

	ignoreFiles := []string{".cursorignore", ".claudeignore", ".aiignore"}
	anyExists := false
	for _, ig := range ignoreFiles {
		p := filepath.Join(projectDir, ig)
		data, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		anyExists = true
		content := string(data)
		if !strings.Contains(content, ".env") {
			rep.Findings = append(rep.Findings, Finding{
				Severity: SeverityMedium,
				Category: "missing_ignore_rule",
				Source:   p,
				Message:  fmt.Sprintf("%s exists but does not exclude .env files (present: %s)", ig, strings.Join(present, ", ")),
				Fix:      fmt.Sprintf("add `.env*` and `*.pem` to %s", ig),
			})
		}
	}

	if !anyExists {
		rep.Findings = append(rep.Findings, Finding{
			Severity: SeverityMedium,
			Category: "exposed_env_files",
			Source:   projectDir,
			Message:  fmt.Sprintf("sensitive file(s) present (%s) with no .cursorignore, .claudeignore or .aiignore", strings.Join(present, ", ")),
			Fix:      "add `.env*`, `.dev.vars`, `*.pem` and `*.key` to .cursorignore / .claudeignore, or run agents through agent-cage",
		})
	}
}

// isSensitiveProjectFile matches the env files the sandbox blocks, except templates such as
// .env.example, which are normally committed and would only add noise to the report.
func isSensitiveProjectFile(name string) bool {
	lower := strings.ToLower(name)
	if sandbox.IsEnvFileName(name) {
		for _, word := range []string{"example", "sample", "template", "dist"} {
			for _, sep := range []string{".", "-", "_"} {
				if strings.HasSuffix(lower, sep+word) {
					return false
				}
			}
		}
		return true
	}
	if strings.HasSuffix(lower, ".pem") || strings.HasSuffix(lower, ".key") {
		return true
	}
	return false
}

func looksLikeSecretKeyName(key string) bool {
	upper := strings.ToUpper(strings.TrimSpace(key))
	if upper == "" {
		return false
	}
	segments := strings.FieldsFunc(upper, func(r rune) bool {
		return !((r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9'))
	})
	if len(segments) == 0 {
		return false
	}
	for _, seg := range segments {
		if sensitiveKeySegments[seg] {
			return true
		}
		for _, suf := range sensitiveKeySuffixes {
			if strings.HasSuffix(seg, suf) {
				return true
			}
		}
	}
	normalized := strings.Join(segments, "_")
	for _, phrase := range sensitiveKeyPhrases {
		if strings.Contains(normalized, phrase) {
			return true
		}
	}
	return false
}

func isPlaceholderRef(val string) bool {
	if strings.HasPrefix(val, "${") && strings.HasSuffix(val, "}") {
		return true
	}
	if strings.HasPrefix(val, "$") && !strings.Contains(val, " ") && len(val) < 40 {
		return true
	}
	lower := strings.ToLower(val)
	for _, p := range []string{"your_", "your-", "changeme", "placeholder", "example", "<", "todo"} {
		if strings.HasPrefix(lower, p) {
			return true
		}
	}
	return false
}

func severityRank(s Severity) int {
	switch s {
	case SeverityCritical:
		return 0
	case SeverityHigh:
		return 1
	case SeverityMedium:
		return 2
	default:
		return 3
	}
}

// FormatText produces a crisp, human-readable terminal report.
func (r Report) FormatText() string {
	var b strings.Builder
	fmt.Fprintf(&b, "agent-cage audit (%d config file(s) scanned)\n", len(r.CheckedConfigs))
	for _, c := range r.CheckedConfigs {
		fmt.Fprintf(&b, "  - %s\n", c)
	}
	b.WriteString("\n")
	if len(r.Findings) == 0 {
		b.WriteString("No issues found.\n")
		return b.String()
	}
	for _, f := range r.Findings {
		loc := stripControlChars(f.Source)
		if f.Server != "" {
			loc = fmt.Sprintf("%s [server: %s]", stripControlChars(f.Source), stripControlChars(f.Server))
		}
		fmt.Fprintf(&b, "[%s] %s\n", f.Severity, loc)
		fmt.Fprintf(&b, "  Issue: %s\n", stripControlChars(f.Message))
		if f.Fix != "" {
			fmt.Fprintf(&b, "  Fix:   %s\n", stripControlChars(f.Fix))
		}
		b.WriteString("\n")
	}
	fmt.Fprintf(&b, "Summary: %d critical, %d high, %d medium, %d info\n",
		r.Counts.Critical, r.Counts.High, r.Counts.Medium, r.Counts.Info)
	return b.String()
}

func shellQuote(s string) string {
	s = stripControlChars(s)
	if s == "" {
		return "''"
	}
	safe := true
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == '/' || c == ':' || c == '@' || c == '=') {
			safe = false
			break
		}
	}
	if safe {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func stripControlChars(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == 0x1b {
			// Skip ANSI CSI sequence if present.
			if i+1 < len(s) && s[i+1] == '[' {
				i += 2
				for i < len(s) && !(s[i] >= '@' && s[i] <= '~') {
					i++
				}
			}
			continue
		}
		if c >= 0x20 && c != 0x7f {
			b.WriteByte(c)
		}
	}
	return b.String()
}
