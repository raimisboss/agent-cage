package auditcfg

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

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

var sensitiveKeyNameTokens = []string{
	"TOKEN", "SECRET", "API_KEY", "APIKEY", "PASSWORD", "PASSWD", "PAT", "PRIVATE_KEY", "AUTH", "CREDENTIAL", "BEARER",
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
		)
	}
	if !opts.RepoOnly && opts.HomeDir != "" {
		configPaths = append(configPaths,
			filepath.Join(opts.HomeDir, ".claude.json"),
			filepath.Join(opts.HomeDir, ".cursor", "mcp.json"),
			filepath.Join(opts.HomeDir, ".gemini", "antigravity", "mcp_config.json"),
			filepath.Join(opts.HomeDir, ".codeium", "windsurf", "mcp_config.json"),
			filepath.Join(opts.HomeDir, "Library", "Application Support", "Claude", "claude_desktop_config.json"),
		)
	}

	redactor := secrets.NewRedactor(nil)

	for _, p := range configPaths {
		data, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		rep.CheckedConfigs = append(rep.CheckedConfigs, p)
		auditMCPConfigFile(p, data, redactor, &rep)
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
	for hk, hv := range srv.Headers {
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
			Message:  fmt.Sprintf("remote MCP server uses unencrypted HTTP (%s)", srv.URL),
			Fix:      "switch remote MCP endpoint to HTTPS",
		})
	}

	// 4. Check whether local STDIO MCP server is wrapped in agent-cage.
	if srv.Command != "" {
		base := filepath.Base(srv.Command)
		if base != "agent-cage" {
			suggested := fmt.Sprintf("agent-cage wrap --name %s --allow-dir . -- %s %s", name, srv.Command, strings.Join(srv.Args, " "))
			rep.Findings = append(rep.Findings, Finding{
				Severity: SeverityHigh,
				Category: "unsandboxed_mcp",
				Source:   configPath,
				Server:   name,
				Message:  fmt.Sprintf("local STDIO MCP server (%s) runs unsandboxed with full host user permissions and unpinned tool schemas", base),
				Fix:      strings.TrimSpace(suggested),
			})
		}
	}
}

func auditRepoIgnoreFiles(projectDir string, rep *Report) {
	sensitiveFiles := []string{".env", ".env.local", ".env.production", ".dev.vars"}
	var present []string
	for _, f := range sensitiveFiles {
		if _, err := os.Stat(filepath.Join(projectDir, f)); err == nil {
			present = append(present, f)
		}
	}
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

func looksLikeSecretKeyName(key string) bool {
	upper := strings.ToUpper(key)
	for _, tok := range sensitiveKeyNameTokens {
		if strings.Contains(upper, tok) {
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
		loc := f.Source
		if f.Server != "" {
			loc = fmt.Sprintf("%s [server: %s]", f.Source, f.Server)
		}
		fmt.Fprintf(&b, "[%s] %s\n", f.Severity, loc)
		fmt.Fprintf(&b, "  Issue: %s\n", f.Message)
		if f.Fix != "" {
			fmt.Fprintf(&b, "  Fix:   %s\n", f.Fix)
		}
		b.WriteString("\n")
	}
	fmt.Fprintf(&b, "Summary: %d critical, %d high, %d medium, %d info\n",
		r.Counts.Critical, r.Counts.High, r.Counts.Medium, r.Counts.Info)
	return b.String()
}
