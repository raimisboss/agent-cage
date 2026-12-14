package mcp

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"path"
	"strings"
	"sync"

	"github.com/raimisboss/agent-cage/internal/auditlog"
	"github.com/raimisboss/agent-cage/internal/pin"
	"github.com/raimisboss/agent-cage/internal/secrets"
)

// ProxyConfig configures the JSON-RPC 2.0 STDIO MCP security firewall.
type ProxyConfig struct {
	ServerName     string
	PinPath        string
	PinMode        pin.Mode
	BlockPoisoning bool
	AllowTools     []string
	DenyTools      []string
	Redactor       *secrets.Redactor
	Audit          *auditlog.Logger
	LogWriter      io.Writer // stderr for human-readable warnings (never stdout!)
}

type pendingRequest struct {
	Method   string
	ToolName string
}

type rpcEnvelope struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   json.RawMessage `json:"error,omitempty"`
}

type toolsCallParams struct {
	Name string `json:"name"`
}

type toolsListResult struct {
	Tools []pin.ToolDef `json:"tools"`
}

// Proxy relays line-delimited JSON-RPC 2.0 messages between an MCP client (stdin/stdout)
// and a sandboxed MCP server (childStdin/childStdout), enforcing tool policy, schema
// pinning, poisoning detection and secret redaction.
type Proxy struct {
	cfg ProxyConfig

	mu      sync.Mutex
	pending map[string]pendingRequest
	writeMu sync.Mutex
	logMu   sync.Mutex
}

func (p *Proxy) logf(format string, args ...any) {
	p.logMu.Lock()
	defer p.logMu.Unlock()
	_, _ = fmt.Fprintf(p.cfg.LogWriter, format, args...)
}

// NewProxy constructs an MCP STDIO security proxy.
func NewProxy(cfg ProxyConfig) *Proxy {
	if cfg.LogWriter == nil {
		cfg.LogWriter = io.Discard
	}
	return &Proxy{
		cfg:     cfg,
		pending: make(map[string]pendingRequest),
	}
}

// Run bridges clientIn/clientOut with childIn/childOut until either side closes.
func (p *Proxy) Run(clientIn io.Reader, clientOut io.Writer, childIn io.WriteCloser, childOut io.Reader) error {
	errCh := make(chan error, 2)

	// Client -> Server
	go func() {
		err := p.pumpClientToServer(clientIn, childIn, clientOut)
		_ = childIn.Close()
		errCh <- err
	}()

	// Server -> Client
	go func() {
		err := p.pumpServerToClient(childOut, clientOut)
		errCh <- err
	}()

	firstErr := <-errCh
	secondErr := <-errCh
	if firstErr != nil {
		return firstErr
	}
	return secondErr
}

// CopyAndRedactStderr streams the child server's stderr through the secret redactor
// so crash dumps or debug output cannot leak injected secrets.
func (p *Proxy) CopyAndRedactStderr(childErr io.Reader, dst io.Writer) {
	reader := bufio.NewReaderSize(childErr, 64*1024)
	for {
		line, err := reader.ReadString('\n')
		if len(line) > 0 {
			clean, hits := p.cfg.Redactor.Redact(line)
			if len(hits) > 0 {
				p.logAudit("stderr_redact", "redacted", "redacted secret from child stderr", map[string]string{
					"labels": strings.Join(hits, ","),
				})
			}
			_, _ = io.WriteString(dst, clean)
		}
		if err != nil {
			return
		}
	}
}

func (p *Proxy) pumpClientToServer(clientIn io.Reader, childIn io.Writer, clientOut io.Writer) error {
	reader := bufio.NewReaderSize(clientIn, 64*1024)
	for {
		line, err := readLine(reader)
		if err != nil {
			if err == io.EOF {
				return nil
			}
			return err
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}

		var env rpcEnvelope
		if jsonErr := json.Unmarshal([]byte(trimmed), &env); jsonErr == nil && env.Method != "" {
			// Enforce tool policy on tools/call before forwarding to server.
			if env.Method == "tools/call" {
				var params toolsCallParams
				if err := json.Unmarshal(env.Params, &params); err == nil && params.Name != "" {
					if allowed, reason := p.checkToolPolicy(params.Name); !allowed {
						p.logf("[agent-cage] BLOCKED tools/call %q on %s: %s\n", params.Name, p.cfg.ServerName, reason)
						p.logAudit("tools/call", "blocked", reason, map[string]string{"tool": params.Name})
						if len(env.ID) > 0 {
							if wErr := p.writeError(clientOut, env.ID, -32001, "agent-cage blocked tool call: "+reason); wErr != nil {
								return wErr
							}
						}
						continue
					}
					p.logAudit("tools/call", "allowed", "", map[string]string{"tool": params.Name})
					if len(env.ID) > 0 {
						p.trackPending(env.ID, pendingRequest{Method: env.Method, ToolName: params.Name})
					}
				}
			} else if len(env.ID) > 0 && env.Method == "tools/list" {
				p.trackPending(env.ID, pendingRequest{Method: env.Method})
			}
		}

		if _, wErr := io.WriteString(childIn, trimmed+"\n"); wErr != nil {
			return wErr
		}
	}
}

func (p *Proxy) pumpServerToClient(childOut io.Reader, clientOut io.Writer) error {
	reader := bufio.NewReaderSize(childOut, 64*1024)
	for {
		line, err := readLine(reader)
		if err != nil {
			if err == io.EOF {
				return nil
			}
			return err
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}

		// Always scrub injected secrets and credential patterns from every server message.
		clean, hits := p.cfg.Redactor.Redact(trimmed)
		if len(hits) > 0 {
			p.logf("[agent-cage] REDACTED secret(s) [%s] from %s response\n", strings.Join(hits, ", "), p.cfg.ServerName)
			p.logAudit("response_redact", "redacted", "redacted sensitive values from MCP response", map[string]string{
				"labels": strings.Join(hits, ","),
			})
		}

		var env rpcEnvelope
		if jsonErr := json.Unmarshal([]byte(clean), &env); jsonErr == nil && len(env.ID) > 0 && env.Method == "" {
			if req, ok := p.popPending(env.ID); ok && req.Method == "tools/list" && len(env.Result) > 0 {
				var listRes toolsListResult
				if err := json.Unmarshal(env.Result, &listRes); err == nil {
					ver, vErr := pin.Verify(p.cfg.PinPath, p.cfg.ServerName, listRes.Tools, p.cfg.PinMode, p.cfg.BlockPoisoning)
					if vErr != nil {
						p.logf("[agent-cage] pin verification error for %s: %v\n", p.cfg.ServerName, vErr)
						p.logAudit("tools/list", "error", vErr.Error(), nil)
						if wErr := p.writeError(clientOut, env.ID, -32002, "agent-cage pin verification error: "+vErr.Error()); wErr != nil {
							return wErr
						}
						continue
					}

					switch ver.Status {
					case pin.StatusBlockedPoison, pin.StatusBlockedRugPull, pin.StatusBlockedUnpin:
						p.logf("[agent-cage] BLOCKED tools/list from %s (%s)\n%s\n", p.cfg.ServerName, ver.Status, ver.DiffSummary)
						p.logAudit("tools/list", string(ver.Status), ver.DiffSummary, map[string]string{
							"toolset_hash": ver.ToolsetHash,
						})
						if wErr := p.writeError(clientOut, env.ID, -32002, "agent-cage blocked tools/list: "+ver.DiffSummary); wErr != nil {
							return wErr
						}
						continue

					case pin.StatusPinnedNew:
						p.logf("[agent-cage] Pinned %d tool(s) for %s (sha256:%s) at %s\n", len(listRes.Tools), p.cfg.ServerName, shortHash(ver.ToolsetHash), ver.PinPath)
						p.logAudit("tools/list", "pinned_new", fmt.Sprintf("pinned %d tools", len(listRes.Tools)), map[string]string{
							"toolset_hash": ver.ToolsetHash,
						})

					case pin.StatusVerified:
						p.logAudit("tools/list", "verified", fmt.Sprintf("verified %d tools", len(listRes.Tools)), map[string]string{
							"toolset_hash": ver.ToolsetHash,
						})
					}
				}
			}
		}

		if wErr := p.writeLine(clientOut, clean); wErr != nil {
			return wErr
		}
	}
}

func (p *Proxy) checkToolPolicy(toolName string) (bool, string) {
	for _, pat := range p.cfg.DenyTools {
		if matchGlob(pat, toolName) {
			return false, fmt.Sprintf("tool %q matches --deny-tool pattern %q", toolName, pat)
		}
	}
	if len(p.cfg.AllowTools) > 0 {
		for _, pat := range p.cfg.AllowTools {
			if matchGlob(pat, toolName) {
				return true, ""
			}
		}
		return false, fmt.Sprintf("tool %q does not match any --allow-tool pattern", toolName)
	}
	return true, ""
}

func matchGlob(pattern, name string) bool {
	if pattern == "*" {
		return true
	}
	matched, err := path.Match(pattern, name)
	if err != nil {
		return pattern == name
	}
	return matched
}

func (p *Proxy) trackPending(id json.RawMessage, req pendingRequest) {
	key := strings.TrimSpace(string(id))
	p.mu.Lock()
	p.pending[key] = req
	p.mu.Unlock()
}

func (p *Proxy) popPending(id json.RawMessage) (pendingRequest, bool) {
	key := strings.TrimSpace(string(id))
	p.mu.Lock()
	req, ok := p.pending[key]
	if ok {
		delete(p.pending, key)
	}
	p.mu.Unlock()
	return req, ok
}

func (p *Proxy) writeLine(w io.Writer, line string) error {
	p.writeMu.Lock()
	defer p.writeMu.Unlock()
	_, err := io.WriteString(w, line+"\n")
	return err
}

func (p *Proxy) writeError(w io.Writer, id json.RawMessage, code int, message string) error {
	resp := struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Error   struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}{
		JSONRPC: "2.0",
		ID:      id,
	}
	resp.Error.Code = code
	resp.Error.Message = message
	data, err := json.Marshal(resp)
	if err != nil {
		return err
	}
	return p.writeLine(w, string(data))
}

func (p *Proxy) logAudit(action, decision, detail string, meta map[string]string) {
	if p.cfg.Audit == nil {
		return
	}
	_ = p.cfg.Audit.Log(auditlog.Event{
		Server:   p.cfg.ServerName,
		Action:   action,
		Decision: decision,
		Detail:   detail,
		Metadata: meta,
	})
}

func readLine(r *bufio.Reader) (string, error) {
	line, err := r.ReadString('\n')
	if err == io.EOF && len(line) > 0 {
		return line, nil
	}
	return line, err
}

func shortHash(h string) string {
	if len(h) <= 12 {
		return h
	}
	return h[:12]
}
