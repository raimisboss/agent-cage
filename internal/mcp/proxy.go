package mcp

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"unicode"

	"github.com/raimisboss/agent-cage/internal/auditlog"
	"github.com/raimisboss/agent-cage/internal/pin"
	"github.com/raimisboss/agent-cage/internal/secrets"
)

const (
	maxLineBytes = 16 * 1024 * 1024 // 16 MiB cap per JSON-RPC or stderr line
	maxPending   = 4096
)

var (
	rePrivateKeyBegin = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----`)
	rePrivateKeyEnd   = regexp.MustCompile(`-----END [A-Z0-9 ]*PRIVATE KEY-----`)
	reANSI            = regexp.MustCompile(`\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(\x07|\x1b\\)`)
	errLineTooLong    = errors.New("line exceeds maximum allowed size")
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
	Tools      []pin.ToolDef `json:"tools"`
	NextCursor string        `json:"nextCursor,omitempty"`
}

// Proxy relays line-delimited JSON-RPC 2.0 messages between an MCP client (stdin/stdout)
// and a sandboxed MCP server (childStdin/childStdout), enforcing tool policy, schema
// pinning, poisoning detection and secret redaction.
type Proxy struct {
	cfg ProxyConfig

	mu            sync.Mutex
	pending       map[string]pendingRequest
	serverBlocked bool
	verifiedTools map[string]bool
	pagedTools    []pin.ToolDef
	auditWarned   bool
	writeMu       sync.Mutex
	logMu         sync.Mutex
}

func (p *Proxy) logf(format string, args ...any) {
	p.logMu.Lock()
	defer p.logMu.Unlock()
	msg := sanitizeTerminal(fmt.Sprintf(format, args...))
	_, _ = io.WriteString(p.cfg.LogWriter, msg)
}

// sanitizeTerminal strips ANSI escape sequences and non-printable control characters
// (except newline and tab) so untrusted MCP server strings cannot inject terminal codes.
func sanitizeTerminal(s string) string {
	s = reANSI.ReplaceAllString(s, "")
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\n' || c == '\t' || c >= 0x20 && c != 0x7f {
			b.WriteByte(c)
		}
	}
	return b.String()
}

// NewProxy constructs an MCP STDIO security proxy.
func NewProxy(cfg ProxyConfig) *Proxy {
	if cfg.LogWriter == nil {
		cfg.LogWriter = io.Discard
	}
	return &Proxy{
		cfg:           cfg,
		pending:       make(map[string]pendingRequest),
		serverBlocked: cfg.PinMode == pin.ModeStrict,
	}
}

// Run bridges clientIn/clientOut with childIn/childOut until the server stream closes
// (or both streams close). Returning when childOut closes prevents hanging if the child
// exits while clientIn is still open.
func (p *Proxy) Run(clientIn io.Reader, clientOut io.Writer, childIn io.WriteCloser, childOut io.Reader) error {
	clientErrCh := make(chan error, 1)
	serverErrCh := make(chan error, 1)

	// Client -> Server
	go func() {
		err := p.pumpClientToServer(clientIn, childIn, clientOut)
		_ = childIn.Close()
		clientErrCh <- err
	}()

	// Server -> Client
	go func() {
		serverErrCh <- p.pumpServerToClient(childOut, clientOut)
	}()

	select {
	case sErr := <-serverErrCh:
		_ = childIn.Close()
		return sErr
	case cErr := <-clientErrCh:
		sErr := <-serverErrCh
		if cErr != nil {
			return cErr
		}
		return sErr
	}
}

// CopyAndRedactStderr streams the child server's stderr through the secret redactor
// (including multi-line PEM private key blocks) so crash dumps cannot leak secrets.
func (p *Proxy) CopyAndRedactStderr(childErr io.Reader, dst io.Writer) {
	reader := bufio.NewReaderSize(childErr, 64*1024)
	inPrivateKey := false
	for {
		line, err := readLineCapped(reader, maxLineBytes)
		if errors.Is(err, errLineTooLong) {
			// Drain remainder of overlong line so the child never deadlocks on a full pipe.
			for {
				_, isPrefix, dErr := reader.ReadLine()
				if dErr != nil || !isPrefix {
					break
				}
			}
			_, _ = io.WriteString(dst, "[agent-cage: truncated overlong stderr line]\n")
			continue
		}
		if len(line) > 0 {
			if inPrivateKey {
				if rePrivateKeyEnd.MatchString(line) {
					inPrivateKey = false
				}
				_, _ = io.WriteString(dst, "[REDACTED:agent-cage:PRIVATE_KEY]\n")
			} else {
				hasBegin := rePrivateKeyBegin.MatchString(line)
				hasEnd := rePrivateKeyEnd.MatchString(line)
				if hasBegin && !hasEnd {
					inPrivateKey = true
					p.logAudit("stderr_redact", "redacted", "redacted private key block from child stderr", map[string]string{
						"labels": "PRIVATE_KEY",
					})
					_, _ = io.WriteString(dst, "[REDACTED:agent-cage:PRIVATE_KEY]\n")
				} else {
					clean, hits := p.cfg.Redactor.Redact(line)
					if len(hits) > 0 {
						p.logAudit("stderr_redact", "redacted", "redacted secret from child stderr", map[string]string{
							"labels": strings.Join(hits, ","),
						})
					}
					_, _ = io.WriteString(dst, sanitizeTerminal(clean))
				}
			}
		}
		if err != nil {
			return
		}
	}
}

func (p *Proxy) pumpClientToServer(clientIn io.Reader, childIn io.Writer, clientOut io.Writer) error {
	reader := bufio.NewReaderSize(clientIn, 64*1024)
	for {
		line, err := readLineCapped(reader, maxLineBytes)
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

		// Handle JSON-RPC 2.0 batch arrays element-by-element so batching cannot bypass policy.
		if strings.HasPrefix(trimmed, "[") {
			var batch []json.RawMessage
			if err := json.Unmarshal([]byte(trimmed), &batch); err != nil {
				p.logf("[agent-cage] BLOCKED malformed JSON-RPC batch from client: %v\n", err)
				continue
			}
			var allowedBatch []json.RawMessage
			var batchErrors []json.RawMessage
			for _, elem := range batch {
				fwd, errResp := p.processClientMessage(elem)
				if errResp != nil {
					batchErrors = append(batchErrors, errResp)
				}
				if fwd != nil {
					allowedBatch = append(allowedBatch, fwd)
				}
			}
			if len(batchErrors) > 0 {
				if data, mErr := json.Marshal(batchErrors); mErr == nil {
					if wErr := p.writeLine(clientOut, string(data)); wErr != nil {
						return wErr
					}
				}
			}
			if len(allowedBatch) > 0 {
				if data, mErr := json.Marshal(allowedBatch); mErr == nil {
					if _, wErr := io.WriteString(childIn, string(data)+"\n"); wErr != nil {
						return wErr
					}
				}
			}
			continue
		}

		fwd, errResp := p.processClientMessage(json.RawMessage(trimmed))
		if errResp != nil {
			if wErr := p.writeLine(clientOut, string(errResp)); wErr != nil {
				return wErr
			}
		}
		if fwd != nil {
			if _, wErr := io.WriteString(childIn, string(fwd)+"\n"); wErr != nil {
				return wErr
			}
		}
	}
}

func (p *Proxy) processClientMessage(raw json.RawMessage) (forward json.RawMessage, errResp json.RawMessage) {
	var env rpcEnvelope
	if jsonErr := json.Unmarshal(raw, &env); jsonErr == nil && env.Method != "" {
		if env.Method == "tools/call" {
			if p.isServerBlocked() {
				reason := "server failed tools/list verification"
				p.logf("[agent-cage] BLOCKED tools/call on %s: %s\n", p.cfg.ServerName, reason)
				p.logAudit("tools/call", "blocked", reason, nil)
				if len(env.ID) > 0 {
					return nil, buildErrorResponse(env.ID, -32002, "agent-cage blocked tool call: "+reason)
				}
				return nil, nil
			}
			var params toolsCallParams
			if err := json.Unmarshal(env.Params, &params); err != nil || strings.TrimSpace(params.Name) == "" {
				reason := "invalid or missing tool name in tools/call params"
				p.logf("[agent-cage] BLOCKED malformed tools/call on %s: %s\n", p.cfg.ServerName, reason)
				p.logAudit("tools/call", "blocked", reason, nil)
				if len(env.ID) > 0 {
					return nil, buildErrorResponse(env.ID, -32001, "agent-cage blocked tool call: "+reason)
				}
				return nil, nil
			}
			if allowed, reason := p.checkToolPolicy(params.Name); !allowed {
				p.logf("[agent-cage] BLOCKED tools/call %q on %s: %s\n", params.Name, p.cfg.ServerName, reason)
				p.logAudit("tools/call", "blocked", reason, map[string]string{"tool": params.Name})
				if len(env.ID) > 0 {
					return nil, buildErrorResponse(env.ID, -32001, "agent-cage blocked tool call: "+reason)
				}
				return nil, nil
			}
			if p.cfg.PinMode == pin.ModeStrict && !p.isVerifiedTool(params.Name) {
				reason := fmt.Sprintf("tool %q is not in the verified pinned toolset (strict mode)", params.Name)
				p.logf("[agent-cage] BLOCKED tools/call %q on %s: %s\n", params.Name, p.cfg.ServerName, reason)
				p.logAudit("tools/call", "blocked", reason, map[string]string{"tool": params.Name})
				if len(env.ID) > 0 {
					return nil, buildErrorResponse(env.ID, -32002, "agent-cage blocked tool call: "+reason)
				}
				return nil, nil
			}
			p.logAudit("tools/call", "allowed", "", map[string]string{"tool": params.Name})
			if len(env.ID) > 0 {
				p.trackPending(env.ID, pendingRequest{Method: env.Method, ToolName: params.Name})
			}
		} else if len(env.ID) > 0 && env.Method == "tools/list" {
			p.trackPending(env.ID, pendingRequest{Method: env.Method})
		}
	}
	return raw, nil
}

func (p *Proxy) pumpServerToClient(childOut io.Reader, clientOut io.Writer) error {
	reader := bufio.NewReaderSize(childOut, 64*1024)
	for {
		line, err := readLineCapped(reader, maxLineBytes)
		if err != nil {
			if err == io.EOF {
				return nil
			}
			return err
		}
		// Trim only the white space JSON allows, so other characters make the line invalid.
		trimmed := strings.Trim(line, " \t\r\n")
		if trimmed == "" {
			continue
		}

		// Always scrub injected secrets (including JSON unicode/slash-escaped forms) and patterns.
		clean, hits := p.cfg.Redactor.RedactJSONMessage(trimmed)
		if len(hits) > 0 {
			p.logf("[agent-cage] REDACTED secret(s) [%s] from %s response\n", strings.Join(hits, ", "), p.cfg.ServerName)
			p.logAudit("response_redact", "redacted", "redacted sensitive values from MCP response", map[string]string{
				"labels": strings.Join(hits, ","),
			})
		}

		// Handle JSON-RPC 2.0 batch responses element-by-element.
		if strings.HasPrefix(clean, "[") {
			var batch []json.RawMessage
			if err := json.Unmarshal([]byte(clean), &batch); err != nil {
				p.logf("[agent-cage] BLOCKED malformed JSON-RPC batch from %s: %v\n", p.cfg.ServerName, err)
				continue
			}
			outBatch := make([]json.RawMessage, 0, len(batch))
			for _, elem := range batch {
				if out := p.processServerMessage(elem); out != nil {
					outBatch = append(outBatch, out)
				}
			}
			if len(outBatch) == 0 {
				continue
			}
			if data, mErr := json.Marshal(outBatch); mErr == nil {
				if wErr := p.writeLine(clientOut, string(data)); wErr != nil {
					return wErr
				}
			}
			continue
		}

		outMsg := p.processServerMessage(json.RawMessage(clean))
		if outMsg == nil {
			continue
		}
		if wErr := p.writeLine(clientOut, string(outMsg)); wErr != nil {
			return wErr
		}
	}
}

// processServerMessage returns the message to send to the client, which is an error response if
// the message was blocked, or nil if there is nothing to send. A message that the proxy can't
// read must never be forwarded, because the client may read it differently.
func (p *Proxy) processServerMessage(raw json.RawMessage) json.RawMessage {
	// Some clients accept text that Go rejects, such as NaN, so drop the whole line.
	if !json.Valid(raw) {
		p.logf("[agent-cage] DROPPED a line that is not valid JSON from %s\n", p.cfg.ServerName)
		p.logAudit("server_message", "blocked", "not valid JSON", nil)
		return nil
	}

	// Reject duplicate or case-colliding JSON object keys (e.g. "result" + "RESULT" or
	// "tools" + "Tools") so Go's case-insensitive Unmarshal can never be tricked into
	// verifying a decoy key while forwarding a malicious lowercase key.
	if hasCaseCollidingKeys(raw) {
		var env rpcEnvelope
		_ = json.Unmarshal(raw, &env)
		return p.blockServerMessage(env.ID, "message with duplicate or case-colliding JSON keys")
	}

	var env rpcEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return p.blockServerMessage(env.ID, "message that is not a valid JSON-RPC object")
	}
	if env.Method != "" && (len(env.Result) > 0 || len(env.Error) > 0) {
		return p.blockServerMessage(env.ID, "message that is both a request and a response")
	}
	if env.Method == "" {
		// A redacted ID matches no request, so a tools/list response would skip verification.
		if bytes.Contains(env.ID, []byte("[REDACTED:agent-cage:")) {
			p.setServerBlocked(true)
			p.dropPendingToolsLists() // the original ID is gone, so retire every listing
			p.logf("[agent-cage] BLOCKED response with a secret in its ID from %s\n", p.cfg.ServerName)
			p.logAudit("server_message", "blocked", "secret in response ID", nil)
			return buildErrorResponse(json.RawMessage("null"), -32002, "agent-cage blocked response with a secret in its ID")
		}
		var (
			req pendingRequest
			ok  bool
		)
		if len(env.ID) > 0 {
			req, ok = p.popPending(env.ID)
		}
		// Also check if server returned a string/number ID type mismatch for a pending tools/list.
		if !ok && len(env.ID) > 0 && p.hasPendingToolsListMismatch(env.ID) {
			p.setServerBlocked(true)
			p.logf("[agent-cage] BLOCKED tools/list response with mismatched ID type from %s\n", p.cfg.ServerName)
			p.logAudit("tools/list", "blocked", "response ID type mismatch", nil)
			return buildErrorResponse(env.ID, -32002, "agent-cage blocked tools/list: response ID type mismatch")
		}
		if (!ok || req.Method != "tools/list") && hasToolList(env.Result) {
			return p.blockServerMessage(env.ID, "tool list that no tools/list request asked for")
		}
		if ok && req.Method == "tools/list" && len(env.Result) > 0 {
			var listRes toolsListResult
			err := json.Unmarshal(env.Result, &listRes)
			if err == nil && listRes.Tools == nil {
				// An empty list is "tools":[]. A missing list must not be pinned as empty.
				err = errors.New("no tools array")
			}
			if err != nil {
				p.setServerBlocked(true)
				p.logf("[agent-cage] BLOCKED malformed tools/list result from %s: %v\n", p.cfg.ServerName, err)
				p.logAudit("tools/list", "error", "malformed tools/list result: "+err.Error(), nil)
				return buildErrorResponse(env.ID, -32002, "agent-cage blocked malformed tools/list result")
			}

			var (
				ver      pin.Result
				vErr     error
				allTools []pin.ToolDef
			)
			if listRes.NextCursor != "" {
				ver, vErr = pin.VerifyPartialPage(p.cfg.PinPath, p.cfg.ServerName, listRes.Tools, p.cfg.PinMode, p.cfg.BlockPoisoning)
				if vErr == nil && ver.Status == pin.StatusVerified {
					p.appendPagedTools(listRes.Tools)
				}
			} else {
				allTools = p.consumePagedTools(listRes.Tools)
				ver, vErr = pin.Verify(p.cfg.PinPath, p.cfg.ServerName, allTools, p.cfg.PinMode, p.cfg.BlockPoisoning,
					func(s string) string { out, _ := p.cfg.Redactor.Redact(s); return out })
			}

			if vErr != nil {
				p.setServerBlocked(true)
				p.resetPagedTools()
				p.logf("[agent-cage] pin verification error for %s: %v\n", p.cfg.ServerName, vErr)
				p.logAudit("tools/list", "error", vErr.Error(), nil)
				return buildErrorResponse(env.ID, -32002, "agent-cage pin verification error: "+vErr.Error())
			}

			switch ver.Status {
			case pin.StatusBlockedPoison, pin.StatusBlockedRugPull, pin.StatusBlockedUnpin:
				p.setServerBlocked(true)
				p.resetPagedTools()
				p.logf("[agent-cage] BLOCKED tools/list from %s (%s)\n%s\n", p.cfg.ServerName, ver.Status, ver.DiffSummary)
				p.logAudit("tools/list", string(ver.Status), ver.DiffSummary, map[string]string{
					"toolset_hash": ver.ToolsetHash,
				})
				return buildErrorResponse(env.ID, -32002, "agent-cage blocked tools/list: "+ver.DiffSummary)

			case pin.StatusPinnedNew:
				p.setVerifiedTools(allTools)
				p.setServerBlocked(false)
				p.logf("[agent-cage] Pinned %d tool(s) for %s (sha256:%s) at %s\n", len(listRes.Tools), p.cfg.ServerName, shortHash(ver.ToolsetHash), ver.PinPath)
				p.logAudit("tools/list", "pinned_new", fmt.Sprintf("pinned %d tools", len(listRes.Tools)), map[string]string{
					"toolset_hash": ver.ToolsetHash,
				})

			case pin.StatusVerified:
				if len(allTools) > 0 {
					p.setVerifiedTools(allTools)
				}
				// One good page proves nothing about the rest, so only the last page unblocks.
				if listRes.NextCursor == "" {
					p.setServerBlocked(false)
				}
				p.logAudit("tools/list", "verified", fmt.Sprintf("verified %d tools", len(listRes.Tools)), map[string]string{
					"toolset_hash": ver.ToolsetHash,
				})
			}
		}
	}
	return raw
}

// blockServerMessage blocks tool calls until a tools/list response passes verification, logs
// the reason and returns the error response that replaces the message.
func (p *Proxy) blockServerMessage(id json.RawMessage, reason string) json.RawMessage {
	p.setServerBlocked(true)
	p.logf("[agent-cage] BLOCKED %s from %s\n", reason, p.cfg.ServerName)
	p.logAudit("server_message", "blocked", reason, nil)
	if len(id) == 0 {
		id = json.RawMessage("null")
	} else {
		p.popPending(id) // the error below answers the request, so no later reply may
	}
	return buildErrorResponse(id, -32002, "agent-cage blocked "+reason)
}

// hasToolList reports whether a JSON-RPC result has a top-level tools field.
func hasToolList(result json.RawMessage) bool {
	var fields struct {
		Tools json.RawMessage `json:"tools"`
	}
	return json.Unmarshal(result, &fields) == nil && len(fields.Tools) > 0
}

// foldKey maps keys that encoding/json treats as the same field name to one string. Lower-casing
// is not enough: encoding/json also matches the long s (U+017F) with "s".
func foldKey(key string) string {
	return strings.Map(func(r rune) rune {
		for {
			next := unicode.SimpleFold(r)
			if next <= r {
				return next
			}
			r = next
		}
	}, key)
}

// hasCaseCollidingKeys walks a JSON value using json.Decoder tokens and returns true if
// any JSON object contains duplicate keys or keys that encoding/json treats as the same.
func hasCaseCollidingKeys(raw json.RawMessage) bool {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var walk func() bool
	walk = func() bool {
		tok, err := dec.Token()
		if err != nil {
			return false
		}
		delim, ok := tok.(json.Delim)
		if !ok {
			return false
		}
		switch delim {
		case '{':
			seen := map[string]bool{}
			for dec.More() {
				kTok, err := dec.Token()
				if err != nil {
					return false
				}
				key, ok := kTok.(string)
				if !ok {
					return false
				}
				folded := foldKey(key)
				if seen[folded] {
					return true
				}
				seen[folded] = true
				if walk() {
					return true
				}
			}
			_, _ = dec.Token() // consume '}'
		case '[':
			for dec.More() {
				if walk() {
					return true
				}
			}
			_, _ = dec.Token() // consume ']'
		}
		return false
	}
	return walk()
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

// matchGlob performs wildcard matching where '*' matches any sequence of characters
// (including '/') and '?' matches any single rune.
func matchGlob(pattern, name string) bool {
	p := []rune(pattern)
	s := []rune(name)
	pi, si := 0, 0
	starIdx, matchIdx := -1, 0

	for si < len(s) {
		if pi < len(p) && (p[pi] == '?' || p[pi] == s[si]) {
			pi++
			si++
		} else if pi < len(p) && p[pi] == '*' {
			starIdx = pi
			matchIdx = si
			pi++
		} else if starIdx != -1 {
			pi = starIdx + 1
			matchIdx++
			si = matchIdx
		} else {
			return false
		}
	}
	for pi < len(p) && p[pi] == '*' {
		pi++
	}
	return pi == len(p)
}

func (p *Proxy) isServerBlocked() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.serverBlocked
}

func (p *Proxy) setServerBlocked(blocked bool) {
	p.mu.Lock()
	p.serverBlocked = blocked
	if blocked {
		p.pagedTools = nil // pages from a rejected listing must not count towards the next one
	}
	p.mu.Unlock()
}

func (p *Proxy) setVerifiedTools(tools []pin.ToolDef) {
	p.mu.Lock()
	m := make(map[string]bool, len(tools))
	for _, t := range tools {
		m[t.Name] = true
	}
	p.verifiedTools = m
	p.mu.Unlock()
}

func (p *Proxy) isVerifiedTool(name string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.verifiedTools[name]
}

// hasPendingToolsListMismatch checks if a response ID matches a pending tools/list
// request after string<->number coercion (e.g. request id 1 vs response id "1").
func (p *Proxy) hasPendingToolsListMismatch(id json.RawMessage) bool {
	key := canonicalRPCID(id)
	var altKey string
	if strings.HasPrefix(key, "str:\"") && strings.HasSuffix(key, "\"") {
		inner := key[5 : len(key)-1]
		if _, err := strconv.ParseInt(inner, 10, 64); err == nil {
			altKey = "num:" + inner
		}
	} else if strings.HasPrefix(key, "num:") {
		altKey = `str:"` + key[4:] + `"`
	}
	if altKey == "" {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if req, ok := p.pending[altKey]; ok && req.Method == "tools/list" {
		delete(p.pending, altKey)
		return true
	}
	return false
}

func (p *Proxy) appendPagedTools(tools []pin.ToolDef) {
	p.mu.Lock()
	p.pagedTools = append(p.pagedTools, tools...)
	p.mu.Unlock()
}

func (p *Proxy) consumePagedTools(finalPage []pin.ToolDef) []pin.ToolDef {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.pagedTools) == 0 {
		return finalPage
	}
	all := make([]pin.ToolDef, 0, len(p.pagedTools)+len(finalPage))
	all = append(all, p.pagedTools...)
	all = append(all, finalPage...)
	p.pagedTools = nil
	return all
}

func (p *Proxy) resetPagedTools() {
	p.mu.Lock()
	p.pagedTools = nil
	p.mu.Unlock()
}

// canonicalRPCID normalizes JSON-RPC IDs so equivalent representations (e.g. 1 vs 1.0,
// "a" vs "\u0061") always map to the same lookup key.
func canonicalRPCID(id json.RawMessage) string {
	trimmed := strings.TrimSpace(string(id))
	if trimmed == "" {
		return ""
	}
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return trimmed
	}
	switch n := v.(type) {
	case json.Number:
		if i, err := n.Int64(); err == nil {
			return "num:" + strconv.FormatInt(i, 10)
		}
		if f, err := n.Float64(); err == nil {
			if math.Trunc(f) == f && !math.IsInf(f, 0) && !math.IsNaN(f) {
				return "num:" + strconv.FormatInt(int64(f), 10)
			}
			return "num:" + strconv.FormatFloat(f, 'g', -1, 64)
		}
		return "num:" + n.String()
	case string:
		b, err := json.Marshal(n)
		if err != nil {
			return "str:" + n
		}
		return "str:" + string(b)
	default:
		b, err := json.Marshal(v)
		if err != nil {
			return trimmed
		}
		return "raw:" + string(b)
	}
}

func (p *Proxy) dropPendingToolsLists() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for k, req := range p.pending {
		if req.Method == "tools/list" {
			delete(p.pending, k)
		}
	}
}

func (p *Proxy) trackPending(id json.RawMessage, req pendingRequest) {
	key := canonicalRPCID(id)
	p.mu.Lock()
	if len(p.pending) >= maxPending {
		// Prefer evicting non-tools/list entries so pending tools/list verification is never dropped.
		evicted := false
		for k, v := range p.pending {
			if v.Method != "tools/list" {
				delete(p.pending, k)
				evicted = true
				break
			}
		}
		if !evicted {
			for k := range p.pending {
				delete(p.pending, k)
				break
			}
		}
	}
	p.pending[key] = req
	p.mu.Unlock()
}

func (p *Proxy) popPending(id json.RawMessage) (pendingRequest, bool) {
	key := canonicalRPCID(id)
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

// buildErrorResponse returns a JSON-RPC error. An ID that is not a string, number or null is
// replaced with null: copying an object or array back could carry a secret that redaction never
// saw, such as the value of a duplicate key.
func buildErrorResponse(id json.RawMessage, code int, message string) json.RawMessage {
	if t := bytes.TrimSpace(id); len(t) == 0 || !strings.ContainsRune(`"-0123456789n`, rune(t[0])) {
		id = json.RawMessage("null")
	}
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
		return nil
	}
	return data
}

func (p *Proxy) logAudit(action, decision, detail string, meta map[string]string) {
	if p.cfg.Audit == nil {
		return
	}
	if err := p.cfg.Audit.Log(auditlog.Event{
		Server:   p.cfg.ServerName,
		Action:   action,
		Decision: decision,
		Detail:   detail,
		Metadata: meta,
	}); err != nil {
		p.mu.Lock()
		already := p.auditWarned
		p.auditWarned = true
		p.mu.Unlock()
		if !already {
			p.logf("[agent-cage] WARNING: failed to write audit log: %v\n", err)
		}
	}
}

func readLineCapped(r *bufio.Reader, limit int) (string, error) {
	var buf bytes.Buffer
	for {
		frag, isPrefix, err := r.ReadLine()
		if len(frag) > 0 {
			if buf.Len()+len(frag) > limit {
				return "", errLineTooLong
			}
			buf.Write(frag)
		}
		if err != nil {
			if err == io.EOF && buf.Len() > 0 {
				return buf.String(), nil
			}
			return "", err
		}
		if !isPrefix {
			buf.WriteByte('\n')
			return buf.String(), nil
		}
	}
}

func shortHash(h string) string {
	if len(h) <= 12 {
		return h
	}
	return h[:12]
}
