package credproxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/raimisboss/agent-cage/internal/auditlog"
	"github.com/raimisboss/agent-cage/internal/secrets"
)

const (
	maxRedactBodyBytes = 16 * 1024 * 1024 // 16 MiB max buffered body for secret redaction
	proxyUsername      = "cage"
)

// Binding maps an environment variable placeholder inside the sandboxed child to a
// real secret injected ONLY into HTTPS request headers targeting AllowedHost.
type Binding struct {
	EnvVar      string
	Placeholder string
	SecretValue string
	AllowedHost string
}

// Config configures the local domain-bound credential proxy.
type Config struct {
	ServerName string
	Bindings   []Binding
	AllowHosts []string
	Audit      *auditlog.Logger
	LogWriter  io.Writer

	// Unexported test hooks (never set in production).
	allowLoopback        bool
	upstreamTLSConfig    *tls.Config
	upstreamAddrOverride map[string]string // normalized host -> "127.0.0.1:<port>"
}

// Proxy is a local loopback authenticated HTTP/CONNECT and reverse proxy that
// performs domain-bound secret substitution without exposing real secrets to the child.
type Proxy struct {
	cfg Config

	ca           *EphemeralCA
	caPath       string
	bundlePath   string
	authToken    string
	expectedAuth string
	port         int
	ln           net.Listener
	srv          *http.Server
	upstream     *http.Client
	redactor     *secrets.Redactor
	hostBindings map[string][]Binding // normalized host -> bindings
	allowHosts   map[string]bool      // normalized host -> allowed
	routeTokens  map[string]string    // routeToken -> normalized host
	hostToRoute  map[string]string    // normalized host -> routeToken
	logMu        sync.Mutex
	closedOnce   sync.Once
}

// ParseBindingSpec parses "--proxy-secret ENV_VAR=source@host" (where source is a
// keychain secret name or "env:HOST_VAR"), resolves the real secret, and generates
// a random per-session placeholder token.
func ParseBindingSpec(spec string, store secrets.Store) (Binding, error) {
	eqIdx := strings.Index(spec, "=")
	if eqIdx <= 0 {
		return Binding{}, fmt.Errorf("invalid --proxy-secret %q (expected ENV_VAR=secret-name@host or ENV_VAR=env:HOST_VAR@host)", spec)
	}
	envVar := strings.TrimSpace(spec[:eqIdx])
	rest := strings.TrimSpace(spec[eqIdx+1:])
	atIdx := strings.LastIndex(rest, "@")
	if atIdx <= 0 || atIdx == len(rest)-1 {
		return Binding{}, fmt.Errorf("invalid --proxy-secret %q: missing @host (expected ENV_VAR=source@api.example.com)", spec)
	}
	source := strings.TrimSpace(rest[:atIdx])
	rawHost := strings.TrimSpace(rest[atIdx+1:])

	host, err := validateAllowedHost(rawHost)
	if err != nil {
		return Binding{}, fmt.Errorf("invalid --proxy-secret %q: %w", spec, err)
	}
	resolvedEnv, secretVal, err := secrets.ResolveSpec(envVar+"="+source, store)
	if err != nil {
		return Binding{}, err
	}
	if secretVal == "" {
		return Binding{}, fmt.Errorf("resolved secret for %q is empty", envVar)
	}
	tok, err := randomHex(16)
	if err != nil {
		return Binding{}, err
	}
	return Binding{
		EnvVar:      resolvedEnv,
		Placeholder: "cage_tok_" + tok,
		SecretValue: secretVal,
		AllowedHost: host,
	}, nil
}

// ValidateHost normalizes and validates a hostname for --allow-host.
func ValidateHost(raw string) (string, error) {
	return validateAllowedHost(raw)
}

func validateAllowedHost(raw string) (string, error) {
	h := normalizeHost(raw)
	if h == "" {
		return "", errors.New("host must not be empty")
	}
	if strings.ContainsAny(h, "/\\*? @\t\r\n:") {
		return "", fmt.Errorf("invalid hostname %q (must be a bare hostname without scheme, port, path, or wildcards)", raw)
	}
	return h, nil
}

func normalizeHost(raw string) string {
	h := strings.TrimSpace(strings.ToLower(raw))
	h = strings.TrimSuffix(h, ".")
	return h
}

// Start initializes the ephemeral CA, writes ONLY public CA cert files into certDir,
// binds 127.0.0.1:0, and begins serving proxy requests.
func Start(cfg Config, certDir string) (*Proxy, error) {
	if cfg.LogWriter == nil {
		cfg.LogWriter = io.Discard
	}
	ca, err := NewEphemeralCA()
	if err != nil {
		return nil, err
	}
	caPath, bundlePath, err := ca.WriteCertFiles(certDir)
	if err != nil {
		return nil, err
	}
	authTok, err := randomHex(16)
	if err != nil {
		return nil, err
	}

	hostBindings := make(map[string][]Binding)
	allowHosts := make(map[string]bool)
	routeTokens := make(map[string]string)
	hostToRoute := make(map[string]string)
	secretMap := make(map[string]string, len(cfg.Bindings))

	for _, b := range cfg.Bindings {
		norm, err := validateAllowedHost(b.AllowedHost)
		if err != nil {
			return nil, fmt.Errorf("invalid binding host %q: %w", b.AllowedHost, err)
		}
		b.AllowedHost = norm
		if b.Placeholder == "" {
			tok, err := randomHex(16)
			if err != nil {
				return nil, err
			}
			b.Placeholder = "cage_tok_" + tok
		}
		hostBindings[norm] = append(hostBindings[norm], b)
		allowHosts[norm] = true
		secretMap[b.EnvVar] = b.SecretValue
		if _, exists := hostToRoute[norm]; !exists {
			rt, err := randomHex(16)
			if err != nil {
				return nil, err
			}
			routeTokens[rt] = norm
			hostToRoute[norm] = rt
		}
	}
	for _, ah := range cfg.AllowHosts {
		norm, err := validateAllowedHost(ah)
		if err != nil {
			return nil, fmt.Errorf("invalid --allow-host %q: %w", ah, err)
		}
		allowHosts[norm] = true
	}

	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if cfg.upstreamTLSConfig != nil {
		tlsCfg = cfg.upstreamTLSConfig.Clone()
		if tlsCfg.MinVersion == 0 {
			tlsCfg.MinVersion = tls.VersionTLS12
		}
	}

	transport := &http.Transport{
		TLSClientConfig:       tlsCfg,
		ForceAttemptHTTP2:     false,
		MaxIdleConns:          32,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		ExpectContinueTimeout: 2 * time.Second,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if len(cfg.upstreamAddrOverride) > 0 {
				if h, _, splitErr := net.SplitHostPort(addr); splitErr == nil {
					if override, ok := cfg.upstreamAddrOverride[normalizeHost(h)]; ok {
						addr = override
					}
				}
			}
			return safeDialContext(ctx, network, addr, cfg.allowLoopback)
		},
	}

	upstreamClient := &http.Client{
		Transport: transport,
		Timeout:   120 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			// Never automatically follow redirects so credentials can never leak across hosts.
			return http.ErrUseLastResponse
		},
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("listen on loopback: %w", err)
	}
	tcpAddr := ln.Addr().(*net.TCPAddr)
	expectedBasic := "Basic " + base64.StdEncoding.EncodeToString([]byte(proxyUsername+":"+authTok))

	p := &Proxy{
		cfg:          cfg,
		ca:           ca,
		caPath:       caPath,
		bundlePath:   bundlePath,
		authToken:    authTok,
		expectedAuth: expectedBasic,
		port:         tcpAddr.Port,
		ln:           ln,
		upstream:     upstreamClient,
		redactor:     secrets.NewRedactor(secretMap),
		hostBindings: hostBindings,
		allowHosts:   allowHosts,
		routeTokens:  routeTokens,
		hostToRoute:  hostToRoute,
	}

	p.srv = &http.Server{
		Handler:           p,
		ReadHeaderTimeout: 15 * time.Second,
	}
	go func() {
		_ = p.srv.Serve(ln)
	}()
	return p, nil
}

// Port returns the ephemeral loopback TCP port the proxy is listening on.
func (p *Proxy) Port() int {
	return p.port
}

// ProxyURL returns the authenticated http://cage:<token>@127.0.0.1:<port> proxy URL.
func (p *Proxy) ProxyURL() string {
	return fmt.Sprintf("http://%s:%s@127.0.0.1:%d", proxyUsername, p.authToken, p.port)
}

// CAPath returns the path to the public ephemeral CA cert (cage-ca.pem).
func (p *Proxy) CAPath() string { return p.caPath }

// BundlePath returns the path to the combined system + ephemeral CA bundle.
func (p *Proxy) BundlePath() string { return p.bundlePath }

// ReverseProxyURL returns a plain-HTTP base URL (/r/<routeToken>) for a bound host,
// useful for clients configured via *_BASE_URL instead of HTTPS_PROXY.
func (p *Proxy) ReverseProxyURL(host string) string {
	rt, ok := p.hostToRoute[normalizeHost(host)]
	if !ok {
		return ""
	}
	return fmt.Sprintf("http://127.0.0.1:%d/r/%s", p.port, rt)
}

// ChildEnv returns environment variables to inject into the sandboxed child process:
// proxy URLs, ephemeral CA bundle paths, and opaque placeholder tokens (NEVER real secrets).
func (p *Proxy) ChildEnv() map[string]string {
	proxyURL := p.ProxyURL()
	env := map[string]string{
		"HTTP_PROXY":          proxyURL,
		"HTTPS_PROXY":         proxyURL,
		"http_proxy":          proxyURL,
		"https_proxy":         proxyURL,
		"NO_PROXY":            "localhost,127.0.0.1",
		"no_proxy":            "localhost,127.0.0.1",
		"SSL_CERT_FILE":       p.bundlePath,
		"REQUESTS_CA_BUNDLE":  p.bundlePath,
		"CURL_CA_BUNDLE":      p.bundlePath,
		"GIT_SSL_CAINFO":      p.bundlePath,
		"NODE_EXTRA_CA_CERTS": p.caPath,
	}
	for _, bindings := range p.hostBindings {
		for _, b := range bindings {
			env[b.EnvVar] = b.Placeholder
		}
	}
	return env
}

// Redactor returns the secret redactor configured with all bound real secrets.
func (p *Proxy) Redactor() *secrets.Redactor {
	return p.redactor
}

// Shutdown gracefully stops the proxy listener and closes idle upstream connections.
func (p *Proxy) Shutdown() {
	p.closedOnce.Do(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = p.srv.Shutdown(ctx)
		if tr, ok := p.upstream.Transport.(*http.Transport); ok {
			tr.CloseIdleConnections()
		}
	})
}

func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// 1. Plain-HTTP reverse-proxy route: /r/<routeToken>/...
	if r.Method != http.MethodConnect && r.URL.Host == "" && strings.HasPrefix(r.URL.Path, "/r/") {
		p.handleReverseRoute(w, r)
		return
	}

	// 2. All HTTP/CONNECT proxy requests MUST present valid per-run Proxy-Authorization.
	if !p.authorized(r.Header.Get("Proxy-Authorization")) {
		p.logAudit("credproxy_auth", "blocked", "missing or invalid Proxy-Authorization", nil)
		w.Header().Set("Proxy-Authenticate", `Basic realm="agent-cage"`)
		http.Error(w, "agent-cage credproxy: proxy authentication required", http.StatusProxyAuthRequired)
		return
	}

	if r.Method == http.MethodConnect {
		p.handleConnect(w, r)
		return
	}

	p.handlePlainHTTPProxy(w, r)
}

func (p *Proxy) authorized(headerVal string) bool {
	return subtle.ConstantTimeCompare([]byte(headerVal), []byte(p.expectedAuth)) == 1
}

func (p *Proxy) handleConnect(w http.ResponseWriter, r *http.Request) {
	rawHost, rawPort, err := splitHostPortDefault(r.Host, "443")
	if err != nil {
		http.Error(w, "invalid CONNECT target", http.StatusBadRequest)
		return
	}
	targetHost := normalizeHost(rawHost)

	if !p.allowHosts[targetHost] {
		p.logf("[agent-cage] credproxy BLOCKED CONNECT to unlisted host %s\n", targetHost)
		p.logAudit("credproxy_connect", "blocked", "host not allowlisted", map[string]string{"host": targetHost})
		http.Error(w, fmt.Sprintf("agent-cage credproxy: host %q is not allowlisted", targetHost), http.StatusForbidden)
		return
	}

	bindings := p.hostBindings[targetHost]
	if len(bindings) == 0 {
		// Restrict blind CONNECT tunnels to HTTPS port 443 by default (blocks SSH :22, SMTP :25, etc.).
		if rawPort != "443" && p.cfg.upstreamAddrOverride[targetHost] == "" {
			p.logAudit("credproxy_tunnel", "blocked", "non-443 port rejected for allowlisted host", map[string]string{
				"host": targetHost,
				"port": rawPort,
			})
			http.Error(w, "agent-cage credproxy: allowlisted hosts are restricted to port 443", http.StatusForbidden)
			return
		}
		// Non-secret allowlisted host: blind TCP tunnel (zero TLS interception).
		p.handleBlindTunnel(w, r, targetHost, rawPort)
		return
	}

	// Secret-bound host: only allow HTTPS port 443 (or test override).
	if rawPort != "443" && p.cfg.upstreamAddrOverride[targetHost] == "" {
		p.logAudit("credproxy_connect", "blocked", "non-443 port rejected for secret-bound host", map[string]string{
			"host": targetHost,
			"port": rawPort,
		})
		http.Error(w, "agent-cage credproxy: secret-bound hosts require port 443", http.StatusForbidden)
		return
	}

	hijacker, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijacking unsupported", http.StatusInternalServerError)
		return
	}
	clientConn, _, err := hijacker.Hijack()
	if err != nil {
		return
	}
	defer clientConn.Close()

	if _, err := io.WriteString(clientConn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}

	leafCert, err := p.ca.CertForHost(targetHost)
	if err != nil {
		return
	}
	tlsConn := tls.Server(clientConn, &tls.Config{
		Certificates: []tls.Certificate{*leafCert},
		MinVersion:   tls.VersionTLS12,
	})
	if err := tlsConn.Handshake(); err != nil {
		return
	}
	defer tlsConn.Close()

	br := bufio.NewReaderSize(tlsConn, 32*1024)
	for {
		_ = tlsConn.SetReadDeadline(time.Now().Add(60 * time.Second))
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		_ = tlsConn.SetReadDeadline(time.Time{})

		// Pin inner HTTP Host header strictly to the validated CONNECT host.
		innerHost, _, hErr := splitHostPortDefault(req.Host, rawPort)
		if hErr != nil || normalizeHost(innerHost) != targetHost {
			p.logAudit("credproxy_request", "blocked", "inner Host header mismatch", map[string]string{
				"connect_host": targetHost,
				"inner_host":   innerHost,
			})
			_ = writeSimpleHTTPResponse(tlsConn, http.StatusBadRequest, "agent-cage credproxy: Host header does not match CONNECT target")
			_ = req.Body.Close()
			return
		}

		status, keepAlive := p.forwardToBoundHost(tlsConn, req, targetHost, rawPort, bindings)
		_ = req.Body.Close()
		if !keepAlive || status == 0 {
			return
		}
	}
}

func (p *Proxy) handleBlindTunnel(w http.ResponseWriter, r *http.Request, targetHost, targetPort string) {
	dialTarget := net.JoinHostPort(targetHost, targetPort)
	if override, ok := p.cfg.upstreamAddrOverride[targetHost]; ok {
		dialTarget = override
	}
	upConn, err := safeDialContext(r.Context(), "tcp", dialTarget, p.cfg.allowLoopback)
	if err != nil {
		status := http.StatusBadGateway
		if errors.Is(err, ErrBlockedIP) {
			status = http.StatusForbidden
		}
		p.logAudit("credproxy_tunnel", failureDecision(err), err.Error(), map[string]string{"host": targetHost})
		http.Error(w, "agent-cage credproxy: "+err.Error(), status)
		return
	}

	hijacker, ok := w.(http.Hijacker)
	if !ok {
		_ = upConn.Close()
		http.Error(w, "hijacking unsupported", http.StatusInternalServerError)
		return
	}
	clientConn, _, err := hijacker.Hijack()
	if err != nil {
		_ = upConn.Close()
		return
	}

	p.logAudit("credproxy_tunnel", "allowed", "", map[string]string{"host": targetHost})
	if _, err := io.WriteString(clientConn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		_ = clientConn.Close()
		_ = upConn.Close()
		return
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(upConn, clientConn)
		if tc, ok := upConn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(clientConn, upConn)
		if tc, ok := clientConn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	wg.Wait()
	_ = clientConn.Close()
	_ = upConn.Close()
}

func (p *Proxy) handlePlainHTTPProxy(w http.ResponseWriter, r *http.Request) {
	rawHost, rawPort, err := splitHostPortDefault(r.URL.Host, "80")
	if err != nil {
		http.Error(w, "invalid proxy URL", http.StatusBadRequest)
		return
	}
	targetHost := normalizeHost(rawHost)
	// Never allow plain HTTP to secret-bound hosts (prevents TLS downgrade).
	if len(p.hostBindings[targetHost]) > 0 {
		p.logAudit("credproxy_http", "blocked", "plain HTTP rejected for secret-bound host", map[string]string{"host": targetHost})
		http.Error(w, "agent-cage credproxy: secret-bound hosts require HTTPS", http.StatusForbidden)
		return
	}
	if !p.allowHosts[targetHost] {
		p.logAudit("credproxy_http", "blocked", "host not allowlisted", map[string]string{"host": targetHost})
		http.Error(w, fmt.Sprintf("agent-cage credproxy: host %q is not allowlisted", targetHost), http.StatusForbidden)
		return
	}

	outURL := *r.URL
	outURL.Scheme = "http"
	outURL.Host = net.JoinHostPort(targetHost, rawPort)
	outReq, err := http.NewRequestWithContext(r.Context(), r.Method, outURL.String(), r.Body)
	if err != nil {
		http.Error(w, "build upstream request failed", http.StatusBadGateway)
		return
	}
	copyHeadersWithoutHopByHop(outReq.Header, r.Header)

	resp, err := p.upstream.Do(outReq)
	if err != nil {
		status := http.StatusBadGateway
		if errors.Is(err, ErrBlockedIP) {
			status = http.StatusForbidden
		}
		p.logAudit("credproxy_http", failureDecision(err), p.upstreamErrorText(err), map[string]string{"host": targetHost})
		http.Error(w, "agent-cage credproxy: "+p.upstreamErrorText(err), status)
		return
	}
	defer resp.Body.Close()

	p.logAudit("credproxy_http", "allowed", "", map[string]string{
		"host":   targetHost,
		"method": r.Method,
		"status": strconv.Itoa(resp.StatusCode),
	})
	p.writeRedactedResponseToWriter(w, resp)
}

func (p *Proxy) handleReverseRoute(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/r/")
	routeTok, subPath, _ := strings.Cut(rest, "/")
	if routeTok == "" {
		http.Error(w, "invalid route", http.StatusNotFound)
		return
	}

	var targetHost string
	for tok, host := range p.routeTokens {
		if subtle.ConstantTimeCompare([]byte(routeTok), []byte(tok)) == 1 {
			targetHost = host
			break
		}
	}
	if targetHost == "" {
		p.logAudit("credproxy_route", "blocked", "unknown reverse-proxy route token", nil)
		http.Error(w, "agent-cage credproxy: unauthorized route", http.StatusForbidden)
		return
	}

	bindings := p.hostBindings[targetHost]
	upURL := &url.URL{
		Scheme:   "https",
		Host:     targetHost,
		Path:     "/" + subPath,
		RawQuery: r.URL.RawQuery,
	}
	outReq, err := http.NewRequestWithContext(r.Context(), r.Method, upURL.String(), r.Body)
	if err != nil {
		http.Error(w, "build upstream request failed", http.StatusBadGateway)
		return
	}
	outReq.Host = targetHost
	copyHeadersWithoutHopByHop(outReq.Header, r.Header)
	// Strip Accept-Encoding so Go's Transport auto-decompresses responses before redaction.
	outReq.Header.Del("Accept-Encoding")
	injectedCount := substituteBoundHeaders(outReq.Header, bindings)

	resp, err := p.upstream.Do(outReq)
	if err != nil {
		status := http.StatusBadGateway
		if errors.Is(err, ErrBlockedIP) {
			status = http.StatusForbidden
		}
		p.logAudit("credproxy_route", failureDecision(err), p.upstreamErrorText(err), map[string]string{"host": targetHost})
		http.Error(w, "agent-cage credproxy: "+p.upstreamErrorText(err), status)
		return
	}
	defer resp.Body.Close()

	p.logAudit("credproxy_route", "allowed", "", map[string]string{
		"host":     targetHost,
		"method":   r.Method,
		"status":   strconv.Itoa(resp.StatusCode),
		"injected": strconv.Itoa(injectedCount),
	})
	p.writeRedactedResponseToWriter(w, resp)
}

func (p *Proxy) forwardToBoundHost(clientConn net.Conn, req *http.Request, targetHost, targetPort string, bindings []Binding) (int, bool) {
	upHost := targetHost
	if targetPort != "" && targetPort != "443" {
		upHost = net.JoinHostPort(targetHost, targetPort)
	}
	upURL := &url.URL{
		Scheme:   "https",
		Host:     upHost,
		Path:     req.URL.Path,
		RawPath:  req.URL.RawPath,
		RawQuery: req.URL.RawQuery,
	}
	if upURL.Path == "" {
		upURL.Path = "/"
	}

	outReq, err := http.NewRequestWithContext(context.Background(), req.Method, upURL.String(), req.Body)
	if err != nil {
		_ = writeSimpleHTTPResponse(clientConn, http.StatusBadGateway, "agent-cage credproxy: failed to construct upstream request")
		return 0, false
	}
	outReq.Host = targetHost
	outReq.ContentLength = req.ContentLength
	copyHeadersWithoutHopByHop(outReq.Header, req.Header)
	// Strip Accept-Encoding so Go's Transport auto-decompresses responses before redaction.
	outReq.Header.Del("Accept-Encoding")
	injectedCount := substituteBoundHeaders(outReq.Header, bindings)

	resp, err := p.upstream.Do(outReq)
	if err != nil {
		status := http.StatusBadGateway
		if errors.Is(err, ErrBlockedIP) {
			status = http.StatusForbidden
		}
		errText := p.upstreamErrorText(err)
		p.logAudit("credproxy_request", failureDecision(err), errText, map[string]string{"host": targetHost})
		_ = writeSimpleHTTPResponse(clientConn, status, "agent-cage credproxy: "+errText)
		return status, false
	}
	defer resp.Body.Close()

	p.logAudit("credproxy_request", "allowed", "", map[string]string{
		"host":     targetHost,
		"method":   req.Method,
		"status":   strconv.Itoa(resp.StatusCode),
		"injected": strconv.Itoa(injectedCount),
	})

	scrubbedResp := p.scrubResponse(resp)
	// Always signal close on inner tunnel after writing cleanly if client asked to close.
	keepAlive := !req.Close && !resp.Close
	if !keepAlive {
		scrubbedResp.Close = true
	}
	if err := scrubbedResp.Write(clientConn); err != nil {
		return resp.StatusCode, false
	}
	return resp.StatusCode, keepAlive
}

// allowedSecretHeaders restricts placeholder-to-secret substitution to authentication
// headers only so a compromised child cannot persist real secrets into custom metadata
// headers (e.g. x-amz-meta-*) on multi-tenant upstreams.
var allowedSecretHeaders = map[string]bool{
	"Authorization":             true,
	"X-Api-Key":                 true,
	"Api-Key":                   true,
	"X-Auth-Token":              true,
	"Private-Token":             true,
	"X-Goog-Api-Key":            true,
	"Ocp-Apim-Subscription-Key": true,
	"X-Subscription-Token":      true,
}

// substituteBoundHeaders replaces placeholder tokens with real secrets ONLY inside
// allowlisted authentication request headers (never metadata headers or URLs).
func substituteBoundHeaders(h http.Header, bindings []Binding) int {
	count := 0
	for key, vals := range h {
		if !allowedSecretHeaders[http.CanonicalHeaderKey(key)] {
			continue
		}
		for i, v := range vals {
			updated := v
			for _, b := range bindings {
				if b.Placeholder != "" && strings.Contains(updated, b.Placeholder) {
					updated = strings.ReplaceAll(updated, b.Placeholder, b.SecretValue)
					count++
				}
			}
			h[key][i] = updated
		}
	}
	return count
}

func (p *Proxy) scrubResponse(resp *http.Response) *http.Response {
	out := new(http.Response)
	*out = *resp
	out.Header = resp.Header.Clone()
	// Drop the upstream's status text, which can echo a secret. Response.Write then uses the
	// standard text for the code, or "status code N" if there is none.
	out.Status = ""

	// Redact response header values.
	for k, vals := range out.Header {
		for i, v := range vals {
			clean, hits := p.redactor.Redact(v)
			if len(hits) > 0 {
				p.logAudit("credproxy_redact", "redacted", "redacted secret from upstream response header", map[string]string{
					"labels": strings.Join(hits, ","),
				})
				out.Header[k][i] = clean
			}
		}
	}

	if resp.Body == nil || resp.StatusCode == http.StatusNoContent || resp.StatusCode == http.StatusNotModified {
		return out
	}

	// Read up to maxRedactBodyBytes + 1 to decide whether to scrub in-memory.
	// Fail closed on read errors (never return unredacted partial bytes).
	limited, err := io.ReadAll(io.LimitReader(resp.Body, maxRedactBodyBytes+1))
	if err != nil {
		msg := "agent-cage credproxy: upstream response read error (dropped for safety)\n"
		out.StatusCode = http.StatusBadGateway
		out.Status = "502 Bad Gateway"
		out.Body = io.NopCloser(strings.NewReader(msg))
		out.ContentLength = int64(len(msg))
		out.TransferEncoding = nil
		out.Header.Del("Transfer-Encoding")
		out.Header.Set("Content-Type", "text/plain; charset=utf-8")
		out.Header.Set("Content-Length", strconv.Itoa(len(msg)))
		return out
	}
	if len(limited) <= maxRedactBodyBytes {
		cleanStr, hits := p.redactor.Redact(string(limited))
		if len(hits) > 0 {
			p.logf("[agent-cage] credproxy REDACTED secret(s) [%s] from upstream response\n", strings.Join(hits, ", "))
			p.logAudit("credproxy_redact", "redacted", "redacted secret from upstream response body", map[string]string{
				"labels": strings.Join(hits, ","),
			})
		}
		cleanBytes := []byte(cleanStr)
		out.Body = io.NopCloser(bytes.NewReader(cleanBytes))
		out.ContentLength = int64(len(cleanBytes))
		out.TransferEncoding = nil
		out.Header.Del("Transfer-Encoding")
		out.Header.Set("Content-Length", strconv.Itoa(len(cleanBytes)))
		return out
	}

	// Oversized response (>16 MiB): redact first chunk and stream remainder.
	cleanPrefix, _ := p.redactor.Redact(string(limited))
	out.Body = struct {
		io.Reader
		io.Closer
	}{
		Reader: io.MultiReader(strings.NewReader(cleanPrefix), resp.Body),
		Closer: resp.Body,
	}
	out.ContentLength = -1
	out.Header.Del("Content-Length")
	return out
}

func (p *Proxy) writeRedactedResponseToWriter(w http.ResponseWriter, resp *http.Response) {
	scrubbed := p.scrubResponse(resp)
	copyHeadersWithoutHopByHop(w.Header(), scrubbed.Header)
	w.WriteHeader(scrubbed.StatusCode)
	if scrubbed.Body != nil {
		_, _ = io.Copy(w, scrubbed.Body)
	}
}

// quotedText matches a quoted string, up to the end of the text if it isn't closed. Go's HTTP
// errors quote the data they received, such as an invalid Location URL, and escape inner quotes.
var quotedText = regexp.MustCompile(`"(?:\\.|[^"\\])*"?`)

// upstreamErrorText describes a failed upstream request for the audit log and the child.
// It names only the scheme and host of the requested URL, because query strings and paths
// can both carry credentials. In the cause it omits quoted text, which can repeat data sent by
// the upstream host, and redacts known secrets.
func (p *Proxy) upstreamErrorText(err error) string {
	prefix := ""
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		prefix = urlErr.Op + " request failed: "
		if u, parseErr := url.Parse(urlErr.URL); parseErr == nil && u.Host != "" {
			prefix = fmt.Sprintf("%s %s://%s: ", urlErr.Op, u.Scheme, u.Host)
		}
		err = urlErr.Err
	}
	clean, _ := p.redactor.Redact(err.Error())
	return prefix + quotedText.ReplaceAllString(clean, "[omitted]")
}

func writeSimpleHTTPResponse(w io.Writer, status int, msg string) error {
	body := msg + "\n"
	_, err := fmt.Fprintf(w, "HTTP/1.1 %d %s\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		status, http.StatusText(status), len(body), body)
	return err
}

func copyHeadersWithoutHopByHop(dst, src http.Header) {
	hop := map[string]bool{
		"Connection":          true,
		"Keep-Alive":          true,
		"Proxy-Authenticate":  true,
		"Proxy-Authorization": true,
		"Proxy-Connection":    true,
		"Te":                  true,
		"Trailer":             true,
		"Transfer-Encoding":   true,
		"Upgrade":             true,
	}
	for k, vals := range src {
		if hop[http.CanonicalHeaderKey(k)] {
			continue
		}
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
}

func splitHostPortDefault(hostport, defPort string) (string, string, error) {
	if hostport == "" {
		return "", "", errors.New("empty host")
	}
	if strings.Contains(hostport, ":") {
		h, port, err := net.SplitHostPort(hostport)
		if err != nil {
			// Might be bare IPv6 without brackets or invalid.
			return "", "", err
		}
		if _, pErr := strconv.Atoi(port); pErr != nil {
			return "", "", fmt.Errorf("invalid port %q", port)
		}
		return h, port, nil
	}
	return hostport, defPort, nil
}

func randomHex(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("crypto/rand failed: %w", err)
	}
	return hex.EncodeToString(b), nil
}

func (p *Proxy) logf(format string, args ...any) {
	p.logMu.Lock()
	defer p.logMu.Unlock()
	_, _ = fmt.Fprintf(p.cfg.LogWriter, format, args...)
}

// failureDecision returns the audit log decision for a request to an allowed host that didn't
// go through: "blocked" if agent-cage refused the address, "error" if the connection failed.
func failureDecision(err error) string {
	if errors.Is(err, ErrBlockedIP) {
		return "blocked"
	}
	return "error"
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
