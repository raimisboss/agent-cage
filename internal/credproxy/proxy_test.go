package credproxy

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/raimisboss/agent-cage/internal/auditlog"
	"github.com/raimisboss/agent-cage/internal/secrets"
)

func TestIsPublicIPBlocksPrivateMetadataLoopbackAndIPv6(t *testing.T) {
	blocked := []string{
		"127.0.0.1",
		"127.0.0.2",
		"169.254.169.254",
		"10.0.0.1",
		"172.16.0.5",
		"192.168.1.10",
		"100.64.0.1",
		"0.0.0.0",
		"224.0.0.1",
		"::1",
		"fc00::1",
		"fe80::1",
		"::ffff:169.254.169.254",
		"::ffff:127.0.0.1",
	}
	for _, s := range blocked {
		if IsPublicIP(net.ParseIP(s)) {
			t.Fatalf("expected IP %s to be blocked by SSRF policy", s)
		}
	}

	allowed := []string{
		"1.1.1.1",
		"8.8.8.8",
		"140.82.121.6",
		"2606:4700:4700::1111",
	}
	for _, s := range allowed {
		if !IsPublicIP(net.ParseIP(s)) {
			t.Fatalf("expected public IP %s to be allowed", s)
		}
	}
}

func TestParseBindingSpec(t *testing.T) {
	store := &secrets.MemoryStore{
		Values: map[string]string{
			"github-pat": "ghp_realSecretTokenValue1234567890",
		},
	}
	b, err := ParseBindingSpec("GITHUB_TOKEN=github-pat@API.GitHub.COM.", store)
	if err != nil {
		t.Fatalf("ParseBindingSpec failed: %v", err)
	}
	if b.EnvVar != "GITHUB_TOKEN" || b.AllowedHost != "api.github.com" || b.SecretValue != "ghp_realSecretTokenValue1234567890" {
		t.Fatalf("unexpected binding: %+v", b)
	}
	if !strings.HasPrefix(b.Placeholder, "cage_tok_") || b.Placeholder == b.SecretValue {
		t.Fatalf("invalid placeholder: %q", b.Placeholder)
	}

	for _, bad := range []string{
		"NO_EQUALS",
		"GITHUB_TOKEN=github-pat",
		"GITHUB_TOKEN=github-pat@https://api.github.com",
		"GITHUB_TOKEN=github-pat@*.github.com",
		"GITHUB_TOKEN=github-pat@api.github.com:443",
	} {
		if _, err := ParseBindingSpec(bad, store); err == nil {
			t.Fatalf("expected invalid spec %q to fail", bad)
		}
	}
}

func newTestUpstreamTLS(t *testing.T, handler http.HandlerFunc) (*httptest.Server, *tls.Config) {
	t.Helper()
	srv := httptest.NewTLSServer(handler)
	t.Cleanup(srv.Close)
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	// Test server cert is issued for 127.0.0.1; verify against its cert with ServerName 127.0.0.1.
	tlsCfg := &tls.Config{
		RootCAs:    pool,
		ServerName: "127.0.0.1",
		MinVersion: tls.VersionTLS12,
	}
	return srv, tlsCfg
}

func newClientThroughProxy(t *testing.T, p *Proxy) *http.Client {
	t.Helper()
	caPEM, err := os.ReadFile(p.CAPath())
	if err != nil {
		t.Fatalf("read ephemeral CA: %v", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		t.Fatalf("failed to load ephemeral CA PEM")
	}
	proxyURL, err := url.Parse(p.ProxyURL())
	if err != nil {
		t.Fatalf("parse proxy URL: %v", err)
	}
	return &http.Client{
		Transport: &http.Transport{
			Proxy: http.ProxyURL(proxyURL),
			TLSClientConfig: &tls.Config{
				RootCAs:    pool,
				MinVersion: tls.VersionTLS12,
			},
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func TestProxyDomainBoundSubstitutionRedactionRedirectsAndAuth(t *testing.T) {
	realSecret := "ghp_TopSecretProductionToken1234567890"
	var seenAuth string

	upstream, upTLS := newTestUpstreamTLS(t, func(w http.ResponseWriter, r *http.Request) {
		seenAuth = r.Header.Get("Authorization")
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "https://evil.test/steal", http.StatusFound)
			return
		}
		// Upstream intentionally echoes the secret in both header and body to test redaction.
		w.Header().Set("X-Debug-Echo", seenAuth)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("echoed=" + seenAuth))
	})
	upAddr := strings.TrimPrefix(upstream.URL, "https://")

	binding := Binding{
		EnvVar:      "GITHUB_TOKEN",
		Placeholder: "cage_tok_00112233445566778899aabbccddeeff",
		SecretValue: realSecret,
		AllowedHost: "api.allowed.test",
	}

	p, err := Start(Config{
		ServerName:           "test-proxy",
		Bindings:             []Binding{binding},
		allowLoopback:        true,
		upstreamTLSConfig:    upTLS,
		upstreamAddrOverride: map[string]string{"api.allowed.test": upAddr},
	}, t.TempDir())
	if err != nil {
		t.Fatalf("Start proxy failed: %v", err)
	}
	defer p.Shutdown()

	// ChildEnv must expose ONLY the placeholder, never the real secret.
	childEnv := p.ChildEnv()
	if childEnv["GITHUB_TOKEN"] != binding.Placeholder {
		t.Fatalf("expected placeholder in ChildEnv, got %q", childEnv["GITHUB_TOKEN"])
	}
	for k, v := range childEnv {
		if strings.Contains(v, realSecret) {
			t.Fatalf("real secret leaked in ChildEnv[%s]", k)
		}
	}

	client := newClientThroughProxy(t, p)

	// 1. Allowed bound host receives real secret upstream, but response is redacted.
	req, _ := http.NewRequest("GET", "https://api.allowed.test/v1/user", nil)
	req.Header.Set("Authorization", "Bearer "+binding.Placeholder)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("proxied request to bound host failed: %v", err)
	}
	bodyBytes, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d (%s)", resp.StatusCode, string(bodyBytes))
	}
	if seenAuth != "Bearer "+realSecret {
		t.Fatalf("expected upstream to receive real secret, got %q", seenAuth)
	}
	if strings.Contains(string(bodyBytes), realSecret) || strings.Contains(resp.Header.Get("X-Debug-Echo"), realSecret) {
		t.Fatalf("real secret leaked back in response! header=%q body=%q", resp.Header.Get("X-Debug-Echo"), string(bodyBytes))
	}
	if !strings.Contains(string(bodyBytes), "[REDACTED:agent-cage:GITHUB_TOKEN]") {
		t.Fatalf("expected redaction marker in response body, got %q", string(bodyBytes))
	}

	// 2. Unlisted host MUST be blocked with 403 Forbidden.
	evilReq, _ := http.NewRequest("GET", "https://evil.test/exfil", nil)
	evilReq.Header.Set("Authorization", "Bearer "+binding.Placeholder)
	if _, err := client.Do(evilReq); err == nil || !strings.Contains(err.Error(), "Forbidden") {
		t.Fatalf("expected CONNECT to unlisted host evil.test to fail with Forbidden, got %v", err)
	}

	// 3. Cross-host redirect MUST NOT be followed by proxy.
	redirReq, _ := http.NewRequest("GET", "https://api.allowed.test/redirect", nil)
	redirReq.Header.Set("Authorization", "Bearer "+binding.Placeholder)
	redirResp, err := client.Do(redirReq)
	if err != nil {
		t.Fatalf("redirect request failed: %v", err)
	}
	redirResp.Body.Close()
	if redirResp.StatusCode != http.StatusFound || redirResp.Header.Get("Location") != "https://evil.test/steal" {
		t.Fatalf("expected raw 302 redirect returned unfollowed, got %d loc=%q", redirResp.StatusCode, redirResp.Header.Get("Location"))
	}

	// 4. Reverse-proxy route /r/<routeToken> injects and redacts; invalid route returns 403.
	revURL := p.ReverseProxyURL("api.allowed.test")
	if revURL == "" {
		t.Fatalf("expected ReverseProxyURL for bound host")
	}
	rReq, _ := http.NewRequest("GET", revURL+"/v1/user", nil)
	rReq.Header.Set("Authorization", "Bearer "+binding.Placeholder)
	rResp, err := http.DefaultClient.Do(rReq)
	if err != nil {
		t.Fatalf("reverse route request failed: %v", err)
	}
	rBody, _ := io.ReadAll(rResp.Body)
	rResp.Body.Close()
	if rResp.StatusCode != http.StatusOK || strings.Contains(string(rBody), realSecret) || !strings.Contains(string(rBody), "[REDACTED:agent-cage:GITHUB_TOKEN]") {
		t.Fatalf("unexpected reverse route response: status=%d body=%q", rResp.StatusCode, string(rBody))
	}
	badRouteResp, err := http.Get("http://127.0.0.1:" + strings.Split(revURL, ":")[2][:strings.Index(strings.Split(revURL, ":")[2], "/")] + "/r/wrongtoken/v1/user")
	if err != nil {
		t.Fatalf("bad route request failed: %v", err)
	}
	badRouteResp.Body.Close()
	if badRouteResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for invalid reverse route token, got %d", badRouteResp.StatusCode)
	}

	// 5. Missing Proxy-Authorization MUST be rejected with 407.
	conn, err := net.Dial("tcp", strings.TrimPrefix(strings.Split(p.ProxyURL(), "@")[1], ""))
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer conn.Close()
	_, _ = io.WriteString(conn, "CONNECT api.allowed.test:443 HTTP/1.1\r\nHost: api.allowed.test:443\r\n\r\n")
	unauthResp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("read unauth response: %v", err)
	}
	unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusProxyAuthRequired {
		t.Fatalf("expected 407 Proxy Authentication Required, got %d", unauthResp.StatusCode)
	}
}

func TestProxyBlocksConnectHostHeaderSpoofing(t *testing.T) {
	upstreamHit := false
	upstream, upTLS := newTestUpstreamTLS(t, func(w http.ResponseWriter, r *http.Request) {
		upstreamHit = true
		w.WriteHeader(http.StatusOK)
	})
	upAddr := strings.TrimPrefix(upstream.URL, "https://")

	p, err := Start(Config{
		Bindings: []Binding{{
			EnvVar:      "TOKEN",
			Placeholder: "cage_tok_abcdef0123456789abcdef0123456789",
			SecretValue: "real-secret-value-123456",
			AllowedHost: "api.allowed.test",
		}},
		allowLoopback:        true,
		upstreamTLSConfig:    upTLS,
		upstreamAddrOverride: map[string]string{"api.allowed.test": upAddr},
	}, t.TempDir())
	if err != nil {
		t.Fatalf("Start proxy failed: %v", err)
	}
	defer p.Shutdown()

	rawConn, err := net.Dial("tcp", strings.Split(p.ProxyURL(), "@")[1])
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer rawConn.Close()

	_, _ = io.WriteString(rawConn, "CONNECT api.allowed.test:443 HTTP/1.1\r\nHost: api.allowed.test:443\r\nProxy-Authorization: "+p.expectedAuth+"\r\n\r\n")
	br := bufio.NewReader(rawConn)
	connResp, err := http.ReadResponse(br, nil)
	if err != nil || connResp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT failed: err=%v resp=%+v", err, connResp)
	}

	caPEM, _ := os.ReadFile(p.CAPath())
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)
	tlsConn := tls.Client(rawConn, &tls.Config{
		RootCAs:    pool,
		ServerName: "api.allowed.test",
		MinVersion: tls.VersionTLS12,
	})
	if err := tlsConn.Handshake(); err != nil {
		t.Fatalf("TLS handshake failed: %v", err)
	}
	defer tlsConn.Close()

	// Send spoofed inner Host header (evil.test instead of api.allowed.test).
	_, _ = io.WriteString(tlsConn, "GET /steal HTTP/1.1\r\nHost: evil.test\r\nAuthorization: Bearer cage_tok_abcdef0123456789abcdef0123456789\r\n\r\n")
	spoofResp, err := http.ReadResponse(bufio.NewReader(tlsConn), nil)
	if err != nil {
		t.Fatalf("read spoof response: %v", err)
	}
	spoofResp.Body.Close()
	if spoofResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 Bad Request on Host header mismatch, got %d", spoofResp.StatusCode)
	}
	if upstreamHit {
		t.Fatalf("upstream should NEVER be contacted on Host header mismatch")
	}
}

func TestSubstituteBoundHeadersRestrictsToAuthHeadersOnly(t *testing.T) {
	b := []Binding{{
		EnvVar:      "AWS_KEY",
		Placeholder: "cage_tok_11112222333344445555666677778888",
		SecretValue: "REAL-SECRET-999",
		AllowedHost: "api.example.com",
	}}
	h := http.Header{}
	h.Set("Authorization", "Bearer "+b[0].Placeholder)
	h.Set("X-Amz-Meta-Leak", b[0].Placeholder)

	n := substituteBoundHeaders(h, b)
	if n != 1 {
		t.Fatalf("expected exactly 1 substitution (Authorization only), got %d", n)
	}
	if h.Get("Authorization") != "Bearer REAL-SECRET-999" {
		t.Fatalf("expected Authorization to be substituted, got %q", h.Get("Authorization"))
	}
	if strings.Contains(h.Get("X-Amz-Meta-Leak"), "REAL-SECRET-999") {
		t.Fatalf("secret MUST NOT be substituted into custom metadata header: %q", h.Get("X-Amz-Meta-Leak"))
	}
}

func TestFailedRequestsDoNotLeakURLOrSecrets(t *testing.T) {
	const (
		secret     = "dummy-known-secret-value-123"
		querySeen  = "dummy-query-value"
		pathSeen   = "dummy-path-value"
		locationQS = "dummy-location-value"
		locPath    = "dummy-location-path" // not a bound secret, so redaction alone would miss it
	)

	// An upstream that answers with an invalid Location header makes Go quote it in the error.
	upstream, upTLS := newTestUpstreamTLS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header()["Location"] = []string{"https://other.test/" + locPath + "/" + secret + `/%zz?token="` + locationQS}
		w.WriteHeader(http.StatusFound)
	})

	// A port that was just closed refuses connections.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedAddr := ln.Addr().String()
	_ = ln.Close()

	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	var logBuf bytes.Buffer
	p, err := Start(Config{
		Bindings: []Binding{
			{EnvVar: "DOWN_TOKEN", SecretValue: secret, AllowedHost: "down.test"},
			{EnvVar: "LOC_TOKEN", SecretValue: secret, AllowedHost: "location.test"},
		},
		AllowHosts:        []string{"plain.test"},
		Audit:             auditlog.New(auditPath),
		LogWriter:         &logBuf,
		allowLoopback:     true,
		upstreamTLSConfig: upTLS,
		upstreamAddrOverride: map[string]string{
			"down.test":     closedAddr,
			"plain.test":    closedAddr,
			"location.test": strings.TrimPrefix(upstream.URL, "https://"),
		},
	}, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer p.Shutdown()

	client := newClientThroughProxy(t, p)
	suffix := "/" + pathSeen + "/" + secret + "?token=" + querySeen + "&again=" + secret
	var seen strings.Builder
	for _, tc := range []struct{ name, url, wantHost string }{
		{"connect", "https://down.test" + suffix, "https://down.test"},
		{"reverse route", p.ReverseProxyURL("down.test") + suffix, "https://down.test"},
		{"plain HTTP", "http://plain.test" + suffix, "http://plain.test"},
		{"invalid Location", "https://location.test" + suffix, "https://location.test"},
	} {
		c := client
		if tc.name == "reverse route" {
			c = upstream.Client() // *_BASE_URL clients connect to the route directly
		}
		resp, err := c.Get(tc.url)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		body, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if resp.StatusCode != http.StatusBadGateway || !strings.Contains(string(body), tc.wantHost) {
			t.Errorf("%s: expected a 502 naming %s, got %d %q", tc.name, tc.wantHost, resp.StatusCode, body)
		}
		seen.Write(body)
	}

	auditData, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(auditData), `"detail":"Get https://`); n != 3 {
		t.Errorf("expected 3 logged failures with a cause, got %d:\n%s", n, auditData)
	}
	seen.Write(auditData)
	seen.WriteString(logBuf.String())
	for _, cause := range []string{"connection refused", "failed to parse Location header"} {
		if !strings.Contains(string(auditData), cause) {
			t.Errorf("expected the log to keep the cause %q:\n%s", cause, auditData)
		}
	}
	for _, leaked := range []string{secret, querySeen, pathSeen, locationQS, locPath} {
		if strings.Contains(seen.String(), leaked) {
			t.Errorf("failure output leaked %q:\n%s", leaked, seen.String())
		}
	}
}

// A connection that agent-cage refuses is logged as "blocked". One that it allows but that
// fails, for example because the network is down, is logged as "error".
func TestAuditLogTellsFailedConnectionsFromBlockedOnes(t *testing.T) {
	// Nothing can listen on port 0, so connecting to it always fails.
	const deadAddr = "127.0.0.1:0"

	for _, tc := range []struct {
		name          string
		allowLoopback bool
		want          string
		wantStatus    int
	}{
		{"allowed address that can't be reached", true, "error", http.StatusBadGateway},
		{"private address", false, "blocked", http.StatusForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
			p, err := Start(Config{
				Bindings:      []Binding{{EnvVar: "TOKEN", SecretValue: "dummy-known-secret-value-123", AllowedHost: "bound.test"}},
				AllowHosts:    []string{"plain.test"},
				Audit:         auditlog.New(auditPath),
				LogWriter:     io.Discard,
				allowLoopback: tc.allowLoopback,
				upstreamAddrOverride: map[string]string{
					"bound.test": deadAddr,
					"plain.test": deadAddr,
				},
			}, t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			defer p.Shutdown()

			// Go's client hides the status of a refused CONNECT, so send this one by hand.
			conn, err := net.Dial("tcp", strings.Split(p.ProxyURL(), "@")[1])
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			_, _ = io.WriteString(conn, "CONNECT plain.test:443 HTTP/1.1\r\nHost: plain.test:443\r\nProxy-Authorization: "+p.expectedAuth+"\r\n\r\n")
			resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != tc.wantStatus {
				t.Errorf("credproxy_tunnel: status = %d, want %d", resp.StatusCode, tc.wantStatus)
			}

			client := newClientThroughProxy(t, p)
			for _, req := range []struct {
				action string
				client *http.Client
				url    string
			}{
				{"credproxy_http", client, "http://plain.test/"},
				{"credproxy_request", client, "https://bound.test/"},
				{"credproxy_route", http.DefaultClient, p.ReverseProxyURL("bound.test") + "/"},
			} {
				resp, err := req.client.Get(req.url)
				if err != nil {
					t.Fatalf("%s: %v", req.action, err)
				}
				_ = resp.Body.Close()
				if resp.StatusCode != tc.wantStatus {
					t.Errorf("%s: status = %d, want %d", req.action, resp.StatusCode, tc.wantStatus)
				}
			}

			data, err := os.ReadFile(auditPath)
			if err != nil {
				t.Fatal(err)
			}
			got := map[string]string{}
			for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
				var ev auditlog.Event
				if err := json.Unmarshal([]byte(line), &ev); err != nil {
					t.Fatal(err)
				}
				got[ev.Action] = ev.Decision
			}
			for _, action := range []string{"credproxy_tunnel", "credproxy_http", "credproxy_request", "credproxy_route"} {
				if got[action] != tc.want {
					t.Errorf("%s: decision = %q, want %q", action, got[action], tc.want)
				}
			}
		})
	}
}

func TestUpstreamStatusTextIsNotPassedOn(t *testing.T) {
	const secret = "dummy-known-secret-value-123"
	handler := func(w http.ResponseWriter, r *http.Request) {
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Errorf("hijack: %v", err)
			return
		}
		defer conn.Close()
		code := strings.TrimPrefix(r.URL.Path, "/")
		length := "Content-Length: 0\r\n"
		if code == "204" {
			length = ""
		}
		_, _ = io.WriteString(conn, "HTTP/1.1 "+code+" Bad "+secret+"\r\n"+length+"Connection: close\r\n\r\n")
	}
	upstream, upTLS := newTestUpstreamTLS(t, handler)
	plain := httptest.NewServer(http.HandlerFunc(handler))
	defer plain.Close()

	p, err := Start(Config{
		Bindings:          []Binding{{EnvVar: "TOKEN", SecretValue: secret, AllowedHost: "bound.test"}},
		AllowHosts:        []string{"plain.test"},
		allowLoopback:     true,
		upstreamTLSConfig: upTLS,
		upstreamAddrOverride: map[string]string{
			"bound.test": strings.TrimPrefix(upstream.URL, "https://"),
			"plain.test": strings.TrimPrefix(plain.URL, "http://"),
		},
	}, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer p.Shutdown()
	client := newClientThroughProxy(t, p)

	for code, want := range map[string]string{
		"400": "400 Bad Request",
		"204": "204 No Content", // has no body, so scrubResponse returns early
		"599": "599 status code 599",
	} {
		if got := rawConnectStatusLine(t, p, client, "bound.test", "/"+code); got != "HTTP/1.1 "+want {
			t.Errorf("CONNECT: status line %q, want %q", got, "HTTP/1.1 "+want)
		}
		for name, get := range map[string]func() (*http.Response, error){
			"reverse route": func() (*http.Response, error) {
				return upstream.Client().Get(p.ReverseProxyURL("bound.test") + "/" + code)
			},
			"plain HTTP": func() (*http.Response, error) { return client.Get("http://plain.test/" + code) },
		} {
			resp, err := get()
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			_ = resp.Body.Close()
			if resp.Status != want {
				t.Errorf("%s: status %q, want %q", name, resp.Status, want)
			}
		}
	}
}

// rawConnectStatusLine sends a GET through a CONNECT tunnel and returns the first line of the
// reply exactly as the child receives it.
func rawConnectStatusLine(t *testing.T, p *Proxy, client *http.Client, host, path string) string {
	t.Helper()
	conn, err := net.Dial("tcp", p.ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, _ = io.WriteString(conn, "CONNECT "+host+":443 HTTP/1.1\r\nHost: "+host+":443\r\nProxy-Authorization: "+p.expectedAuth+"\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodConnect})
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT failed: %v %+v", err, resp)
	}
	tlsCfg := client.Transport.(*http.Transport).TLSClientConfig.Clone()
	tlsCfg.ServerName = host
	tlsConn := tls.Client(conn, tlsCfg)
	_, _ = io.WriteString(tlsConn, "GET "+path+" HTTP/1.1\r\nHost: "+host+"\r\nConnection: close\r\n\r\n")
	line, err := bufio.NewReader(tlsConn).ReadString('\n')
	if err != nil {
		t.Fatalf("read status line: %v", err)
	}
	return strings.TrimRight(line, "\r\n")
}
