package secrets

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"strings"
	"testing"
)

func TestRedactorCatchesRawBase64URLEncodedAndPatterns(t *testing.T) {
	rawSecret := "super-secret-value/with+chars=12345"
	r := NewRedactor(map[string]string{
		"STRIPE_KEY": rawSecret,
	})

	b64 := base64.StdEncoding.EncodeToString([]byte(rawSecret))
	b64URL := base64.URLEncoding.EncodeToString([]byte(rawSecret))
	urlEnc := url.QueryEscape(rawSecret)
	pathEnc := url.PathEscape(rawSecret)
	hexEnc := hex.EncodeToString([]byte(rawSecret))
	input := "raw=" + rawSecret + " b64=" + b64 + " b64url=" + b64URL + " url=" + urlEnc + " path=" + pathEnc + " hex=" + hexEnc + " aws=AKIAIOSFODNN7EXAMPLE"

	clean, hits := r.Redact(input)
	for name, leak := range map[string]string{
		"raw":    rawSecret,
		"b64":    b64,
		"b64url": b64URL,
		"url":    urlEnc,
		"path":   pathEnc,
		"hex":    hexEnc,
		"aws":    "AKIAIOSFODNN7EXAMPLE",
	} {
		if strings.Contains(clean, leak) {
			t.Fatalf("%s secret leaked in output: %s", name, clean)
		}
	}
	if len(hits) < 4 {
		t.Fatalf("expected at least 4 redaction hits, got %v", hits)
	}
}

func TestRedactJSONMessageDefeatsUnicodeAndSlashEscaping(t *testing.T) {
	secret := `my-secret-"quoted"&<tag>/path`
	r := NewRedactor(map[string]string{"API_KEY": secret})

	// Deliberately obfuscate ASCII characters with \u00xx escapes inside JSON.
	obfuscated := `{"jsonrpc":"2.0","id":1,"result":{"text":"\u006dy-secret-\"quoted\"\u0026\u003ctag\u003e\/path","pat":"\u0067hp_1234567890abcdefghijklmnopqrstuv"}}`
	clean, hits := r.RedactJSONMessage(obfuscated)
	if len(hits) < 2 {
		t.Fatalf("expected both API_KEY and GITHUB_TOKEN redaction hits, got %v (clean=%s)", hits, clean)
	}
	if strings.Contains(clean, "quoted") || strings.Contains(clean, "1234567890") {
		t.Fatalf("obfuscated secret leaked in JSON message: %s", clean)
	}
	if !strings.Contains(clean, "[REDACTED:agent-cage:API_KEY]") || !strings.Contains(clean, "[REDACTED:agent-cage:GITHUB_TOKEN]") {
		t.Fatalf("expected redaction markers in JSON output: %s", clean)
	}
}

func TestValidateNameRejectsLeadingDash(t *testing.T) {
	if err := validateName("-w"); err == nil {
		t.Fatalf("expected validateName to reject leading '-'")
	}
	if err := validateName("github-pat_1.0"); err != nil {
		t.Fatalf("expected valid secret name to pass, got %v", err)
	}
}

func TestEncodeDecodeStoredValueRoundTripsMultilineAndPreservesHex(t *testing.T) {
	// Plain hex API key stays raw (not misdecoded).
	hexKey := "deadbeef0123456789abcdef"
	if enc := encodeStoredValue(hexKey); enc != hexKey {
		t.Fatalf("plain ASCII hex key should not be encoded, got %q", enc)
	}
	if _, ok := decodeStoredValue(hexKey); ok {
		t.Fatalf("plain ASCII hex key should not be decoded")
	}

	// Multi-line PEM key round-trips cleanly.
	pem := "-----BEGIN PRIVATE KEY-----\nLINE1\nLINE2\n-----END PRIVATE KEY-----"
	enc := encodeStoredValue(pem)
	if !strings.HasPrefix(enc, b64ValuePrefix) {
		t.Fatalf("expected b64 prefix for multiline secret, got %q", enc)
	}
	dec, ok := decodeStoredValue(enc)
	if !ok || dec != pem {
		t.Fatalf("round-trip failed: ok=%v dec=%q", ok, dec)
	}
}

func TestRedactorIgnoresCleanText(t *testing.T) {
	r := NewRedactor(map[string]string{"API_KEY": "my-real-secret-token-999"})
	clean, hits := r.Redact(`{"jsonrpc":"2.0","id":1,"result":{"ok":true}}`)
	if len(hits) != 0 {
		t.Fatalf("expected no hits, got %v", hits)
	}
	if clean != `{"jsonrpc":"2.0","id":1,"result":{"ok":true}}` {
		t.Fatalf("unexpected output mutation: %s", clean)
	}
}

func TestRedactJSONMessageRedactsSecretsSentAsNumbers(t *testing.T) {
	r := NewRedactor(map[string]string{"PIN_CODE": "123456789"})
	clean, hits := r.RedactJSONMessage(`{"a":123456789,"b":[-123456789],"c":{"d":123456789.0},"e":42}`)
	if len(hits) == 0 || strings.Contains(clean, "123456789") {
		t.Fatalf("numeric secret leaked: %s (hits %v)", clean, hits)
	}
	if !strings.Contains(clean, `"e":42`) {
		t.Fatalf("unrelated number changed: %s", clean)
	}
}

func TestRedactJSONMessageKeepsTrailingDataLinesInvalid(t *testing.T) {
	secret := "super-secret-value"
	r := NewRedactor(map[string]string{"API_KEY": secret})
	for _, line := range []string{
		`{"a":"` + secret + `"} extra`,
		`{"a":1} ` + secret,
		`[1] ` + secret,
	} {
		clean, hits := r.RedactJSONMessage(line)
		if json.Valid([]byte(clean)) {
			t.Fatalf("invalid line became valid JSON: %s", clean)
		}
		if len(hits) == 0 && strings.Contains(line, `"`+secret) || strings.Contains(clean, secret) {
			t.Fatalf("secret leaked from %q: %s", line, clean)
		}
	}
}

func TestRedactJSONMessageKeepsUndecodableLinesInvalid(t *testing.T) {
	r := NewRedactor(map[string]string{"API_KEY": `abc\qz`})
	clean, hits := r.RedactJSONMessage(`{"value":"abc\qz"}`)
	if len(hits) == 0 || json.Valid([]byte(clean)) {
		t.Fatalf("invalid line became valid JSON: %s", clean)
	}
}
