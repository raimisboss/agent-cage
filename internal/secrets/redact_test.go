package secrets

import (
	"encoding/base64"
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
	urlEnc := url.QueryEscape(rawSecret)
	input := "raw=" + rawSecret + " b64=" + b64 + " url=" + urlEnc + " aws=AKIAIOSFODNN7EXAMPLE"

	clean, hits := r.Redact(input)
	if strings.Contains(clean, rawSecret) {
		t.Fatalf("raw secret leaked in output: %s", clean)
	}
	if strings.Contains(clean, b64) {
		t.Fatalf("base64-encoded secret leaked in output: %s", clean)
	}
	if strings.Contains(clean, urlEnc) {
		t.Fatalf("URL-encoded secret leaked in output: %s", clean)
	}
	if strings.Contains(clean, "AKIAIOSFODNN7EXAMPLE") {
		t.Fatalf("AWS access key pattern leaked in output: %s", clean)
	}
	if len(hits) < 3 {
		t.Fatalf("expected at least 3 redaction hits, got %v", hits)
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
