package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestUsageExampleDoesNotNeedNpx(t *testing.T) {
	var buf bytes.Buffer
	printUsage(&buf)
	usage := buf.String()
	if !strings.Contains(usage, "-- your-mcp-server\n") {
		t.Fatalf("expected the wrap example to use your-mcp-server, got:\n%s", usage)
	}
	if strings.Contains(usage, "npx") {
		t.Fatalf("usage must not suggest npx, which the macOS sandbox blocks:\n%s", usage)
	}
}
