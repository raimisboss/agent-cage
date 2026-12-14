package auditcfg

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAuditDetectsPlaintextSecretUnwrappedMCPAndMissingIgnore(t *testing.T) {
	tmp := t.TempDir()
	cursorDir := filepath.Join(tmp, ".cursor")
	if err := os.MkdirAll(cursorDir, 0o700); err != nil {
		t.Fatal(err)
	}

	rawToken := "ghp_1234567890abcdefghijklmnopqrstuv"
	mcpJSON := `{
  "mcpServers": {
    "github": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-github"],
      "env": {
        "GITHUB_TOKEN": "` + rawToken + `"
      }
    }
  }
}`
	if err := os.WriteFile(filepath.Join(cursorDir, "mcp.json"), []byte(mcpJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, ".env"), []byte("API_KEY=secret"), 0o600); err != nil {
		t.Fatal(err)
	}

	rep := Run(Options{
		ProjectDir: tmp,
		RepoOnly:   true,
	})

	if rep.Counts.Critical != 1 {
		t.Fatalf("expected 1 CRITICAL finding, got %d (%+v)", rep.Counts.Critical, rep.Findings)
	}
	if rep.Counts.High != 1 {
		t.Fatalf("expected 1 HIGH finding, got %d (%+v)", rep.Counts.High, rep.Findings)
	}
	if rep.Counts.Medium != 1 {
		t.Fatalf("expected 1 MEDIUM finding, got %d (%+v)", rep.Counts.Medium, rep.Findings)
	}

	// Ensure the report text NEVER leaks the raw secret value.
	text := rep.FormatText()
	if strings.Contains(text, rawToken) {
		t.Fatalf("audit report leaked raw secret token:\n%s", text)
	}
}
