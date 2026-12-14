package auditlog

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Event represents a single local security audit log record.
// Raw secret values must never be placed in Detail or Metadata.
type Event struct {
	Timestamp string            `json:"timestamp"`
	Server    string            `json:"server,omitempty"`
	Action    string            `json:"action"`
	Decision  string            `json:"decision"`
	Detail    string            `json:"detail,omitempty"`
	Metadata  map[string]string `json:"metadata,omitempty"`
}

// Logger appends structured JSONL events to a local file with zero telemetry.
type Logger struct {
	mu   sync.Mutex
	path string
}

// DefaultPath returns ~/.local/state/agent-cage/audit.jsonl.
func DefaultPath() string {
	if xdg := os.Getenv("XDG_STATE_HOME"); xdg != "" {
		return filepath.Join(xdg, "agent-cage", "audit.jsonl")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, ".local", "state", "agent-cage", "audit.jsonl")
}

// New creates a local audit logger writing to path. If path is empty, logging is a no-op.
func New(path string) *Logger {
	return &Logger{path: path}
}

// Log writes a single event line. Errors are returned so callers may warn on stderr.
func (l *Logger) Log(ev Event) error {
	if l == nil || l.path == "" {
		return nil
	}
	if ev.Timestamp == "" {
		ev.Timestamp = time.Now().UTC().Format(time.RFC3339Nano)
	}
	data, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	data = append(data, '\n')

	l.mu.Lock()
	defer l.mu.Unlock()

	if err := os.MkdirAll(filepath.Dir(l.path), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.Write(data)
	return err
}
