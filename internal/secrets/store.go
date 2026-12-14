package secrets

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"
)

const (
	serviceName    = "agent-cage"
	b64ValuePrefix = "agent-cage-b64:"
)

// ErrNotFound is returned when a secret name does not exist in the store.
var ErrNotFound = errors.New("secret not found")

// Store defines secret persistence operations backed by an OS keychain or test store.
type Store interface {
	Get(name string) (string, error)
	Set(name, value string) error
	Delete(name string) error
	List() ([]SecretMeta, error)
}

// SecretMeta stores only non-sensitive metadata (never the secret value).
type SecretMeta struct {
	Name      string `json:"name"`
	UpdatedAt string `json:"updated_at"`
}

// OSStore stores secret values in macOS Keychain or Linux libsecret (secret-tool),
// keeping a non-secret name index locally so listing never triggers keychain prompts.
type OSStore struct {
	IndexPath string
}

// DefaultOSStore returns an OSStore using ~/.config/agent-cage/secrets.index.json.
func DefaultOSStore() *OSStore {
	return &OSStore{IndexPath: defaultIndexPath()}
}

func defaultIndexPath() string {
	if xdg := os.Getenv("XDG_CONFIG_HOME"); xdg != "" {
		return filepath.Join(xdg, "agent-cage", "secrets.index.json")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, ".config", "agent-cage", "secrets.index.json")
}

func validateName(name string) error {
	if name == "" {
		return errors.New("secret name must not be empty")
	}
	if strings.HasPrefix(name, "-") {
		return fmt.Errorf("invalid secret name %q: must not start with '-'", name)
	}
	for _, r := range name {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			continue
		}
		return fmt.Errorf("invalid character %q in secret name (use letters, digits, -, _, .)", r)
	}
	return nil
}

// Get fetches a secret value from the OS keychain.
func (s *OSStore) Get(name string) (string, error) {
	if err := validateName(name); err != nil {
		return "", err
	}
	switch runtime.GOOS {
	case "darwin":
		cmd := exec.Command("/usr/bin/security", "find-generic-password", "-s", serviceName, "-a", name, "-w")
		out, err := cmd.Output()
		if err != nil {
			var ee *exec.ExitError
			if errors.As(err, &ee) && ee.ExitCode() == 44 {
				return "", fmt.Errorf("%w: %s", ErrNotFound, name)
			}
			return "", fmt.Errorf("macOS keychain lookup failed for %q: %w", name, err)
		}
		raw := strings.TrimRight(string(out), "\r\n")
		if decoded, ok := decodeStoredValue(raw); ok {
			return decoded, nil
		}
		return raw, nil

	case "linux":
		cmd := exec.Command("secret-tool", "lookup", "service", serviceName, "account", name)
		out, err := cmd.Output()
		if err != nil {
			return "", fmt.Errorf("%w: %s (ensure libsecret / secret-tool is unlocked)", ErrNotFound, name)
		}
		return strings.TrimRight(string(out), "\r\n"), nil

	default:
		return "", fmt.Errorf("OS keychain store is not supported on %s", runtime.GOOS)
	}
}

// Set saves or updates a secret value in the OS keychain without passing the value on argv.
func (s *OSStore) Set(name, value string) error {
	if err := validateName(name); err != nil {
		return err
	}
	switch runtime.GOOS {
	case "darwin":
		// Encode multi-line or non-printable secrets with an explicit prefix so macOS
		// `security find-generic-password -w` always returns clean printable ASCII
		// instead of ambiguous raw hex.
		payload := encodeStoredValue(value)
		hexVal := hex.EncodeToString([]byte(payload))
		script := fmt.Sprintf("add-generic-password -U -s %s -a %s -X %s\n", serviceName, name, hexVal)
		cmd := exec.Command("/usr/bin/security", "-i")
		cmd.Stdin = strings.NewReader(script)
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("macOS keychain save failed: %w (%s)", err, strings.TrimSpace(stderr.String()))
		}

	case "linux":
		cmd := exec.Command("secret-tool", "store", "--label", fmt.Sprintf("agent-cage: %s", name), "service", serviceName, "account", name)
		cmd.Stdin = strings.NewReader(value)
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("secret-tool store failed: %w (%s)", err, strings.TrimSpace(stderr.String()))
		}

	default:
		return fmt.Errorf("OS keychain store is not supported on %s", runtime.GOOS)
	}

	return s.upsertIndex(name)
}

// Delete removes a secret from the OS keychain and the local name index.
func (s *OSStore) Delete(name string) error {
	if err := validateName(name); err != nil {
		return err
	}
	switch runtime.GOOS {
	case "darwin":
		cmd := exec.Command("/usr/bin/security", "delete-generic-password", "-s", serviceName, "-a", name)
		if out, err := cmd.CombinedOutput(); err != nil {
			var ee *exec.ExitError
			if errors.As(err, &ee) && ee.ExitCode() == 44 {
				_ = s.removeIndex(name)
				return fmt.Errorf("%w: %s", ErrNotFound, name)
			}
			return fmt.Errorf("macOS keychain delete failed: %w (%s)", err, strings.TrimSpace(string(out)))
		}
	case "linux":
		cmd := exec.Command("secret-tool", "clear", "service", serviceName, "account", name)
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("secret-tool clear failed: %w (%s)", err, strings.TrimSpace(string(out)))
		}
	default:
		return fmt.Errorf("OS keychain store is not supported on %s", runtime.GOOS)
	}
	return s.removeIndex(name)
}

// List returns the sorted list of indexed secret names.
func (s *OSStore) List() ([]SecretMeta, error) {
	idx, err := s.readIndex()
	if err != nil {
		return nil, err
	}
	out := make([]SecretMeta, 0, len(idx))
	for _, meta := range idx {
		out = append(out, meta)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func encodeStoredValue(v string) string {
	needsEncode := strings.HasPrefix(v, b64ValuePrefix)
	if !needsEncode {
		for i := 0; i < len(v); i++ {
			if v[i] < 0x20 || v[i] >= 0x7f {
				needsEncode = true
				break
			}
		}
	}
	if !needsEncode {
		return v
	}
	return b64ValuePrefix + base64.StdEncoding.EncodeToString([]byte(v))
}

func decodeStoredValue(s string) (string, bool) {
	if !strings.HasPrefix(s, b64ValuePrefix) {
		return s, false
	}
	dec, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(s, b64ValuePrefix))
	if err != nil {
		return s, false
	}
	return string(dec), true
}

func (s *OSStore) readIndex() (map[string]SecretMeta, error) {
	if s.IndexPath == "" {
		return map[string]SecretMeta{}, nil
	}
	data, err := os.ReadFile(s.IndexPath)
	if errors.Is(err, os.ErrNotExist) {
		return map[string]SecretMeta{}, nil
	}
	if err != nil {
		return nil, err
	}
	idx := map[string]SecretMeta{}
	if err := json.Unmarshal(data, &idx); err != nil {
		return nil, err
	}
	return idx, nil
}

func (s *OSStore) writeIndex(idx map[string]SecretMeta) error {
	if s.IndexPath == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(s.IndexPath), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(idx, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return os.WriteFile(s.IndexPath, data, 0o600)
}

func (s *OSStore) upsertIndex(name string) error {
	idx, err := s.readIndex()
	if err != nil {
		return err
	}
	idx[name] = SecretMeta{
		Name:      name,
		UpdatedAt: time.Now().UTC().Format(time.RFC3339),
	}
	return s.writeIndex(idx)
}

func (s *OSStore) removeIndex(name string) error {
	idx, err := s.readIndex()
	if err != nil {
		return err
	}
	delete(idx, name)
	return s.writeIndex(idx)
}

// ResolveSpec resolves a "--secret ENV_VAR=source" mapping.
// Supported sources:
//   - "keychain-name" (looks up in Store)
//   - "env:HOST_VAR"  (reads from current process environment; useful in CI)
func ResolveSpec(spec string, store Store) (envName, value string, err error) {
	parts := strings.SplitN(spec, "=", 2)
	if len(parts) != 2 || strings.TrimSpace(parts[0]) == "" || strings.TrimSpace(parts[1]) == "" {
		return "", "", fmt.Errorf("invalid --secret spec %q (expected ENV_VAR=secret-name or ENV_VAR=env:HOST_VAR)", spec)
	}
	envName = strings.TrimSpace(parts[0])
	source := strings.TrimSpace(parts[1])

	if strings.HasPrefix(source, "env:") {
		hostVar := strings.TrimPrefix(source, "env:")
		val, ok := os.LookupEnv(hostVar)
		if !ok {
			return "", "", fmt.Errorf("host environment variable %q not set for --secret %s", hostVar, envName)
		}
		return envName, val, nil
	}
	if store == nil {
		return "", "", errors.New("no secret store configured")
	}
	val, err := store.Get(source)
	if err != nil {
		return "", "", err
	}
	return envName, val, nil
}

// MemoryStore is an in-memory Store implementation for unit and integration tests.
type MemoryStore struct {
	Values map[string]string
}

func (m *MemoryStore) Get(name string) (string, error) {
	if v, ok := m.Values[name]; ok {
		return v, nil
	}
	return "", fmt.Errorf("%w: %s", ErrNotFound, name)
}

func (m *MemoryStore) Set(name, value string) error {
	if m.Values == nil {
		m.Values = map[string]string{}
	}
	m.Values[name] = value
	return nil
}

func (m *MemoryStore) Delete(name string) error {
	delete(m.Values, name)
	return nil
}

func (m *MemoryStore) List() ([]SecretMeta, error) {
	out := make([]SecretMeta, 0, len(m.Values))
	for k := range m.Values {
		out = append(out, SecretMeta{Name: k})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}
