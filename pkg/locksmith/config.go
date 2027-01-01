package locksmith

import (
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	yaml "gopkg.in/yaml.v3"
)

const (
	// DefaultBiometricReuseTTL is the default macOS LAContext Touch ID reuse window (Apple hardware max: 5m).
	DefaultBiometricReuseTTL = 5 * time.Minute
	// MaxBiometricReuseTTL matches Apple's LATouchIDAuthenticationMaximumAllowableReuseDuration (300s).
	MaxBiometricReuseTTL = 5 * time.Minute
	// DefaultEnclaveSessionTTL is the default in-process Secure Enclave LAContext session cache window.
	DefaultEnclaveSessionTTL = 15 * time.Minute
	// MaxEnclaveSessionTTL bounds Secure Enclave LAContext session reuse to an 8-hour workday.
	MaxEnclaveSessionTTL = 8 * time.Hour
	// MaxVaultCacheTTL bounds encrypted vault secret cache retention to 24 hours.
	MaxVaultCacheTTL = 24 * time.Hour
)

// CacheConfig configures vault secret caching and biometric Touch ID amortization in ~/.locksmith/config.yml.
type CacheConfig struct {
	TTL               string `yaml:"ttl,omitempty"`                 // Vault encrypted cache TTL (default "1h", "0" disables, max "24h")
	BiometricReuseTTL string `yaml:"biometric_reuse_ttl,omitempty"` // macOS Touch ID LAContext reuse window (default "5m", max "5m", "0" disables)
	EnclaveSessionTTL string `yaml:"enclave_session_ttl,omitempty"` // SSH agent Secure Enclave LAContext session cache (default "15m", max "8h", "0" disables)
}

// NotificationConfig holds notification-related settings
type NotificationConfig struct {
	ExpiringThreshold string `yaml:"expiring_threshold"` // e.g., "10d"
	Method            string `yaml:"method"`             // stderr, macos, silent
	ShowOnGet         bool   `yaml:"show_on_get"`
	ShowOnList        bool   `yaml:"show_on_list"`
}

type AuthConfig struct {
	RequireBiometrics bool   `yaml:"require_biometrics"`
	PromptMessage     string `yaml:"prompt_message,omitempty"`
}

type RotationRule struct {
	Secret           string            `yaml:"secret"`                      // Glob pattern, e.g. "aws/*"
	Rotator          string            `yaml:"rotator,omitempty"`           // Optional explicit handler ID, e.g. "url-json"
	SecretType       SecretType        `yaml:"secret_type,omitempty"`       // e.g. "password", "api_key", "oauth_token"
	OwnerApplication string            `yaml:"owner_application,omitempty"` // e.g. "github", "postgres", "stripe"
	SourceURL        string            `yaml:"source_url,omitempty"`        // URL used by compatible handlers
	Metadata         map[string]string `yaml:"metadata,omitempty"`          // Optional handler metadata (supports locksmith://key refs)
	TTL              string            `yaml:"ttl,omitempty"`               // optional TTL override for rotated secret, e.g. "30d"
	Timeout          string            `yaml:"timeout,omitempty"`           // legacy alias for TTL (kept for compatibility)

	// Legacy fields retained for migration diagnostics.
	HookType   string `yaml:"hook_type,omitempty"`
	HookTarget string `yaml:"hook_target,omitempty"`
}

type IntegrationConfig struct {
	Command string            `yaml:"command,omitempty"`
	Env     map[string]string `yaml:"env,omitempty"`
}

type AccessControl struct {
	AllowBinaries []string `yaml:"allow_binaries"`
	DenyBinaries  []string `yaml:"deny_binaries"`
}

// Config represents the locksmith configuration
type ShellConfig struct {
	Env map[string]string `yaml:"env,omitempty"`
}

type Config struct {
	Notifications NotificationConfig           `yaml:"notifications"`
	Auth          AuthConfig                   `yaml:"auth"`
	Cache         CacheConfig                  `yaml:"cache,omitempty"`
	Rotation      []RotationRule               `yaml:"rotation"` // Rotation rules
	Integrations  map[string]IntegrationConfig `yaml:"integrations,omitempty"`
	AccessControl AccessControl                `yaml:"access_control"`
	Shell         ShellConfig                  `yaml:"shell,omitempty"`
}

// LogValue implements slog.LogValuer, redacting sensitive env/metadata/source URLs in Config.
func (c Config) LogValue() slog.Value {
	return slog.GroupValue(
		slog.Bool("require_biometrics", c.Auth.RequireBiometrics),
		slog.Int("rotation_rules", len(c.Rotation)),
		slog.Int("integrations", len(c.Integrations)),
		slog.Int("shell_env_keys", len(c.Shell.Env)),
	)
}

// String implements fmt.Stringer, redacting sensitive config maps and URLs.
func (c Config) String() string {
	return fmt.Sprintf("Config{RequireBiometrics:%v, RotationRules:%d, Integrations:[REDACTED count=%d], ShellEnv:[REDACTED count=%d]}",
		c.Auth.RequireBiometrics, len(c.Rotation), len(c.Integrations), len(c.Shell.Env))
}

// GoString implements fmt.GoStringer, redacting sensitive config maps and URLs.
func (c Config) GoString() string {
	return c.String()
}

// LogValue implements slog.LogValuer, redacting IntegrationConfig environment values.
func (ic IntegrationConfig) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("command", ic.Command),
		slog.Int("env_keys", len(ic.Env)),
	)
}

// String implements fmt.Stringer, redacting IntegrationConfig environment values.
func (ic IntegrationConfig) String() string {
	return fmt.Sprintf("IntegrationConfig{Command:%q, Env:[REDACTED count=%d]}", ic.Command, len(ic.Env))
}

// GoString implements fmt.GoStringer, redacting IntegrationConfig environment values.
func (ic IntegrationConfig) GoString() string {
	return ic.String()
}

// LogValue implements slog.LogValuer, redacting ShellConfig environment values.
func (sc ShellConfig) LogValue() slog.Value {
	return slog.GroupValue(
		slog.Int("env_keys", len(sc.Env)),
	)
}

// String implements fmt.Stringer, redacting ShellConfig environment values.
func (sc ShellConfig) String() string {
	return fmt.Sprintf("ShellConfig{Env:[REDACTED count=%d]}", len(sc.Env))
}

// GoString implements fmt.GoStringer, redacting ShellConfig environment values.
func (sc ShellConfig) GoString() string {
	return sc.String()
}

// LogValue implements slog.LogValuer, redacting RotationRule source URLs and metadata values.
func (r RotationRule) LogValue() slog.Value {
	src := "[EMPTY]"
	if r.SourceURL != "" {
		src = "[REDACTED]"
	}
	return slog.GroupValue(
		slog.String("secret", r.Secret),
		slog.String("rotator", r.Rotator),
		slog.String("source_url", src),
		slog.Int("metadata_keys", len(r.Metadata)),
	)
}

// String implements fmt.Stringer, redacting RotationRule source URLs and metadata values.
func (r RotationRule) String() string {
	src := "[EMPTY]"
	if r.SourceURL != "" {
		src = "[REDACTED]"
	}
	return fmt.Sprintf("RotationRule{Secret:%q, Rotator:%q, SourceURL:%s, Metadata:[REDACTED count=%d]}", r.Secret, r.Rotator, src, len(r.Metadata))
}

// GoString implements fmt.GoStringer, redacting RotationRule source URLs and metadata values.
func (r RotationRule) GoString() string {
	return r.String()
}

// LoadConfig loads configuration from ~/.locksmith/config.yml
// Returns default config if file doesn't exist
func LoadConfig() (*Config, error) {
	// Default config
	cfg := &Config{
		Notifications: NotificationConfig{
			ExpiringThreshold: "10d",
			Method:            "stderr",
			ShowOnGet:         true,
			ShowOnList:        true,
		},
		Auth: AuthConfig{
			RequireBiometrics: true, // Fail secure by default
		},
		Cache: CacheConfig{
			TTL:               "1h",
			BiometricReuseTTL: "5m",
			EnclaveSessionTTL: "15m",
		},
	}

	// Try to load from ~/.locksmith/config.yml
	home, err := os.UserHomeDir()
	if err != nil {
		return cfg, nil // Return defaults
	}

	configPath := filepath.Clean(filepath.Join(home, ".locksmith", "config.yml"))
	data, err := os.ReadFile(configPath)
	if err != nil {
		return cfg, nil // Return defaults if file doesn't exist
	}

	if err := yaml.Unmarshal(data, cfg); err != nil {
		return nil, err
	}

	// Check for LOCKSMITH_SILENT environment variable (used by Summon provider)
	if os.Getenv("LOCKSMITH_SILENT") == "true" {
		cfg.Notifications.Method = "silent"
	}

	return cfg, nil
}

// GetExpiringThreshold parses and returns the expiring threshold duration
func (c *Config) GetExpiringThreshold() (time.Duration, error) {
	s := c.Notifications.ExpiringThreshold

	// Try standard Go duration first
	if d, err := time.ParseDuration(s); err == nil {
		return d, nil
	}

	// Parse custom formats (d, w, mo, y)
	return ParseDuration(c.Notifications.ExpiringThreshold)
}

func parseBoundedCacheDuration(raw string, def, max time.Duration) time.Duration {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return def
	}
	if trimmed == "0" || trimmed == "0s" || strings.EqualFold(trimmed, "off") || strings.EqualFold(trimmed, "disabled") {
		return 0
	}
	d, err := time.ParseDuration(trimmed)
	if err != nil {
		d, err = ParseDuration(trimmed)
		if err != nil {
			return def
		}
	}
	if d < 0 {
		return 0
	}
	if max > 0 && d > max {
		return max
	}
	return d
}

// GetCacheTTL returns the configured vault encrypted cache TTL (0 disables caching).
func (c *Config) GetCacheTTL() time.Duration {
	if c == nil {
		return DefaultCacheTTL
	}
	return parseBoundedCacheDuration(c.Cache.TTL, DefaultCacheTTL, MaxVaultCacheTTL)
}

// GetBiometricReuseTTL returns the configured macOS Touch ID LAContext reuse duration (capped at 5m).
func (c *Config) GetBiometricReuseTTL() time.Duration {
	if c == nil {
		return DefaultBiometricReuseTTL
	}
	return parseBoundedCacheDuration(c.Cache.BiometricReuseTTL, DefaultBiometricReuseTTL, MaxBiometricReuseTTL)
}

// GetEnclaveSessionTTL returns the configured Secure Enclave SSH agent LAContext session cache duration (capped at 8h).
func (c *Config) GetEnclaveSessionTTL() time.Duration {
	if c == nil {
		return DefaultEnclaveSessionTTL
	}
	return parseBoundedCacheDuration(c.Cache.EnclaveSessionTTL, DefaultEnclaveSessionTTL, MaxEnclaveSessionTTL)
}

// ParseDuration parses duration strings like "7d", "2w", "1mo", "1y"
func ParseDuration(s string) (time.Duration, error) {
	if len(s) < 2 {
		return 0, fmt.Errorf("invalid duration: %s", s)
	}

	// Days
	if s[len(s)-1] == 'd' || s[len(s)-1] == 'D' {
		var days int
		_, err := fmt.Sscanf(s[:len(s)-1], "%d", &days)
		if err != nil {
			return 0, err
		}
		return time.Duration(days) * 24 * time.Hour, nil
	}

	// Weeks
	if s[len(s)-1] == 'w' || s[len(s)-1] == 'W' {
		var weeks int
		_, err := fmt.Sscanf(s[:len(s)-1], "%d", &weeks)
		if err != nil {
			return 0, err
		}
		return time.Duration(weeks) * 7 * 24 * time.Hour, nil
	}

	// Months
	if len(s) >= 3 && (s[len(s)-2:] == "mo" || s[len(s)-2:] == "MO") {
		var months int
		_, err := fmt.Sscanf(s[:len(s)-2], "%d", &months)
		if err != nil {
			return 0, err
		}
		return time.Duration(months) * 30 * 24 * time.Hour, nil
	}

	// Years
	if s[len(s)-1] == 'y' || s[len(s)-1] == 'Y' {
		var years int
		_, err := fmt.Sscanf(s[:len(s)-1], "%d", &years)
		if err != nil {
			return 0, err
		}
		return time.Duration(years) * 365 * 24 * time.Hour, nil
	}

	return 0, fmt.Errorf("invalid duration format: %s", s)
}
