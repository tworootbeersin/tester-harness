package opsecprofile

// posture.go — active opsec posture. Where opsecprofile.Signal (opsecprofile.go)
// *describes* the footprint, a Posture *reduces* it: it composes the two active
// controls B2 ships — governor pacing (answers the scan-rhythm signal) and
// User-Agent normalization (answers the web-tool-user-agent signal, the single
// easiest tell). Postures are named presets so operators pick one without
// hand-tuning milliseconds.

import (
	"context"
	"os"
	"strings"
	"time"

	"tester-harness/internal/governor"
)

// Posture preset names.
const (
	PostureOff      = "off"
	PostureNormal   = "normal"
	PostureStealth  = "stealth"
	PostureParanoid = "paranoid"
)

// EnvOpsec is the global posture override; when set it supersedes any
// per-engagement/role posture (the "super-serious opsec" hard override).
const EnvOpsec = "HARNESS_OPSEC"

// EnvUserAgent overrides the User-Agent injected when a posture normalizes it.
const EnvUserAgent = "HARNESS_OPSEC_USER_AGENT"

// defaultUserAgent is a current, common desktop-Chrome UA — the point of
// normalization is to look unremarkable, not to pick anything clever.
const defaultUserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36"

// Posture is a named composition of the active opsec controls.
type Posture struct {
	Name        string          `json:"name"`
	Label       string          `json:"label"`
	Governor    governor.Config `json:"-"`
	NormalizeUA bool            `json:"normalize_user_agent"`
}

var postures = map[string]Posture{
	PostureOff: {
		Name:  PostureOff,
		Label: "off — no pacing, no UA normalization (default)",
	},
	PostureNormal: {
		Name:        PostureNormal,
		Label:       "normal — light pacing + UA normalization",
		Governor:    governor.Config{MinInterval: 1 * time.Second, Jitter: 500 * time.Millisecond},
		NormalizeUA: true,
	},
	PostureStealth: {
		Name:        PostureStealth,
		Label:       "stealth — slow pacing, heavy jitter, UA normalization",
		Governor:    governor.Config{MinInterval: 5 * time.Second, Jitter: 3 * time.Second},
		NormalizeUA: true,
	},
	PostureParanoid: {
		Name:        PostureParanoid,
		Label:       "paranoid — very slow pacing + per-engagement call ceiling + UA normalization",
		Governor:    governor.Config{MinInterval: 15 * time.Second, Jitter: 10 * time.Second, MaxCallsPerEngagement: 500},
		NormalizeUA: true,
	},
}

// PostureFor resolves a preset by name (case-insensitive). The bool is false for
// an unknown name; callers that want a safe fallback use the returned off Posture.
func PostureFor(name string) (Posture, bool) {
	p, ok := postures[strings.ToLower(strings.TrimSpace(name))]
	if !ok {
		return postures[PostureOff], false
	}
	return p, true
}

// Postures lists the preset names in increasing strictness.
func Postures() []string {
	return []string{PostureOff, PostureNormal, PostureStealth, PostureParanoid}
}

// ResolveGlobal returns the global posture from HARNESS_OPSEC. The bool is true
// whenever the env var is set (even to an unknown value, which resolves to off)
// so a global setting always supersedes a per-role posture.
func ResolveGlobal() (Posture, bool) {
	name := strings.TrimSpace(os.Getenv(EnvOpsec))
	if name == "" {
		return postures[PostureOff], false
	}
	p, _ := PostureFor(name) // unknown → off, but still "set" (supersedes)
	return p, true
}

// ConfiguredUA is the User-Agent to inject under a normalizing posture.
func ConfiguredUA() string {
	if v := strings.TrimSpace(os.Getenv(EnvUserAgent)); v != "" {
		return v
	}
	return defaultUserAgent
}

// ctxUAKey carries the resolved User-Agent to inject for a connection whose
// posture normalizes it. Empty / absent means "do not inject".
type ctxUAKey struct{}

// WithUserAgent binds the User-Agent to inject onto the context.
func WithUserAgent(ctx context.Context, ua string) context.Context {
	return context.WithValue(ctx, ctxUAKey{}, ua)
}

// UAFromContext returns the context-bound User-Agent, or "".
func UAFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	if ua, ok := ctx.Value(ctxUAKey{}).(string); ok {
		return ua
	}
	return ""
}

// EffectiveUserAgent resolves the User-Agent to inject for a call: the global
// HARNESS_OPSEC posture supersedes the context-bound (per-role) one.
func EffectiveUserAgent(ctx context.Context) string {
	if gp, ok := ResolveGlobal(); ok {
		if gp.NormalizeUA {
			return ConfiguredUA()
		}
		return "" // a global posture that does not normalize supersedes the role
	}
	return UAFromContext(ctx)
}
