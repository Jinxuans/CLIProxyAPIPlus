package config

// plusV8Roots lists the fork-only top-level configuration sections. They have no
// v8 counterpart and stay at the root in both the legacy and the v8 layout, so
// v8 validation must accept them and v8 migration must not archive them.
var plusV8Roots = []string{
	"incognito-browser",
	"kiro",
	"kiro-fingerprint",
	"kiro-preferred-endpoint",
	"kiro-rate-limit",
	"kiro-system-prompt-inject-enable",
	"kiro-truncation-detector-enable",
	"kiro-extract-thinking-tag-enable",
}
