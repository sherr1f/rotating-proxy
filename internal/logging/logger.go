// Package logging builds the process-wide structured logger and the header
// redaction used by the access log (spec §10.3).
//
// Redaction is enforced in two places on purpose: RedactHeaders is what the
// access log calls to turn an http.Header into attributes, and the handler
// returned by New additionally rewrites any attribute whose key names a
// redacted header, wherever it appears in the record. A value listed in
// logging.redact_headers therefore cannot reach the output even if some other
// call site logs it by hand.
package logging

import (
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"sort"
	"strings"
)

// redactedPlaceholder replaces every redacted header value (§10.3).
const redactedPlaceholder = "[redacted]"

// New builds a logger writing to w.
//
// level is one of debug, info, warn, error and format is json or text, both
// case-insensitively; anything else — including the empty string — is an
// error, because a misconfigured logger must not silently downgrade to a
// default and hide what the operator asked to see.
//
// redact holds header names (as in logging.redact_headers). Matching is
// case-insensitive; the values of matching attributes are replaced with
// "[redacted]" before the handler formats them.
func New(w io.Writer, level, format string, redact []string) (*slog.Logger, error) {
	if w == nil {
		return nil, fmt.Errorf("logging: nil writer")
	}

	lvl, err := parseLevel(level)
	if err != nil {
		return nil, err
	}

	set := make(map[string]bool, len(redact))
	for _, name := range redact {
		trimmed := strings.TrimSpace(name)
		if trimmed == "" {
			return nil, fmt.Errorf("logging: redact_headers contains an empty header name")
		}
		set[strings.ToLower(trimmed)] = true
	}

	opts := &slog.HandlerOptions{Level: lvl}
	if len(set) > 0 {
		opts.ReplaceAttr = func(groups []string, a slog.Attr) slog.Attr {
			if len(groups) == 0 {
				// Never shadow the built-in record keys: a header could
				// legitimately be called "level" or "msg".
				switch a.Key {
				case slog.TimeKey, slog.LevelKey, slog.MessageKey, slog.SourceKey:
					return a
				}
			}
			if set[strings.ToLower(a.Key)] {
				return slog.String(a.Key, redactedPlaceholder)
			}
			return a
		}
	}

	var h slog.Handler
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "json":
		h = slog.NewJSONHandler(w, opts)
	case "text":
		h = slog.NewTextHandler(w, opts)
	default:
		return nil, fmt.Errorf("logging: unknown format %q (want json or text)", format)
	}
	return slog.New(h), nil
}

// parseLevel maps a configured level name onto a slog.Level.
func parseLevel(level string) (slog.Level, error) {
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "debug":
		return slog.LevelDebug, nil
	case "info":
		return slog.LevelInfo, nil
	case "warn", "warning":
		return slog.LevelWarn, nil
	case "error":
		return slog.LevelError, nil
	}
	return 0, fmt.Errorf("logging: unknown level %q (want debug, info, warn or error)", level)
}

// RedactHeaders turns h into log attributes, replacing the value of every
// header named in redact with "[redacted]" (§10.3).
//
// Matching is case-insensitive in both directions: the keys of redact may be
// written in any spelling, and h's canonical keys are compared folded. A
// redacted header still appears in the output — the operator needs to know it
// was present — but its value never does, not even its length. Multi-valued
// headers are joined with ", "; the result is sorted by name so a log line is
// reproducible.
func RedactHeaders(h http.Header, redact map[string]bool) []slog.Attr {
	if len(h) == 0 {
		return nil
	}
	// Folded once per call rather than per header: callers build the map from
	// config and the header count is small.
	folded := make(map[string]bool, len(redact))
	for name, on := range redact {
		if on {
			folded[strings.ToLower(name)] = true
		}
	}

	names := make([]string, 0, len(h))
	for name := range h {
		names = append(names, name)
	}
	sort.Strings(names)

	attrs := make([]slog.Attr, 0, len(names))
	for _, name := range names {
		if folded[strings.ToLower(name)] {
			attrs = append(attrs, slog.String(name, redactedPlaceholder))
			continue
		}
		attrs = append(attrs, slog.String(name, strings.Join(h[name], ", ")))
	}
	return attrs
}
