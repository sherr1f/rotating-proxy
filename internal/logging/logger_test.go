package logging

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"
	"testing"
)

// T-LOG-01
func TestLogger_RedactsConfiguredHeaders(t *testing.T) {
	redact := map[string]bool{
		"authorization": true,
		"Cookie":        true,
		"X-API-KEY":     true,
		"X-Off":         false,
	}

	header := http.Header{
		"Authorization":   []string{"Bearer super-secret-token"},
		"Cookie":          []string{"session=abc123"},
		"X-Api-Key":       []string{"key-9999"},
		"X-Off":           []string{"visible"},
		"Accept":          []string{"application/json"},
		"Accept-Encoding": []string{"gzip", "br"},
	}

	t.Run("masks_case_insensitively_and_keeps_the_rest", func(t *testing.T) {
		attrs := RedactHeaders(header, redact)
		got := make(map[string]string, len(attrs))
		for _, a := range attrs {
			got[a.Key] = a.Value.String()
		}

		for _, name := range []string{"Authorization", "Cookie", "X-Api-Key"} {
			if got[name] != redactedPlaceholder {
				t.Errorf("%s = %q, want %q", name, got[name], redactedPlaceholder)
			}
		}
		if got["Accept"] != "application/json" {
			t.Errorf("Accept = %q", got["Accept"])
		}
		if got["X-Off"] != "visible" {
			t.Errorf("a header mapped to false must not be redacted, got %q", got["X-Off"])
		}
		if got["Accept-Encoding"] != "gzip, br" {
			t.Errorf("Accept-Encoding = %q, want the values joined", got["Accept-Encoding"])
		}
		if len(attrs) != len(header) {
			t.Errorf("got %d attrs, want %d: a redacted header must still be reported as present", len(attrs), len(header))
		}
	})

	t.Run("no_secret_value_survives", func(t *testing.T) {
		var sb strings.Builder
		for _, a := range RedactHeaders(header, redact) {
			sb.WriteString(a.Key)
			sb.WriteString("=")
			sb.WriteString(a.Value.String())
			sb.WriteString(" ")
		}
		for _, secret := range []string{"super-secret-token", "session=abc123", "key-9999"} {
			if strings.Contains(sb.String(), secret) {
				t.Errorf("redacted value %q leaked into %q", secret, sb.String())
			}
		}
	})

	t.Run("deterministic_order", func(t *testing.T) {
		first := RedactHeaders(header, redact)
		for i := 0; i < 20; i++ {
			next := RedactHeaders(header, redact)
			for j := range first {
				if first[j].Key != next[j].Key {
					t.Fatalf("attribute order is not stable: %v vs %v", first[j].Key, next[j].Key)
				}
			}
		}
	})

	t.Run("empty_inputs", func(t *testing.T) {
		if got := RedactHeaders(nil, redact); got != nil {
			t.Errorf("RedactHeaders(nil) = %v, want nil", got)
		}
		attrs := RedactHeaders(header, nil)
		if len(attrs) != len(header) {
			t.Fatalf("got %d attrs", len(attrs))
		}
		for _, a := range attrs {
			if a.Value.String() == redactedPlaceholder {
				t.Errorf("nothing may be redacted with an empty redact set, got %v", a)
			}
		}
	})

	t.Run("handler_also_redacts_logged_attributes", func(t *testing.T) {
		var buf bytes.Buffer
		log, err := New(&buf, "info", "json", []string{"Authorization", "X-Api-Key"})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		log.Info("req", "Authorization", "Bearer super-secret-token", "accept", "application/json")
		log.Info("grouped", slog.Group("headers", slog.String("x-api-key", "key-9999")))

		out := buf.String()
		if strings.Contains(out, "super-secret-token") || strings.Contains(out, "key-9999") {
			t.Errorf("a redacted value reached the output:\n%s", out)
		}
		if strings.Count(out, redactedPlaceholder) != 2 {
			t.Errorf("want two redacted attributes, got:\n%s", out)
		}
		if !strings.Contains(out, "application/json") {
			t.Errorf("a non-redacted attribute was dropped:\n%s", out)
		}
	})

	t.Run("builtin_record_keys_are_not_redacted", func(t *testing.T) {
		var buf bytes.Buffer
		log, err := New(&buf, "info", "json", []string{"msg", "level"})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		log.Info("hello")
		var rec map[string]any
		if err := json.Unmarshal(bytes.TrimSpace(buf.Bytes()), &rec); err != nil {
			t.Fatalf("output is not JSON: %v (%s)", err, buf.String())
		}
		if rec["msg"] != "hello" || rec["level"] != "INFO" {
			t.Errorf("record keys must survive redaction: %v", rec)
		}
	})
}

// T-LOG-02
func TestLogger_FormatAndLevel(t *testing.T) {
	t.Run("json_format", func(t *testing.T) {
		var buf bytes.Buffer
		log, err := New(&buf, "info", "json", nil)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		log.Info("hello", "upstream", "api", "status", 200)

		var rec map[string]any
		if err := json.Unmarshal(bytes.TrimSpace(buf.Bytes()), &rec); err != nil {
			t.Fatalf("output is not JSON: %v (%s)", err, buf.String())
		}
		if rec["msg"] != "hello" || rec["upstream"] != "api" || rec["status"] != float64(200) {
			t.Errorf("record = %v", rec)
		}
		if _, ok := rec["time"]; !ok {
			t.Error("record has no time")
		}
	})

	t.Run("text_format", func(t *testing.T) {
		var buf bytes.Buffer
		log, err := New(&buf, "info", "text", nil)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		log.Info("hello", "upstream", "api")

		out := buf.String()
		if json.Valid(bytes.TrimSpace(buf.Bytes())) {
			t.Errorf("text format produced JSON: %s", out)
		}
		if !strings.Contains(out, `msg=hello`) || !strings.Contains(out, "upstream=api") {
			t.Errorf("text output = %q", out)
		}
	})

	t.Run("case_insensitive_names", func(t *testing.T) {
		if _, err := New(&bytes.Buffer{}, "INFO", "JSON", nil); err != nil {
			t.Errorf("level and format names must be case-insensitive: %v", err)
		}
	})

	levels := []struct {
		name    string
		level   string
		enabled slog.Level
	}{
		{name: "debug", level: "debug", enabled: slog.LevelDebug},
		{name: "info", level: "info", enabled: slog.LevelInfo},
		{name: "warn", level: "warn", enabled: slog.LevelWarn},
		{name: "warning_alias", level: "warning", enabled: slog.LevelWarn},
		{name: "error", level: "error", enabled: slog.LevelError},
	}
	for _, tc := range levels {
		t.Run("level_"+tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			log, err := New(&buf, tc.level, "json", nil)
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			log.Debug("dbg")
			log.Info("inf")
			log.Warn("wrn")
			log.Error("err")

			out := buf.String()
			for _, m := range []struct {
				msg string
				at  slog.Level
			}{
				{"dbg", slog.LevelDebug},
				{"inf", slog.LevelInfo},
				{"wrn", slog.LevelWarn},
				{"err", slog.LevelError},
			} {
				want := m.at >= tc.enabled
				if got := strings.Contains(out, `"msg":"`+m.msg+`"`); got != want {
					t.Errorf("message %q emitted=%v, want %v at level %q\n%s", m.msg, got, want, tc.level, out)
				}
			}
			if log.Enabled(nil, tc.enabled-1) {
				t.Errorf("logger reports a level below %v as enabled", tc.enabled)
			}
		})
	}

	bad := []struct {
		name   string
		level  string
		format string
		redact []string
		nilW   bool
	}{
		{name: "unknown_level", level: "verbose", format: "json"},
		{name: "empty_level", level: "", format: "json"},
		{name: "unknown_format", level: "info", format: "xml"},
		{name: "empty_format", level: "info", format: ""},
		{name: "empty_redact_name", level: "info", format: "json", redact: []string{"Authorization", "  "}},
		{name: "nil_writer", level: "info", format: "json", nilW: true},
	}
	for _, tc := range bad {
		t.Run("rejects_"+tc.name, func(t *testing.T) {
			var w *bytes.Buffer
			if !tc.nilW {
				w = &bytes.Buffer{}
			}
			var log *slog.Logger
			var err error
			if tc.nilW {
				log, err = New(nil, tc.level, tc.format, tc.redact)
			} else {
				log, err = New(w, tc.level, tc.format, tc.redact)
			}
			if err == nil {
				t.Fatalf("want an error, got logger %v", log)
			}
			if log != nil {
				t.Errorf("a failed New must not return a logger")
			}
			if !strings.HasPrefix(err.Error(), "logging: ") {
				t.Errorf("error %q is not attributed to the package", err)
			}
		})
	}
}
