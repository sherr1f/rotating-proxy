package headers

import (
	"net/http"
	"strings"
	"testing"
)

// T-HDR-10
func TestCompile_UnknownTemplateVar(t *testing.T) {
	t.Run("all_five_runtime_vars_compile", func(t *testing.T) {
		for _, v := range []string{"request_id", "client_host", "client_ip", "client_proto", "upstream_host"} {
			t.Run(v, func(t *testing.T) {
				mustCompile(t, Request, Spec{Mode: Denylist, Set: map[string]string{"X-V": "${" + v + "}"}})
				mustCompile(t, Response, Spec{Mode: Denylist, Add: map[string]string{"X-V": "pre-${" + v + "}-post"}})
			})
		}
	})

	t.Run("all_five_in_one_value", func(t *testing.T) {
		mustCompile(t, Request, Spec{Mode: Denylist, Set: map[string]string{
			"X-All": "${request_id}/${client_host}/${client_ip}/${client_proto}/${upstream_host}",
		}})
	})

	bad := map[string]string{
		"unknown_name":        "${nope}",
		"unknown_among_known": "${request_id}-${nope}",
		"empty_name":          "${}",
		"typo_case":           "${Request_ID}",
		"whitespace":          "${ request_id }",
		"unterminated":        "${request_id",
		"unterminated_empty":  "${",
		"nested":              "${${request_id}}",
		"env_at_compile_time": "${env:SECRET}",
	}
	for name, value := range bad {
		t.Run("rejects_"+name, func(t *testing.T) {
			if _, err := Compile(Request, Spec{Mode: Denylist, Set: map[string]string{"X-Bad": value}}); err == nil {
				t.Errorf("Compile accepted set value %q, want error", value)
			}
			if _, err := Compile(Response, Spec{Mode: Denylist, Add: map[string]string{"X-Bad": value}}); err == nil {
				t.Errorf("Compile accepted add value %q, want error", value)
			}
		})
	}

	t.Run("error_names_the_header_and_the_variable", func(t *testing.T) {
		_, err := Compile(Request, Spec{Mode: Denylist, Set: map[string]string{"X-Trace": "${nope}"}})
		if err == nil {
			t.Fatal("Compile accepted ${nope}, want error")
		}
		if !strings.Contains(err.Error(), "X-Trace") || !strings.Contains(err.Error(), "nope") {
			t.Errorf("error %q should name both the header and the unknown variable", err)
		}
	})

	t.Run("literal_dollar_without_brace_is_fine", func(t *testing.T) {
		for _, v := range []string{"$", "100$", "$path", "a$b", "$$", "}", "{request_id}"} {
			if _, err := Compile(Request, Spec{Mode: Denylist, Set: map[string]string{"X-Lit": v}}); err != nil {
				t.Errorf("Compile rejected literal value %q: %v", v, err)
			}
		}
	})
}

// T-HDR-11
func TestApply_TemplateExpansion(t *testing.T) {
	full := Vars{
		RequestID:    "01HRID",
		ClientHost:   "app.example.com",
		ClientIP:     "203.0.113.7",
		ClientProto:  "https",
		UpstreamHost: "upstream.internal",
	}

	tests := []struct {
		name  string
		value string
		vars  Vars
		want  string
	}{
		{"request_id", "${request_id}", full, "01HRID"},
		{"client_host", "${client_host}", full, "app.example.com"},
		{"client_ip", "${client_ip}", full, "203.0.113.7"},
		{"client_proto", "${client_proto}", full, "https"},
		{"upstream_host", "${upstream_host}", full, "upstream.internal"},
		{"literal_only", "CustomProxy/1.0", full, "CustomProxy/1.0"},
		{"empty_value", "", full, ""},
		{"prefix_and_suffix", "rid=${request_id};", full, "rid=01HRID;"},
		{"two_vars", "${client_ip}:${client_proto}", full, "203.0.113.7:https"},
		{"repeated_var", "${request_id}-${request_id}", full, "01HRID-01HRID"},
		{"all_five", "${request_id}|${client_host}|${client_ip}|${client_proto}|${upstream_host}", full,
			"01HRID|app.example.com|203.0.113.7|https|upstream.internal"},
		{"literal_dollar_preserved", "cost$5 ${request_id}", full, "cost$5 01HRID"},
		{"empty_var_yields_empty_not_the_literal", "${request_id}", Vars{}, ""},
		{"empty_var_inside_text", "[${client_ip}]", Vars{}, "[]"},
		{"partially_empty_vars", "${client_host}/${client_proto}", Vars{ClientProto: "http"}, "/http"},
	}

	for _, tc := range tests {
		t.Run("set_"+tc.name, func(t *testing.T) {
			p := mustCompile(t, Request, Spec{Mode: Denylist, Set: map[string]string{"X-T": tc.value}})
			h := hdr("X-T", "client")
			p.Apply(h, tc.vars)
			wantHeader(t, h, hdr("X-T", tc.want))
		})
		t.Run("add_"+tc.name, func(t *testing.T) {
			p := mustCompile(t, Request, Spec{Mode: Denylist, Add: map[string]string{"X-T": tc.value}})
			h := http.Header{}
			p.Apply(h, tc.vars)
			wantHeader(t, h, hdr("X-T", tc.want))
		})
	}

	t.Run("one_policy_expands_per_call", func(t *testing.T) {
		p := mustCompile(t, Response, Spec{Mode: Denylist, Set: map[string]string{"X-Rid": "${request_id}"}})
		for _, rid := range []string{"a", "b", ""} {
			h := http.Header{}
			p.Apply(h, Vars{RequestID: rid})
			if got := h.Get("X-Rid"); got != rid {
				t.Errorf("X-Rid = %q, want %q", got, rid)
			}
		}
	})

	t.Run("an_absent_header_is_created_by_set", func(t *testing.T) {
		p := mustCompile(t, Request, Spec{Mode: Denylist, Set: map[string]string{"X-Trace": "${request_id}"}})
		h := http.Header{}
		p.Apply(h, Vars{RequestID: "rid"})
		wantHeader(t, h, hdr("X-Trace", "rid"))
	})
}

// TestExpandEnv_EnvOnly covers the config-load half of §5.7: ExpandEnv resolves
// ${env:…} and leaves every runtime variable for Compile.
func TestExpandEnv_EnvOnly(t *testing.T) {
	env := map[string]string{
		"SECRET":  "s3cr3t",
		"EMPTY":   "",
		"TOKEN_1": "abc",
	}
	lookup := func(k string) (string, bool) {
		v, ok := env[k]
		return v, ok
	}

	ok := []struct {
		name, in, want string
	}{
		{"plain_value", "CustomProxy/1.0", "CustomProxy/1.0"},
		{"empty_value", "", ""},
		{"single_ref", "${env:SECRET}", "s3cr3t"},
		{"ref_with_text", "Bearer ${env:SECRET}", "Bearer s3cr3t"},
		{"two_refs", "${env:SECRET}/${env:TOKEN_1}", "s3cr3t/abc"},
		{"underscore_and_digits", "${env:TOKEN_1}", "abc"},
		{"runtime_var_passes_through", "${request_id}", "${request_id}"},
		{"unknown_var_passes_through", "${nope}", "${nope}"},
		{"mixed_runtime_and_env", "${request_id}-${env:SECRET}", "${request_id}-s3cr3t"},
		{"literal_dollar_passes_through", "cost$5", "cost$5"},
		{"lone_dollar_passes_through", "$", "$"},
		{"unterminated_runtime_var_passes_through", "${request_id", "${request_id"},
		{"env_lookalike_is_not_touched", "${environment:X}", "${environment:X}"},
	}
	for _, tc := range ok {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ExpandEnv(tc.in, lookup)
			if err != nil {
				t.Fatalf("ExpandEnv(%q) = error %v, want nil", tc.in, err)
			}
			if got != tc.want {
				t.Errorf("ExpandEnv(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}

	bad := map[string]string{
		"missing_var":       "${env:ABSENT}",
		"empty_var":         "${env:EMPTY}",
		"missing_among_ok":  "${env:SECRET}${env:ABSENT}",
		"empty_name":        "${env:}",
		"name_with_space":   "${env:A B}",
		"name_with_dash":    "${env:A-B}",
		"leading_digit":     "${env:1BAD}",
		"unterminated_env":  "${env:SECRET",
		"nested_brace_name": "${env:${SECRET}}",
	}
	for name, in := range bad {
		t.Run("rejects_"+name, func(t *testing.T) {
			if _, err := ExpandEnv(in, lookup); err == nil {
				t.Errorf("ExpandEnv(%q) = nil error, want error", in)
			}
		})
	}

	t.Run("expanded_value_then_compiles", func(t *testing.T) {
		got, err := ExpandEnv("${env:SECRET}:${request_id}", lookup)
		if err != nil {
			t.Fatalf("ExpandEnv: %v", err)
		}
		p := mustCompile(t, Request, Spec{Mode: Denylist, Set: map[string]string{"X-Auth": got}})
		h := http.Header{}
		p.Apply(h, Vars{RequestID: "rid"})
		wantHeader(t, h, hdr("X-Auth", "s3cr3t:rid"))
	})
}
