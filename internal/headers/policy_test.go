package headers

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
)

// dirName names a direction for subtest names. The package deliberately
// exports no String method (§11.1 fixes the exported API), so the test
// supplies its own.
func dirName(d Direction) string {
	if d == Response {
		return "response"
	}
	return "request"
}

// hdr builds a header from name/value pairs, preserving duplicates in order.
func hdr(pairs ...string) http.Header {
	if len(pairs)%2 != 0 {
		panic("hdr: odd number of arguments")
	}
	h := http.Header{}
	for i := 0; i < len(pairs); i += 2 {
		h.Add(pairs[i], pairs[i+1])
	}
	return h
}

// mustCompile compiles a spec that the test expects to be valid.
func mustCompile(t *testing.T, dir Direction, s Spec) *Policy {
	t.Helper()
	p, err := Compile(dir, s)
	if err != nil {
		t.Fatalf("Compile(%s, %+v) = error %v, want nil", dirName(dir), s, err)
	}
	if p == nil {
		t.Fatalf("Compile(%s, %+v) returned a nil policy with a nil error", dirName(dir), s)
	}
	return p
}

// wantHeader asserts that got equals want exactly, including value order and
// the absence of any extra header.
func wantHeader(t *testing.T, got http.Header, want http.Header) {
	t.Helper()
	for name, wantVals := range want {
		gotVals, ok := got[name]
		if !ok {
			t.Errorf("header %q missing, want %q", name, wantVals)
			continue
		}
		if !slices.Equal(gotVals, wantVals) {
			t.Errorf("header %q = %q, want %q", name, gotVals, wantVals)
		}
	}
	for name, gotVals := range got {
		if _, ok := want[name]; !ok {
			t.Errorf("unexpected header %q = %q", name, gotVals)
		}
	}
}

// exemptSpecNames is the §5.3 exempt set written out literally, so the test
// checks the specification rather than the package's own table.
var exemptSpecNames = []string{
	"Host", "Content-Length", "Transfer-Encoding", "Connection", "Keep-Alive",
	"Upgrade", "TE", "Trailer", "Proxy-Authenticate", "Proxy-Authorization",
	"Proxy-Connection", "Expect", "Content-Encoding",
	"Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "Via",
	"Cookie", "Set-Cookie", "X-Request-Id", "X-Proxy-Auth",
	"Sec-WebSocket-Key", "Sec-WebSocket-Accept", "Sec-WebSocket-Version",
	"Sec-WebSocket-Protocol", "Sec-WebSocket-Extensions",
}

// implicitPassSpecNames is the §5.4 implicit-pass set written out literally.
var implicitPassSpecNames = map[Direction][]string{
	Request: {
		"Content-Type", "Range", "If-Match", "If-None-Match",
		"If-Modified-Since", "If-Unmodified-Since", "If-Range",
	},
	Response: {
		"Content-Type", "Content-Range", "Accept-Ranges", "ETag",
		"Last-Modified", "Date", "Location", "Vary", "Cache-Control",
		"Expires", "Retry-After",
	},
}

// T-HDR-01
func TestApply_OrderOfOperations(t *testing.T) {
	tests := []struct {
		name string
		dir  Direction
		spec Spec
		in   http.Header
		vars Vars
		want http.Header
	}{
		{
			name: "set_beats_client_value",
			spec: Spec{Mode: Denylist, Set: map[string]string{"X-Trace": "admin"}},
			in:   hdr("X-Trace", "client"),
			want: hdr("X-Trace", "admin"),
		},
		{
			name: "add_appends_to_a_set_value",
			spec: Spec{
				Mode: Denylist,
				Set:  map[string]string{"X-Trace": "first"},
				Add:  map[string]string{"X-Trace": "second"},
			},
			in:   hdr("X-Trace", "client"),
			want: hdr("X-Trace", "first", "X-Trace", "second"),
		},
		{
			name: "remove_beats_pass",
			spec: Spec{
				Mode:   Allowlist,
				Pass:   []string{"X-Keep", "X-Drop"},
				Remove: []string{"X-Drop"},
			},
			in:   hdr("X-Keep", "k", "X-Drop", "d", "X-Unlisted", "u"),
			want: hdr("X-Keep", "k"),
		},
		{
			name: "remove_runs_before_set",
			spec: Spec{
				Mode:   Denylist,
				Remove: []string{"X-Foo"},
				Set:    map[string]string{"X-Foo": "fresh"},
			},
			in:   hdr("X-Foo", "stale", "X-Foo", "stale2"),
			want: hdr("X-Foo", "fresh"),
		},
		{
			name: "mode_filter_runs_before_remove_set_and_add",
			spec: Spec{
				Mode:   Allowlist,
				Pass:   []string{"X-Keep"},
				Remove: []string{"X-Keep"},
				Set:    map[string]string{"X-Set": "s"},
				Add:    map[string]string{"X-Add": "a"},
			},
			// X-Set and X-Add survive the filter (they are keys of set/add),
			// but set replaces and add appends to what survived.
			in:   hdr("X-Keep", "k", "X-Set", "client", "X-Add", "client", "X-Gone", "g"),
			want: hdr("X-Set", "s", "X-Add", "client", "X-Add", "a"),
		},
		{
			name: "all_four_stages_in_order",
			dir:  Response,
			spec: Spec{
				Mode:   Allowlist,
				Pass:   []string{"X-Pass", "X-Doomed"},
				Remove: []string{"X-Doomed"},
				Set:    map[string]string{"X-Stamp": "${request_id}"},
				Add:    map[string]string{"X-Stamp": "extra"},
			},
			in: hdr(
				"X-Pass", "p",
				"X-Doomed", "d",
				"X-Stamp", "client",
				"X-Unlisted", "u",
				"Content-Type", "text/plain", // implicit pass for the response
			),
			vars: Vars{RequestID: "rid-1"},
			want: hdr(
				"X-Pass", "p",
				"X-Stamp", "rid-1",
				"X-Stamp", "extra",
				"Content-Type", "text/plain",
			),
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p := mustCompile(t, tc.dir, tc.spec)
			p.Apply(tc.in, tc.vars)
			wantHeader(t, tc.in, tc.want)
		})
	}
}

// T-HDR-02
func TestApply_DenylistMode(t *testing.T) {
	tests := []struct {
		name string
		spec Spec
		in   http.Header
		want http.Header
	}{
		{
			name: "unlisted_headers_survive",
			spec: Spec{Mode: Denylist, Remove: []string{"X-Debug"}},
			in:   hdr("X-Debug", "1", "X-Other", "2", "Accept", "*/*"),
			want: hdr("X-Other", "2", "Accept", "*/*"),
		},
		{
			name: "pass_is_inert_header_not_in_pass_still_survives",
			spec: Spec{Mode: Denylist, Pass: []string{"Accept"}},
			in:   hdr("Accept", "*/*", "X-Other", "2"),
			want: hdr("Accept", "*/*", "X-Other", "2"),
		},
		{
			name: "pass_does_not_protect_from_remove",
			spec: Spec{Mode: Denylist, Pass: []string{"X-Debug"}, Remove: []string{"X-Debug"}},
			in:   hdr("X-Debug", "1", "X-Other", "2"),
			want: hdr("X-Other", "2"),
		},
		{
			name: "empty_spec_is_a_no_op",
			spec: Spec{Mode: Denylist},
			in:   hdr("X-A", "1", "X-B", "2", "X-B", "3"),
			want: hdr("X-A", "1", "X-B", "2", "X-B", "3"),
		},
		{
			name: "exempt_headers_are_untouched",
			spec: Spec{Mode: Denylist, Remove: []string{"X-Debug"}},
			in:   hdr("Connection", "Upgrade", "Upgrade", "websocket", "X-Request-Id", "rid"),
			want: hdr("Connection", "Upgrade", "Upgrade", "websocket", "X-Request-Id", "rid"),
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p := mustCompile(t, Request, tc.spec)
			if got := p.Mode(); got != Denylist {
				t.Errorf("Mode() = %v, want %v", got, Denylist)
			}
			p.Apply(tc.in, Vars{})
			wantHeader(t, tc.in, tc.want)
		})
	}
}

// T-HDR-03
func TestApply_AllowlistMode(t *testing.T) {
	tests := []struct {
		name string
		spec Spec
		in   http.Header
		want http.Header
	}{
		{
			name: "unlisted_headers_are_dropped",
			spec: Spec{Mode: Allowlist, Pass: []string{"Accept"}},
			in:   hdr("Accept", "*/*", "X-Debug", "1", "Accept-Encoding", "gzip"),
			want: hdr("Accept", "*/*"),
		},
		{
			name: "names_in_pass_survive_with_all_their_values",
			spec: Spec{Mode: Allowlist, Pass: []string{"X-Multi"}},
			in:   hdr("X-Multi", "a", "X-Multi", "b", "X-Gone", "g"),
			want: hdr("X-Multi", "a", "X-Multi", "b"),
		},
		{
			name: "names_in_set_survive_and_are_replaced",
			spec: Spec{Mode: Allowlist, Set: map[string]string{"X-Set": "v"}},
			in:   hdr("X-Set", "client", "X-Gone", "g"),
			want: hdr("X-Set", "v"),
		},
		{
			name: "names_in_add_survive_and_are_appended_to",
			spec: Spec{Mode: Allowlist, Add: map[string]string{"X-Add": "v"}},
			in:   hdr("X-Add", "client", "X-Gone", "g"),
			want: hdr("X-Add", "client", "X-Add", "v"),
		},
		{
			name: "empty_pass_drops_everything_not_protected",
			spec: Spec{Mode: Allowlist},
			in:   hdr("X-A", "1", "Accept", "*/*"),
			want: http.Header{},
		},
		{
			name: "exempt_headers_survive_an_empty_allowlist",
			spec: Spec{Mode: Allowlist},
			in:   hdr("Connection", "Upgrade", "Upgrade", "websocket", "X-Request-Id", "rid", "X-Gone", "g"),
			want: hdr("Connection", "Upgrade", "Upgrade", "websocket", "X-Request-Id", "rid"),
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p := mustCompile(t, Request, tc.spec)
			if got := p.Mode(); got != Allowlist {
				t.Errorf("Mode() = %v, want %v", got, Allowlist)
			}
			p.Apply(tc.in, Vars{})
			wantHeader(t, tc.in, tc.want)
		})
	}
}

// T-HDR-04
func TestApply_ImplicitPassSurvivesAllowlist(t *testing.T) {
	for _, dir := range []Direction{Request, Response} {
		for _, name := range implicitPassSpecNames[dir] {
			t.Run(fmt.Sprintf("%s_%s_survives", dirName(dir), name), func(t *testing.T) {
				p := mustCompile(t, dir, Spec{Mode: Allowlist})
				h := hdr(name, "value", "X-Unlisted", "gone")
				p.Apply(h, Vars{})
				wantHeader(t, h, hdr(name, "value"))
			})
		}
	}

	// Direction sensitivity: a name that is implicit-pass for one direction is
	// not for the other.
	crossed := []struct {
		dir  Direction
		name string
	}{
		{Response, "Range"},
		{Response, "If-None-Match"},
		{Request, "ETag"},
		{Request, "Location"},
		{Request, "Retry-After"},
	}
	for _, tc := range crossed {
		t.Run(fmt.Sprintf("%s_%s_is_dropped", dirName(tc.dir), tc.name), func(t *testing.T) {
			p := mustCompile(t, tc.dir, Spec{Mode: Allowlist})
			h := hdr(tc.name, "value")
			p.Apply(h, Vars{})
			wantHeader(t, h, http.Header{})
		})
	}

	// Accept-Encoding is deliberately not implicit-pass in either direction.
	for _, dir := range []Direction{Request, Response} {
		t.Run(fmt.Sprintf("%s_accept_encoding_is_not_implicit", dirName(dir)), func(t *testing.T) {
			p := mustCompile(t, dir, Spec{Mode: Allowlist})
			h := hdr("Accept-Encoding", "gzip")
			p.Apply(h, Vars{})
			wantHeader(t, h, http.Header{})
		})
	}

	// Config may still remove an implicit-pass header (§5.4): it is not exempt.
	t.Run("implicit_pass_can_still_be_removed", func(t *testing.T) {
		p := mustCompile(t, Request, Spec{Mode: Allowlist, Remove: []string{"Content-Type"}})
		h := hdr("Content-Type", "application/json", "Range", "bytes=0-1")
		p.Apply(h, Vars{})
		wantHeader(t, h, hdr("Range", "bytes=0-1"))
	})
}

// T-HDR-05
func TestApply_CanonicalisationCaseInsensitive(t *testing.T) {
	spellings := []string{"x-debug", "X-DEBUG", "X-Debug", "x-DeBuG"}

	for _, cfgName := range spellings {
		for _, hdrName := range spellings {
			t.Run("remove_cfg_"+cfgName+"_header_"+hdrName, func(t *testing.T) {
				p := mustCompile(t, Request, Spec{Mode: Denylist, Remove: []string{cfgName}})
				h := hdr(hdrName, "1", "X-Keep", "2")
				p.Apply(h, Vars{})
				wantHeader(t, h, hdr("X-Keep", "2"))
			})
		}
	}

	t.Run("set_matches_any_spelling", func(t *testing.T) {
		p := mustCompile(t, Request, Spec{Mode: Denylist, Set: map[string]string{"x-DEBUG": "one"}})
		h := hdr("X-debug", "client")
		p.Apply(h, Vars{})
		wantHeader(t, h, hdr("X-Debug", "one"))
		if got := h.Get("x-debug"); got != "one" {
			t.Errorf("h.Get(\"x-debug\") = %q, want %q", got, "one")
		}
	})

	t.Run("allowlist_pass_matches_any_spelling", func(t *testing.T) {
		p := mustCompile(t, Request, Spec{Mode: Allowlist, Pass: []string{"X-DEBUG"}})
		h := hdr("x-debug", "1")
		p.Apply(h, Vars{})
		wantHeader(t, h, hdr("X-Debug", "1"))
	})

	t.Run("duplicate_spellings_in_one_list_are_rejected", func(t *testing.T) {
		if _, err := Compile(Request, Spec{Mode: Denylist, Remove: []string{"X-Debug", "x-debug"}}); err == nil {
			t.Fatal("Compile accepted the same name twice in remove, want error")
		}
		if _, err := Compile(Request, Spec{
			Mode: Denylist,
			Set:  map[string]string{"X-Debug": "a", "x-debug": "b"},
		}); err == nil {
			t.Fatal("Compile accepted the same name twice in set, want error")
		}
	})
}

// T-HDR-06
func TestApply_ExactNameMatchingOnly(t *testing.T) {
	ifNames := []string{"If-Match", "If-None-Match", "If-Modified-Since", "If-Unmodified-Since", "If-Range"}

	t.Run("literal_if_star_is_rejected_by_compile", func(t *testing.T) {
		for _, field := range []string{"remove", "pass", "set", "add"} {
			spec := Spec{Mode: Denylist}
			switch field {
			case "remove":
				spec.Remove = []string{"If-*"}
			case "pass":
				spec.Pass = []string{"If-*"}
			case "set":
				spec.Set = map[string]string{"If-*": "v"}
			case "add":
				spec.Add = map[string]string{"If-*": "v"}
			}
			if _, err := Compile(Request, spec); err == nil {
				t.Errorf("Compile accepted %q in %s, want error", "If-*", field)
			} else if !strings.Contains(err.Error(), "*") {
				t.Errorf("Compile error for %s = %v, want it to mention the offending '*'", field, err)
			}
		}
	})

	t.Run("literal_x_star_is_rejected_by_compile", func(t *testing.T) {
		if _, err := Compile(Request, Spec{Mode: Denylist, Remove: []string{"X-*"}}); err == nil {
			t.Fatal("Compile accepted \"X-*\" in remove, want error")
		}
		if _, err := Compile(Request, Spec{Mode: Allowlist, Pass: []string{"*"}}); err == nil {
			t.Fatal("Compile accepted \"*\" in pass, want error")
		}
	})

	t.Run("the_five_if_names_are_listed_individually", func(t *testing.T) {
		p := mustCompile(t, Request, Spec{Mode: Denylist, Remove: ifNames})
		h := http.Header{}
		for _, n := range ifNames {
			h.Set(n, "v")
		}
		h.Set("If-Something-Else", "v")
		h.Set("If", "v")
		p.Apply(h, Vars{})
		wantHeader(t, h, hdr("If-Something-Else", "v", "If", "v"))
	})

	t.Run("prefix_is_not_a_wildcard", func(t *testing.T) {
		p := mustCompile(t, Request, Spec{Mode: Denylist, Remove: []string{"X-Debug"}})
		h := hdr("X-Debug", "1", "X-Debug-Extra", "2", "X-Debugger", "3", "Pre-X-Debug", "4")
		p.Apply(h, Vars{})
		wantHeader(t, h, hdr("X-Debug-Extra", "2", "X-Debugger", "3", "Pre-X-Debug", "4"))
	})

	t.Run("allowlist_pass_is_not_a_prefix_match", func(t *testing.T) {
		p := mustCompile(t, Request, Spec{Mode: Allowlist, Pass: []string{"X-Debug"}})
		h := hdr("X-Debug", "1", "X-Debug-Extra", "2")
		p.Apply(h, Vars{})
		wantHeader(t, h, hdr("X-Debug", "1"))
	})
}

// T-HDR-07
func TestApply_MultiValueSetVsAdd(t *testing.T) {
	tests := []struct {
		name string
		spec Spec
		in   http.Header
		want http.Header
	}{
		{
			name: "set_collapses_many_values_to_one",
			spec: Spec{Mode: Denylist, Set: map[string]string{"X-Multi": "only"}},
			in:   hdr("X-Multi", "a", "X-Multi", "b", "X-Multi", "c"),
			want: hdr("X-Multi", "only"),
		},
		{
			name: "add_preserves_existing_order_and_appends_last",
			spec: Spec{Mode: Denylist, Add: map[string]string{"X-Multi": "d"}},
			in:   hdr("X-Multi", "a", "X-Multi", "b", "X-Multi", "c"),
			want: hdr("X-Multi", "a", "X-Multi", "b", "X-Multi", "c", "X-Multi", "d"),
		},
		{
			name: "add_creates_the_header_when_absent",
			spec: Spec{Mode: Denylist, Add: map[string]string{"X-New": "v"}},
			in:   hdr("X-Other", "1"),
			want: hdr("X-Other", "1", "X-New", "v"),
		},
		{
			name: "set_then_add_yields_exactly_two_values",
			spec: Spec{
				Mode: Denylist,
				Set:  map[string]string{"X-Multi": "s"},
				Add:  map[string]string{"X-Multi": "a"},
			},
			in:   hdr("X-Multi", "1", "X-Multi", "2", "X-Multi", "3"),
			want: hdr("X-Multi", "s", "X-Multi", "a"),
		},
		{
			name: "set_with_an_empty_value_keeps_one_empty_value",
			spec: Spec{Mode: Denylist, Set: map[string]string{"X-Multi": ""}},
			in:   hdr("X-Multi", "a", "X-Multi", "b"),
			want: hdr("X-Multi", ""),
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p := mustCompile(t, Request, tc.spec)
			p.Apply(tc.in, Vars{})
			wantHeader(t, tc.in, tc.want)
		})
	}
}

// T-HDR-08
func TestCompile_RejectsExempt(t *testing.T) {
	for _, name := range exemptSpecNames {
		for _, field := range []string{"remove", "set", "add", "pass"} {
			t.Run(name+"_in_"+field, func(t *testing.T) {
				for _, dir := range []Direction{Request, Response} {
					spec := Spec{Mode: Denylist}
					switch field {
					case "remove":
						spec.Remove = []string{name}
					case "pass":
						spec.Pass = []string{name}
					case "set":
						spec.Set = map[string]string{name: "v"}
					case "add":
						spec.Add = map[string]string{name: "v"}
					}
					p, err := Compile(dir, spec)
					if err == nil {
						t.Errorf("Compile(%s) accepted exempt header %q in %s, want error", dirName(dir), name, field)
					}
					if p != nil {
						t.Errorf("Compile(%s) returned a non-nil policy with %q in %s", dirName(dir), name, field)
					}
				}
			})
		}
		t.Run(name+"_lowercase_spelling", func(t *testing.T) {
			if _, err := Compile(Request, Spec{Mode: Denylist, Remove: []string{strings.ToLower(name)}}); err == nil {
				t.Errorf("Compile accepted exempt header %q in lower case, want error", name)
			}
		})
	}

	t.Run("non_exempt_name_is_accepted", func(t *testing.T) {
		mustCompile(t, Request, Spec{
			Mode:   Denylist,
			Remove: []string{"X-Debug"},
			Set:    map[string]string{"User-Agent": "CustomProxy/1.0"},
			Add:    map[string]string{"X-Trace": "t"},
		})
	})
}

// T-HDR-09
func TestCompile_RejectsInjection(t *testing.T) {
	badValues := map[string]string{
		"carriage_return":      "a\rb",
		"line_feed":            "a\nb",
		"crlf_header_forgery":  "a\r\nX-Injected: 1",
		"nul":                  "a\x00b",
		"trailing_crlf":        "value\r\n",
		"leading_line_feed":    "\nvalue",
		"nul_only":             "\x00",
		"crlf_inside_template": "${request_id}\r\nX-Evil: 1",
	}
	for name, value := range badValues {
		t.Run("value_"+name, func(t *testing.T) {
			if _, err := Compile(Request, Spec{Mode: Denylist, Set: map[string]string{"X-Bad": value}}); err == nil {
				t.Errorf("Compile accepted set value %q, want error", value)
			}
			if _, err := Compile(Request, Spec{Mode: Denylist, Add: map[string]string{"X-Bad": value}}); err == nil {
				t.Errorf("Compile accepted add value %q, want error", value)
			}
			if err := ValidateValue(value); err == nil {
				t.Errorf("ValidateValue(%q) = nil, want error", value)
			}
		})
	}

	badNames := map[string]string{
		"empty":           "",
		"space_inside":    "X Debug",
		"colon":           "X-Debug:",
		"line_feed":       "X-Debug\n",
		"carriage_return": "X-\rDebug",
		"nul":             "X-\x00Debug",
		"non_ascii":       "X-Dëbug",
		"trailing_space":  "X-Debug ",
		"slash":           "X/Debug",
		"at_sign":         "X@Debug",
		"brace":           "X-{Debug}",
		"wildcard":        "X-*",
	}
	for name, bad := range badNames {
		t.Run("name_"+name, func(t *testing.T) {
			if err := ValidateName(bad); err == nil {
				t.Errorf("ValidateName(%q) = nil, want error", bad)
			}
			for _, spec := range []Spec{
				{Mode: Denylist, Remove: []string{bad}},
				{Mode: Allowlist, Pass: []string{bad}},
				{Mode: Denylist, Set: map[string]string{bad: "v"}},
				{Mode: Denylist, Add: map[string]string{bad: "v"}},
			} {
				if _, err := Compile(Request, spec); err == nil {
					t.Errorf("Compile accepted header name %q in %+v, want error", bad, spec)
				}
			}
		})
	}

	t.Run("good_names_and_values_are_accepted", func(t *testing.T) {
		for _, good := range []string{"X-Debug", "x-debug", "Content-Type", "X_Debug", "X.Debug", "X~Debug", "Accept"} {
			if err := ValidateName(good); err != nil {
				t.Errorf("ValidateName(%q) = %v, want nil", good, err)
			}
		}
		for _, good := range []string{"", "plain", "a b c", "CustomProxy/1.0", "bytes=0-10", "\ttabbed"} {
			if err := ValidateValue(good); err != nil {
				t.Errorf("ValidateValue(%q) = %v, want nil", good, err)
			}
		}
	})

	t.Run("compile_reports_every_offending_entry", func(t *testing.T) {
		_, err := Compile(Request, Spec{
			Mode:   Denylist,
			Remove: []string{"X Bad"},
			Set:    map[string]string{"X-Bad": "a\rb"},
		})
		if err == nil {
			t.Fatal("Compile accepted two bad entries, want error")
		}
		msg := err.Error()
		if !strings.Contains(msg, "X Bad") || !strings.Contains(msg, "X-Bad") {
			t.Errorf("Compile error %q does not name both offending entries", msg)
		}
	})
}

// T-HDR-15
func TestPolicy_ConcurrentApplyRace(t *testing.T) {
	const goroutines = 100

	p := mustCompile(t, Request, Spec{
		Mode:   Allowlist,
		Pass:   []string{"Accept", "X-Keep"},
		Remove: []string{"X-Drop"},
		Set:    map[string]string{"X-Request-Trace": "${request_id}", "User-Agent": "CustomProxy/1.0"},
		Add:    map[string]string{"X-Chain": "${client_ip}:${client_proto}"},
	})

	var (
		start = make(chan struct{})
		wg    sync.WaitGroup
		mu    sync.Mutex
		fails []string
	)
	headers := make([]http.Header, goroutines)
	for i := range headers {
		headers[i] = hdr(
			"Accept", "*/*",
			"X-Keep", fmt.Sprintf("keep-%d", i),
			"X-Drop", "drop",
			"X-Unlisted", "unlisted",
			"X-Chain", fmt.Sprintf("client-%d", i),
		)
	}

	wg.Add(goroutines)
	for i := 0; i < goroutines; i++ {
		go func(i int) {
			defer wg.Done()
			<-start
			v := Vars{
				RequestID:   fmt.Sprintf("rid-%d", i),
				ClientIP:    fmt.Sprintf("10.0.0.%d", i),
				ClientProto: "https",
			}
			p.Apply(headers[i], v)

			want := hdr(
				"Accept", "*/*",
				"X-Keep", fmt.Sprintf("keep-%d", i),
				"X-Chain", fmt.Sprintf("client-%d", i),
				"X-Chain", fmt.Sprintf("10.0.0.%d:https", i),
				"X-Request-Trace", fmt.Sprintf("rid-%d", i),
				"User-Agent", "CustomProxy/1.0",
			)
			var bad []string
			for name, wantVals := range want {
				if gotVals := headers[i][name]; !slices.Equal(gotVals, wantVals) {
					bad = append(bad, fmt.Sprintf("goroutine %d: header %q = %q, want %q", i, name, gotVals, wantVals))
				}
			}
			if len(headers[i]) != len(want) {
				bad = append(bad, fmt.Sprintf("goroutine %d: header has %d names, want %d (%v)", i, len(headers[i]), len(want), headers[i]))
			}
			if len(bad) > 0 {
				mu.Lock()
				fails = append(fails, bad...)
				mu.Unlock()
			}
		}(i)
	}
	close(start)
	wg.Wait()

	if len(fails) > 0 {
		slices.Sort(fails)
		t.Fatalf("cross-contamination between concurrent Apply calls:\n%s", strings.Join(fails, "\n"))
	}

	// The policy itself must be unchanged by all that traffic.
	if p.Mode() != Allowlist {
		t.Errorf("Mode() = %v after concurrent Apply, want %v", p.Mode(), Allowlist)
	}
	if len(p.remove) != 1 || p.remove[0] != "X-Drop" {
		t.Errorf("policy remove table mutated: %q", p.remove)
	}
}

// T-HDR-16
func TestIsExempt_And_IsImplicitPass(t *testing.T) {
	t.Run("exempt_set_matches_the_spec", func(t *testing.T) {
		for _, name := range exemptSpecNames {
			if !IsExempt(name) {
				t.Errorf("IsExempt(%q) = false, want true", name)
			}
			if !IsExempt(strings.ToLower(name)) || !IsExempt(strings.ToUpper(name)) {
				t.Errorf("IsExempt(%q) is case sensitive, want canonicalisation", name)
			}
		}
	})

	t.Run("implicit_pass_set_matches_the_spec", func(t *testing.T) {
		for dir, names := range implicitPassSpecNames {
			for _, name := range names {
				if !IsImplicitPass(dir, name) {
					t.Errorf("IsImplicitPass(%s, %q) = false, want true", dirName(dir), name)
				}
				if !IsImplicitPass(dir, strings.ToLower(name)) {
					t.Errorf("IsImplicitPass(%s, %q) is case sensitive, want canonicalisation", dirName(dir), strings.ToLower(name))
				}
			}
		}
	})

	t.Run("the_two_sets_are_disjoint", func(t *testing.T) {
		for _, dir := range []Direction{Request, Response} {
			for _, name := range implicitPassSpecNames[dir] {
				if IsExempt(name) {
					t.Errorf("%q is both exempt and implicit-pass for %s; the sets must be disjoint", name, dirName(dir))
				}
			}
			for _, name := range exemptSpecNames {
				if IsImplicitPass(dir, name) {
					t.Errorf("%q is both exempt and implicit-pass for %s; the sets must be disjoint", name, dirName(dir))
				}
			}
		}
	})

	t.Run("implicit_pass_is_direction_sensitive", func(t *testing.T) {
		requestOnly := []string{"Range", "If-Match", "If-None-Match", "If-Modified-Since", "If-Unmodified-Since", "If-Range"}
		responseOnly := []string{"Content-Range", "Accept-Ranges", "ETag", "Last-Modified", "Date", "Location", "Vary", "Cache-Control", "Expires", "Retry-After"}
		for _, name := range requestOnly {
			if !IsImplicitPass(Request, name) {
				t.Errorf("IsImplicitPass(Request, %q) = false, want true", name)
			}
			if IsImplicitPass(Response, name) {
				t.Errorf("IsImplicitPass(Response, %q) = true, want false", name)
			}
		}
		for _, name := range responseOnly {
			if !IsImplicitPass(Response, name) {
				t.Errorf("IsImplicitPass(Response, %q) = false, want true", name)
			}
			if IsImplicitPass(Request, name) {
				t.Errorf("IsImplicitPass(Request, %q) = true, want false", name)
			}
		}
		for _, dir := range []Direction{Request, Response} {
			if !IsImplicitPass(dir, "Content-Type") {
				t.Errorf("IsImplicitPass(%s, \"Content-Type\") = false, want true in both directions", dirName(dir))
			}
		}
	})

	t.Run("ordinary_headers_are_in_neither_set", func(t *testing.T) {
		for _, name := range []string{"X-Debug", "Accept", "Accept-Encoding", "Authorization", "User-Agent", "Server"} {
			if IsExempt(name) {
				t.Errorf("IsExempt(%q) = true, want false", name)
			}
			for _, dir := range []Direction{Request, Response} {
				if IsImplicitPass(dir, name) {
					t.Errorf("IsImplicitPass(%s, %q) = true, want false", dirName(dir), name)
				}
			}
		}
	})
}
