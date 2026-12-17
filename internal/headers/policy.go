// Package headers implements the header-transformation engine of spec §5.
//
// A Spec (the YAML shape of §5.1) is turned into an immutable *Policy by
// Compile, which performs every validation up front: header names must be RFC
// 9110 tokens, values must be free of CR/LF/NUL, exempt headers (§5.3) may not
// be named, and template values are parsed into segments. Apply then performs
// the four stages of §5.2 — mode filter, remove, set, add — without parsing,
// allocating tables or being able to fail.
//
// The package is a dependency-free leaf: it imports only the standard library.
package headers

import (
	"errors"
	"fmt"
	"net/http"
	"net/textproto"
	"slices"
	"strings"
)

// Direction selects which side of the exchange a policy applies to. It governs
// the implicit-pass set (§5.4), which differs between request and response.
type Direction uint8

const (
	// Request is the client → upstream direction.
	Request Direction = iota
	// Response is the upstream → client direction.
	Response
)

// Mode selects the filtering discipline of §5.2 stage 1.
type Mode uint8

const (
	// Denylist keeps every header that is not explicitly removed. The Pass
	// list is inert in this mode.
	Denylist Mode = iota
	// Allowlist deletes every header that is not in Pass, Set, Add, the
	// implicit-pass set for the direction, or the exempt set.
	Allowlist
)

// Spec is the compiled-from shape of a request_headers/response_headers block.
// Compile copies everything it needs, so the caller may reuse or mutate the
// Spec afterwards.
type Spec struct {
	Mode         Mode
	Remove, Pass []string
	Set, Add     map[string]string
}

// Vars carries the per-request values the template variables of §5.7 expand
// to. It is passed to Apply by value and is never retained.
type Vars struct {
	RequestID    string
	ClientHost   string
	ClientIP     string
	ClientProto  string
	UpstreamHost string
}

// rule is one compiled set/add entry: a canonical header name and the compiled
// value template.
type rule struct {
	name string
	tmpl template
}

// Policy is an immutable, compiled header policy. Every field is written once
// by Compile and only read afterwards, so a single *Policy may be shared by
// any number of concurrent requests (§11.3).
type Policy struct {
	dir  Direction
	mode Mode

	// keep is the allowlist survivor set: Pass ∪ keys(Set) ∪ keys(Add) ∪ the
	// implicit-pass set ∪ the exempt set. It is nil in denylist mode.
	keep map[string]struct{}

	// remove, set and add hold canonical names in a deterministic order.
	remove []string
	set    []rule
	add    []rule
}

// Mode reports the filtering discipline this policy was compiled with.
func (p *Policy) Mode() Mode {
	if p == nil {
		return Denylist
	}
	return p.mode
}

// Compile validates a Spec and builds the immutable policy for it. All
// validation happens here — names, values, exempt headers and template
// variables — so that Apply can neither fail nor panic. Every problem found is
// reported; the result is an errors.Join of all of them.
//
// Compile deliberately does not reject an allowlist with nothing to pass, nor
// a denylist with a non-empty Pass: those are config-level policy decisions
// (§8.2) made by package config, which calls Compile as a dry run.
func Compile(dir Direction, s Spec) (*Policy, error) {
	var errs []error

	if dir != Request && dir != Response {
		errs = append(errs, fmt.Errorf("unknown direction %d", uint8(dir)))
	}
	if s.Mode != Denylist && s.Mode != Allowlist {
		errs = append(errs, fmt.Errorf("unknown mode %d", uint8(s.Mode)))
	}

	p := &Policy{dir: dir, mode: s.Mode}

	pass, err := canonicalNames(s.Pass, "pass")
	errs = appendErr(errs, err)
	p.remove, err = canonicalNames(s.Remove, "remove")
	errs = appendErr(errs, err)

	p.set, err = compileRules(s.Set, "set")
	errs = appendErr(errs, err)
	p.add, err = compileRules(s.Add, "add")
	errs = appendErr(errs, err)

	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}

	if p.mode == Allowlist {
		keep := make(map[string]struct{}, len(pass)+len(p.set)+len(p.add)+len(exemptNames)+16)
		for _, n := range pass {
			keep[n] = struct{}{}
		}
		for _, r := range p.set {
			keep[r.name] = struct{}{}
		}
		for _, r := range p.add {
			keep[r.name] = struct{}{}
		}
		// Implicit-pass headers survive without being listed (§5.4); exempt
		// headers survive because the engine never touches them (§5.3).
		for n := range implicitPassFor(dir) {
			keep[n] = struct{}{}
		}
		for n := range exemptNames {
			keep[n] = struct{}{}
		}
		p.keep = keep
	}

	return p, nil
}

// Apply performs the four stages of §5.2 in order on h, which must be owned by
// the calling request. It never fails and never panics: everything that could
// go wrong was rejected by Compile.
//
// Apply writes only to h. It reads the policy's tables without mutating them
// and hands out no reference to them — every value it stores is freshly
// allocated — so many goroutines may share one *Policy.
func (p *Policy) Apply(h http.Header, v Vars) {
	if p == nil || h == nil {
		return
	}

	// Stage 1: mode filter. Denylist is a no-op; Pass is inert there.
	if p.mode == Allowlist {
		for name := range h {
			// Keys of an http.Header are canonical by construction, so an
			// exact lookup is the whole of §5.5's matching semantics.
			if _, ok := p.keep[name]; !ok {
				delete(h, name)
			}
		}
	}

	// Stage 2: remove. Runs after the filter so an implicit-pass header can
	// still be dropped. Exempt names were rejected by Compile, so this loop
	// can never touch one.
	for _, name := range p.remove {
		delete(h, name)
	}

	// Stage 3: set. Replaces all existing values — admin config beats the
	// client.
	for i := range p.set {
		r := &p.set[i]
		h[r.name] = []string{r.tmpl.expand(&v)}
	}

	// Stage 4: add. Appends, preserving the order of what is already there.
	for i := range p.add {
		r := &p.add[i]
		h[r.name] = append(h[r.name], r.tmpl.expand(&v))
	}
}

// canonicalNames validates and canonicalises a name list, rejecting exempt
// headers and names that canonicalise to the same thing twice.
func canonicalNames(names []string, field string) ([]string, error) {
	if len(names) == 0 {
		return nil, nil
	}
	var (
		errs []error
		out  = make([]string, 0, len(names))
		seen = make(map[string]struct{}, len(names))
	)
	for _, raw := range names {
		name, err := canonicalise(raw, field)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if _, dup := seen[name]; dup {
			errs = append(errs, fmt.Errorf("%s: duplicate header name %q", field, name))
			continue
		}
		seen[name] = struct{}{}
		out = append(out, name)
	}
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	return out, nil
}

// compileRules validates a set/add map and compiles its values into templates.
// The result is sorted by header name so Apply's behaviour does not depend on
// Go's randomised map iteration order.
func compileRules(m map[string]string, field string) ([]rule, error) {
	if len(m) == 0 {
		return nil, nil
	}
	var (
		errs  []error
		rules = make([]rule, 0, len(m))
		seen  = make(map[string]struct{}, len(m))
	)
	for raw, value := range m {
		name, err := canonicalise(raw, field)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if _, dup := seen[name]; dup {
			errs = append(errs, fmt.Errorf("%s: duplicate header name %q after canonicalisation", field, name))
			continue
		}
		seen[name] = struct{}{}

		if err := ValidateValue(value); err != nil {
			errs = append(errs, fmt.Errorf("%s[%s]: %w", field, name, err))
			continue
		}
		tmpl, err := compileTemplate(value)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s[%s]: %w", field, name, err))
			continue
		}
		rules = append(rules, rule{name: name, tmpl: tmpl})
	}
	if len(errs) > 0 {
		// Sort so the joined message is stable despite map iteration order.
		slices.SortFunc(errs, func(a, b error) int { return strings.Compare(a.Error(), b.Error()) })
		return nil, errors.Join(errs...)
	}
	slices.SortFunc(rules, func(a, b rule) int { return strings.Compare(a.name, b.name) })
	return rules, nil
}

// canonicalise validates a configured header name and returns its canonical
// form.
func canonicalise(raw, field string) (string, error) {
	if err := ValidateName(raw); err != nil {
		return "", fmt.Errorf("%s: %w", field, err)
	}
	name := textproto.CanonicalMIMEHeaderKey(raw)
	if IsExempt(name) {
		return "", fmt.Errorf("%s: header %q is exempt from the policy engine and may not be configured", field, name)
	}
	return name, nil
}

// appendErr appends err to errs when it is non-nil.
func appendErr(errs []error, err error) []error {
	if err != nil {
		errs = append(errs, err)
	}
	return errs
}

// ValidateName reports whether name is a usable header name: the RFC 9110
// token production (the RFC 7230 tchar set), minus '*'.
//
// '*' is a tchar, but no real header name contains one and spec §5.5 requires
// that a glob-looking entry such as "X-*" or "If-*" be rejected at load rather
// than silently matching nothing: there is no wildcard matching anywhere in
// this engine.
func ValidateName(name string) error {
	if name == "" {
		return errors.New("empty header name")
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if c == '*' {
			return fmt.Errorf("header name %q contains '*': wildcards are not supported, list each name explicitly", name)
		}
		if !isTChar(c) {
			return fmt.Errorf("header name %q is not a valid RFC 9110 token", name)
		}
	}
	return nil
}

// isTChar reports whether c is a member of the RFC 7230 tchar set.
func isTChar(c byte) bool {
	switch {
	case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		return true
	}
	switch c {
	case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~':
		return true
	}
	return false
}

// ValidateValue rejects the bytes that would let a configured value forge
// headers or truncate the request: CR, LF and NUL (§5.6).
func ValidateValue(value string) error {
	for i := 0; i < len(value); i++ {
		switch value[i] {
		case '\r':
			return fmt.Errorf("header value contains a carriage return at offset %d", i)
		case '\n':
			return fmt.Errorf("header value contains a line feed at offset %d", i)
		case 0:
			return fmt.Errorf("header value contains a NUL byte at offset %d", i)
		}
	}
	return nil
}
