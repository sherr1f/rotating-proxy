package headers

import (
	"fmt"
	"os"
	"strings"
)

// varIndex identifies one of the runtime template variables of spec §5.7.
type varIndex int8

const (
	// varLiteral marks a segment that holds literal bytes, not a variable.
	varLiteral varIndex = -1

	varRequestID    varIndex = 0
	varClientHost   varIndex = 1
	varClientIP     varIndex = 2
	varClientProto  varIndex = 3
	varUpstreamHost varIndex = 4
)

// templateVars maps the variable names permitted in set/add values to their
// index. ${env:…} is deliberately absent: it is resolved once at config load by
// ExpandEnv, long before Compile sees the value.
var templateVars = map[string]varIndex{
	"request_id":    varRequestID,
	"client_host":   varClientHost,
	"client_ip":     varClientIP,
	"client_proto":  varClientProto,
	"upstream_host": varUpstreamHost,
}

// get returns the value of the indexed runtime variable. Vars is passed by
// value and never retained.
func (v *Vars) get(i varIndex) string {
	switch i {
	case varRequestID:
		return v.RequestID
	case varClientHost:
		return v.ClientHost
	case varClientIP:
		return v.ClientIP
	case varClientProto:
		return v.ClientProto
	case varUpstreamHost:
		return v.UpstreamHost
	}
	return ""
}

// segment is one piece of a compiled header value: either a literal run of
// bytes or a reference to a runtime variable.
type segment struct {
	lit string
	idx varIndex
}

// template is a header value compiled into segments. It is immutable once
// built by compileTemplate and is only ever read afterwards, so a *Policy
// holding templates is safe to share across goroutines.
type template struct {
	// lit holds the whole value when it contains no variable at all, in which
	// case segs is nil and expansion is free.
	lit  string
	segs []segment
	// grow is a size hint for the strings.Builder used during expansion.
	grow int
}

// hasVars reports whether expansion depends on Vars.
func (t *template) hasVars() bool { return t.segs != nil }

// expand concatenates the compiled segments. It allocates a fresh string and
// never writes to the segment slice, so concurrent callers sharing one
// *Policy cannot interfere with each other.
func (t *template) expand(v *Vars) string {
	if t.segs == nil {
		return t.lit
	}
	var b strings.Builder
	b.Grow(t.grow)
	for i := range t.segs {
		s := &t.segs[i]
		if s.idx == varLiteral {
			b.WriteString(s.lit)
			continue
		}
		b.WriteString(v.get(s.idx))
	}
	return b.String()
}

// compileTemplate parses a header value into segments. Every ${…} reference
// must name one of the five runtime variables of §5.7; anything else is a
// startup failure. A literal '$' that does not begin a '${' reference is
// passed through unchanged.
func compileTemplate(value string) (template, error) {
	if !strings.Contains(value, "${") {
		return template{lit: value}, nil
	}

	var (
		segs []segment
		grow int
		rest = value
	)
	for {
		i := strings.Index(rest, "${")
		if i < 0 {
			if rest != "" {
				segs = append(segs, segment{lit: rest, idx: varLiteral})
				grow += len(rest)
			}
			break
		}
		if i > 0 {
			segs = append(segs, segment{lit: rest[:i], idx: varLiteral})
			grow += i
		}
		rest = rest[i+2:]
		j := strings.IndexByte(rest, '}')
		if j < 0 {
			return template{}, fmt.Errorf("unterminated %q in value %q", "${", value)
		}
		name := rest[:j]
		rest = rest[j+1:]

		idx, ok := templateVars[name]
		if !ok {
			if strings.HasPrefix(name, "env:") {
				return template{}, fmt.Errorf("${%s} must be resolved at config load, not at policy compile time", name)
			}
			return template{}, fmt.Errorf("unknown template variable ${%s}", name)
		}
		segs = append(segs, segment{idx: idx})
		// Runtime values are short; 32 bytes is a cheap over-estimate that
		// keeps the Builder from growing twice in the common case.
		grow += 32
	}

	if len(segs) == 0 {
		// Can only happen for the empty string, handled above, but keep the
		// invariant that segs == nil means "no variables".
		return template{lit: value}, nil
	}
	return template{segs: segs, grow: grow}, nil
}

// ExpandEnv resolves ${env:NAME} references in value using lookupEnv, which is
// injected so tests need no process environment. It is called by package config
// at load time (spec §5.7) so that secrets never survive into a compiled
// policy.
//
// Only the env form is touched: the runtime variables (${request_id} and
// friends) and any literal '$' are passed through verbatim for Compile to deal
// with. A missing or empty variable is an error.
func ExpandEnv(value string, lookupEnv func(string) (string, bool)) (string, error) {
	const prefix = "${env:"
	if !strings.Contains(value, prefix) {
		return value, nil
	}
	if lookupEnv == nil {
		lookupEnv = os.LookupEnv
	}

	var b strings.Builder
	b.Grow(len(value))
	rest := value
	for {
		i := strings.Index(rest, prefix)
		if i < 0 {
			b.WriteString(rest)
			break
		}
		b.WriteString(rest[:i])
		rest = rest[i+len(prefix):]
		j := strings.IndexByte(rest, '}')
		if j < 0 {
			return "", fmt.Errorf("unterminated %q in value %q", prefix, value)
		}
		name := rest[:j]
		rest = rest[j+1:]

		if err := validateEnvName(name); err != nil {
			return "", fmt.Errorf("${env:%s}: %w", name, err)
		}
		got, ok := lookupEnv(name)
		if !ok {
			return "", fmt.Errorf("environment variable %q is not set", name)
		}
		if got == "" {
			return "", fmt.Errorf("environment variable %q is empty", name)
		}
		b.WriteString(got)
	}
	return b.String(), nil
}

// validateEnvName enforces the POSIX-ish environment variable name shape, so a
// typo such as ${env:} or ${env:FOO BAR} fails loudly at startup.
func validateEnvName(name string) error {
	if name == "" {
		return fmt.Errorf("empty environment variable name")
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c == '_':
		case c >= '0' && c <= '9' && i > 0:
		default:
			return fmt.Errorf("invalid environment variable name")
		}
	}
	return nil
}
