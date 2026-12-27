package main

import (
	"fmt"
	"strings"

	"github.com/takehaya/bpf-ninja/pkg/inject"
)

// A concrete key uses the rule's program verbatim. Only selectors may
// contain stars. Omitting the program is exactly equivalent to @*.
type counterKey struct{ name, rule string }

func parseSelector(text string) (counterKey, error) {
	name, rule, qualified := strings.Cut(text, "@")
	if !qualified {
		rule = "*"
	}
	literal := strings.ReplaceAll(name, "*", "")
	if name == "" || len(literal) > inject.MaxHookName || leadingIdent(literal) != literal || name[0] >= '0' && name[0] <= '9' || rule == "" || strings.Contains(rule, "@") {
		return counterKey{}, fmt.Errorf("invalid counter selector %q, expected HOOK or HOOK@PROGRAM with optional * wildcards", text)
	}
	return counterKey{name, rule}, nil
}

func (s counterKey) String() string {
	if s.rule == "" {
		return s.name
	}
	return s.name + "@" + s.rule
}

func (s counterKey) matches(k counterKey) bool {
	return matchesHook(s.name, k.name) && matchesHook(s.rule, k.rule)
}

// Two star patterns can share a name if their fixed ends agree. The
// intervening literals can then occur in order inside the other's stars.
func overlap(a, b string) bool {
	if !strings.Contains(a, "*") {
		return matchesHook(b, a)
	}
	if !strings.Contains(b, "*") {
		return matchesHook(a, b)
	}
	ap, bp := a[:strings.IndexByte(a, '*')], b[:strings.IndexByte(b, '*')]
	as, bs := a[strings.LastIndexByte(a, '*')+1:], b[strings.LastIndexByte(b, '*')+1:]
	return (strings.HasPrefix(ap, bp) || strings.HasPrefix(bp, ap)) && (strings.HasSuffix(as, bs) || strings.HasSuffix(bs, as))
}

func (s counterKey) overlaps(k counterKey) bool {
	return overlap(s.name, k.name) && overlap(s.rule, k.rule)
}

// Only '*' is special. Consume the prefix and each intervening literal
// at its earliest match, then check the suffix against what remains.
func matchesHook(pattern, name string) bool {
	prefix, rest, star := strings.Cut(pattern, "*")
	if !star {
		return name == pattern
	}
	name, ok := strings.CutPrefix(name, prefix)
	if !ok {
		return false
	}
	for {
		part, tail, more := strings.Cut(rest, "*")
		if !more {
			return strings.HasSuffix(name, part)
		}
		if _, name, ok = strings.Cut(name, part); !ok {
			return false
		}
		rest = tail
	}
}
