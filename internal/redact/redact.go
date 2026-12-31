package redact

import (
	"fmt"
	"regexp"
)

const (
	Placeholder = "[REDACTED]"
	prefixGroup = "prefix"
)

type PatternSource struct {
	Pattern string
	Source  string
}

type pattern struct {
	re          *regexp.Regexp
	prefixIndex int
}

type Redactor struct {
	patterns []pattern
}

func New(enabled bool, patterns []string) (*Redactor, error) {
	if !enabled || len(patterns) == 0 {
		return &Redactor{}, nil
	}
	sources := make([]PatternSource, len(patterns))
	for i, p := range patterns {
		sources[i] = PatternSource{Pattern: p, Source: "redact_patterns"}
	}
	return NewWithSources(enabled, sources)
}

func NewWithSources(enabled bool, sources []PatternSource) (*Redactor, error) {
	if !enabled || len(sources) == 0 {
		return &Redactor{}, nil
	}
	compiled := make([]pattern, 0, len(sources))
	for _, s := range sources {
		re, err := regexp.Compile(s.Pattern)
		if err != nil {
			if s.Source != "" {
				return nil, fmt.Errorf("invalid pattern in %s: %q: %w", s.Source, s.Pattern, err)
			}
			return nil, fmt.Errorf("invalid redact pattern %q: %w", s.Pattern, err)
		}
		compiled = append(compiled, pattern{
			re:          re,
			prefixIndex: re.SubexpIndex(prefixGroup),
		})
	}
	return &Redactor{patterns: compiled}, nil
}

// Only preserves a prefix when the pattern explicitly opts in with (?P<prefix>...),
// so ordinary grouping/alternation parentheses in custom regexes never leak secrets.
func (r *Redactor) Redact(input string) (string, bool) {
	if r == nil || len(r.patterns) == 0 || input == "" {
		return input, false
	}
	out := input
	redacted := false
	for _, p := range r.patterns {
		if p.re.MatchString(out) {
			redacted = true
			if p.prefixIndex >= 0 {
				out = p.re.ReplaceAllString(out, "${"+prefixGroup+"}"+Placeholder)
			} else {
				out = p.re.ReplaceAllString(out, Placeholder)
			}
		}
	}
	return out, redacted
}
