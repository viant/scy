package scy

import (
	"context"
	"fmt"
	"os"
	"strings"
)

const envPrefix = "${env."

// resolveLocation expands only explicit environment references in a resource
// location. Resolve again on each Load without mutating shared configuration.
// Secret payloads and arbitrary strings passed to Secret.Expand are not inputs.
func (r *Resource) resolveLocation(ctx context.Context) (*Resource, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var result strings.Builder
	rest := r.URL
	for {
		before, after, found := strings.Cut(rest, envPrefix)
		result.WriteString(before)
		if !found {
			break
		}
		name, tail, ok := strings.Cut(after, "}")
		if !ok {
			return nil, fmt.Errorf("unterminated secret location environment reference")
		}
		if len(name) >= 2 && name[0] == '\x60' && name[len(name)-1] == '\x60' {
			name = name[1 : len(name)-1]
		}
		if name == "" || strings.ContainsAny(name, "\x60{}=\x00") {
			return nil, fmt.Errorf("invalid secret location environment reference")
		}
		value := strings.TrimSpace(os.Getenv(name))
		if value == "" {
			return nil, fmt.Errorf("secret location environment variable %q is unset or empty", name)
		}
		if strings.Contains(value, envPrefix) {
			return nil, fmt.Errorf("nested secret location environment references are unsupported")
		}
		result.WriteString(value)
		rest = tail
	}
	// Reuse encoded references, including optional keys and relative lookups.
	location := EncodedResource(result.String()).Decode(ctx, nil)
	if location.URL == "" {
		return nil, fmt.Errorf("empty secret location")
	}
	resolved := *r
	resolved.URL = location.URL
	if location.Key != "" {
		if r.Key != "" && r.Key != location.Key {
			return nil, fmt.Errorf("conflicting secret location keys")
		}
		resolved.Key = location.Key
	}
	return &resolved, nil
}

// Provider errors may contain a resolved URL or credentials.
type locationError struct{ cause error }

func (e *locationError) Error() string {
	return "failed to load secret from environment-specified location"
}
func (e *locationError) Unwrap() error { return e.cause }
