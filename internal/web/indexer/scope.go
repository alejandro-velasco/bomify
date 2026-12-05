package indexer

import (
	"fmt"
	"strings"

	"oras.land/oras-go/v2/registry"
)

// Scope is what the web UI serves of one registry: every repository under
// Prefix, or all of them if Prefix is "".
type Scope struct {
	// Registry is the registry's host, such as "registry.example.com" or
	// "localhost:5000".
	Registry string
	// Prefix is a repository path in it, such as "team", serving "team"
	// and "team/app", but not "teammate/app".
	Prefix string
}

// ParseScope parses a scope, "<registry>[/<prefix>]", such as
// "registry.example.com/team".
func ParseScope(scope string) (Scope, error) {
	host, prefix, _ := strings.Cut(strings.TrimSuffix(scope, "/"), "/")
	// ParseReference checks the host, and the prefix as a repository's
	// name, so it takes a stand-in for a missing one.
	name := prefix
	if name == "" {
		name = "scope"
	}
	ref, err := registry.ParseReference(host + "/" + name)
	if err != nil {
		return Scope{}, fmt.Errorf("%s isn't a registry, or a repository path in one: %w", scope, err)
	}
	if ref.Reference != "" {
		return Scope{}, fmt.Errorf("%s names a tag or digest: name a registry, or a repository path in one", scope)
	}
	parsed := Scope{
		Registry: ref.Registry,
		Prefix:   prefix,
	}
	return parsed, nil
}

// String is the scope as ParseScope takes it.
func (s Scope) String() string {
	if s.Prefix == "" {
		return s.Registry
	}
	return s.Registry + "/" + s.Prefix
}

// Contains reports whether repository, such as
// "registry.example.com/team/app", is in the scope.
func (s Scope) Contains(repository string) bool {
	path, ok := strings.CutPrefix(repository, s.Registry+"/")
	if !ok || path == "" {
		return false
	}
	if s.Prefix == "" {
		return true
	}
	return path == s.Prefix || strings.HasPrefix(path, s.Prefix+"/")
}

// Covers reports whether repository is in any of scopes.
func Covers(scopes []Scope, repository string) bool {
	for _, scope := range scopes {
		if scope.Contains(repository) {
			return true
		}
	}
	return false
}
