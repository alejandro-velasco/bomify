// Package repository opens a repository in a remote OCI registry with
// bomify's registry credentials.
package repository

import (
	"fmt"

	"oras.land/oras-go/v2/registry/remote"

	"github.com/platform-tooling/bomify/internal/auth"
)

// NewRegistry builds a remote.Registry for host, such as
// "registry.example.com", authenticating as New does, for listing its
// repositories.
func NewRegistry(host string) (*remote.Registry, error) {
	reg, err := remote.NewRegistry(host)
	if err != nil {
		return nil, fmt.Errorf("parse registry %s: %w", host, err)
	}
	client, err := auth.Client()
	if err != nil {
		return nil, err
	}
	reg.Client = client
	return reg, nil
}

// New builds a remote.Repository for ref, authenticating with whatever
// credentials internal/auth has for its registry. A registry with no
// stored credentials is accessed anonymously.
func New(ref string) (*remote.Repository, error) {
	repo, err := remote.NewRepository(ref)
	if err != nil {
		return nil, fmt.Errorf("parse reference %s: %w", ref, err)
	}

	client, err := auth.Client()
	if err != nil {
		return nil, err
	}
	repo.Client = client
	// Only consulted when the registry lacks the Referrers API (e.g.
	// ghcr.io) and oras falls back to the referrers tag schema — where
	// the registry supports it, oras keeps no client-side index and this
	// is a no-op. In the fallback, pushing a signature retags the
	// sha256-<digest> index, and oras would then DELETE the superseded
	// one, which many such registries reject (ghcr.io: 405), failing the
	// push even though the new index is already in place. Leave the old,
	// now-untagged index for the registry's own garbage collection.
	repo.SkipReferrersGC = true

	return repo, nil
}
