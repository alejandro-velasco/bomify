package signature

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"oras.land/oras-go/v2"

	"github.com/platform-tooling/bomify/internal/oci/transfer"
	"github.com/platform-tooling/bomify/internal/provenance"
)

// NewProvenanceVerifier returns a transfer.Verifier requiring, for each
// reference policy says needs it (see Policy.ProvenanceRequired), build
// provenance (see internal/provenance) about the package, attested by
// someone one of the signers policy.For picks trusts, that passes
// provenance.Check. One trusted attestation is enough, whatever the
// rule's Require. pluginDir is where the signers' plugins are installed
// (see plugin.Dir).
func NewProvenanceVerifier(pluginDir string, policy Policy, logger *slog.Logger) transfer.Verifier {
	return func(ctx context.Context, target oras.ReadOnlyTarget, ref string, manifest ocispec.Descriptor) error {
		if !policy.ProvenanceRequired(ref) {
			return nil
		}
		req, ok := policy.For(ref)
		if !ok {
			return fmt.Errorf("provenance verification needs a signature verifier: pass --verify or add a \"bomify trust\" rule matching %s", ref)
		}
		_, _, err := VerifyProvenance(ctx, target, ref, manifest, pluginDir, req, logger)
		return err
	}
}

// VerifyProvenance requires manifest to carry build provenance (see
// internal/provenance), attested by someone one of req's signers trusts,
// that passes provenance.Check, and returns its statement and who
// attested it. One trusted attestation is enough, whatever req.Require.
func VerifyProvenance(ctx context.Context, target oras.ReadOnlyTarget, ref string, manifest ocispec.Descriptor, pluginDir string, req Requirement, logger *slog.Logger) (statement []byte, signer string, err error) {
	if !isSHA256(manifest.Digest) {
		return nil, "", fmt.Errorf("provenance: manifest digest %s isn't SHA-256, as provenance names packages by", manifest.Digest)
	}
	sbom, err := sbomDigest(ctx, target, manifest)
	if err != nil {
		return nil, "", err
	}
	check := func(statement []byte) error { return provenance.Check(statement, manifest.Digest.Encoded(), sbom) }

	var failures []error
	for _, trusted := range req.Signers {
		statement, identity, err := VerifyAttestation(ctx, target, ref, manifest, provenance.PredicateType, pluginDir, trusted.plugin(), check, logger)
		if err == nil {
			logger.Info("provenance verified", "reference", ref, "plugin", trusted.Kind, "signer", identity, "name", trusted.Name)
			return statement, identity, nil
		}
		failure := &SignerError{
			Name: trusted.Name,
			Err:  err,
		}
		failures = append(failures, failure)
	}
	if len(req.Signers) == 1 {
		// A single signer, as with --verify: its own error says it all.
		return nil, "", fmt.Errorf("provenance: %w", errors.Unwrap(failures[0]))
	}
	return nil, "", fmt.Errorf("provenance: no signer verified it: %w", errors.Join(failures...))
}

// sbomDigest returns the hex SHA-256 of the SBOM of the package whose
// index is index (see transfer.FetchPackage), failing unless it's a
// SHA-256 digest, as provenance names SBOMs by.
func sbomDigest(ctx context.Context, target oras.ReadOnlyTarget, index ocispec.Descriptor) (string, error) {
	pkg, err := transfer.FetchPackage(ctx, target, index)
	if err != nil {
		return "", fmt.Errorf("provenance: %w", err)
	}
	config := pkg.SBOMManifest.Config.Digest
	if !isSHA256(config) {
		return "", fmt.Errorf("provenance: SBOM digest %q in package %s isn't SHA-256", config, index.Digest)
	}
	return config.Encoded(), nil
}

// isSHA256 reports whether d is a valid SHA-256 digest.
func isSHA256(d digest.Digest) bool {
	return d.Validate() == nil && d.Algorithm() == digest.SHA256
}
