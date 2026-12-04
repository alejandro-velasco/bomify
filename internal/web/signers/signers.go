// Package signers says who signed a package for bomify serve, as the
// trust rule that applies to it verifies them, and what its build
// provenance says.
package signers

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"oras.land/oras-go/v2"

	"github.com/platform-tooling/bomify/internal/layout"
	"github.com/platform-tooling/bomify/internal/oci/transfer"
	"github.com/platform-tooling/bomify/internal/provenance"
	"github.com/platform-tooling/bomify/internal/signature"
	"github.com/platform-tooling/bomify/internal/web/catalog"
	"github.com/platform-tooling/bomify/internal/web/stamp"
	pluginlib "github.com/platform-tooling/bomify/pkg/plugin"
)

// Status is how a package's signatures stand, in short.
type Status int

const (
	// Unsigned is a package with no signature.
	Unsigned Status = iota
	// NoTrustRule is a signed package no trust rule applies to, so none of
	// its signatures is verified.
	NoTrustRule
	// Verified is a package enough of its trust rule's signers verify.
	Verified
	// NotVerified is a package they don't.
	NotVerified
)

var statusNames = map[Status]string{
	Unsigned:    "Unsigned",
	NoTrustRule: "No trust rule",
	Verified:    "Verified",
	NotVerified: "Not verified",
}

// String returns how a page names s.
func (s Status) String() string {
	return statusNames[s]
}

// Signature is one of a package's signatures.
type Signature struct {
	// Plugin is the signing plugin that made it, from its referrer's
	// annotation.
	Plugin  string
	Created time.Time
	Digest  digest.Digest
}

// Signer is how one of a trust rule's signers fared.
type Signer struct {
	// Name tells the rule's signers apart, "" for its unnamed one.
	Name   string
	Plugin string
	// Identity is who made the signature it verified, as its plugin says,
	// or "" if it verified none, and Err why.
	Identity string
	Err      string
}

// Provenance is how a package's build provenance stands.
type Provenance struct {
	// Present is whether the package carries any, Signed whether it's
	// signed, and Verified whether its trust rule verifies it, by Signer.
	Present  bool
	Signed   bool
	Verified bool
	Signer   string
	// Err is why it didn't verify, under a trust rule.
	Err string
	// Details are what it says: verified, or unsigned and read as it is.
	// HasDetails is false for provenance that's signed but not verified,
	// whose statement isn't read.
	Details    provenance.Details
	HasDetails bool
}

// Signatures is how a package's signatures and provenance stand.
type Signatures struct {
	Status Status
	// Rule is the trust rule that applies to the package, if Matched;
	// Required is how many of its signers must verify, and Count how many
	// did.
	Matched    bool
	Rule       signature.Rule
	Required   int
	Count      int
	Signatures []Signature
	Signers    []Signer
	Provenance Provenance
}

// Evaluator verifies packages' signatures against a data directory's
// trust rules and keys, caching each package's for a while: a package can
// be signed, or a rule changed, at any time.
type Evaluator struct {
	dataDir string
	ttl     time.Duration
	logger  *slog.Logger
	now     func() time.Time

	mutex  sync.Mutex
	cached map[string]cachedSignatures
}

// cachedSignatures is a package's signatures, as verified at verified.
type cachedSignatures struct {
	signatures *Signatures
	verified   time.Time
}

// New returns an Evaluator for dataDir's trust rules that verifies a
// package again once ttl has passed, or its rules change.
func New(dataDir string, ttl time.Duration, logger *slog.Logger) *Evaluator {
	evaluator := &Evaluator{
		dataDir: dataDir,
		ttl:     ttl,
		logger:  logger,
		now:     time.Now,
		cached:  map[string]cachedSignatures{},
	}
	return evaluator
}

// Cached returns pkg's signatures if they've been verified and are still
// fresh, without verifying them.
func (e *Evaluator) Cached(pkg *catalog.Package) (*Signatures, bool) {
	key := e.key(pkg)
	e.mutex.Lock()
	cached, ok := e.cached[key]
	e.mutex.Unlock()
	age := e.now().Sub(cached.verified)
	if !ok || age >= e.ttl {
		return nil, false
	}
	return cached.signatures, true
}

// Evaluate verifies pkg's signatures and provenance, reading them from
// target, or returns them from the cache.
func (e *Evaluator) Evaluate(ctx context.Context, target oras.ReadOnlyTarget, pkg *catalog.Package) (*Signatures, error) {
	if signatures, ok := e.Cached(pkg); ok {
		return signatures, nil
	}
	signatures, err := e.evaluate(ctx, target, pkg)
	if err != nil {
		return nil, err
	}
	entry := cachedSignatures{
		signatures: signatures,
		verified:   e.now(),
	}
	key := e.key(pkg)
	e.mutex.Lock()
	e.cached[key] = entry
	e.mutex.Unlock()
	return signatures, nil
}

// key is pkg's cache key: its reference, and when the rules it's verified
// by last changed.
func (e *Evaluator) key(pkg *catalog.Package) string {
	return pkg.Ref() + " " + stamp.Rules(e.dataDir)
}

// evaluate verifies pkg's signatures and provenance as bomify pull would,
// with the trust rule that applies to it, but carries on past as many
// signers as the rule requires, to say who signed.
func (e *Evaluator) evaluate(ctx context.Context, target oras.ReadOnlyTarget, pkg *catalog.Package) (*Signatures, error) {
	ref := pkg.Ref()
	rules, err := signature.ReadResolved(e.dataDir)
	if err != nil {
		return nil, err
	}
	rule, matched := signature.Resolve(rules, ref)
	referrers, err := transfer.Referrers(ctx, target, pkg.Descriptor, "")
	if err != nil {
		return nil, err
	}

	signatures := &Signatures{
		Matched: matched,
		Rule:    rule,
	}
	var provenanceReferrers []ocispec.Descriptor
	for _, referrer := range referrers {
		if referrer.Annotations[transfer.AnnotationAttestation] == provenance.PredicateType {
			provenanceReferrers = append(provenanceReferrers, referrer)
			continue
		}
		plugin := referrer.Annotations[signature.AnnotationPlugin]
		if plugin == "" || referrer.Annotations[transfer.AnnotationAttestation] != "" {
			continue
		}
		created := parseTime(referrer.Annotations[ocispec.AnnotationCreated])
		entry := Signature{
			Plugin:  plugin,
			Created: created,
			Digest:  referrer.Digest,
		}
		signatures.Signatures = append(signatures.Signatures, entry)
	}

	if !matched {
		signatures.Status = Unsigned
		if len(signatures.Signatures) > 0 {
			signatures.Status = NoTrustRule
		}
		signatures.Provenance = e.unverifiedProvenance(ctx, target, provenanceReferrers)
		return signatures, nil
	}

	req := signature.Requirement{
		Signers: rule.Signers,
		Require: rule.Require,
	}
	pluginDir := layout.Plugins(e.dataDir)
	results := signature.VerifiedSigners(ctx, target, ref, pkg.Descriptor, pluginDir, req, e.logger)
	for _, result := range results {
		entry := Signer{
			Name:     result.Signer.Name,
			Plugin:   result.Signer.Kind,
			Identity: result.Identity,
		}
		if result.Err != nil {
			entry.Err = result.Err.Error()
		} else {
			signatures.Count++
		}
		signatures.Signers = append(signatures.Signers, entry)
	}
	signatures.Required = req.Required()
	signatures.Status = NotVerified
	if signatures.Count >= signatures.Required {
		signatures.Status = Verified
	}

	signatures.Provenance = e.verifiedProvenance(ctx, target, pkg, req, provenanceReferrers)
	return signatures, nil
}

// verifiedProvenance verifies pkg's provenance with req's signers, as
// bomify pull --verify-provenance does.
func (e *Evaluator) verifiedProvenance(ctx context.Context, target oras.ReadOnlyTarget, pkg *catalog.Package, req signature.Requirement, referrers []ocispec.Descriptor) Provenance {
	if len(referrers) == 0 {
		return Provenance{}
	}
	result := Provenance{
		Present: true,
		Signed:  anySigned(referrers),
	}
	pluginDir := layout.Plugins(e.dataDir)
	statement, signer, err := signature.VerifyProvenance(ctx, target, pkg.Ref(), pkg.Descriptor, pluginDir, req, e.logger)
	if err != nil {
		result.Err = err.Error()
		return result
	}
	result.Verified = true
	result.Signer = signer
	if details, err := provenance.Describe(statement); err == nil {
		result.Details = details
		result.HasDetails = true
	}
	return result
}

// unverifiedProvenance describes provenance no trust rule verifies: its
// statement only if it's unsigned, and so stored as it is.
func (e *Evaluator) unverifiedProvenance(ctx context.Context, target oras.ReadOnlyTarget, referrers []ocispec.Descriptor) Provenance {
	if len(referrers) == 0 {
		return Provenance{}
	}
	result := Provenance{
		Present: true,
		Signed:  anySigned(referrers),
	}
	for _, referrer := range referrers {
		if referrer.Annotations[signature.AnnotationPlugin] != "" {
			continue
		}
		_, statement, err := transfer.FetchAttachment(ctx, target, referrer, pluginlib.InTotoPayloadType)
		if err != nil {
			continue
		}
		if details, err := provenance.Describe(statement); err == nil {
			result.Details = details
			result.HasDetails = true
			return result
		}
	}
	return result
}

// anySigned reports whether any of a package's provenance referrers is
// signed.
func anySigned(referrers []ocispec.Descriptor) bool {
	for _, referrer := range referrers {
		if referrer.Annotations[signature.AnnotationPlugin] != "" {
			return true
		}
	}
	return false
}

// parseTime parses an RFC 3339 annotation, or returns the zero time.
func parseTime(annotation string) time.Time {
	parsed, err := time.Parse(time.RFC3339, annotation)
	if err != nil {
		return time.Time{}
	}
	return parsed.UTC()
}
