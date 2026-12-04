package signers

import (
	"context"
	"log/slog"
	"strings"
	"testing"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"oras.land/oras-go/v2/content/oci"

	"github.com/platform-tooling/bomify/internal/provenance"
	"github.com/platform-tooling/bomify/internal/signature"
	"github.com/platform-tooling/bomify/internal/web/catalog"
	"github.com/platform-tooling/bomify/internal/web/webtest"
)

// fixture is a pushed package, and a data directory with the fake signing
// plugin installed.
type fixture struct {
	store   *oci.Store
	desc    ocispec.Descriptor
	dataDir string
	logger  *slog.Logger
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	store := webtest.NewStore(t)
	pkg := webtest.Package{
		Name:       "app",
		Version:    "1.0",
		Components: []cdx.Component{webtest.Generic("tool", "1")},
	}
	desc := webtest.Push(t, store, "1.0", pkg)
	dataDir := t.TempDir()
	webtest.InstallSigner(t, dataDir)
	logger := slog.New(slog.DiscardHandler)
	f := &fixture{
		store:   store,
		desc:    desc,
		dataDir: dataDir,
		logger:  logger,
	}
	return f
}

// sign signs the package with key.
func (f *fixture) sign(t *testing.T, key string) {
	t.Helper()
	webtest.Sign(t, f.store, f.desc, f.dataDir, key)
}

// attachProvenance attaches the package's build provenance, attested
// with key, or unsigned for key "".
func (f *fixture) attachProvenance(t *testing.T, key string) {
	t.Helper()
	webtest.AttachProvenance(t, f.store, f.desc, f.dataDir, key)
}

// trust adds a trust rule matching every package, trusting keys, of
// which require must verify (0 for all).
func (f *fixture) trust(t *testing.T, require int, keys ...string) {
	t.Helper()
	var trusted []signature.Signer
	for _, key := range keys {
		trusted = append(trusted, webtest.TrustedSigner(key))
	}
	rule := signature.Rule{
		Signers: trusted,
		Require: require,
	}
	if err := signature.SetRule(f.dataDir, rule); err != nil {
		t.Fatalf("SetRule: %v", err)
	}
}

// evaluate verifies the package's signatures.
func (f *fixture) evaluate(t *testing.T) *Signatures {
	t.Helper()
	registry := webtest.Registry{Store: f.store}
	open := func(string) (catalog.Repository, error) { return registry, nil }
	cat := catalog.New(open, time.Minute)
	ctx := context.Background()
	pkg, err := cat.Package(ctx, webtest.Repository, f.desc.Digest)
	if err != nil {
		t.Fatalf("Package: %v", err)
	}
	evaluator := New(f.dataDir, time.Minute, f.logger)
	signatures, err := evaluator.Evaluate(ctx, registry, pkg)
	if err != nil {
		t.Fatalf("Evaluate() error = %v", err)
	}
	return signatures
}

func TestUnsignedWithoutATrustRule(t *testing.T) {
	f := newFixture(t)

	got := f.evaluate(t)

	if got.Status != Unsigned || got.Matched || len(got.Signatures) != 0 {
		t.Errorf("got %s, matched %v, %d signatures; want Unsigned, unmatched, none", got.Status, got.Matched, len(got.Signatures))
	}
}

func TestSignedWithoutATrustRuleIsNotVerified(t *testing.T) {
	f := newFixture(t)
	f.sign(t, "alice")

	got := f.evaluate(t)

	if got.Status != NoTrustRule {
		t.Errorf("Status = %s, want %s", got.Status, NoTrustRule)
	}
	if len(got.Signatures) != 1 || got.Signatures[0].Plugin != webtest.FakeSigner {
		t.Errorf("Signatures = %+v, want one made by %s", got.Signatures, webtest.FakeSigner)
	}
	if len(got.Signers) != 0 {
		t.Errorf("Signers = %+v, want none verified without a rule", got.Signers)
	}
}

func TestTrustRuleSigners(t *testing.T) {
	for _, test := range []struct {
		name         string
		signedBy     []string
		trusted      []string
		require      int
		wantStatus   Status
		wantCount    int
		wantRequired int
		// wantIdentities is each trusted signer's identity, "" for one
		// that verified nothing.
		wantIdentities []string
	}{
		{
			name:           "its one signer verifies",
			signedBy:       []string{"alice"},
			trusted:        []string{"alice"},
			wantStatus:     Verified,
			wantCount:      1,
			wantRequired:   1,
			wantIdentities: []string{"key:alice"},
		},
		{
			name:           "all signers required, one missing",
			signedBy:       []string{"alice"},
			trusted:        []string{"alice", "bob"},
			wantStatus:     NotVerified,
			wantCount:      1,
			wantRequired:   2,
			wantIdentities: []string{"key:alice", ""},
		},
		{
			name:           "one of two required",
			signedBy:       []string{"bob"},
			trusted:        []string{"alice", "bob"},
			require:        1,
			wantStatus:     Verified,
			wantCount:      1,
			wantRequired:   1,
			wantIdentities: []string{"", "key:bob"},
		},
		{
			name:           "both, though one was enough",
			signedBy:       []string{"alice", "bob"},
			trusted:        []string{"alice", "bob"},
			require:        1,
			wantStatus:     Verified,
			wantCount:      2,
			wantRequired:   1,
			wantIdentities: []string{"key:alice", "key:bob"},
		},
		{
			name:           "unsigned",
			trusted:        []string{"alice"},
			wantStatus:     NotVerified,
			wantRequired:   1,
			wantIdentities: []string{""},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newFixture(t)
			for _, key := range test.signedBy {
				f.sign(t, key)
			}
			f.trust(t, test.require, test.trusted...)

			got := f.evaluate(t)

			if got.Status != test.wantStatus || got.Count != test.wantCount || got.Required != test.wantRequired {
				t.Errorf("got %s, %d of %d; want %s, %d of %d", got.Status, got.Count, got.Required, test.wantStatus, test.wantCount, test.wantRequired)
			}
			if len(got.Signers) != len(test.wantIdentities) {
				t.Fatalf("Signers = %+v, want %d", got.Signers, len(test.wantIdentities))
			}
			for index, want := range test.wantIdentities {
				signer := got.Signers[index]
				if signer.Identity != want {
					t.Errorf("signer %s: Identity = %q, want %q", signer.Name, signer.Identity, want)
				}
				if (want == "") != (signer.Err != "") {
					t.Errorf("signer %s: Err = %q, want one only if it verified nothing", signer.Name, signer.Err)
				}
			}
		})
	}
}

func TestProvenanceVerifiedByATrustedSigner(t *testing.T) {
	f := newFixture(t)
	f.sign(t, "alice")
	f.attachProvenance(t, "alice")
	f.trust(t, 0, "alice")

	got := f.evaluate(t).Provenance

	if !got.Present || !got.Signed || !got.Verified || got.Signer != "key:alice" {
		t.Errorf("Provenance = %+v, want it present, signed, and verified by key:alice", got)
	}
	if !got.HasDetails || got.Details.BuilderID != provenance.BuilderID {
		t.Errorf("Details = %+v, want bomify's build", got.Details)
	}
}

func TestProvenanceAnUntrustedSignerAttested(t *testing.T) {
	f := newFixture(t)
	f.sign(t, "alice")
	f.attachProvenance(t, "mallory")
	f.trust(t, 0, "alice")

	got := f.evaluate(t).Provenance

	if !got.Present || got.Verified || got.HasDetails {
		t.Errorf("Provenance = %+v, want it present but neither verified nor read", got)
	}
	if !strings.Contains(got.Err, "provenance") {
		t.Errorf("Err = %q, want why it didn't verify", got.Err)
	}
}

func TestUnsignedProvenanceIsReadButNotVerified(t *testing.T) {
	f := newFixture(t)
	f.attachProvenance(t, "")

	got := f.evaluate(t).Provenance

	if !got.Present || got.Signed || got.Verified {
		t.Errorf("Provenance = %+v, want it present, unsigned, and unverified", got)
	}
	if !got.HasDetails || got.Details.BuilderID != provenance.BuilderID {
		t.Errorf("Details = %+v, want them read from the unsigned statement", got.Details)
	}
}
