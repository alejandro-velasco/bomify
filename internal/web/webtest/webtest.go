// Package webtest pushes bomify packages into an OCI image layout, for
// the tests of bomify serve's web UI.
package webtest

import (
	"context"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"oras.land/oras-go/v2"
	"oras.land/oras-go/v2/content/oci"

	"github.com/platform-tooling/bomify/internal/build"
	"github.com/platform-tooling/bomify/internal/layout"
	"github.com/platform-tooling/bomify/internal/oci/push"
	"github.com/platform-tooling/bomify/internal/oci/transfer"
	"github.com/platform-tooling/bomify/internal/provenance"
	"github.com/platform-tooling/bomify/internal/security"
	"github.com/platform-tooling/bomify/internal/signature"
	"github.com/platform-tooling/bomify/internal/testutil"
	pluginlib "github.com/platform-tooling/bomify/pkg/plugin"
)

// Repository is the repository packages are pushed as, though they're
// tagged in the store by tag alone, as a registry lists them.
const Repository = "registry.example.com/team/app"

// Package describes a package to push.
type Package struct {
	// Name and Version are the SBOM's metadata.component.
	Name    string
	Version string
	// Timestamp is the SBOM's metadata.timestamp, which push records as
	// the package's creation time, or "" for none.
	Timestamp string
	// Components each get one file, named after the component.
	Components []cdx.Component
}

// NewStore returns an empty OCI image layout to push packages into.
func NewStore(t testing.TB) *oci.Store {
	t.Helper()
	store, err := oci.New(t.TempDir())
	if err != nil {
		t.Fatalf("new oci store: %v", err)
	}
	return store
}

// Registry serves a store as a registry serves a repository: it resolves
// "<repository>:<tag>" and "<repository>@<digest>", for any repository,
// as well as a bare tag or digest, which is all the store itself
// resolves.
type Registry struct {
	*oci.Store
}

// Resolve resolves reference, with or without a repository's name before
// it.
func (r Registry) Resolve(ctx context.Context, reference string) (ocispec.Descriptor, error) {
	if index := strings.LastIndex(reference, "@"); index >= 0 {
		return r.Store.Resolve(ctx, reference[index+1:])
	}
	if index := strings.LastIndex(reference, "/"); index >= 0 {
		_, tag, _ := strings.Cut(reference[index+1:], ":")
		reference = tag
	}
	return r.Store.Resolve(ctx, reference)
}

// PushImage pushes an empty image, not a bomify package, tagged tag.
func PushImage(t testing.TB, store *oci.Store, tag string) ocispec.Descriptor {
	t.Helper()
	ctx := context.Background()
	opts := oras.PackManifestOptions{}
	desc, err := oras.PackManifest(ctx, store, oras.PackManifestVersion1_1, "application/vnd.example.image", opts)
	if err != nil {
		t.Fatalf("pack an image: %v", err)
	}
	if err := store.Tag(ctx, desc, tag); err != nil {
		t.Fatalf("tag the image: %v", err)
	}
	return desc
}

// Generic returns a generic component, as a package of plain files has.
func Generic(name, version string) cdx.Component {
	component := cdx.Component{
		Type:       cdx.ComponentTypeFile,
		Name:       name,
		Version:    version,
		PackageURL: "pkg:generic/" + name + "@" + version,
	}
	return component
}

// Push records pkg as `bomify build` would and pushes it into store as
// `bomify push` would, tagged tag, returning its index's descriptor.
func Push(t testing.TB, store *oci.Store, tag string, pkg Package) ocispec.Descriptor {
	t.Helper()
	ctx := context.Background()

	sourceDir := t.TempDir()
	for _, component := range pkg.Components {
		componentDir := layout.ComponentLayer(sourceDir, component.PackageURL)
		if err := os.MkdirAll(componentDir, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", componentDir, err)
		}
		file := filepath.Join(componentDir, component.Name+".txt")
		if err := os.WriteFile(file, []byte(component.Name+" content"), 0o644); err != nil {
			t.Fatalf("write %s: %v", file, err)
		}
	}

	sbomPath := writeSBOM(t, pkg)
	sbomHash, _, err := build.RecordManifest(sourceDir, sbomPath)
	if err != nil {
		t.Fatalf("RecordManifest: %v", err)
	}
	ref := Repository + ":" + tag
	if err := build.UpdateRepositories(sourceDir, []string{ref}, sbomHash); err != nil {
		t.Fatalf("UpdateRepositories: %v", err)
	}
	opts := transfer.Options{
		Concurrency: 1,
	}
	if _, err := push.Push(ctx, store, ref, sourceDir, opts); err != nil {
		t.Fatalf("Push: %v", err)
	}

	// Push tagged the full reference; a registry lists the tag alone.
	desc, err := store.Resolve(ctx, ref)
	if err != nil {
		t.Fatalf("resolve %s: %v", ref, err)
	}
	if err := store.Tag(ctx, desc, tag); err != nil {
		t.Fatalf("tag %s: %v", tag, err)
	}
	if err := store.Untag(ctx, ref); err != nil {
		t.Fatalf("untag %s: %v", ref, err)
	}
	return desc
}

// Scanner is the scanner AttachReports' reports name.
const Scanner = "grype"

// Vulnerability is one vulnerability a report finds.
type Vulnerability struct {
	ID       string
	Severity cdx.Severity
}

// AttachReports publishes a scan of the package manifest names, as push
// attaches one: a report by Scanner of each component vulnerabilities
// has an entry for, finding those vulnerabilities in it. A component
// with no entry gets no report.
func AttachReports(t testing.TB, store *oci.Store, manifest ocispec.Descriptor, components []cdx.Component, vulnerabilities map[string][]Vulnerability) {
	t.Helper()
	baseDir := t.TempDir()
	scannedAt := time.Date(2026, 3, 5, 6, 7, 0, 0, time.UTC)
	var reported []cdx.Component
	for _, component := range components {
		found, ok := vulnerabilities[component.PackageURL]
		if !ok {
			continue
		}
		result := pluginlib.SecurityResult{
			Vulnerabilities: []cdx.Vulnerability{},
		}
		for _, vulnerability := range found {
			entry := cdx.Vulnerability{
				ID:      vulnerability.ID,
				Ratings: &[]cdx.VulnerabilityRating{{Severity: vulnerability.Severity}},
				Affects: &[]cdx.Affects{{Ref: component.PackageURL}},
			}
			result.Vulnerabilities = append(result.Vulnerabilities, entry)
		}
		report := security.NewReport(component, result, Scanner, scannedAt)
		componentReport := security.ComponentReport{
			Component: component,
			Scanner:   Scanner,
			Report:    report,
		}
		if _, err := security.WriteReport(baseDir, componentReport); err != nil {
			t.Fatalf("WriteReport: %v", err)
		}
		reported = append(reported, component)
	}
	if _, _, _, err := security.Attach(context.Background(), store, manifest, baseDir, reported, nil); err != nil {
		t.Fatalf("Attach: %v", err)
	}
}

// FakeSigner is the kind InstallSigner installs the fake signing plugin
// as: it signs with an HMAC keyed by --option key=<key>, and reports the
// signer as "key:<key>".
const FakeSigner = "fakesign"

// InstallSigner installs the fake signing plugin into dataDir's plugins.
func InstallSigner(t testing.TB, dataDir string) {
	t.Helper()
	testutil.InstallFakePlugin(t, layout.Plugins(dataDir), FakeSigner)
}

// SignerPlugin is the fake signing plugin, keyed key.
func SignerPlugin(key string) signature.Plugin {
	plugin := signature.Plugin{
		Kind:    FakeSigner,
		Options: []string{"key=" + key},
	}
	return plugin
}

// TrustedSigner is a trust rule's signer for the fake signing plugin,
// keyed key, and named after it.
func TrustedSigner(key string) signature.Signer {
	signer := signature.Signer{
		Name:    key,
		Kind:    FakeSigner,
		Options: []string{"key=" + key},
	}
	return signer
}

// Sign signs the package manifest names with key, with the fake signing
// plugin InstallSigner installed into dataDir.
func Sign(t testing.TB, store *oci.Store, manifest ocispec.Descriptor, dataDir, key string) {
	t.Helper()
	logger := slog.New(slog.DiscardHandler)
	signer, err := signature.NewSigner(layout.Plugins(dataDir), SignerPlugin(key), logger)
	if err != nil {
		t.Fatalf("NewSigner: %v", err)
	}
	if err := signer(context.Background(), store, Repository+":latest", manifest); err != nil {
		t.Fatalf("sign: %v", err)
	}
}

// AttachProvenance attaches the build provenance of the package manifest
// names, attested with key by the fake signing plugin InstallSigner
// installed into dataDir, or unsigned for key "".
func AttachProvenance(t testing.TB, store *oci.Store, manifest ocispec.Descriptor, dataDir, key string) {
	t.Helper()
	ctx := context.Background()
	pkg, err := transfer.FetchPackage(ctx, store, manifest)
	if err != nil {
		t.Fatalf("FetchPackage: %v", err)
	}
	sbomHash := pkg.SBOMManifest.Config.Digest.Encoded()
	baseDir := t.TempDir()
	recorder := provenance.NewRecorder()
	if err := recorder.Write(baseDir, sbomHash, []string{"latest"}); err != nil {
		t.Fatalf("Write: %v", err)
	}
	var attest transfer.Attester
	if key != "" {
		logger := slog.New(slog.DiscardHandler)
		plugins := []signature.Plugin{SignerPlugin(key)}
		_, attest, err = signature.NewSigners(layout.Plugins(dataDir), plugins, logger)
		if err != nil {
			t.Fatalf("NewSigners: %v", err)
		}
	}
	if _, _, err := provenance.Attach(ctx, store, Repository+":latest", baseDir, sbomHash, manifest, attest); err != nil {
		t.Fatalf("Attach: %v", err)
	}
}

// writeSBOM writes pkg's SBOM, returning its path.
func writeSBOM(t testing.TB, pkg Package) string {
	t.Helper()
	metadata := cdx.Metadata{
		Timestamp: pkg.Timestamp,
		Component: &cdx.Component{
			Type:       cdx.ComponentTypeApplication,
			Name:       pkg.Name,
			Version:    pkg.Version,
			PackageURL: "pkg:generic/" + pkg.Name + "@" + pkg.Version,
			BOMRef:     "pkg:generic/" + pkg.Name + "@" + pkg.Version,
		},
	}
	bom := cdx.NewBOM()
	bom.Metadata = &metadata
	bom.Components = &pkg.Components
	sbom, err := json.Marshal(bom)
	if err != nil {
		t.Fatalf("marshal sbom: %v", err)
	}
	path := filepath.Join(t.TempDir(), "sbom.cdx.json")
	if err := os.WriteFile(path, sbom, 0o644); err != nil {
		t.Fatalf("write sbom: %v", err)
	}
	return path
}
