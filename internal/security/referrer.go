package security

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"oras.land/oras-go/v2"
	"oras.land/oras-go/v2/content"
	"oras.land/oras-go/v2/errdef"
	"oras.land/oras-go/v2/registry"

	"github.com/platform-tooling/bomify/internal/layout"
	"github.com/platform-tooling/bomify/internal/oci/transfer"
	"github.com/platform-tooling/bomify/internal/sbom"
)

// AnnotationScanPlugin names the scanning plugin that produced a report:
// on each report layer, the one scanner whose report it is (which pull
// restores it as); on the report referrer, every scanner it carries
// reports of, comma-separated, purely informational.
const AnnotationScanPlugin = "land.bomify.scan.plugin"

// AttachedReport is one scanner's vulnerability report of one component,
// attached to a package.
type AttachedReport struct {
	Purl    string
	Scanner string
	Hash    string
}

// Attach pushes every local vulnerability report (see WriteReport) of
// every component in components — one per scanner that scanned it — into
// target, as the layers of a single VulnerabilityReportsArtifactType
// referrer whose subject is the package manifest, manifest. It returns
// that referrer and the reports it carries, in components' order and by
// scanner within each; ok is false, and nothing is pushed, when no
// component has a local report at all.
//
// The referrer is built only from the reports themselves — its created
// annotation is the newest report's scan time, not the time of the push
// — so pushing an unchanged package with unchanged reports again
// produces the very same referrer rather than stacking up another.
func Attach(ctx context.Context, target oras.Target, manifest ocispec.Descriptor, baseDir string, components []cdx.Component, progress transfer.ProgressFunc) (referrer ocispec.Descriptor, attached []AttachedReport, ok bool, err error) {
	var (
		layers   []ocispec.Descriptor
		newest   time.Time
		scanners []string
		seen     = map[string]bool{}
	)
	for _, component := range components {
		purlHash := layout.PurlHash(component.PackageURL)
		if seen[purlHash] {
			continue
		}
		seen[purlHash] = true

		stored, err := ReadReports(baseDir, purlHash)
		if err != nil {
			return ocispec.Descriptor{}, nil, false, err
		}
		for _, s := range stored {
			data, err := os.ReadFile(s.Path)
			if err != nil {
				return ocispec.Descriptor{}, nil, false, fmt.Errorf("read vulnerability report %s: %w", s.Path, err)
			}

			if report, err := sbom.LoadBytes(data); err == nil {
				if scannedAt := reportScannedAt(report); scannedAt.After(newest) {
					newest = scannedAt
				}
			}
			if !slices.Contains(scanners, s.Scanner) {
				scanners = append(scanners, s.Scanner)
			}

			// Titled with its path under the data directory's reports, so a
			// tool pulling the referrer into a directory (e.g. "oras pull")
			// lays the reports out as bomify keeps them.
			title, err := filepath.Rel(layout.Reports(baseDir), s.Path)
			if err != nil {
				return ocispec.Descriptor{}, nil, false, fmt.Errorf("title vulnerability report %s: %w", s.Path, err)
			}

			purl := component.PackageURL
			label := fmt.Sprintf("%s (%s)", transfer.Label(purl, purlHash), s.Scanner)
			desc, err := transfer.PushBytes(ctx, target, data, transfer.VulnerabilityReportMediaType, "vulnerability report: "+label, progress)
			if err != nil {
				return ocispec.Descriptor{}, nil, false, fmt.Errorf("push vulnerability report %s: %w", label, err)
			}
			desc.Annotations = map[string]string{
				ocispec.AnnotationTitle: filepath.ToSlash(title),
				transfer.AnnotationPurl: purl,
				AnnotationScanPlugin:    s.Scanner,
			}
			layers = append(layers, desc)
			attached = append(attached, AttachedReport{Purl: purl, Scanner: s.Scanner, Hash: desc.Digest.Encoded()})
		}
	}
	if len(layers) == 0 {
		return ocispec.Descriptor{}, nil, false, nil
	}

	if newest.IsZero() {
		newest = time.Unix(0, 0)
	}
	annotations := map[string]string{
		ocispec.AnnotationCreated: newest.UTC().Format(time.RFC3339),
	}
	if len(scanners) > 0 {
		slices.Sort(scanners)
		annotations[AnnotationScanPlugin] = strings.Join(scanners, ",")
	}

	// Built only from the reports themselves, so an identical referrer
	// already in target — the same reports pushed again — is left alone
	// (see transfer.PushReferrer).
	referrer, err = transfer.PushReferrer(ctx, target, manifest, transfer.VulnerabilityReportsArtifactType, layers, annotations, "vulnerability reports")
	if err != nil {
		return ocispec.Descriptor{}, nil, false, err
	}
	return referrer, attached, true, nil
}

// reportScannedAt returns when report was scanned, as NewReport recorded
// it, or the zero time if the report doesn't say.
func reportScannedAt(report *cdx.BOM) time.Time {
	if report.Metadata == nil {
		return time.Time{}
	}
	scannedAt, _ := time.Parse(time.RFC3339, report.Metadata.Timestamp)
	return scannedAt
}

// ReportReferrers lists manifest's vulnerability report referrers in target,
// newest first (see transfer.Referrers).
func ReportReferrers(ctx context.Context, target content.ReadOnlyStorage, manifest ocispec.Descriptor) ([]ocispec.Descriptor, error) {
	return transfer.Referrers(ctx, target, manifest, transfer.VulnerabilityReportsArtifactType)
}

// FetchReports returns the report layers a vulnerability report referrer
// carries.
func FetchReports(ctx context.Context, target content.ReadOnlyStorage, referrer ocispec.Descriptor) ([]ocispec.Descriptor, error) {
	return transfer.ReferrerLayers(ctx, target, referrer, transfer.VulnerabilityReportMediaType)
}

// NewestReports returns the newest of manifest's vulnerability report
// referrers in target, the only one pull restores, and its report layers.
// With a non-nil verify, the referrer must pass it as ref's, as the
// package itself does, or NewestReports fails. referrer is the zero
// descriptor, and layers nil, if manifest has none.
func NewestReports(ctx context.Context, target oras.ReadOnlyTarget, ref string, manifest ocispec.Descriptor, verify transfer.Verifier) (referrer ocispec.Descriptor, layers []ocispec.Descriptor, err error) {
	referrers, err := ReportReferrers(ctx, target, manifest)
	if err != nil {
		return ocispec.Descriptor{}, nil, err
	}
	if len(referrers) == 0 {
		return ocispec.Descriptor{}, nil, nil
	}
	newest := referrers[0]

	if verify != nil {
		if err := verify(ctx, target, ref, newest); err != nil {
			return ocispec.Descriptor{}, nil, fmt.Errorf("verify vulnerability reports %s: %w", newest.Digest, err)
		}
	}

	layers, err = FetchReports(ctx, target, newest)
	if err != nil {
		return ocispec.Descriptor{}, nil, err
	}
	return newest, layers, nil
}

// maxReportSize bounds a report layer ReadReportLayer reads into memory:
// a scan of a large image reports on every package inside it.
const maxReportSize = 64 << 20

// ReadReportLayer reads the report layer desc, one of a vulnerability
// report referrer's (see FetchReports), from target: the component it
// reports on, by its purl annotation, the scanner that produced it, and
// the report.
func ReadReportLayer(ctx context.Context, target content.Fetcher, desc ocispec.Descriptor) (purl, scanner string, report *cdx.BOM, err error) {
	purl = desc.Annotations[transfer.AnnotationPurl]
	if purl == "" {
		return "", "", nil, fmt.Errorf("vulnerability report %s has no %s annotation", desc.Digest, transfer.AnnotationPurl)
	}
	scanner = desc.Annotations[AnnotationScanPlugin]
	if err := CheckScanner(scanner); err != nil {
		return "", "", nil, fmt.Errorf("vulnerability report %s (%s annotation): %w", desc.Digest, AnnotationScanPlugin, err)
	}
	if desc.Size > maxReportSize {
		return "", "", nil, fmt.Errorf("vulnerability report %s is %d bytes, over the %d it may be", desc.Digest, desc.Size, maxReportSize)
	}
	data, err := content.FetchAll(ctx, target, desc)
	if err != nil {
		return "", "", nil, fmt.Errorf("fetch vulnerability report %s: %w", desc.Digest, err)
	}
	report, err = sbom.LoadBytes(data)
	if err != nil {
		return "", "", nil, fmt.Errorf("decode vulnerability report %s: %w", desc.Digest, err)
	}
	return purl, scanner, report, nil
}

// PruneTarget is a target PruneReferrers can list and delete referrers
// in, such as a remote.Repository.
type PruneTarget interface {
	content.ReadOnlyGraphStorage
	content.Deleter
}

// PruneReferrers deletes all but the newest keep of manifest's
// vulnerability report referrers in target (see ReportReferrers), each along
// with anything referring to it in turn — typically its signature — so
// deleting a report never leaves an orphaned signature behind. keep < 1
// deletes nothing. Only VulnerabilityReportsArtifactType referrers are
// ever candidates: the package's own signatures, and anything any other
// tool attached, are left alone.
//
// Deletion is best-effort: it carries on past a referrer it fails to
// delete (plenty of registries refuse manifest deletes outright), and
// returns every referrer it did delete alongside every failure, joined.
func PruneReferrers(ctx context.Context, target PruneTarget, manifest ocispec.Descriptor, keep int) (deleted []ocispec.Descriptor, err error) {
	if keep < 1 {
		return nil, nil
	}

	referrers, err := ReportReferrers(ctx, target, manifest)
	if err != nil {
		return nil, err
	}
	if len(referrers) <= keep {
		return nil, nil
	}

	var failures []error
	for _, stale := range referrers[keep:] {
		dependents, err := registry.Referrers(ctx, target, stale, "")
		if err != nil {
			failures = append(failures, fmt.Errorf("list referrers of %s: %w", stale.Digest, err))
			continue
		}

		var dependentFailed bool
		for _, dependent := range dependents {
			if err := deleteIfExists(ctx, target, dependent); err != nil {
				failures = append(failures, fmt.Errorf("delete %s (referring to %s): %w", dependent.Digest, stale.Digest, err))
				dependentFailed = true
				continue
			}
			deleted = append(deleted, dependent)
		}
		// Deleting the report while something still refers to it would
		// orphan that; leave both for a later prune instead.
		if dependentFailed {
			continue
		}

		if err := deleteIfExists(ctx, target, stale); err != nil {
			failures = append(failures, fmt.Errorf("delete %s: %w", stale.Digest, err))
			continue
		}
		deleted = append(deleted, stale)
	}

	return deleted, errors.Join(failures...)
}

// deleteIfExists deletes desc from target, treating it already being gone
// as success: some targets (e.g. a local content/oci.Store, garbage
// collecting a report once its signature is deleted) remove it on their
// own.
func deleteIfExists(ctx context.Context, target content.Deleter, desc ocispec.Descriptor) error {
	if err := target.Delete(ctx, desc); err != nil && !errors.Is(err, errdef.ErrNotFound) {
		return err
	}
	return nil
}
