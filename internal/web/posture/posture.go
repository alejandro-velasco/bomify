// Package posture judges a package's security posture for bomify serve:
// whether its published vulnerability reports pass the scan policy rule
// that applies to it, as bomify pull's gate would judge them.
package posture

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"oras.land/oras-go/v2"

	"github.com/platform-tooling/bomify/internal/layout"
	"github.com/platform-tooling/bomify/internal/oci/transfer"
	"github.com/platform-tooling/bomify/internal/security"
	"github.com/platform-tooling/bomify/internal/signature"
	"github.com/platform-tooling/bomify/internal/web/catalog"
)

// Status is a package's posture, in short.
type Status int

const (
	// NoReports is a package with no published scan, or one whose scan
	// can't be used, such as one that fails its trust rule's verification.
	NoReports Status = iota
	// NoRule is a package no scan policy rule can fail: none applies, or
	// the one that does has no failing condition.
	NoRule
	// Pass is a package its rule doesn't fail.
	Pass
	// Fail is a package its rule fails.
	Fail
)

var statusNames = map[Status]string{
	NoReports: "No reports",
	NoRule:    "No rule",
	Pass:      "Pass",
	Fail:      "Fail",
}

// String returns how a page names s.
func (s Status) String() string {
	return statusNames[s]
}

// SeverityCount is how many vulnerabilities of one severity a package's
// reports find.
type SeverityCount struct {
	Severity security.Severity
	Count    int
}

// Posture is a package's security posture: its published scan, judged
// against the scan policy rule that applies to it.
type Posture struct {
	Status Status
	// Reason says why the Status is NoReports.
	Reason string

	// Rule is the scan policy rule that applies to the package, if
	// Matched, and FailOn and FailOnUnscanned its conditions.
	Matched         bool
	Rule            security.Rule
	FailOn          security.Severity
	FailOnUnscanned bool

	// Referrer is the published scan's referrer, ScannedAt the newest of
	// its reports' scan times, and Scanners the scanners that made them.
	Referrer  digest.Digest
	ScannedAt time.Time
	Scanners  []string

	// Findings fail the rule, and Suppressed would have but VEX exempted
	// them.
	Findings   []security.Finding
	Suppressed []security.Suppressed
	// Unscanned are the package's components the scan has no report of.
	Unscanned []cdx.Component
	// Severities counts every vulnerability the reports find, whatever the
	// rule, that VEX doesn't exempt, most severe first, and
	// SuppressedTotal how many VEX does.
	Severities      []SeverityCount
	SuppressedTotal int
}

// Evaluator judges packages' postures against a data directory's scan
// policy rules, trust rules, VEX, and keys, caching each package's for a
// while: a scan can be published, or a rule changed, at any time.
type Evaluator struct {
	dataDir string
	ttl     time.Duration
	logger  *slog.Logger
	now     func() time.Time

	mutex  sync.Mutex
	cached map[string]cachedPosture
}

// cachedPosture is a posture, as judged at judged.
type cachedPosture struct {
	posture *Posture
	judged  time.Time
}

// New returns an Evaluator for dataDir's rules that judges a package
// again once ttl has passed, or its rules change.
func New(dataDir string, ttl time.Duration, logger *slog.Logger) *Evaluator {
	evaluator := &Evaluator{
		dataDir: dataDir,
		ttl:     ttl,
		logger:  logger,
		now:     time.Now,
		cached:  map[string]cachedPosture{},
	}
	return evaluator
}

// Cached returns pkg's posture if it's been judged and is still fresh,
// without judging it.
func (e *Evaluator) Cached(pkg *catalog.Package) (*Posture, bool) {
	key := e.key(pkg)
	e.mutex.Lock()
	cached, ok := e.cached[key]
	e.mutex.Unlock()
	age := e.now().Sub(cached.judged)
	if !ok || age >= e.ttl {
		return nil, false
	}
	return cached.posture, true
}

// Evaluate judges pkg's posture, reading its scan and VEX from target, or
// returns it from the cache.
func (e *Evaluator) Evaluate(ctx context.Context, target oras.ReadOnlyTarget, pkg *catalog.Package) (*Posture, error) {
	if posture, ok := e.Cached(pkg); ok {
		return posture, nil
	}
	posture, err := e.evaluate(ctx, target, pkg)
	if err != nil {
		return nil, err
	}
	entry := cachedPosture{
		posture: posture,
		judged:  e.now(),
	}
	key := e.key(pkg)
	e.mutex.Lock()
	e.cached[key] = entry
	e.mutex.Unlock()
	return posture, nil
}

// key is pkg's cache key: its reference, and when each rule file it's
// judged by last changed, so changing one judges it again.
func (e *Evaluator) key(pkg *catalog.Package) string {
	files := []string{
		layout.ScanConfig(e.dataDir),
		layout.TrustConfig(e.dataDir),
		filepath.Join(layout.VEX(e.dataDir), "index.json"),
		filepath.Join(layout.Keys(e.dataDir), "index.json"),
	}
	stamps := make([]string, 0, len(files))
	for _, file := range files {
		stamp := "-"
		if info, err := os.Stat(file); err == nil {
			stamp = info.ModTime().UTC().Format(time.RFC3339Nano)
		}
		stamps = append(stamps, stamp)
	}
	return pkg.Ref() + " " + strings.Join(stamps, " ")
}

// evaluate judges pkg's posture as bomify pull's gate would judge the
// scan it publishes, with these differences: pull scans afresh, while
// this judges the newest scan published with the package, and a
// component that scan has no report of counts as unscanned.
func (e *Evaluator) evaluate(ctx context.Context, target oras.ReadOnlyTarget, pkg *catalog.Package) (*Posture, error) {
	ref := pkg.Ref()
	rules, err := security.Read(e.dataDir)
	if err != nil {
		return nil, err
	}
	rule, matched := security.Resolve(rules, ref)
	trustRules, err := signature.ReadResolved(e.dataDir)
	if err != nil {
		return nil, err
	}
	policy := signature.Policy{
		Rules: trustRules,
	}
	verifier := signature.NewVerifier(layout.Plugins(e.dataDir), policy, e.logger)

	gate := security.Gate{}
	if matched {
		gate, err = rule.Gate()
		if err != nil {
			return nil, fmt.Errorf("scan policy rule %q: %w", rule.Match, err)
		}
	}
	posture := &Posture{
		Matched:         matched,
		Rule:            rule,
		FailOn:          gate.FailOn,
		FailOnUnscanned: gate.FailOnUnscanned,
	}

	referrer, layers, err := security.NewestReports(ctx, target, ref, pkg.Descriptor, verifier)
	if err != nil {
		posture.Status = NoReports
		posture.Reason = err.Error()
		return posture, nil
	}
	if referrer.Digest == "" {
		posture.Status = NoReports
		posture.Reason = "The package has no published scan."
		return posture, nil
	}
	posture.Referrer = referrer.Digest
	posture.ScannedAt = parseTime(referrer.Annotations[ocispec.AnnotationCreated])
	posture.Scanners = splitScanners(referrer.Annotations[security.AnnotationScanPlugin])

	reports, unscanned, err := readReports(ctx, target, layers, pkg.Components)
	if err != nil {
		posture.Status = NoReports
		posture.Reason = err.Error()
		return posture, nil
	}
	posture.Unscanned = unscanned

	vex, err := e.vex(ctx, target, pkg, rule, policy, verifier)
	if err != nil {
		return nil, err
	}
	gate.VEX = vex

	// Every vulnerability, whatever the rule, for the summary.
	everything := security.Gate{
		FailOn: security.SeverityInfo,
		VEX:    vex,
	}
	all := everything.Evaluate(reports)
	posture.Severities = countBySeverity(all.Findings)
	posture.SuppressedTotal = len(all.Suppressed)

	if !matched || !gate.CanFail() {
		posture.Status = NoRule
		return posture, nil
	}
	evaluation := gate.Evaluate(reports)
	posture.Findings = evaluation.Findings
	posture.Suppressed = evaluation.Suppressed
	skipped := make([]security.Skipped, 0, len(unscanned))
	for _, component := range unscanned {
		entry := security.Skipped{
			Component: component,
			Reason:    "no published report",
		}
		skipped = append(skipped, entry)
	}
	posture.Status = Pass
	if evaluation.Err(gate, skipped) != nil {
		posture.Status = Fail
	}
	return posture, nil
}

// vex returns the VEX that applies to pkg as bomify pull applies it: the
// VEX published with the package, counted only where its trust rule
// verifies it, then rule's own VEX, which wins where they disagree.
func (e *Evaluator) vex(ctx context.Context, target oras.ReadOnlyTarget, pkg *catalog.Package, rule security.Rule, policy signature.Policy, verifier transfer.Verifier) (*security.VEX, error) {
	var ruleVEX *security.VEX
	paths, err := security.ResolveVEX(e.dataDir, rule.VEX)
	if err != nil {
		return nil, fmt.Errorf("scan policy rule %q: %w", rule.Match, err)
	}
	if len(paths) > 0 {
		ruleVEX, err = security.LoadVEX(paths)
		if err != nil {
			return nil, fmt.Errorf("scan policy rule %q: %w", rule.Match, err)
		}
	}
	ref := pkg.Ref()
	var verifyPublished transfer.Verifier
	if _, verifies := policy.For(ref); verifies {
		verifyPublished = verifier
	}
	published := security.PublishedVEX(ctx, target, ref, pkg.Descriptor, verifyPublished, e.logger)
	return security.CombineVEX(published, ruleVEX), nil
}

// readReports reads the report layers, each as the report of the one of
// components its purl names, and returns them with the components none
// reports on.
func readReports(ctx context.Context, target oras.ReadOnlyTarget, layers []ocispec.Descriptor, components []catalog.Component) ([]security.ComponentReport, []cdx.Component, error) {
	byPurl := map[string]cdx.Component{}
	for _, component := range components {
		byPurl[component.Purl] = cdx.Component{
			Name:       component.Name,
			Version:    component.Version,
			PackageURL: component.Purl,
		}
	}

	reports := make([]security.ComponentReport, 0, len(layers))
	reported := map[string]bool{}
	for _, layer := range layers {
		purl, scanner, report, err := security.ReadReportLayer(ctx, target, layer)
		if err != nil {
			return nil, nil, err
		}
		component, ok := byPurl[purl]
		if !ok {
			component = cdx.Component{
				Name:       purl,
				PackageURL: purl,
			}
		}
		entry := security.ComponentReport{
			Component: component,
			Scanner:   scanner,
			Report:    report,
		}
		reports = append(reports, entry)
		reported[purl] = true
	}

	var unscanned []cdx.Component
	for _, component := range components {
		if !reported[component.Purl] {
			unscanned = append(unscanned, byPurl[component.Purl])
		}
	}
	return reports, unscanned, nil
}

// countBySeverity counts findings by severity, most severe first,
// leaving out severities none has.
func countBySeverity(findings []security.Finding) []SeverityCount {
	counts := map[security.Severity]int{}
	for _, finding := range findings {
		counts[finding.Severity]++
	}
	var counted []SeverityCount
	for severity := security.SeverityCritical; severity > security.SeverityNone; severity-- {
		if counts[severity] == 0 {
			continue
		}
		entry := SeverityCount{
			Severity: severity,
			Count:    counts[severity],
		}
		counted = append(counted, entry)
	}
	return counted
}

// splitScanners splits a reports referrer's comma-separated scanners.
func splitScanners(annotation string) []string {
	var scanners []string
	for _, scanner := range strings.Split(annotation, ",") {
		if scanner = strings.TrimSpace(scanner); scanner != "" {
			scanners = append(scanners, scanner)
		}
	}
	slices.Sort(scanners)
	return scanners
}

// parseTime parses an RFC 3339 annotation, or returns the zero time.
func parseTime(annotation string) time.Time {
	parsed, err := time.Parse(time.RFC3339, annotation)
	if err != nil {
		return time.Time{}
	}
	return parsed.UTC()
}
