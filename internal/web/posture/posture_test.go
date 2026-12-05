package posture

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"

	"github.com/platform-tooling/bomify/internal/security"
	"github.com/platform-tooling/bomify/internal/signature"
	"github.com/platform-tooling/bomify/internal/web/catalog"
	"github.com/platform-tooling/bomify/internal/web/webtest"
)

var (
	tool = webtest.Generic("tool", "1")
	cli  = webtest.Generic("cli", "2")
)

// reportsOfBoth is a scan reporting a high vulnerability in tool and a
// low one in cli.
var reportsOfBoth = map[string][]webtest.Vulnerability{
	tool.PackageURL: {{ID: "CVE-2026-0001", Severity: cdx.SeverityHigh}},
	cli.PackageURL:  {{ID: "CVE-2026-0002", Severity: cdx.SeverityLow}},
}

// notAffected is an OpenVEX document saying tool isn't affected by
// CVE-2026-0001.
const notAffected = `{
  "@context": "https://openvex.dev/ns/v0.2.0",
  "@id": "https://example.com/vex/1",
  "author": "test",
  "timestamp": "2026-01-01T00:00:00Z",
  "version": 1,
  "statements": [
    {
      "vulnerability": {"name": "CVE-2026-0001"},
      "products": [{"@id": "pkg:generic/tool@1"}],
      "status": "not_affected",
      "justification": "vulnerable_code_not_in_execute_path"
    }
  ]
}`

// pushed pushes a package of tool and cli, attaching reports unless it's
// nil, and returns its store and the catalog's description of it.
func pushed(t *testing.T, reports map[string][]webtest.Vulnerability) (webtest.Registry, *catalog.Package) {
	t.Helper()
	store := webtest.NewStore(t)
	components := []cdx.Component{tool, cli}
	pkg := webtest.Package{
		Name:       "app",
		Version:    "1.0",
		Components: components,
	}
	desc := webtest.Push(t, store, "1.0", pkg)
	if reports != nil {
		webtest.AttachReports(t, store, desc, components, reports)
	}
	registry := webtest.Registry{Store: store}
	open := func(string) (catalog.Repository, error) { return registry, nil }
	cat := catalog.New(open, time.Minute)
	described, err := cat.Package(context.Background(), webtest.Repository, desc.Digest)
	if err != nil {
		t.Fatalf("Package: %v", err)
	}
	return registry, described
}

// addVEX stores the OpenVEX document notAffected in dataDir as name.
func addVEX(t *testing.T, dataDir, name string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), name+".json")
	if err := os.WriteFile(path, []byte(notAffected), 0o644); err != nil {
		t.Fatalf("write vex: %v", err)
	}
	if _, err := security.AddVEX(dataDir, name, path); err != nil {
		t.Fatalf("AddVEX: %v", err)
	}
}

func TestEvaluate(t *testing.T) {
	for _, test := range []struct {
		name    string
		reports map[string][]webtest.Vulnerability
		// setUp writes the data directory's rules.
		setUp          func(t *testing.T, dataDir string)
		wantStatus     Status
		wantReason     string
		wantFindings   int
		wantSuppressed int
		wantUnscanned  []string
	}{
		{
			name:       "no published scan",
			wantStatus: NoReports,
			wantReason: "no published scan",
		},
		{
			name:       "no rule",
			reports:    reportsOfBoth,
			wantStatus: NoRule,
		},
		{
			name:    "a rule that can't fail",
			reports: reportsOfBoth,
			setUp: func(t *testing.T, dataDir string) {
				setRule(t, dataDir, security.Rule{Scanners: []string{webtest.Scanner}})
			},
			wantStatus: NoRule,
		},
		{
			name:    "passes a threshold above its findings",
			reports: reportsOfBoth,
			setUp: func(t *testing.T, dataDir string) {
				setRule(t, dataDir, security.Rule{Scanners: []string{webtest.Scanner}, FailOn: "critical"})
			},
			wantStatus: Pass,
		},
		{
			name:    "fails a threshold at or below them",
			reports: reportsOfBoth,
			setUp: func(t *testing.T, dataDir string) {
				setRule(t, dataDir, security.Rule{Scanners: []string{webtest.Scanner}, FailOn: "low"})
			},
			wantStatus:   Fail,
			wantFindings: 2,
		},
		{
			name:    "passes once the rule's VEX exempts its finding",
			reports: reportsOfBoth,
			setUp: func(t *testing.T, dataDir string) {
				addVEX(t, dataDir, "accepted")
				setRule(t, dataDir, security.Rule{Scanners: []string{webtest.Scanner}, FailOn: "high", VEX: []string{"accepted"}})
			},
			wantStatus:     Pass,
			wantSuppressed: 1,
		},
		{
			name: "fails on a component the scan has no report of",
			reports: map[string][]webtest.Vulnerability{
				tool.PackageURL: {},
			},
			setUp: func(t *testing.T, dataDir string) {
				setRule(t, dataDir, security.Rule{Scanners: []string{webtest.Scanner}, FailOnUnscanned: true})
			},
			wantStatus:    Fail,
			wantUnscanned: []string{"cli"},
		},
		{
			name:    "reports its trust rule can't verify count as none",
			reports: reportsOfBoth,
			setUp: func(t *testing.T, dataDir string) {
				rule := signature.Rule{
					Signers: []signature.Signer{{Kind: "missing"}},
				}
				if err := signature.SetRule(dataDir, rule); err != nil {
					t.Fatalf("SetRule: %v", err)
				}
			},
			wantStatus: NoReports,
			wantReason: "verify vulnerability reports",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			registry, pkg := pushed(t, test.reports)
			dataDir := t.TempDir()
			if test.setUp != nil {
				test.setUp(t, dataDir)
			}
			logger := slog.New(slog.DiscardHandler)
			evaluator := New(dataDir, time.Minute, logger)

			posture, err := evaluator.Evaluate(context.Background(), registry, pkg)
			if err != nil {
				t.Fatalf("Evaluate() error = %v", err)
			}

			if posture.Status != test.wantStatus {
				t.Errorf("Status = %s, want %s (reason %q)", posture.Status, test.wantStatus, posture.Reason)
			}
			if !strings.Contains(strings.ToLower(posture.Reason), test.wantReason) {
				t.Errorf("Reason = %q, want it to contain %q", posture.Reason, test.wantReason)
			}
			if len(posture.Findings) != test.wantFindings {
				t.Errorf("Findings = %+v, want %d", posture.Findings, test.wantFindings)
			}
			if len(posture.Suppressed) != test.wantSuppressed {
				t.Errorf("Suppressed = %+v, want %d", posture.Suppressed, test.wantSuppressed)
			}
			var unscanned []string
			for _, component := range posture.Unscanned {
				unscanned = append(unscanned, component.Name)
			}
			if strings.Join(unscanned, ",") != strings.Join(test.wantUnscanned, ",") {
				t.Errorf("Unscanned = %v, want %v", unscanned, test.wantUnscanned)
			}
		})
	}
}

func TestEvaluateSummarizesEverySeverity(t *testing.T) {
	registry, pkg := pushed(t, reportsOfBoth)
	logger := slog.New(slog.DiscardHandler)
	evaluator := New(t.TempDir(), time.Minute, logger)

	posture, err := evaluator.Evaluate(context.Background(), registry, pkg)
	if err != nil {
		t.Fatalf("Evaluate() error = %v", err)
	}

	want := []SeverityCount{{security.SeverityHigh, 1}, {security.SeverityLow, 1}}
	if len(posture.Severities) != len(want) {
		t.Fatalf("Severities = %+v, want %+v", posture.Severities, want)
	}
	for index, count := range want {
		if posture.Severities[index] != count {
			t.Errorf("Severities[%d] = %+v, want %+v", index, posture.Severities[index], count)
		}
	}
	if strings.Join(posture.Scanners, ",") != webtest.Scanner || posture.ScannedAt.IsZero() || posture.Referrer == "" {
		t.Errorf("scan = %v at %v (%s), want %s's, with a time and referrer", posture.Scanners, posture.ScannedAt, posture.Referrer, webtest.Scanner)
	}
}

func TestEvaluateJudgesAgainWhenARuleChanges(t *testing.T) {
	registry, pkg := pushed(t, reportsOfBoth)
	dataDir := t.TempDir()
	logger := slog.New(slog.DiscardHandler)
	evaluator := New(dataDir, time.Hour, logger)
	ctx := context.Background()

	before, err := evaluator.Evaluate(ctx, registry, pkg)
	if err != nil || before.Status != NoRule {
		t.Fatalf("before a rule: %v, %v, want No rule", before, err)
	}
	setRule(t, dataDir, security.Rule{Scanners: []string{webtest.Scanner}, FailOn: "low"})
	after, err := evaluator.Evaluate(ctx, registry, pkg)
	if err != nil {
		t.Fatalf("Evaluate() error = %v", err)
	}

	if after.Status != Fail {
		t.Errorf("after a rule: Status = %s, want Fail, not the cached %s", after.Status, before.Status)
	}
}

func setRule(t *testing.T, dataDir string, rule security.Rule) {
	t.Helper()
	if err := security.SetRule(dataDir, rule); err != nil {
		t.Fatalf("SetRule: %v", err)
	}
}

func TestEvaluateListsEveryFindingAsTheRuleJudgesIt(t *testing.T) {
	type row struct {
		id     string
		status FindingStatus
	}
	for _, test := range []struct {
		name  string
		setUp func(t *testing.T, dataDir string)
		want  []row
	}{
		{
			name: "no rule judges none",
			want: []row{{"CVE-2026-0001", NotJudged}, {"CVE-2026-0002", NotJudged}},
		},
		{
			name: "the threshold fails what reaches it",
			setUp: func(t *testing.T, dataDir string) {
				setRule(t, dataDir, security.Rule{Scanners: []string{webtest.Scanner}, FailOn: "high"})
			},
			want: []row{{"CVE-2026-0001", Failing}, {"CVE-2026-0002", BelowThreshold}},
		},
		{
			name: "VEX exempts what it says doesn't affect",
			setUp: func(t *testing.T, dataDir string) {
				addVEX(t, dataDir, "accepted")
				setRule(t, dataDir, security.Rule{Scanners: []string{webtest.Scanner}, FailOn: "low", VEX: []string{"accepted"}})
			},
			want: []row{{"CVE-2026-0001", Exempted}, {"CVE-2026-0002", Failing}},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			registry, pkg := pushed(t, reportsOfBoth)
			dataDir := t.TempDir()
			if test.setUp != nil {
				test.setUp(t, dataDir)
			}
			logger := slog.New(slog.DiscardHandler)
			evaluator := New(dataDir, time.Minute, logger)

			posture, err := evaluator.Evaluate(context.Background(), registry, pkg)
			if err != nil {
				t.Fatalf("Evaluate() error = %v", err)
			}

			if len(posture.Details) != len(test.want) {
				t.Fatalf("Details = %+v, want %d", posture.Details, len(test.want))
			}
			for index, want := range test.want {
				got := posture.Details[index]
				if got.ID != want.id || got.Status != want.status {
					t.Errorf("Details[%d] = %s %s, want %s %s (most severe first)", index, got.ID, got.Status, want.id, want.status)
				}
				if got.Scanner != webtest.Scanner || got.PackageType != "generic" || got.Package == "" {
					t.Errorf("Details[%d] = %+v, want grype's finding in a generic package", index, got)
				}
				if (got.Status == Exempted) != (got.Statement != nil) {
					t.Errorf("Details[%d]: status %s, statement %v; want a statement only when exempted", index, got.Status, got.Statement)
				}
			}
		})
	}
}
