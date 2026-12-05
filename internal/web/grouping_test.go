package web

import (
	"reflect"
	"testing"

	"github.com/openvex/go-vex/pkg/vex"

	"github.com/platform-tooling/bomify/internal/security"
	"github.com/platform-tooling/bomify/internal/web/posture"
)

func TestGroupFindingsListsEachVulnerabilityOnceWithItsComponents(t *testing.T) {
	statement := &security.SourcedStatement{
		Source: "vex/app.json",
	}
	statement.Status = vex.StatusNotAffected
	statement.Justification = vex.VulnerableCodeNotInExecutePath
	details := []posture.Detail{
		{
			ID:             "CVE-2026-0001",
			Severity:       security.SeverityMedium,
			Scanner:        "grype",
			ComponentPurl:  "pkg:oci/web",
			Package:        "curl@8.0",
			PackageType:    "deb",
			Recommendation: "The vendor has stated this will not be fixed.",
			Status:         posture.BelowThreshold,
		},
		{
			ID:             "CVE-2026-0001",
			Severity:       security.SeverityHigh,
			Scanner:        "grype",
			ComponentPurl:  "pkg:oci/web",
			Package:        "libcurl@8.0",
			PackageType:    "deb",
			Recommendation: "Upgrade to version(s) 8.1.",
			Status:         posture.Failing,
		},
		{
			ID:            "CVE-2026-0001",
			Severity:      security.SeverityHigh,
			Scanner:       "trivy",
			ComponentPurl: "pkg:oci/api",
			Package:       "curl@8.0",
			PackageType:   "deb",
			Status:        posture.Exempted,
			Statement:     statement,
		},
		{
			ID:             "CVE-2026-0002",
			Severity:       security.SeverityLow,
			Scanner:        "grype",
			ComponentPurl:  "pkg:oci/api",
			Package:        "zlib@1.3",
			PackageType:    "deb",
			Recommendation: "The vendor has stated this will not be fixed.",
			Status:         posture.BelowThreshold,
		},
	}
	names := map[string]string{
		"pkg:oci/web": "web",
		"pkg:oci/api": "api",
	}

	rows := groupFindings(details, names)

	want := []vulnerabilityRow{
		{
			ID:          "CVE-2026-0001",
			URL:         "https://osv.dev/vulnerability/CVE-2026-0001",
			Severity:    "high",
			Status:      posture.Failing.String(),
			StatusClass: "fail",
			Components: []affectedComponent{
				{
					Name:      "api",
					Packages:  []string{"curl@8.0 (deb)"},
					Exempted:  true,
					Statement: "not_affected: vulnerable_code_not_in_execute_path",
					Source:    "vex/app.json",
				},
				{
					Name:     "web",
					Packages: []string{"curl@8.0 (deb)", "libcurl@8.0 (deb)"},
				},
			},
			Fixes: []string{"Upgrade to version(s) 8.1."},
			Tools: []string{"grype", "trivy"},
		},
		{
			ID:          "CVE-2026-0002",
			URL:         "https://osv.dev/vulnerability/CVE-2026-0002",
			Severity:    "low",
			Status:      posture.BelowThreshold.String(),
			StatusClass: "none",
			Components: []affectedComponent{
				{
					Name:     "api",
					Packages: []string{"zlib@1.3 (deb)"},
				},
			},
			Tools: []string{"grype"},
		},
	}
	if !reflect.DeepEqual(rows, want) {
		t.Errorf("groupFindings =\n%+v\nwant\n%+v", rows, want)
	}
}

func TestFixAdviceOffersOnlyFixes(t *testing.T) {
	for _, test := range []struct {
		recommendation string
		want           string
	}{
		{"Upgrade to version(s) 1.2.3.", "Upgrade to version(s) 1.2.3."},
		{"Fixed; no specific version reported.", "Fixed; no specific version reported."},
		{"The vendor has stated this will not be fixed.", ""},
		{"", ""},
	} {
		if got := fixAdvice(test.recommendation); got != test.want {
			t.Errorf("fixAdvice(%q) = %q, want %q", test.recommendation, got, test.want)
		}
	}
}
