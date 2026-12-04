package web

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/platform-tooling/bomify/internal/web/signers"
)

// signaturesView is a package's signatures and provenance, as its page
// shows them.
type signaturesView struct {
	Status string
	// Class is the status badge's CSS class: pass, fail, or none.
	Class string
	// Rule says which trust rule applies, and how many signers it needs.
	Rule       string
	Signers    []signers.Signer
	Signatures []signatureRow
	Provenance provenanceView
}

// signatureRow is one of a package's signatures, as the page lists one no
// trust rule verifies.
type signatureRow struct {
	Plugin  string
	Created string
	Digest  string
}

// provenanceView is a package's build provenance, as its page shows it.
type provenanceView struct {
	Status string
	Class  string
	// Note says why it isn't verified, or that a trust rule requires it.
	Note string
	// Signer is who attested it, if it's verified.
	Signer string
	// Facts are what it says about the build, in order: empty if it isn't
	// read (see signers.Provenance.HasDetails).
	Facts []fact
}

// fact is one of the things a page lists about a build.
type fact struct {
	Name  string
	Value string
}

// newSignaturesView describes verified for a package's page.
func newSignaturesView(verified *signers.Signatures) *signaturesView {
	view := &signaturesView{
		Status:     verified.Status.String(),
		Class:      signaturesClass(verified.Status),
		Rule:       trustRuleSummary(verified),
		Signers:    verified.Signers,
		Provenance: newProvenanceView(verified),
	}
	if !verified.Matched {
		for _, listed := range verified.Signatures {
			row := signatureRow{
				Plugin:  listed.Plugin,
				Created: formatCreated(listed.Created),
				Digest:  listed.Digest.String(),
			}
			view.Signatures = append(view.Signatures, row)
		}
	}
	return view
}

// signaturesClass is status's badge class.
func signaturesClass(status signers.Status) string {
	if status == signers.Verified {
		return "pass"
	}
	if status == signers.NotVerified {
		return "fail"
	}
	return "none"
}

// trustRuleSummary says which trust rule applies to the package, and how
// many of its signers must verify.
func trustRuleSummary(verified *signers.Signatures) string {
	if !verified.Matched {
		if len(verified.Signatures) == 0 {
			return "The package has no signature, and no trust rule applies to it."
		}
		return "No trust rule applies to this package, so none of its signatures is verified."
	}
	rule := "The trust rule matching every package"
	if verified.Rule.Match != "" {
		rule = "The trust rule for " + verified.Rule.Match
	}
	total := len(verified.Rule.Signers)
	if total == 1 {
		return fmt.Sprintf("%s requires its signer, and %s.", rule, verifiedCount(verified))
	}
	required := "all"
	if verified.Required < total {
		required = fmt.Sprint(verified.Required)
	}
	return fmt.Sprintf("%s requires %s of its %d signers, and %s.", rule, required, total, verifiedCount(verified))
}

// verifiedCount says how many of the rule's signers verified.
func verifiedCount(verified *signers.Signatures) string {
	if verified.Count == 1 {
		return "1 verified"
	}
	return fmt.Sprintf("%d verified", verified.Count)
}

// newProvenanceView describes verified's provenance.
func newProvenanceView(verified *signers.Signatures) provenanceView {
	found := verified.Provenance
	var view provenanceView
	if !found.Present {
		view.Status = "None"
		view.Class = "none"
		view.Note = "The package carries no build provenance."
	}
	if found.Present && found.Verified {
		view.Status = "Verified"
		view.Class = "pass"
		view.Signer = found.Signer
	}
	if found.Present && !found.Verified && verified.Matched {
		view.Status = "Not verified"
		view.Class = "fail"
		view.Note = found.Err
	}
	if found.Present && !verified.Matched && found.Signed {
		view.Status = "Signed, not verified"
		view.Class = "none"
		view.Note = "No trust rule applies to this package, so its provenance isn't verified, or read."
	}
	if found.Present && !verified.Matched && !found.Signed {
		view.Status = "Unsigned"
		view.Class = "none"
		view.Note = "It's unsigned, so anyone could have written what it says."
	}
	if verified.Matched && verified.Rule.Provenance {
		view.Note = strings.TrimSpace(view.Note + " The trust rule requires it.")
	}
	if found.HasDetails {
		view.Facts = buildFacts(found)
	}
	return view
}

// buildFacts lists what found's details say about the build.
func buildFacts(found signers.Provenance) []fact {
	details := found.Details
	var facts []fact
	add := func(name, value string) {
		entry := fact{
			Name:  name,
			Value: value,
		}
		facts = append(facts, entry)
	}

	add("Builder", details.BuilderID)
	if len(details.BuilderVersions) > 0 {
		names := make([]string, 0, len(details.BuilderVersions))
		for name := range details.BuilderVersions {
			names = append(names, name)
		}
		slices.Sort(names)
		versions := make([]string, 0, len(names))
		for _, name := range names {
			versions = append(versions, name+" "+details.BuilderVersions[name])
		}
		add("Built with", strings.Join(versions, ", "))
	}
	if details.InvocationID != "" {
		add("Invocation", details.InvocationID)
	}
	if !details.StartedOn.IsZero() {
		duration := details.FinishedOn.Sub(details.StartedOn).Round(time.Second)
		built := formatCreated(details.StartedOn)
		if duration > 0 {
			built += ", in " + duration.String()
		}
		add("Built", built)
	}
	dependencies := fmt.Sprintf("%d recorded", details.Dependencies)
	add("Dependencies", dependencies)
	return facts
}
