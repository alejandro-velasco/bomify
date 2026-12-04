package provenance

import (
	"fmt"
	"time"

	slsa "github.com/in-toto/attestation/go/predicates/provenance/v1"
	intoto "github.com/in-toto/attestation/go/v1"
	"google.golang.org/protobuf/encoding/protojson"
)

// Details are what a provenance statement says about the build it
// records, for showing it: they're read, not checked (see Check).
type Details struct {
	// BuilderID is who built the package, and BuilderVersions the versions
	// of what built it, such as {"bomify": "1.2.0"}.
	BuilderID       string
	BuilderVersions map[string]string
	BuildType       string
	// InvocationID identifies the run that built it, such as a CI job's
	// URL, or "" if the build didn't record one.
	InvocationID string
	// StartedOn and FinishedOn are when the build ran, or the zero time if
	// it didn't record them.
	StartedOn  time.Time
	FinishedOn time.Time
	// Dependencies is how many resolved dependencies it records: the
	// package's components, and the plugins that fetched them.
	Dependencies int
}

// Describe reads the Details of the SLSA provenance an in-toto statement
// carries, failing if it isn't one.
func Describe(statement []byte) (Details, error) {
	s := &intoto.Statement{}
	if err := protojson.Unmarshal(statement, s); err != nil {
		return Details{}, fmt.Errorf("parse statement: %w", err)
	}
	if s.GetPredicateType() != PredicateType {
		return Details{}, fmt.Errorf("predicate type is %q, want %q", s.GetPredicateType(), PredicateType)
	}
	p := &slsa.Provenance{}
	if err := fromStruct(s.GetPredicate(), p); err != nil {
		return Details{}, fmt.Errorf("parse provenance: %w", err)
	}

	run := p.GetRunDetails()
	metadata := run.GetMetadata()
	details := Details{
		BuilderID:       run.GetBuilder().GetId(),
		BuilderVersions: run.GetBuilder().GetVersion(),
		BuildType:       p.GetBuildDefinition().GetBuildType(),
		InvocationID:    metadata.GetInvocationId(),
		Dependencies:    len(p.GetBuildDefinition().GetResolvedDependencies()),
	}
	if started := metadata.GetStartedOn(); started != nil {
		details.StartedOn = started.AsTime().UTC()
	}
	if finished := metadata.GetFinishedOn(); finished != nil {
		details.FinishedOn = finished.AsTime().UTC()
	}
	return details, nil
}
