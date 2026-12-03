package web

import (
	"strings"

	"github.com/platform-tooling/bomify/internal/web/catalog"
)

// packageCommand is the command that pulls pkg, verified as its trust rule
// says, pinned by digest.
func packageCommand(pkg *catalog.Package) string {
	return "bomify pull " + pkg.Ref()
}

// componentCommand is the command that pulls component, one of pkg's,
// with its own kind's tool where push tagged it beside the package, pinned
// by digest where the tool takes one, and with bomify otherwise.
func componentCommand(pkg *catalog.Package, component catalog.Component) string {
	output := outputName(component.Name)
	repository, tag := splitReference(component.Reference)
	if repository == "" || component.Digest == "" {
		return "bomify component pull " + pkg.Ref() + " " + component.Purl + " --output " + output
	}
	pinned := repository + "@" + component.Digest.String()

	if component.Type == "oci" || component.Type == "docker" {
		return "docker pull " + pinned
	}
	if component.Type == "helm" && tag != "" {
		return "helm pull oci://" + repository + " --version " + component.Version
	}
	return "oras pull " + pinned + " --output " + output
}

// splitReference splits a component's reference into its repository and
// tag, either of which is "" if it has none: one pinned by digest alone
// has no tag.
func splitReference(reference string) (repository, tag string) {
	if at := strings.LastIndex(reference, "@"); at >= 0 {
		return reference[:at], ""
	}
	colon := strings.LastIndex(reference, ":")
	slash := strings.LastIndex(reference, "/")
	if colon > slash {
		return reference[:colon], reference[colon+1:]
	}
	return reference, ""
}

// outputName is a directory name for a component's files: its name, with
// anything but letters, digits, '.', '-', and '_' replaced by '-', or
// "component" if that leaves nothing.
func outputName(name string) string {
	safe := strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '-' || r == '_' {
			return r
		}
		return '-'
	}, name)
	safe = strings.Trim(safe, ".-")
	if safe == "" {
		return "component"
	}
	return safe
}
