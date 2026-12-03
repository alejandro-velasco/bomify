package web

import (
	"strings"
	"testing"

	"github.com/opencontainers/go-digest"

	"github.com/platform-tooling/bomify/internal/web/catalog"
)

func TestComponentCommand(t *testing.T) {
	pkg := &catalog.Package{
		Repository: "registry.example.com/team/app",
		Digest:     digest.Digest("sha256:" + strings.Repeat("a", 64)),
	}
	componentDigest := digest.Digest("sha256:" + strings.Repeat("b", 64))

	for _, test := range []struct {
		name      string
		component catalog.Component
		want      string
	}{
		{
			name: "image",
			component: catalog.Component{
				Name:      "nginx",
				Type:      "oci",
				Reference: "registry.example.com/team/app/oci/nginx:1.27",
				Digest:    componentDigest,
			},
			want: "docker pull registry.example.com/team/app/oci/nginx@" + componentDigest.String(),
		},
		{
			name: "image pinned by digest alone",
			component: catalog.Component{
				Name:      "nginx",
				Type:      "oci",
				Reference: "registry.example.com/team/app/oci/nginx@" + componentDigest.String(),
				Digest:    componentDigest,
			},
			want: "docker pull registry.example.com/team/app/oci/nginx@" + componentDigest.String(),
		},
		{
			name: "chart",
			component: catalog.Component{
				Name:      "web",
				Version:   "2.1.0",
				Type:      "helm",
				Reference: "registry.example.com/team/app/helm/web:2.1.0",
				Digest:    componentDigest,
			},
			want: "helm pull oci://registry.example.com/team/app/helm/web --version 2.1.0",
		},
		{
			name: "model",
			component: catalog.Component{
				Name:      "SmolLM2-135M",
				Type:      "huggingface",
				Reference: "registry.example.com/team/app/huggingface/org/smollm2-135m:abc",
				Digest:    componentDigest,
			},
			want: "oras pull registry.example.com/team/app/huggingface/org/smollm2-135m@" + componentDigest.String() + " --output SmolLM2-135M",
		},
		{
			name: "not tagged beside the package",
			component: catalog.Component{
				Name: "tools/cli",
				Purl: "pkg:generic/cli@1",
				Type: "generic",
			},
			want: "bomify component pull " + pkg.Ref() + " pkg:generic/cli@1 --output tools-cli",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := componentCommand(pkg, test.component); got != test.want {
				t.Errorf("componentCommand() =\n  %s\nwant\n  %s", got, test.want)
			}
		})
	}
}

func TestOutputName(t *testing.T) {
	for _, test := range []struct {
		name string
		want string
	}{
		{"SmolLM2-135M", "SmolLM2-135M"},
		{"tools/cli", "tools-cli"},
		{"../../etc", "etc"},
		{"$(rm -rf)", "rm--rf"},
		{"", "component"},
	} {
		if got := outputName(test.name); got != test.want {
			t.Errorf("outputName(%q) = %q, want %q", test.name, got, test.want)
		}
	}
}
