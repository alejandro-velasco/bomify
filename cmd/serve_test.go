package cmd

import (
	"context"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/platform-tooling/bomify/internal/logging"
)

func TestServeIsMarkedExperimental(t *testing.T) {
	serve := serveCmd()

	if !strings.Contains(serve.Short, "experimental") {
		t.Errorf("Short = %q, want it to say experimental", serve.Short)
	}
	if !strings.HasPrefix(serve.Long, "Experimental:") {
		t.Errorf("Long should open with the experimental notice:\n%s", serve.Long)
	}
}

func TestServeFlags(t *testing.T) {
	serve := serveCmd()

	for _, name := range []string{"listen", "repository", "tag-ttl", "cache-dir", "cache-size"} {
		if serve.Flags().Lookup(name) == nil {
			t.Errorf("bomify serve: missing --%s", name)
		}
	}
	required := serve.Flags().Lookup("repository").Annotations[cobra.BashCompOneRequiredFlag]
	if len(required) == 0 {
		t.Error("--repository should be required")
	}
}

func TestCheckRepositories(t *testing.T) {
	for _, test := range []struct {
		repositories []string
		wantErr      string
	}{
		{[]string{"registry.example.com/team/app"}, ""},
		{[]string{"registry.example.com/team/app", "localhost/example"}, ""},
		{[]string{"registry.example.com/team/app:1.0"}, "without a tag or digest"},
		{[]string{"registry.example.com/team/app@sha256:" + strings.Repeat("a", 64)}, "without a tag or digest"},
		{[]string{"not a repository"}, "not a repository"},
	} {
		err := checkRepositories(test.repositories)
		if test.wantErr == "" && err != nil {
			t.Errorf("checkRepositories(%q) error = %v, want nil", test.repositories, err)
		}
		if test.wantErr != "" && (err == nil || !strings.Contains(err.Error(), test.wantErr)) {
			t.Errorf("checkRepositories(%q) error = %v, want one containing %q", test.repositories, err, test.wantErr)
		}
	}
}

func TestServeStopsWhenItsContextEnds(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	logger := logging.NewFile(io.Discard, false, false)
	serve := serveCmd()
	serve.SetContext(logging.WithContext(ctx, logger))
	opts := &serveOptions{
		listen:       "127.0.0.1:0",
		repositories: []string{"registry.example.com/team/app"},
		tagTTL:       time.Minute,
		cacheDir:     t.TempDir(),
		cacheSize:    "1GiB",
	}

	done := make(chan error, 1)
	go func() {
		done <- runServe(serve, opts)
	}()
	cancel()

	select {
	case err := <-done:
		if err != nil {
			t.Errorf("runServe() error = %v, want nil once stopped", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("runServe() didn't stop when its context ended")
	}
}

func TestServeRefusesATaggedRepositoryBeforeListening(t *testing.T) {
	serve := serveCmd()
	logger := logging.NewFile(io.Discard, false, false)
	serve.SetContext(logging.WithContext(context.Background(), logger))
	opts := &serveOptions{
		// An address that can't be listened on: the repository check
		// must fail first.
		listen:       "256.0.0.1:0",
		repositories: []string{"registry.example.com/team/app:1.0"},
		tagTTL:       time.Minute,
	}

	err := runServe(serve, opts)

	if err == nil || !strings.Contains(err.Error(), "without a tag or digest") {
		t.Errorf("runServe() error = %v, want the repository check's", err)
	}
}

func TestParseSize(t *testing.T) {
	for _, test := range []struct {
		size    string
		want    int64
		wantErr bool
	}{
		{size: "1048576", want: 1 << 20},
		{size: "500MiB", want: 500 << 20},
		{size: "20GiB", want: 20 << 30},
		{size: "1TiB", want: 1 << 40},
		{size: "64KiB", want: 64 << 10},
		{size: "10B", want: 10},
		{size: "20GB", wantErr: true},
		{size: "-1GiB", wantErr: true},
		{size: "lots", wantErr: true},
	} {
		got, err := parseSize(test.size)
		if test.wantErr != (err != nil) || got != test.want {
			t.Errorf("parseSize(%q) = %d, %v, want %d (error %v)", test.size, got, err, test.want, test.wantErr)
		}
	}
}
