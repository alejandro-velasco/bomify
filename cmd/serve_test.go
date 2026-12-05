package cmd

import (
	"context"
	"io"
	"os"
	"path/filepath"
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

	for _, name := range []string{"listen", "registry", "tag-ttl", "crawl-interval", "hook-token-file", "cache-dir", "cache-size"} {
		if serve.Flags().Lookup(name) == nil {
			t.Errorf("bomify serve: missing --%s", name)
		}
	}
	required := serve.Flags().Lookup("registry").Annotations[cobra.BashCompOneRequiredFlag]
	if len(required) == 0 {
		t.Error("--registry should be required")
	}
}

func TestParseScopes(t *testing.T) {
	for _, test := range []struct {
		registries []string
		wantErr    string
	}{
		{[]string{"registry.example.com"}, ""},
		{[]string{"registry.example.com/team", "localhost:5000"}, ""},
		{[]string{"registry.example.com/team/app:1.0"}, "names a tag or digest"},
		{[]string{"registry.example.com/team/app@sha256:" + strings.Repeat("a", 64)}, "names a tag or digest"},
		{[]string{"not a registry"}, "isn't a registry"},
	} {
		_, err := parseScopes(test.registries)
		if test.wantErr == "" && err != nil {
			t.Errorf("parseScopes(%q) error = %v, want nil", test.registries, err)
		}
		if test.wantErr != "" && (err == nil || !strings.Contains(err.Error(), test.wantErr)) {
			t.Errorf("parseScopes(%q) error = %v, want one containing %q", test.registries, err, test.wantErr)
		}
	}
}

func TestReadHookToken(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "token")
	if err := os.WriteFile(path, []byte("s3cret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	empty := filepath.Join(dir, "empty")
	if err := os.WriteFile(empty, []byte("\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	if token, err := readHookToken(path); token != "s3cret" || err != nil {
		t.Errorf("readHookToken() = %q, %v, want the token, trimmed", token, err)
	}
	if token, err := readHookToken(""); token != "" || err != nil {
		t.Errorf("readHookToken(\"\") = %q, %v, want none", token, err)
	}
	if _, err := readHookToken(empty); err == nil {
		t.Error("readHookToken() of an empty file succeeded")
	}
}

func TestServeStopsWhenItsContextEnds(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	logger := logging.NewFile(io.Discard, false, false)
	serve := serveCmd()
	serve.SetContext(logging.WithContext(ctx, logger))
	opts := &serveOptions{
		listen:     "127.0.0.1:0",
		registries: []string{"registry.example.com/team"},
		tagTTL:     time.Minute,
		cacheDir:   t.TempDir(),
		cacheSize:  "1GiB",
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

func TestServeRefusesATaggedRegistryBeforeListening(t *testing.T) {
	serve := serveCmd()
	logger := logging.NewFile(io.Discard, false, false)
	serve.SetContext(logging.WithContext(context.Background(), logger))
	opts := &serveOptions{
		// An address that can't be listened on: the registry check must
		// fail first.
		listen:     "256.0.0.1:0",
		registries: []string{"registry.example.com/team/app:1.0"},
		tagTTL:     time.Minute,
	}

	err := runServe(serve, opts)

	if err == nil || !strings.Contains(err.Error(), "names a tag or digest") {
		t.Errorf("runServe() error = %v, want the registry check's", err)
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
