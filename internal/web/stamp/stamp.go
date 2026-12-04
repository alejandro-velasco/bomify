// Package stamp says when the data directory's rules last changed, for
// bomify serve to cache what it judges by them until they do.
package stamp

import (
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/platform-tooling/bomify/internal/layout"
)

// Rules stamps dataDir's rules: when its scan policy rules, trust rules,
// stored VEX, and stored keys each last changed, or "-" for one there
// isn't. It changes whenever any of them does.
func Rules(dataDir string) string {
	files := []string{
		layout.ScanConfig(dataDir),
		layout.TrustConfig(dataDir),
		filepath.Join(layout.VEX(dataDir), "index.json"),
		filepath.Join(layout.Keys(dataDir), "index.json"),
	}
	stamps := make([]string, 0, len(files))
	for _, file := range files {
		stamp := "-"
		if info, err := os.Stat(file); err == nil {
			stamp = info.ModTime().UTC().Format(time.RFC3339Nano)
		}
		stamps = append(stamps, stamp)
	}
	return strings.Join(stamps, " ")
}
