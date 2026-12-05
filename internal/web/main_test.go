package web

import (
	"testing"

	"github.com/platform-tooling/bomify/internal/testutil/pgtest"
)

func TestMain(m *testing.M) {
	pgtest.Main(m)
}
