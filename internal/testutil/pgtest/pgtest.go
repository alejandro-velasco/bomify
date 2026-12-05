// Package pgtest gives tests PostgreSQL schemas of their own, for the
// web UI's index: in the database BOMIFY_TEST_DATABASE_URL names, or else
// one Main starts for the test binary (embedded-postgres, which downloads
// PostgreSQL once, into ~/.embedded-postgres-go), so tests need no
// database set up beforehand.
package pgtest

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"

	embeddedpostgres "github.com/fergusstrange/embedded-postgres"
	"github.com/jackc/pgx/v5"
)

// URLEnv names a database for tests to use instead of starting one.
const URLEnv = "BOMIFY_TEST_DATABASE_URL"

// url is the database's URL, once Main has it.
var url string

// Main runs a package's tests with a database to open indexes in, and
// exits with their result. Call it from the package's TestMain.
func Main(m *testing.M) {
	os.Exit(run(m))
}

func run(m *testing.M) int {
	url = os.Getenv(URLEnv)
	if url != "" {
		return m.Run()
	}
	stop, err := start()
	if err != nil {
		fmt.Fprintf(os.Stderr, "start PostgreSQL for the tests (or set %s): %v\n", URLEnv, err)
		return 1
	}
	defer stop()
	return m.Run()
}

// start starts a PostgreSQL of the oldest version bomify-ui supports, on
// a free port, in a temporary directory, and sets url to it.
func start() (func(), error) {
	dir, err := os.MkdirTemp("", "bomify-postgres-")
	if err != nil {
		return nil, err
	}
	port, err := freePort()
	if err != nil {
		return nil, err
	}
	config := embeddedpostgres.DefaultConfig().
		Version(embeddedpostgres.V14).
		Port(port).
		RuntimePath(filepath.Join(dir, "runtime")).
		DataPath(filepath.Join(dir, "data")).
		Logger(io.Discard)
	database := embeddedpostgres.NewDatabase(config)
	if err := database.Start(); err != nil {
		_ = os.RemoveAll(dir)
		return nil, err
	}
	url = config.GetConnectionURL() + "?sslmode=disable"
	stop := func() {
		_ = database.Stop()
		_ = os.RemoveAll(dir)
	}
	return stop, nil
}

func freePort() (uint32, error) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer listener.Close()
	return uint32(listener.Addr().(*net.TCPAddr).Port), nil
}

// URL is the database's URL.
func URL() string {
	return url
}

// Schema is a schema of t's own, dropped when it ends.
func Schema(t testing.TB) string {
	t.Helper()
	suffix := make([]byte, 8)
	if _, err := rand.Read(suffix); err != nil {
		t.Fatal(err)
	}
	schema := "test_" + hex.EncodeToString(suffix)
	t.Cleanup(func() {
		ctx := context.Background()
		conn, err := pgx.Connect(ctx, url)
		if err != nil {
			return
		}
		defer conn.Close(ctx)
		_, _ = conn.Exec(ctx, "DROP SCHEMA IF EXISTS "+pgx.Identifier{schema}.Sanitize()+" CASCADE")
	})
	return schema
}
