// Package index stores what the web UI knows of a registry's packages, in
// SQLite, for searching: each repository's tags, each package's SBOM name
// and version and components, and how its security posture and
// signatures were last judged. Searches read only the index, never the
// registry, so they stay fast however big the registry is.
package index

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/opencontainers/go-digest"
	// The pure Go SQLite driver, so builds stay CGO-free.
	_ "modernc.org/sqlite"

	"github.com/platform-tooling/bomify/internal/web/catalog"
)

// schema creates the index's tables. Packages hold every digest a tag
// has named, marked if it isn't a bomify package so it isn't read again;
// search holds each package's searchable text.
const schema = `
CREATE TABLE IF NOT EXISTS repositories (
	name       TEXT PRIMARY KEY,
	indexed_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS tags (
	repository TEXT NOT NULL,
	tag        TEXT NOT NULL,
	digest     TEXT NOT NULL,
	PRIMARY KEY (repository, tag)
);
CREATE INDEX IF NOT EXISTS tags_by_digest ON tags (repository, digest);
CREATE TABLE IF NOT EXISTS packages (
	repository       TEXT NOT NULL,
	digest           TEXT NOT NULL,
	is_package       INTEGER NOT NULL,
	name             TEXT NOT NULL DEFAULT '',
	version          TEXT NOT NULL DEFAULT '',
	created          INTEGER NOT NULL DEFAULT 0,
	security         TEXT,
	security_stamp   TEXT,
	signatures       TEXT,
	signatures_stamp TEXT,
	PRIMARY KEY (repository, digest)
);
CREATE INDEX IF NOT EXISTS packages_by_created ON packages (created DESC);
CREATE TABLE IF NOT EXISTS components (
	repository TEXT NOT NULL,
	digest     TEXT NOT NULL,
	name       TEXT NOT NULL,
	version    TEXT NOT NULL,
	type       TEXT NOT NULL,
	purl       TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS components_by_package ON components (repository, digest);
CREATE VIRTUAL TABLE IF NOT EXISTS search USING fts5(
	repository UNINDEXED,
	digest UNINDEXED,
	body,
	tokenize = "unicode61 tokenchars '-_.@:/'"
);
`

// formatVersion is the index's format. An index of another is dropped
// and built afresh: it's a cache of the registry, which a crawl rebuilds.
const formatVersion = 1

// dropAll drops every table schema creates.
const dropAll = `
DROP TABLE IF EXISTS repositories;
DROP TABLE IF EXISTS tags;
DROP TABLE IF EXISTS packages;
DROP TABLE IF EXISTS components;
DROP TABLE IF EXISTS search;
`

// NotChecked labels a status that hasn't been judged under the current
// rules.
const NotChecked = "Not checked"

// Store is an index, in one SQLite file. It's safe for concurrent use.
type Store struct {
	db *sql.DB
}

// Open opens the index at path, creating it if it's missing.
func Open(path string) (*Store, error) {
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=journal_mode(WAL)&_pragma=busy_timeout(10000)&_pragma=synchronous(NORMAL)")
	if err != nil {
		return nil, fmt.Errorf("open index %s: %w", path, err)
	}
	// SQLite writes one at a time; one connection keeps writers from
	// failing each other with SQLITE_BUSY.
	db.SetMaxOpenConns(1)
	if err := migrate(db); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("create index %s: %w", path, err)
	}
	store := &Store{
		db: db,
	}
	return store, nil
}

// migrate creates the index's tables, dropping any of another format
// first.
func migrate(db *sql.DB) error {
	var version int
	if err := db.QueryRow(`PRAGMA user_version`).Scan(&version); err != nil {
		return err
	}
	if version != formatVersion {
		if _, err := db.Exec(dropAll); err != nil {
			return err
		}
	}
	if _, err := db.Exec(schema); err != nil {
		return err
	}
	_, err := db.Exec(fmt.Sprintf(`PRAGMA user_version = %d`, formatVersion))
	return err
}

// Close closes the index.
func (s *Store) Close() error {
	return s.db.Close()
}

// Known reports whether the index has read the digest dgst in repository,
// as a package or not.
func (s *Store) Known(ctx context.Context, repository string, dgst digest.Digest) (bool, error) {
	var count int
	row := s.db.QueryRowContext(ctx, `SELECT count(*) FROM packages WHERE repository = ? AND digest = ?`, repository, dgst.String())
	if err := row.Scan(&count); err != nil {
		return false, fmt.Errorf("look up %s@%s: %w", repository, dgst, err)
	}
	return count > 0, nil
}

// PutPackage records pkg: its SBOM's name and version, when it was built,
// and its components.
func (s *Store) PutPackage(ctx context.Context, pkg *catalog.Package) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `
INSERT INTO packages (repository, digest, is_package, name, version, created)
VALUES (?, ?, 1, ?, ?, ?)
ON CONFLICT (repository, digest) DO UPDATE SET
	is_package = 1, name = excluded.name, version = excluded.version, created = excluded.created`,
			pkg.Repository, pkg.Digest.String(), pkg.Name, pkg.Version, unixOf(pkg.Created))
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `DELETE FROM components WHERE repository = ? AND digest = ?`, pkg.Repository, pkg.Digest.String())
		if err != nil {
			return err
		}
		for _, component := range pkg.Components {
			_, err := tx.ExecContext(ctx, `
INSERT INTO components (repository, digest, name, version, type, purl) VALUES (?, ?, ?, ?, ?, ?)`,
				pkg.Repository, pkg.Digest.String(), component.Name, component.Version, component.Type, component.Purl)
			if err != nil {
				return err
			}
		}
		return refreshText(ctx, tx, pkg.Repository, pkg.Digest.String())
	})
}

// PutNotPackage records that dgst, in repository, isn't a bomify package,
// so it isn't read again.
func (s *Store) PutNotPackage(ctx context.Context, repository string, dgst digest.Digest) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `
INSERT INTO packages (repository, digest, is_package) VALUES (?, ?, 0)
ON CONFLICT (repository, digest) DO NOTHING`, repository, dgst.String())
		return err
	})
}

// SetTags records repository's tags, each naming a digest, in place of
// those it had, and forgets the digests no tag names any more. A
// repository with no tags is forgotten.
func (s *Store) SetTags(ctx context.Context, repository string, tags map[string]digest.Digest) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		previous, err := digestsOf(ctx, tx, repository)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM tags WHERE repository = ?`, repository); err != nil {
			return err
		}
		current := map[string]bool{}
		for tag, dgst := range tags {
			_, err := tx.ExecContext(ctx, `INSERT INTO tags (repository, tag, digest) VALUES (?, ?, ?)`, repository, tag, dgst.String())
			if err != nil {
				return err
			}
			current[dgst.String()] = true
		}
		// A digest's text holds its tags, so each one whose tags may
		// have changed is refreshed, and each no tag names is forgotten.
		for dgst := range current {
			if err := refreshText(ctx, tx, repository, dgst); err != nil {
				return err
			}
		}
		for _, dgst := range previous {
			if current[dgst] {
				continue
			}
			if err := forgetDigest(ctx, tx, repository, dgst); err != nil {
				return err
			}
		}
		if len(tags) == 0 {
			_, err := tx.ExecContext(ctx, `DELETE FROM repositories WHERE name = ?`, repository)
			return err
		}
		_, err = tx.ExecContext(ctx, `
INSERT INTO repositories (name, indexed_at) VALUES (?, ?)
ON CONFLICT (name) DO UPDATE SET indexed_at = excluded.indexed_at`, repository, time.Now().Unix())
		return err
	})
}

// Forget forgets repository, and everything in it.
func (s *Store) Forget(ctx context.Context, repository string) error {
	return s.SetTags(ctx, repository, nil)
}

// Repositories lists the indexed repositories that match, by name.
func (s *Store) Repositories(ctx context.Context, match func(repository string) bool) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT name FROM repositories ORDER BY name`)
	if err != nil {
		return nil, fmt.Errorf("list indexed repositories: %w", err)
	}
	defer rows.Close()
	var names []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		if match(name) {
			names = append(names, name)
		}
	}
	return names, rows.Err()
}

// SetSecurity records how the package dgst names in repository was judged
// against the scan policy, under the rules stamp says.
func (s *Store) SetSecurity(ctx context.Context, repository string, dgst digest.Digest, status, stamp string) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE packages SET security = ?, security_stamp = ? WHERE repository = ? AND digest = ?`,
			status, stamp, repository, dgst.String())
		return err
	})
}

// SetSignatures records how the package dgst names in repository was
// verified, under the rules stamp says.
func (s *Store) SetSignatures(ctx context.Context, repository string, dgst digest.Digest, status, stamp string) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE packages SET signatures = ?, signatures_stamp = ? WHERE repository = ? AND digest = ?`,
			status, stamp, repository, dgst.String())
		return err
	})
}

// Query is a search of the index.
type Query struct {
	// Text is searched for in repositories, tags, package names and
	// versions, and components' names, versions, types, and purls, each
	// word as a prefix of one.
	Text string
	// Scopes are the repositories searched, as a repository name or a
	// prefix of them ("registry.example.com/team" holds
	// "registry.example.com/team/app"); none means every one.
	Scopes []string
	// Repositories, Security, Signatures, and Types filter the results:
	// a result passes a field with any of its values, and the query if it
	// passes every field. Security and Signatures are status keys (see
	// Key); Types are component types, a result passing if any of its
	// components has one.
	Repositories []string
	Security     []string
	Signatures   []string
	Types        []string
	// Stamp is the current rules stamp: statuses judged under other rules
	// are NotChecked.
	Stamp string
	// Offset and Limit page the results.
	Offset int
	Limit  int
}

// Result is a tag, as a search finds it, with its package.
type Result struct {
	Repository string
	Tag        string
	Digest     digest.Digest
	Name       string
	Version    string
	Created    time.Time
	// Security and Signatures are the package's statuses, or NotChecked.
	Security   string
	Signatures string
}

// Count is how many results have a value of a field.
type Count struct {
	Value string
	Count int
}

// Results are a search's results: one page of them, how many there are,
// and, among those matching its text and scopes, how many have each
// value of each field it filters by.
type Results struct {
	Results []Result
	Matched int
	// Total is how many tags the scopes hold.
	Total        int
	Repositories []Count
	Security     []Count
	Signatures   []Count
	Types        []Count
}

// facetLimit bounds how many repositories a search counts results in.
const facetLimit = 100

// Search searches the index.
func (s *Store) Search(ctx context.Context, query Query) (*Results, error) {
	scoped := newFilter(query.Stamp)
	scoped.scopes(query.Scopes)
	total, err := s.count(ctx, scoped)
	if err != nil {
		return nil, err
	}

	matching := newFilter(query.Stamp)
	matching.scopes(query.Scopes)
	if err := matching.text(query.Text); err != nil {
		return nil, err
	}
	results := &Results{
		Total: total,
	}
	results.Repositories, err = s.facet(ctx, matching, "r.repository", facetLimit)
	if err != nil {
		return nil, err
	}
	results.Security, err = s.facet(ctx, matching, "r.security", 0)
	if err != nil {
		return nil, err
	}
	results.Signatures, err = s.facet(ctx, matching, "r.signatures", 0)
	if err != nil {
		return nil, err
	}
	results.Types, err = s.typeFacet(ctx, matching)
	if err != nil {
		return nil, err
	}

	filtered := matching.clone()
	filtered.in("r.repository", query.Repositories)
	filtered.in(keyExpression("r.security"), query.Security)
	filtered.in(keyExpression("r.signatures"), query.Signatures)
	if len(query.Types) > 0 {
		filtered.where("EXISTS (SELECT 1 FROM components c WHERE c.repository = r.repository AND c.digest = r.digest AND c.type IN ("+placeholders(len(query.Types))+"))", stringsToArgs(query.Types)...)
	}
	results.Matched, err = s.count(ctx, filtered)
	if err != nil {
		return nil, err
	}
	results.Results, err = s.page(ctx, filtered, query.Offset, query.Limit)
	if err != nil {
		return nil, err
	}
	return results, nil
}

// Key is a status's label as a query value, such as "no-reports" for "No
// reports".
func Key(label string) string {
	return strings.ReplaceAll(strings.ToLower(label), " ", "-")
}

// filter is a search's conditions on the rows CTE r: each indexed tag,
// with its package's name, version, created time, and statuses, judged
// under stamp or NotChecked.
type filter struct {
	stamp      string
	conditions []string
	args       []any
}

func newFilter(stamp string) filter {
	return filter{stamp: stamp}
}

// clone copies f, so conditions added to the copy aren't added to f.
func (f filter) clone() filter {
	copied := filter{
		stamp:      f.stamp,
		conditions: slices.Clone(f.conditions),
		args:       slices.Clone(f.args),
	}
	return copied
}

func (f *filter) where(condition string, args ...any) {
	f.conditions = append(f.conditions, condition)
	f.args = append(f.args, args...)
}

// in requires expression to be one of values, if there are any.
func (f *filter) in(expression string, values []string) {
	if len(values) == 0 {
		return
	}
	f.where(expression+" IN ("+placeholders(len(values))+")", stringsToArgs(values)...)
}

// scopes requires the repository to be in one of scopes.
func (f *filter) scopes(scopes []string) {
	if len(scopes) == 0 {
		return
	}
	var alternatives []string
	var args []any
	for _, scope := range scopes {
		alternatives = append(alternatives, `(r.repository = ? OR r.repository LIKE ? ESCAPE '\')`)
		args = append(args, scope, escapeLike(scope)+"/%")
	}
	f.where("("+strings.Join(alternatives, " OR ")+")", args...)
}

// text requires the package's text to hold each word of text, as a
// prefix of one of its words.
func (f *filter) text(text string) error {
	words := strings.Fields(text)
	if len(words) == 0 {
		return nil
	}
	var terms []string
	for _, word := range words {
		terms = append(terms, `"`+strings.ReplaceAll(word, `"`, `""`)+`"*`)
	}
	f.where("(r.repository, r.digest) IN (SELECT repository, digest FROM search WHERE search MATCH ?)", strings.Join(terms, " "))
	return nil
}

// rowsCTE is every indexed tag of a package, with its package's name,
// version, created time, and statuses, a status judged under other rules
// than the two stamp arguments' being NotChecked.
const rowsCTE = `WITH r AS (
	SELECT t.repository, t.tag, t.digest, p.name, p.version, p.created,
		CASE WHEN p.security_stamp = ? AND p.security IS NOT NULL THEN p.security ELSE '` + NotChecked + `' END AS security,
		CASE WHEN p.signatures_stamp = ? AND p.signatures IS NOT NULL THEN p.signatures ELSE '` + NotChecked + `' END AS signatures
	FROM tags t JOIN packages p ON p.repository = t.repository AND p.digest = t.digest AND p.is_package = 1
) `

// query is a statement selecting columns from r, with join added after
// it, under f's conditions, then tail, and its arguments.
func (f filter) query(columns, join, tail string) (string, []any) {
	statement := rowsCTE + "SELECT " + columns + " FROM r " + join
	if len(f.conditions) > 0 {
		statement += " WHERE " + strings.Join(f.conditions, " AND ")
	}
	statement += " " + tail
	args := []any{f.stamp, f.stamp}
	args = append(args, f.args...)
	return statement, args
}

// keyExpression is a status column's value as a Key.
func keyExpression(column string) string {
	return "replace(lower(" + column + "), ' ', '-')"
}

func (s *Store) count(ctx context.Context, f filter) (int, error) {
	statement, args := f.query("count(*)", "", "")
	var count int
	if err := s.db.QueryRowContext(ctx, statement, args...).Scan(&count); err != nil {
		return 0, fmt.Errorf("search the index: %w", err)
	}
	return count, nil
}

// facet counts the results f matches by column, most first, up to limit
// if it's above zero.
func (s *Store) facet(ctx context.Context, f filter, column string, limit int) ([]Count, error) {
	tail := "GROUP BY value ORDER BY n DESC, value"
	if limit > 0 {
		tail += fmt.Sprintf(" LIMIT %d", limit)
	}
	statement, args := f.query(column+" AS value, count(*) AS n", "", tail)
	return s.counts(ctx, statement, args)
}

// typeFacet counts the results f matches with a component of each type.
func (s *Store) typeFacet(ctx context.Context, f filter) ([]Count, error) {
	typed := f.clone()
	typed.where("c.type != ''")
	statement, args := typed.query(
		"c.type AS value, count(DISTINCT r.repository || ':' || r.tag) AS n",
		"JOIN components c ON c.repository = r.repository AND c.digest = r.digest",
		"GROUP BY value ORDER BY n DESC, value",
	)
	return s.counts(ctx, statement, args)
}

func (s *Store) counts(ctx context.Context, statement string, args []any) ([]Count, error) {
	rows, err := s.db.QueryContext(ctx, statement, args...)
	if err != nil {
		return nil, fmt.Errorf("count search results: %w", err)
	}
	defer rows.Close()
	var counts []Count
	for rows.Next() {
		var entry Count
		if err := rows.Scan(&entry.Value, &entry.Count); err != nil {
			return nil, err
		}
		counts = append(counts, entry)
	}
	return counts, rows.Err()
}

// page lists the results f matches, newest package first, then by
// repository and tag.
func (s *Store) page(ctx context.Context, f filter, offset, limit int) ([]Result, error) {
	statement, args := f.query(
		"r.repository, r.tag, r.digest, r.name, r.version, r.created, r.security, r.signatures",
		"",
		"ORDER BY r.created DESC, r.repository, r.tag LIMIT ? OFFSET ?",
	)
	args = append(args, limit, offset)
	rows, err := s.db.QueryContext(ctx, statement, args...)
	if err != nil {
		return nil, fmt.Errorf("search the index: %w", err)
	}
	defer rows.Close()
	var results []Result
	for rows.Next() {
		var result Result
		var dgst string
		var created int64
		if err := rows.Scan(&result.Repository, &result.Tag, &dgst, &result.Name, &result.Version, &created, &result.Security, &result.Signatures); err != nil {
			return nil, err
		}
		result.Digest = digest.Digest(dgst)
		if created != 0 {
			result.Created = time.Unix(created, 0).UTC()
		}
		results = append(results, result)
	}
	return results, rows.Err()
}

// placeholders is count "?" parameters, comma-separated.
func placeholders(count int) string {
	return strings.TrimSuffix(strings.Repeat("?, ", count), ", ")
}

// write runs fn in a transaction.
func (s *Store) write(ctx context.Context, fn func(tx *sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("write the index: %w", err)
	}
	if err := fn(tx); err != nil {
		return errors.Join(fmt.Errorf("write the index: %w", err), tx.Rollback())
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("write the index: %w", err)
	}
	return nil
}

// refreshText rewrites the searchable text of the package dgst names in
// repository: its repository, tags, name, version, and components.
func refreshText(ctx context.Context, tx *sql.Tx, repository, dgst string) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM search WHERE repository = ? AND digest = ?`, repository, dgst); err != nil {
		return err
	}
	var isPackage bool
	var name, version string
	row := tx.QueryRowContext(ctx, `SELECT is_package, name, version FROM packages WHERE repository = ? AND digest = ?`, repository, dgst)
	err := row.Scan(&isPackage, &name, &version)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && !isPackage) {
		return nil
	}
	if err != nil {
		return err
	}
	words := []string{repository, name, version}
	tags, err := queryStrings(ctx, tx, `SELECT tag FROM tags WHERE repository = ? AND digest = ?`, repository, dgst)
	if err != nil {
		return err
	}
	words = append(words, tags...)
	rows, err := tx.QueryContext(ctx, `SELECT name, version, type, purl FROM components WHERE repository = ? AND digest = ?`, repository, dgst)
	if err != nil {
		return err
	}
	for rows.Next() {
		var componentName, componentVersion, componentType, purl string
		if err := rows.Scan(&componentName, &componentVersion, &componentType, &purl); err != nil {
			_ = rows.Close()
			return err
		}
		words = append(words, componentName, componentVersion, componentType, purl)
	}
	if err := rows.Close(); err != nil {
		return err
	}
	// Each word's pieces are words of their own too, so "gitlab" finds
	// "registry.example.com/demo/gitlab", and "hooktest" finds
	// "1.0.0-hooktest", while "gitlab-exp" still finds "gitlab-exporter".
	var pieces []string
	for _, word := range words {
		split := strings.FieldsFunc(word, isSeparator)
		if len(split) > 1 {
			pieces = append(pieces, split...)
		}
	}
	words = append(words, pieces...)
	words = slices.DeleteFunc(words, func(word string) bool { return word == "" })
	_, err = tx.ExecContext(ctx, `INSERT INTO search (repository, digest, body) VALUES (?, ?, ?)`, repository, dgst, strings.Join(words, " "))
	return err
}

// isSeparator reports whether r separates the pieces of a word the
// search tokenizer keeps whole, such as a purl or a tag.
func isSeparator(r rune) bool {
	return strings.ContainsRune("-_.@:/", r)
}

// forgetDigest forgets the digest dgst in repository.
func forgetDigest(ctx context.Context, tx *sql.Tx, repository, dgst string) error {
	for _, statement := range []string{
		`DELETE FROM search WHERE repository = ? AND digest = ?`,
		`DELETE FROM components WHERE repository = ? AND digest = ?`,
		`DELETE FROM packages WHERE repository = ? AND digest = ?`,
	} {
		if _, err := tx.ExecContext(ctx, statement, repository, dgst); err != nil {
			return err
		}
	}
	return nil
}

// digestsOf lists the digests repository's tags name.
func digestsOf(ctx context.Context, tx *sql.Tx, repository string) ([]string, error) {
	return queryStrings(ctx, tx, `SELECT DISTINCT digest FROM tags WHERE repository = ?`, repository)
}

func queryStrings(ctx context.Context, tx *sql.Tx, query string, args ...any) ([]string, error) {
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var values []string
	for rows.Next() {
		var value string
		if err := rows.Scan(&value); err != nil {
			return nil, err
		}
		values = append(values, value)
	}
	return values, rows.Err()
}

// escapeLike escapes s for a LIKE pattern escaped with "\".
func escapeLike(s string) string {
	replacer := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return replacer.Replace(s)
}

func stringsToArgs(values []string) []any {
	args := make([]any, 0, len(values))
	for _, value := range values {
		args = append(args, value)
	}
	return args
}

// unixOf is t in Unix seconds, or 0 for the zero time.
func unixOf(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.Unix()
}
