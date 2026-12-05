// Package index stores what the web UI knows of a registry's packages, in
// PostgreSQL, for searching: each repository's tags, each package's SBOM
// name and version and components, and how its security posture and
// signatures were last judged. Searches read only the index, never the
// registry, so they stay fast however big the registry is.
//
// Its tables and queries are SQL files under sql/, which sqlc generates
// db/ from (sqlc.yaml); run `make sqlc` after changing them.
package index

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/opencontainers/go-digest"

	"github.com/platform-tooling/bomify/internal/web/catalog"
	"github.com/platform-tooling/bomify/internal/web/index/db"
)

// schemaSQL creates the index's tables and functions.
//
//go:embed sql/schema.sql
var schemaSQL string

// formatVersion is the index's format. An index of another is dropped
// and built afresh: it's a cache of the registry, which a crawl rebuilds.
const formatVersion = 2

// DefaultSchema is the PostgreSQL schema the index lives in, so it can
// share a database with others.
const DefaultSchema = "bomify_ui"

// NotChecked labels a status that hasn't been judged under the current
// rules. schema.sql's status_of says the same.
const NotChecked = "Not checked"

// maxWordBytes is the longest word the index keeps: PostgreSQL refuses
// longer lexemes.
const maxWordBytes = 2046

// Store is an index, in one PostgreSQL schema. It's safe for concurrent
// use, and several servers can share one.
type Store struct {
	pool    *pgxpool.Pool
	queries *db.Queries
}

// Open opens the index in schema of the database url names, creating it
// if it's missing. An empty url connects as libpq's PG* environment
// variables say.
func Open(ctx context.Context, url, schema string) (*Store, error) {
	config, err := pgxpool.ParseConfig(url)
	if err != nil {
		return nil, fmt.Errorf("parse the database URL: %w", err)
	}
	config.ConnConfig.RuntimeParams["search_path"] = schema
	// A search's optional conditions only use the words index when its
	// plan is made for its arguments.
	config.ConnConfig.RuntimeParams["plan_cache_mode"] = "force_custom_plan"
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		return nil, fmt.Errorf("connect to the database: %w", err)
	}
	if err := migrate(ctx, pool, schema); err != nil {
		pool.Close()
		return nil, fmt.Errorf("create the index in schema %s: %w", schema, err)
	}
	store := &Store{
		pool:    pool,
		queries: db.New(pool),
	}
	return store, nil
}

// migrate creates the index's schema, dropping one of another format
// first. Servers starting at once migrate one at a time.
func migrate(ctx context.Context, pool *pgxpool.Pool, schema string) error {
	tx, err := pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, "bomify-ui migrate "+schema); err != nil {
		return err
	}
	identifier := pgx.Identifier{schema}.Sanitize()
	if _, err := tx.Exec(ctx, `CREATE SCHEMA IF NOT EXISTS `+identifier); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `CREATE TABLE IF NOT EXISTS `+identifier+`.format (version integer NOT NULL)`); err != nil {
		return err
	}
	var version int
	if err := tx.QueryRow(ctx, `SELECT coalesce(max(version), 0) FROM `+identifier+`.format`).Scan(&version); err != nil {
		return err
	}
	if version == formatVersion {
		return tx.Commit(ctx)
	}
	statements := []string{
		`DROP SCHEMA ` + identifier + ` CASCADE`,
		`CREATE SCHEMA ` + identifier,
		// Without arguments, Exec runs every statement in it.
		schemaSQL,
		`CREATE TABLE ` + identifier + `.format (version integer NOT NULL)`,
		fmt.Sprintf(`INSERT INTO %s.format (version) VALUES (%d)`, identifier, formatVersion),
	}
	for _, statement := range statements {
		if _, err := tx.Exec(ctx, statement); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

// Close closes the index's connections.
func (s *Store) Close() error {
	s.pool.Close()
	return nil
}

// Known reports whether the index has read the digest dgst in repository,
// as a package or not.
func (s *Store) Known(ctx context.Context, repository string, dgst digest.Digest) (bool, error) {
	params := db.KnownParams{
		Repository: repository,
		Digest:     dgst.String(),
	}
	known, err := s.queries.Known(ctx, params)
	if err != nil {
		return false, fmt.Errorf("look up %s@%s: %w", repository, dgst, err)
	}
	return known, nil
}

// PutPackage records pkg: its SBOM's name and version, when it was built,
// and its components.
func (s *Store) PutPackage(ctx context.Context, pkg *catalog.Package) error {
	return s.write(ctx, pkg.Repository, func(queries *db.Queries) error {
		var created *time.Time
		if !pkg.Created.IsZero() {
			created = &pkg.Created
		}
		upsert := db.UpsertPackageParams{
			Repository: pkg.Repository,
			Digest:     pkg.Digest.String(),
			Name:       pkg.Name,
			Version:    pkg.Version,
			Created:    created,
		}
		if err := queries.UpsertPackage(ctx, upsert); err != nil {
			return err
		}
		remove := db.DeleteComponentsParams{
			Repository: pkg.Repository,
			Digest:     pkg.Digest.String(),
		}
		if err := queries.DeleteComponents(ctx, remove); err != nil {
			return err
		}
		components := make([]db.InsertComponentsParams, 0, len(pkg.Components))
		for _, component := range pkg.Components {
			row := db.InsertComponentsParams{
				Repository: pkg.Repository,
				Digest:     pkg.Digest.String(),
				Name:       component.Name,
				Version:    component.Version,
				Type:       component.Type,
				Purl:       component.Purl,
			}
			components = append(components, row)
		}
		if _, err := queries.InsertComponents(ctx, components); err != nil {
			return err
		}
		return refreshWords(ctx, queries, pkg.Repository, pkg.Digest.String())
	})
}

// PutNotPackage records that dgst, in repository, isn't a bomify package,
// so it isn't read again.
func (s *Store) PutNotPackage(ctx context.Context, repository string, dgst digest.Digest) error {
	return s.write(ctx, repository, func(queries *db.Queries) error {
		params := db.PutNotPackageParams{
			Repository: repository,
			Digest:     dgst.String(),
		}
		return queries.PutNotPackage(ctx, params)
	})
}

// SetTags records repository's tags, each naming a digest, in place of
// those it had, and forgets the digests no tag names any more. A
// repository with no tags is forgotten.
func (s *Store) SetTags(ctx context.Context, repository string, tags map[string]digest.Digest) error {
	return s.write(ctx, repository, func(queries *db.Queries) error {
		previous, err := queries.TaggedDigests(ctx, repository)
		if err != nil {
			return err
		}
		if err := queries.DeleteTags(ctx, repository); err != nil {
			return err
		}
		current := map[string]bool{}
		rows := make([]db.InsertTagsParams, 0, len(tags))
		for tag, dgst := range tags {
			row := db.InsertTagsParams{
				Repository: repository,
				Tag:        tag,
				Digest:     dgst.String(),
			}
			rows = append(rows, row)
			current[dgst.String()] = true
		}
		if _, err := queries.InsertTags(ctx, rows); err != nil {
			return err
		}
		// A package's words hold its tags, so each one whose tags may
		// have changed is refreshed, and each no tag names is forgotten,
		// with its components.
		for dgst := range current {
			if err := refreshWords(ctx, queries, repository, dgst); err != nil {
				return err
			}
		}
		for _, dgst := range previous {
			if current[dgst] {
				continue
			}
			params := db.DeletePackageParams{
				Repository: repository,
				Digest:     dgst,
			}
			if err := queries.DeletePackage(ctx, params); err != nil {
				return err
			}
		}
		if len(tags) == 0 {
			return queries.DeleteRepository(ctx, repository)
		}
		return queries.UpsertRepository(ctx, repository)
	})
}

// Forget forgets repository, and everything in it.
func (s *Store) Forget(ctx context.Context, repository string) error {
	return s.SetTags(ctx, repository, nil)
}

// Repositories lists the indexed repositories that match, by name.
func (s *Store) Repositories(ctx context.Context, match func(repository string) bool) ([]string, error) {
	names, err := s.queries.ListRepositories(ctx)
	if err != nil {
		return nil, fmt.Errorf("list indexed repositories: %w", err)
	}
	names = slices.DeleteFunc(names, func(name string) bool { return !match(name) })
	return names, nil
}

// SetSecurity records how the package dgst names in repository was judged
// against the scan policy, under the rules stamp says.
func (s *Store) SetSecurity(ctx context.Context, repository string, dgst digest.Digest, status, stamp string) error {
	params := db.SetSecurityParams{
		Repository: repository,
		Digest:     dgst.String(),
		Status:     &status,
		Stamp:      &stamp,
	}
	if err := s.queries.SetSecurity(ctx, params); err != nil {
		return fmt.Errorf("write the index: %w", err)
	}
	return nil
}

// SetSignatures records how the package dgst names in repository was
// verified, under the rules stamp says.
func (s *Store) SetSignatures(ctx context.Context, repository string, dgst digest.Digest, status, stamp string) error {
	params := db.SetSignaturesParams{
		Repository: repository,
		Digest:     dgst.String(),
		Status:     &status,
		Stamp:      &stamp,
	}
	if err := s.queries.SetSignatures(ctx, params); err != nil {
		return fmt.Errorf("write the index: %w", err)
	}
	return nil
}

// Query is a search of the index.
type Query struct {
	// Text is searched for in repositories, tags, package names and
	// versions, and components' names, versions, types, and purls, each
	// word as a prefix of one, ignoring case.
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

// Search searches the index, reading it as it is at one moment, so its
// counts agree.
func (s *Store) Search(ctx context.Context, query Query) (*Results, error) {
	options := pgx.TxOptions{
		IsoLevel:   pgx.RepeatableRead,
		AccessMode: pgx.ReadOnly,
	}
	tx, err := s.pool.BeginTx(ctx, options)
	if err != nil {
		return nil, fmt.Errorf("search the index: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	results, err := searchIn(ctx, s.queries.WithTx(tx), query)
	if err != nil {
		return nil, fmt.Errorf("search the index: %w", err)
	}
	return results, nil
}

// searchIn runs query with queries, in Search's transaction.
func searchIn(ctx context.Context, queries *db.Queries, query Query) (*Results, error) {
	text := tsquery(query.Text)
	total, err := queries.CountInScopes(ctx, query.Scopes)
	if err != nil {
		return nil, err
	}
	results := &Results{
		Total: int(total),
	}

	repositoryParams := db.RepositoryCountsParams{
		Scopes:     query.Scopes,
		Query:      text,
		FacetLimit: facetLimit,
	}
	repositoryRows, err := queries.RepositoryCounts(ctx, repositoryParams)
	if err != nil {
		return nil, err
	}
	results.Repositories = countsOf(repositoryRows)
	securityParams := db.SecurityCountsParams{
		Stamp:  query.Stamp,
		Scopes: query.Scopes,
		Query:  text,
	}
	securityRows, err := queries.SecurityCounts(ctx, securityParams)
	if err != nil {
		return nil, err
	}
	results.Security = countsOf(securityRows)
	signaturesParams := db.SignaturesCountsParams{
		Stamp:  query.Stamp,
		Scopes: query.Scopes,
		Query:  text,
	}
	signaturesRows, err := queries.SignaturesCounts(ctx, signaturesParams)
	if err != nil {
		return nil, err
	}
	results.Signatures = countsOf(signaturesRows)
	typeParams := db.TypeCountsParams{
		Scopes: query.Scopes,
		Query:  text,
	}
	typeRows, err := queries.TypeCounts(ctx, typeParams)
	if err != nil {
		return nil, err
	}
	results.Types = countsOf(typeRows)

	matchingParams := db.CountMatchingParams{
		Stamp:        query.Stamp,
		Scopes:       query.Scopes,
		Query:        text,
		Repositories: query.Repositories,
		Security:     query.Security,
		Signatures:   query.Signatures,
		Types:        query.Types,
	}
	matched, err := queries.CountMatching(ctx, matchingParams)
	if err != nil {
		return nil, err
	}
	results.Matched = int(matched)
	pageParams := db.SearchPageParams{
		Stamp:        query.Stamp,
		Scopes:       query.Scopes,
		Query:        text,
		Repositories: query.Repositories,
		Security:     query.Security,
		Signatures:   query.Signatures,
		Types:        query.Types,
		PageOffset:   int32(query.Offset),
		PageLimit:    int32(query.Limit),
	}
	rows, err := queries.SearchPage(ctx, pageParams)
	if err != nil {
		return nil, err
	}
	for _, row := range rows {
		result := Result{
			Repository: row.Repository,
			Tag:        row.Tag,
			Digest:     digest.Digest(row.Digest),
			Name:       row.Name,
			Version:    row.Version,
			Security:   row.Security,
			Signatures: row.Signatures,
		}
		if row.Created != nil {
			result.Created = row.Created.UTC()
		}
		results.Results = append(results.Results, result)
	}
	return results, nil
}

// countRow is a row of a query counting each value of a field.
type countRow struct {
	Value string
	N     int64
}

// countsOf is the counts in rows of a query counting each value of a
// field, each its own type to sqlc.
func countsOf[Row ~struct {
	Value string
	N     int64
}](rows []Row) []Count {
	var counts []Count
	for _, row := range rows {
		counted := countRow(row)
		count := Count{
			Value: counted.Value,
			Count: int(counted.N),
		}
		counts = append(counts, count)
	}
	return counts
}

// Key is a status's label as a query value, such as "no-reports" for "No
// reports". schema.sql's status_key says the same.
func Key(label string) string {
	return strings.ReplaceAll(strings.ToLower(label), " ", "-")
}

// tsquery is the tsquery matching each word of text, lowercased, as a
// prefix of one of a package's words, or "" for no words. Each is quoted,
// so it's matched as it is, whatever it holds.
func tsquery(text string) string {
	quote := strings.NewReplacer(`\`, `\\`, `'`, `''`)
	var terms []string
	for _, word := range strings.Fields(strings.ToLower(text)) {
		terms = append(terms, "'"+quote.Replace(word)+"':*")
	}
	return strings.Join(terms, " & ")
}

// write runs fn in a transaction holding repository's lock, so servers
// sharing the index don't interleave their writes to it.
func (s *Store) write(ctx context.Context, repository string, fn func(queries *db.Queries) error) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("write the index: %w", err)
	}
	queries := s.queries.WithTx(tx)
	err = queries.LockRepository(ctx, repository)
	if err == nil {
		err = fn(queries)
	}
	if err != nil {
		return errors.Join(fmt.Errorf("write the index: %w", err), tx.Rollback(ctx))
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("write the index: %w", err)
	}
	return nil
}

// refreshWords rewrites what a search matches of the package dgst names
// in repository: its repository, tags, name, version, and components.
func refreshWords(ctx context.Context, queries *db.Queries, repository, dgst string) error {
	packageParams := db.PackageOfParams{
		Repository: repository,
		Digest:     dgst,
	}
	pkg, err := queries.PackageOf(ctx, packageParams)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && !pkg.IsPackage) {
		return nil
	}
	if err != nil {
		return err
	}
	words := []string{repository, pkg.Name, pkg.Version}
	tagsParams := db.TagsOfParams{
		Repository: repository,
		Digest:     dgst,
	}
	tags, err := queries.TagsOf(ctx, tagsParams)
	if err != nil {
		return err
	}
	words = append(words, tags...)
	componentsParams := db.ComponentsOfParams{
		Repository: repository,
		Digest:     dgst,
	}
	components, err := queries.ComponentsOf(ctx, componentsParams)
	if err != nil {
		return err
	}
	for _, component := range components {
		words = append(words, component.Name, component.Version, component.Type, component.Purl)
	}
	params := db.SetWordsParams{
		Repository: repository,
		Digest:     dgst,
		Words:      lexemes(words),
	}
	return queries.SetWords(ctx, params)
}

// lexemes are words as a search matches them: lowercased, each with its
// pieces as words of their own, so "gitlab" finds
// "registry.example.com/demo/gitlab", and "hooktest" finds
// "1.0.0-hooktest", while "gitlab-exp" still finds "gitlab-exporter".
func lexemes(words []string) []string {
	var all []string
	for _, word := range words {
		word = strings.ToLower(word)
		all = append(all, word)
		pieces := strings.FieldsFunc(word, isSeparator)
		if len(pieces) > 1 {
			all = append(all, pieces...)
		}
	}
	all = slices.DeleteFunc(all, func(word string) bool { return word == "" || len(word) > maxWordBytes })
	slices.Sort(all)
	return slices.Compact(all)
}

// isSeparator reports whether r separates the pieces of a word, such as
// a purl or a tag.
func isSeparator(r rune) bool {
	return strings.ContainsRune("-_.@:/", r)
}
