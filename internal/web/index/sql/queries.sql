-- The index's queries, which sqlc generates db/ from: run `make sqlc`
-- after changing them.
--
-- A search's conditions are spelled out in each query that takes them,
-- since sqlc generates static SQL. Each is a no-op when its argument is
-- empty: @scopes (a repository or its path; every repository under it),
-- @query (a tsquery, from index.tsquery), and the filters' value lists.
-- A status is judged under the rules @stamp names, or Not checked
-- (status_of, in schema.sql).

-- name: LockRepository :exec
-- Serializes writes to one repository across every server sharing the
-- index, until the transaction ends.
SELECT pg_advisory_xact_lock(hashtextextended(@repository::text, 0));

-- name: Known :one
SELECT EXISTS (
    SELECT 1 FROM packages
    WHERE repository = @repository AND digest = @digest
);

-- name: UpsertPackage :exec
INSERT INTO packages (repository, digest, is_package, name, version, created)
VALUES (@repository, @digest, true, @name, @version, sqlc.narg(created))
ON CONFLICT (repository, digest) DO UPDATE SET
    is_package = true,
    name = excluded.name,
    version = excluded.version,
    created = excluded.created;

-- name: PutNotPackage :exec
INSERT INTO packages (repository, digest, is_package)
VALUES (@repository, @digest, false)
ON CONFLICT (repository, digest) DO NOTHING;

-- name: DeleteComponents :exec
DELETE FROM components WHERE repository = @repository AND digest = @digest;

-- name: InsertComponents :copyfrom
INSERT INTO components (repository, digest, name, version, type, purl)
VALUES ($1, $2, $3, $4, $5, $6);

-- name: TaggedDigests :many
SELECT DISTINCT digest FROM tags WHERE repository = @repository;

-- name: DeleteTags :exec
DELETE FROM tags WHERE repository = @repository;

-- name: InsertTags :copyfrom
INSERT INTO tags (repository, tag, digest) VALUES ($1, $2, $3);

-- name: PackageOf :one
SELECT is_package, name, version FROM packages
WHERE repository = @repository AND digest = @digest;

-- name: TagsOf :many
SELECT tag FROM tags
WHERE repository = @repository AND digest = @digest
ORDER BY tag;

-- name: ComponentsOf :many
SELECT name, version, type, purl FROM components
WHERE repository = @repository AND digest = @digest;

-- name: SetWords :exec
UPDATE packages SET words = array_to_tsvector(@words::text[])
WHERE repository = @repository AND digest = @digest;

-- name: DeletePackage :exec
DELETE FROM packages WHERE repository = @repository AND digest = @digest;

-- name: UpsertRepository :exec
INSERT INTO repositories (name, indexed_at) VALUES (@name, now())
ON CONFLICT (name) DO UPDATE SET indexed_at = excluded.indexed_at;

-- name: DeleteRepository :exec
DELETE FROM repositories WHERE name = @name;

-- name: ListRepositories :many
SELECT name FROM repositories ORDER BY name;

-- name: SetSecurity :exec
UPDATE packages SET security = @status, security_stamp = @stamp
WHERE repository = @repository AND digest = @digest;

-- name: SetSignatures :exec
UPDATE packages SET signatures = @status, signatures_stamp = @stamp
WHERE repository = @repository AND digest = @digest;

-- name: CountInScopes :one
SELECT count(*) FROM tags t
JOIN packages p ON p.repository = t.repository AND p.digest = t.digest AND p.is_package
WHERE (coalesce(cardinality(@scopes::text[]), 0) = 0 OR EXISTS (
    SELECT 1 FROM unnest(@scopes::text[]) AS s(scope)
    WHERE t.repository = s.scope OR starts_with(t.repository, s.scope || '/')
));

-- name: RepositoryCounts :many
SELECT t.repository::text AS value, count(*) AS n FROM tags t
JOIN packages p ON p.repository = t.repository AND p.digest = t.digest AND p.is_package
WHERE (coalesce(cardinality(@scopes::text[]), 0) = 0 OR EXISTS (
    SELECT 1 FROM unnest(@scopes::text[]) AS s(scope)
    WHERE t.repository = s.scope OR starts_with(t.repository, s.scope || '/')
))
AND (@query::text = '' OR p.words @@ CAST(@query::text AS tsquery))
GROUP BY t.repository
ORDER BY n DESC, value
LIMIT @facet_limit;

-- name: SecurityCounts :many
SELECT status_of(p.security, p.security_stamp, @stamp::text)::text AS value, count(*) AS n FROM tags t
JOIN packages p ON p.repository = t.repository AND p.digest = t.digest AND p.is_package
WHERE (coalesce(cardinality(@scopes::text[]), 0) = 0 OR EXISTS (
    SELECT 1 FROM unnest(@scopes::text[]) AS s(scope)
    WHERE t.repository = s.scope OR starts_with(t.repository, s.scope || '/')
))
AND (@query::text = '' OR p.words @@ CAST(@query::text AS tsquery))
GROUP BY 1
ORDER BY n DESC, value;

-- name: SignaturesCounts :many
SELECT status_of(p.signatures, p.signatures_stamp, @stamp::text)::text AS value, count(*) AS n FROM tags t
JOIN packages p ON p.repository = t.repository AND p.digest = t.digest AND p.is_package
WHERE (coalesce(cardinality(@scopes::text[]), 0) = 0 OR EXISTS (
    SELECT 1 FROM unnest(@scopes::text[]) AS s(scope)
    WHERE t.repository = s.scope OR starts_with(t.repository, s.scope || '/')
))
AND (@query::text = '' OR p.words @@ CAST(@query::text AS tsquery))
GROUP BY 1
ORDER BY n DESC, value;

-- name: TypeCounts :many
-- How many tags have a component of each type.
SELECT c.type::text AS value, count(DISTINCT t.repository || ':' || t.tag) AS n FROM tags t
JOIN packages p ON p.repository = t.repository AND p.digest = t.digest AND p.is_package
JOIN components c ON c.repository = p.repository AND c.digest = p.digest
WHERE (coalesce(cardinality(@scopes::text[]), 0) = 0 OR EXISTS (
    SELECT 1 FROM unnest(@scopes::text[]) AS s(scope)
    WHERE t.repository = s.scope OR starts_with(t.repository, s.scope || '/')
))
AND (@query::text = '' OR p.words @@ CAST(@query::text AS tsquery))
AND c.type <> ''
GROUP BY c.type
ORDER BY n DESC, value;

-- name: CountMatching :one
SELECT count(*) FROM tags t
JOIN packages p ON p.repository = t.repository AND p.digest = t.digest AND p.is_package
WHERE (coalesce(cardinality(@scopes::text[]), 0) = 0 OR EXISTS (
    SELECT 1 FROM unnest(@scopes::text[]) AS s(scope)
    WHERE t.repository = s.scope OR starts_with(t.repository, s.scope || '/')
))
AND (@query::text = '' OR p.words @@ CAST(@query::text AS tsquery))
AND (coalesce(cardinality(@repositories::text[]), 0) = 0 OR t.repository = ANY(@repositories::text[]))
AND (coalesce(cardinality(@security::text[]), 0) = 0
    OR status_key(status_of(p.security, p.security_stamp, @stamp::text)) = ANY(@security::text[]))
AND (coalesce(cardinality(@signatures::text[]), 0) = 0
    OR status_key(status_of(p.signatures, p.signatures_stamp, @stamp::text)) = ANY(@signatures::text[]))
AND (coalesce(cardinality(@types::text[]), 0) = 0 OR EXISTS (
    SELECT 1 FROM components c
    WHERE c.repository = p.repository AND c.digest = p.digest AND c.type = ANY(@types::text[])
));

-- name: SearchPage :many
-- One page of the tags a search matches, newest package first.
SELECT t.repository, t.tag, t.digest, p.name, p.version, p.created,
    status_of(p.security, p.security_stamp, @stamp::text)::text AS security,
    status_of(p.signatures, p.signatures_stamp, @stamp::text)::text AS signatures
FROM tags t
JOIN packages p ON p.repository = t.repository AND p.digest = t.digest AND p.is_package
WHERE (coalesce(cardinality(@scopes::text[]), 0) = 0 OR EXISTS (
    SELECT 1 FROM unnest(@scopes::text[]) AS s(scope)
    WHERE t.repository = s.scope OR starts_with(t.repository, s.scope || '/')
))
AND (@query::text = '' OR p.words @@ CAST(@query::text AS tsquery))
AND (coalesce(cardinality(@repositories::text[]), 0) = 0 OR t.repository = ANY(@repositories::text[]))
AND (coalesce(cardinality(@security::text[]), 0) = 0
    OR status_key(status_of(p.security, p.security_stamp, @stamp::text)) = ANY(@security::text[]))
AND (coalesce(cardinality(@signatures::text[]), 0) = 0
    OR status_key(status_of(p.signatures, p.signatures_stamp, @stamp::text)) = ANY(@signatures::text[]))
AND (coalesce(cardinality(@types::text[]), 0) = 0 OR EXISTS (
    SELECT 1 FROM components c
    WHERE c.repository = p.repository AND c.digest = p.digest AND c.type = ANY(@types::text[])
))
ORDER BY p.created DESC NULLS LAST, t.repository, t.tag
LIMIT @page_limit OFFSET @page_offset;
