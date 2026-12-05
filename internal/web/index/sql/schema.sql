-- The index's tables, in the bomify-ui schema (see Open): sqlc generates
-- db/ from them and queries.sql, and Open creates them. A change here
-- that an index of the old format can't read bumps formatVersion in
-- index.go, so an old index is dropped and crawled afresh.

-- Each indexed repository, which has at least one tag.
CREATE TABLE repositories (
    name       text PRIMARY KEY,
    indexed_at timestamptz NOT NULL
);

-- Each tag of an indexed repository, and the digest it names.
CREATE TABLE tags (
    repository text NOT NULL,
    tag        text NOT NULL,
    digest     text NOT NULL,
    PRIMARY KEY (repository, tag)
);
CREATE INDEX tags_by_digest ON tags (repository, digest);

-- Each digest a tag has named, marked if it isn't a bomify package so
-- it isn't read again. words is what a search matches: the package's
-- repository, tags, name, version, and components, lowercased, each word
-- and each of its pieces a lexeme of its own (see refreshWords).
CREATE TABLE packages (
    repository       text NOT NULL,
    digest           text NOT NULL,
    is_package       boolean NOT NULL,
    name             text NOT NULL DEFAULT '',
    version          text NOT NULL DEFAULT '',
    created          timestamptz,
    security         text,
    security_stamp   text,
    signatures       text,
    signatures_stamp text,
    words            tsvector NOT NULL DEFAULT ''::tsvector,
    PRIMARY KEY (repository, digest)
);
CREATE INDEX packages_by_created ON packages (created DESC NULLS LAST);
CREATE INDEX packages_by_words ON packages USING gin (words);

-- Each package's components.
CREATE TABLE components (
    repository text NOT NULL,
    digest     text NOT NULL,
    name       text NOT NULL,
    version    text NOT NULL,
    type       text NOT NULL,
    purl       text NOT NULL,
    FOREIGN KEY (repository, digest) REFERENCES packages (repository, digest) ON DELETE CASCADE
);
CREATE INDEX components_by_package ON components (repository, digest);

-- status_of is a status as the rules stamp current sees it: the status,
-- if it was judged under those rules, or else Not checked.
CREATE FUNCTION status_of(status text, stamp text, current text) RETURNS text
    LANGUAGE sql IMMUTABLE
    AS $$ SELECT CASE WHEN status IS NOT NULL AND stamp = current THEN status ELSE 'Not checked' END $$;

-- status_key is a status label as a query value, such as no-reports for
-- No reports (index.Key).
CREATE FUNCTION status_key(status text) RETURNS text
    LANGUAGE sql IMMUTABLE
    AS $$ SELECT replace(lower(status), ' ', '-') $$;
