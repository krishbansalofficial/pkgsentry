CREATE TABLE IF NOT EXISTS releases (
    id BIGSERIAL PRIMARY KEY,
    ecosystem TEXT NOT NULL CHECK (ecosystem IN ('npm', 'pypi')),
    name TEXT NOT NULL,
    version TEXT NOT NULL,
    published_at TIMESTAMPTZ,
    discovered_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    metadata JSONB NOT NULL DEFAULT '{}',
    tarball_url TEXT,
    tarball_key TEXT,
    status TEXT NOT NULL DEFAULT 'pending',  -- pending | analyzed | scored | error
    error TEXT,
    UNIQUE (ecosystem, name, version)
);
CREATE INDEX IF NOT EXISTS releases_discovered_idx ON releases (discovered_at DESC);
CREATE INDEX IF NOT EXISTS releases_name_idx ON releases (ecosystem, name);
CREATE INDEX IF NOT EXISTS releases_name_trgm ON releases USING gin (name gin_trgm_ops);

CREATE TABLE IF NOT EXISTS features (
    release_id BIGINT PRIMARY KEY REFERENCES releases(id) ON DELETE CASCADE,
    features JSONB NOT NULL,
    snippets JSONB NOT NULL DEFAULT '[]',
    computed_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS scores (
    release_id BIGINT PRIMARY KEY REFERENCES releases(id) ON DELETE CASCADE,
    score DOUBLE PRECISION NOT NULL,
    model_version TEXT NOT NULL,
    reasons JSONB NOT NULL DEFAULT '[]',
    scored_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS scores_score_idx ON scores (score DESC);
CREATE INDEX IF NOT EXISTS scores_scored_at_idx ON scores (scored_at DESC);

CREATE TABLE IF NOT EXISTS labels (
    release_id BIGINT PRIMARY KEY REFERENCES releases(id) ON DELETE CASCADE,
    label TEXT NOT NULL CHECK (label IN ('malicious', 'benign')),
    reviewer TEXT NOT NULL,
    note TEXT,
    labeled_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS watchlists (
    id BIGSERIAL PRIMARY KEY,
    user_id TEXT NOT NULL,
    email TEXT,
    ecosystem TEXT NOT NULL,
    name TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (user_id, ecosystem, name)
);

CREATE TABLE IF NOT EXISTS alerts_sent (
    release_id BIGINT NOT NULL REFERENCES releases(id) ON DELETE CASCADE,
    channel TEXT NOT NULL,  -- email:<addr> | bluesky
    sent_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (release_id, channel)
);

-- OSV MAL records, for time-to-detection and coverage live metrics
CREATE TABLE IF NOT EXISTS osv_mal (
    id TEXT PRIMARY KEY,
    ecosystem TEXT NOT NULL,
    name TEXT NOT NULL,
    versions TEXT[] NOT NULL DEFAULT '{}',
    published_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS kv (key TEXT PRIMARY KEY, value TEXT NOT NULL);
