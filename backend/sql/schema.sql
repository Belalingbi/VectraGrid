-- =============================================================================
-- VectraGrid (by CyberAnonymat) — Production PostgreSQL 16+ Schema
-- Aligned with TRD Section 3 (Normalized Standards, Labs, Sessions, Unlocks)
-- =============================================================================

CREATE EXTENSION IF NOT EXISTS "pgcrypto";

CREATE TABLE IF NOT EXISTS users (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    username        VARCHAR(32) UNIQUE NOT NULL,
    email_hash      CHAR(64) UNIQUE NOT NULL,
    email_masked    VARCHAR(128) NOT NULL,
    password_hash   TEXT NOT NULL,
    role            VARCHAR(16) NOT NULL CHECK (role IN ('learner', 'creator', 'admin')),
    current_level   VARCHAR(16) NOT NULL DEFAULT 'beginner'
                    CHECK (current_level IN ('beginner', 'intermediate', 'advanced', 'expert')),
    xp              INTEGER NOT NULL DEFAULT 0,
    mfa_enabled     BOOLEAN NOT NULL DEFAULT FALSE,
    mfa_secret      TEXT,
    recovery_hashes JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS revoked_tokens (
    jti             VARCHAR(64) PRIMARY KEY,
    expires_at      TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS standards_refs (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    source          VARCHAR(32) NOT NULL,
    external_id     VARCHAR(64) NOT NULL,
    domain          VARCHAR(16) NOT NULL CHECK (domain IN ('cyber', 'netcom', 'ai')),
    title           TEXT NOT NULL,
    severity        VARCHAR(16) NOT NULL,
    summary_fr      TEXT NOT NULL,
    summary_en      TEXT NOT NULL,
    checksum        CHAR(64) NOT NULL,
    version         INTEGER NOT NULL DEFAULT 1,
    raw_json        JSONB NOT NULL,
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (source, external_id)
);

CREATE TABLE IF NOT EXISTS modules (
    id              VARCHAR(64) PRIMARY KEY,
    domain          VARCHAR(16) NOT NULL CHECK (domain IN ('cyber', 'netcom', 'ai')),
    level_key       VARCHAR(16) NOT NULL CHECK (level_key IN ('beginner', 'intermediate', 'advanced', 'expert')),
    level_order     SMALLINT NOT NULL,
    kind            VARCHAR(16) NOT NULL CHECK (kind IN ('theory', 'lab', 'ctf', 'appsec')),
    title_fr        TEXT NOT NULL,
    title_en        TEXT NOT NULL,
    is_mandatory    BOOLEAN NOT NULL DEFAULT TRUE,
    is_critical     BOOLEAN NOT NULL DEFAULT FALSE,
    is_capstone     BOOLEAN NOT NULL DEFAULT FALSE,
    passing_score   SMALLINT NOT NULL DEFAULT 100,
    xp_reward       INTEGER NOT NULL DEFAULT 100,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS module_standards (
    module_id       VARCHAR(64) REFERENCES modules(id) ON DELETE CASCADE,
    standard_ref_id UUID REFERENCES standards_refs(id) ON DELETE CASCADE,
    PRIMARY KEY (module_id, standard_ref_id)
);

CREATE TABLE IF NOT EXISTS labs (
    id              VARCHAR(64) PRIMARY KEY,
    module_id       VARCHAR(64) UNIQUE REFERENCES modules(id) ON DELETE CASCADE,
    image_digest    TEXT NOT NULL,
    timeout_sec     INTEGER NOT NULL DEFAULT 3600,
    egress_policy   VARCHAR(32) NOT NULL DEFAULT 'DENY_ALL',
    validator_type  VARCHAR(32) NOT NULL CHECK (validator_type IN ('hmac_flag', 'quiz_hash', 'config_audit')),
    cpu_limit       VARCHAR(16) NOT NULL DEFAULT '500m',
    memory_limit    VARCHAR(16) NOT NULL DEFAULT '512Mi'
);

CREATE TABLE IF NOT EXISTS lab_sessions (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id         UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    lab_id          VARCHAR(64) NOT NULL REFERENCES labs(id) ON DELETE CASCADE,
    status          VARCHAR(16) NOT NULL CHECK (status IN ('running', 'stopped', 'expired', 'killed')),
    wireguard_ip    INET NOT NULL,
    egress_policy   VARCHAR(32) NOT NULL DEFAULT 'DENY_ALL',
    expires_at      TIMESTAMPTZ NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_lab_sessions_user_status ON lab_sessions (user_id, status);

CREATE TABLE IF NOT EXISTS submissions (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id         UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    module_id       VARCHAR(64) NOT NULL REFERENCES modules(id) ON DELETE CASCADE,
    session_id      UUID REFERENCES lab_sessions(id) ON DELETE SET NULL,
    artifact_hash   CHAR(64) NOT NULL,
    score           SMALLINT NOT NULL,
    passed          BOOLEAN NOT NULL,
    evaluated_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_submissions_user_module ON submissions (user_id, module_id, passed);

CREATE TABLE IF NOT EXISTS level_unlocks (
    id                      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id                 UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    from_level              VARCHAR(16) NOT NULL,
    to_level                VARCHAR(16) NOT NULL,
    certificate_code        VARCHAR(64) UNIQUE NOT NULL,
    trigger_submission_id   UUID REFERENCES submissions(id) ON DELETE SET NULL,
    unlocked_at             TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (user_id, from_level, to_level)
);

CREATE TABLE IF NOT EXISTS writeups (
    user_id         UUID REFERENCES users(id) ON DELETE CASCADE,
    module_id       VARCHAR(64) REFERENCES modules(id) ON DELETE CASCADE,
    content_md      TEXT NOT NULL DEFAULT '',
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (user_id, module_id)
);

CREATE TABLE IF NOT EXISTS audit_events (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    actor_user_id   UUID REFERENCES users(id) ON DELETE SET NULL,
    event_type      VARCHAR(48) NOT NULL,
    severity        VARCHAR(16) NOT NULL CHECK (severity IN ('info', 'warning', 'critical')),
    ip_anon         VARCHAR(64) NOT NULL,
    detail_json     JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_audit_events_created ON audit_events (created_at DESC);
