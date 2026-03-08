-- ═══════════════════════════════════════════════════════════
--  CloudAI Ops Intelligence Platform — PostgreSQL Schema
--  Database: PostgreSQL 16
-- ═══════════════════════════════════════════════════════════

-- Extensions
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";
CREATE EXTENSION IF NOT EXISTS "pg_trgm";     -- fuzzy text search
CREATE EXTENSION IF NOT EXISTS "btree_gin";   -- composite indexes

-- ─── ENUMS ──────────────────────────────────────────────────

CREATE TYPE user_role AS ENUM ('practitioner', 'admin', 'viewer');
CREATE TYPE post_status AS ENUM ('draft', 'generated', 'approved', 'scheduled', 'published', 'failed');
CREATE TYPE channel_type AS ENUM ('linkedin', 'twitter', 'substack', 'slack', 'newsletter');
CREATE TYPE urgency_level AS ENUM ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW');
CREATE TYPE cta_type AS ENUM ('cost_plan', 'shadow_audit', 'workshop', 'roi_assessment');

-- ─── USERS ──────────────────────────────────────────────────

CREATE TABLE users (
    id              UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    email           TEXT UNIQUE NOT NULL,
    hashed_password TEXT NOT NULL,
    full_name       TEXT,
    company         TEXT,
    role            user_role NOT NULL DEFAULT 'practitioner',
    is_active       BOOLEAN NOT NULL DEFAULT true,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_login_at   TIMESTAMPTZ,

    -- Practitioner profile
    target_persona  TEXT DEFAULT 'CISO / IT Security Director',
    industry_focus  TEXT DEFAULT 'B2B / Enterprise',
    content_freq    TEXT DEFAULT '3x per week',
    timezone        TEXT DEFAULT 'UTC'
);

CREATE INDEX idx_users_email ON users(email);

-- ─── USER SESSIONS ───────────────────────────────────────────

CREATE TABLE user_sessions (
    id              UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    user_id         UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash      TEXT NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at      TIMESTAMPTZ NOT NULL,
    user_agent      TEXT,
    ip_address      INET
);

CREATE INDEX idx_sessions_user_id ON user_sessions(user_id);
CREATE INDEX idx_sessions_expires ON user_sessions(expires_at);

-- ─── INTELLIGENCE FEEDS ──────────────────────────────────────

CREATE TABLE feeds (
    id              UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    feed_key        TEXT UNIQUE NOT NULL,   -- e.g. 'ai_cost_explosion'
    tag             TEXT NOT NULL,
    color           TEXT NOT NULL,          -- hex color
    icon            TEXT,
    title           TEXT NOT NULL,
    summary         TEXT NOT NULL,
    urgency         urgency_level NOT NULL DEFAULT 'MEDIUM',
    is_active       BOOLEAN NOT NULL DEFAULT true,
    is_system       BOOLEAN NOT NULL DEFAULT false,  -- built-in vs user-created
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    created_by      UUID REFERENCES users(id)
);

CREATE TABLE feed_stats (
    id              UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    feed_id         UUID NOT NULL REFERENCES feeds(id) ON DELETE CASCADE,
    stat_text       TEXT NOT NULL,
    sort_order      INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE feed_sources (
    id              UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    feed_id         UUID NOT NULL REFERENCES feeds(id) ON DELETE CASCADE,
    source_name     TEXT NOT NULL,
    source_url      TEXT,
    sort_order      INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE feed_frameworks (
    id              UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    feed_id         UUID NOT NULL REFERENCES feeds(id) ON DELETE CASCADE,
    framework_name  TEXT NOT NULL,
    sort_order      INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX idx_feeds_key ON feeds(feed_key);
CREATE INDEX idx_feed_stats_feed ON feed_stats(feed_id);

-- ─── CHANNEL CONFIGURATIONS ──────────────────────────────────

CREATE TABLE channel_configs (
    id              UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    user_id         UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    channel         channel_type NOT NULL,
    is_enabled      BOOLEAN NOT NULL DEFAULT false,

    -- Encrypted API credentials (encrypt at app layer before storing)
    api_key_enc     TEXT,          -- encrypted
    api_secret_enc  TEXT,          -- encrypted
    access_token_enc TEXT,         -- encrypted
    refresh_token_enc TEXT,        -- encrypted
    token_expires_at  TIMESTAMPTZ,

    -- Channel-specific metadata
    profile_name    TEXT,
    profile_url     TEXT,
    audience_size   INTEGER,

    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    UNIQUE(user_id, channel)
);

CREATE INDEX idx_channel_configs_user ON channel_configs(user_id);

-- ─── POSTS ───────────────────────────────────────────────────

CREATE TABLE posts (
    id              UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    user_id         UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    feed_id         UUID REFERENCES feeds(id),
    channel         channel_type NOT NULL,
    status          post_status NOT NULL DEFAULT 'draft',

    -- Content
    body            TEXT NOT NULL DEFAULT '', -- AI-generated main body
    cta_type        cta_type,
    cta_text        TEXT,                   -- resolved CTA for this channel
    tags            TEXT[] NOT NULL DEFAULT '{}',
    full_text       TEXT,                   -- assembled: body + cta + tags

    -- Generation metadata
    tone            TEXT,                   -- e.g. 'Executive Brief'
    model           TEXT DEFAULT 'claude-sonnet-4-20250514',
    prompt_tokens   INTEGER,
    completion_tokens INTEGER,
    generation_ms   INTEGER,

    -- Quality
    convergence_score INTEGER CHECK (convergence_score BETWEEN 0 AND 100),
    manually_edited BOOLEAN NOT NULL DEFAULT false,

    -- Publishing
    scheduled_at    TIMESTAMPTZ,
    published_at    TIMESTAMPTZ,
    platform_post_id TEXT,         -- ID returned by the social platform
    publish_error   TEXT,

    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_posts_user ON posts(user_id);
CREATE INDEX idx_posts_status ON posts(status);
CREATE INDEX idx_posts_feed ON posts(feed_id);
CREATE INDEX idx_posts_channel ON posts(channel);
CREATE INDEX idx_posts_scheduled ON posts(scheduled_at) WHERE status = 'scheduled';

-- ─── GENERATION SESSIONS ─────────────────────────────────────
-- Tracks a single "generate posts" action that may spawn multiple posts

CREATE TABLE generation_sessions (
    id              UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    user_id         UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    feed_id         UUID REFERENCES feeds(id),
    tone            TEXT,
    channels        TEXT[] NOT NULL DEFAULT '{}', -- stored as text for asyncpg compatibility
    post_ids        TEXT[] NOT NULL DEFAULT '{}', -- TEXT not UUID[] — asyncpg ARRAY(UUID) driver issue
    convergence_score INTEGER,
    total_tokens    INTEGER DEFAULT 0,
    duration_ms     INTEGER,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_gen_sessions_user ON generation_sessions(user_id);

-- ─── CONVERGENCE / RAG HISTORY ───────────────────────────────

CREATE TABLE convergence_history (
    id              UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    user_id         UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    session_id      UUID REFERENCES generation_sessions(id),
    feed_id         UUID REFERENCES feeds(id),
    score           INTEGER NOT NULL CHECK (score BETWEEN 0 AND 100),
    tone            TEXT,
    channels        TEXT,
    feedback        TEXT,                   -- optional practitioner note
    looped_to_rag   BOOLEAN DEFAULT false,  -- was this fed back into RAG?
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_convergence_user ON convergence_history(user_id);
CREATE INDEX idx_convergence_created ON convergence_history(created_at DESC);

-- ─── RAG DOCUMENTS ───────────────────────────────────────────

CREATE TABLE rag_documents (
    id              UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    user_id         UUID REFERENCES users(id),     -- NULL = system document
    title           TEXT NOT NULL,
    source_url      TEXT,
    content         TEXT NOT NULL,
    chunk_index     INTEGER NOT NULL DEFAULT 0,
    pinecone_id     TEXT UNIQUE,                   -- ID in Pinecone vector store
    embedding_model TEXT DEFAULT 'text-embedding-3-small',
    feed_tags       TEXT[] DEFAULT '{}',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    refreshed_at    TIMESTAMPTZ
);

CREATE INDEX idx_rag_docs_user ON rag_documents(user_id);
CREATE INDEX idx_rag_docs_pinecone ON rag_documents(pinecone_id);
CREATE INDEX idx_rag_docs_tags ON rag_documents USING gin(feed_tags);

-- ─── TAGS ────────────────────────────────────────────────────

CREATE TABLE user_tag_preferences (
    id              UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    user_id         UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    tag             TEXT NOT NULL,
    category        TEXT,
    is_pinned       BOOLEAN DEFAULT false,   -- always pre-selected
    use_count       INTEGER DEFAULT 0,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    UNIQUE(user_id, tag)
);

CREATE INDEX idx_tag_prefs_user ON user_tag_preferences(user_id);

-- ─── CTA LIBRARY ─────────────────────────────────────────────

CREATE TABLE cta_templates (
    id              UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    user_id         UUID REFERENCES users(id),   -- NULL = system default
    cta_key         TEXT NOT NULL,
    label           TEXT NOT NULL,
    short_label     TEXT,
    channel         channel_type NOT NULL,
    template_text   TEXT NOT NULL,
    is_active       BOOLEAN DEFAULT true,
    use_count       INTEGER DEFAULT 0,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    UNIQUE(user_id, cta_key, channel)
);

CREATE INDEX idx_cta_user ON cta_templates(user_id);

-- ─── PUBLISH QUEUE ───────────────────────────────────────────

CREATE TABLE publish_queue (
    id              UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    post_id         UUID NOT NULL REFERENCES posts(id) ON DELETE CASCADE,
    user_id         UUID NOT NULL REFERENCES users(id),
    channel         channel_type NOT NULL,
    celery_task_id  TEXT,
    scheduled_at    TIMESTAMPTZ,
    attempt_count   INTEGER NOT NULL DEFAULT 0,
    max_attempts    INTEGER NOT NULL DEFAULT 3,
    last_error      TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    processed_at    TIMESTAMPTZ
);

CREATE INDEX idx_pq_post ON publish_queue(post_id);
CREATE INDEX idx_pq_user ON publish_queue(user_id);
CREATE INDEX idx_pq_scheduled ON publish_queue(scheduled_at) WHERE processed_at IS NULL;

-- Additional performance index: flush_publish_queue task filter
CREATE INDEX idx_pq_pending ON publish_queue(processed_at, attempt_count)
    WHERE processed_at IS NULL;


-- ─── ANALYTICS ───────────────────────────────────────────────

CREATE TABLE post_analytics (
    id              UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    post_id         UUID NOT NULL REFERENCES posts(id) ON DELETE CASCADE,
    user_id         UUID NOT NULL REFERENCES users(id),
    channel         channel_type NOT NULL,
    measured_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    -- Engagement metrics (fetched from platform APIs)
    impressions     INTEGER DEFAULT 0,
    clicks          INTEGER DEFAULT 0,
    likes           INTEGER DEFAULT 0,
    shares          INTEGER DEFAULT 0,
    comments        INTEGER DEFAULT 0,
    profile_visits  INTEGER DEFAULT 0,
    engagement_rate NUMERIC(5,2),    -- percentage

    -- Computed
    cta_clicks      INTEGER DEFAULT 0   -- tracked via UTM or link shortener
);

CREATE INDEX idx_analytics_post ON post_analytics(post_id);
CREATE INDEX idx_analytics_user ON post_analytics(user_id);
CREATE INDEX idx_analytics_date ON post_analytics(measured_at DESC);

-- ─── AUDIT LOG ───────────────────────────────────────────────

CREATE TABLE audit_log (
    id              BIGSERIAL PRIMARY KEY,
    user_id         UUID REFERENCES users(id) ON DELETE SET NULL, -- preserve audit trail on user delete
    action          TEXT NOT NULL,          -- e.g. 'post.approved', 'post.published'
    resource_type   TEXT,
    resource_id     UUID,
    event_data      JSONB DEFAULT '{}',    -- renamed from 'metadata' to avoid SQLAlchemy Base.metadata conflict
    ip_address      INET,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_audit_user ON audit_log(user_id);
CREATE INDEX idx_audit_action ON audit_log(action);
CREATE INDEX idx_audit_created ON audit_log(created_at DESC);

-- ─── UPDATED_AT TRIGGER ──────────────────────────────────────

CREATE OR REPLACE FUNCTION update_updated_at_column()
RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at = NOW();
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trg_users_updated_at          BEFORE UPDATE ON users          FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();
CREATE TRIGGER trg_feeds_updated_at          BEFORE UPDATE ON feeds          FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();
CREATE TRIGGER trg_posts_updated_at          BEFORE UPDATE ON posts          FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();
CREATE TRIGGER trg_channel_configs_updated   BEFORE UPDATE ON channel_configs FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();

-- ─── SEED: SYSTEM FEEDS ──────────────────────────────────────

INSERT INTO feeds (feed_key, tag, color, icon, title, summary, urgency, is_system) VALUES
('ai_cost_explosion',  'AI Cost Intelligence',    '#e84545', '💸', 'AI Cost Explosion in Enterprise',           'Average enterprise AI-native app spend hit $85,521/mo in 2025 — a 36% YoY surge.', 'CRITICAL', true),
('shadow_ai_risk',     'Shadow AI & Governance',  '#f5a623', '👁', 'Shadow AI: The $650K-per-Breach Blind Spot', '49% of enterprises expect Shadow AI incidents this year.', 'HIGH', true),
('cloudai_ops',        'CloudAI Ops',             '#00d4aa', '☁', 'CloudAI Ops: The New IT Discipline',         'Gartner forecasts $482B in cloud waste by 2025.', 'HIGH', true),
('ciso_ai_budget',     'CISO Budget Control',     '#6c5ce7', '🔐', 'CISO AI Security Budget Reality Check',      'Average cybersecurity budget: $24M.', 'MEDIUM', true),
('ai_agent_security',  'Agentic AI Security',     '#fd79a8', '🤖', 'Securing AI Agents in Hybrid Environments',  'Runtime is the #1 most vulnerable phase (38%).', 'CRITICAL', true),
('latio_lens',         'Latio Intelligence',      '#0984e3', '🔭', 'Analyst View: Navigating the AI Security Market', 'James Berthoty: AI security is old solutions to new problems.', 'MEDIUM', true);

