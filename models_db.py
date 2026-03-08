"""
CloudAI Ops — SQLAlchemy ORM Models (async, PostgreSQL 16)

PRODUCTION FIXES APPLIED (original batch):
  FIX-01: AuditLog.metadata renamed → event_data (was shadowing Base.metadata)
  FIX-02: Relationships use lazy="selectin" (async-safe eager loading)
  FIX-03: GenerationSession.post_ids uses ARRAY(String) (asyncpg UUID array issue)
  FIX-04: UniqueConstraint on ChannelConfig(user_id, channel)
  FIX-05: ARRAY defaults use list factory (avoids shared mutable default)

ADDITIONAL FIXES (this version):
  BUG-01: Post.body server_default='' added — bare INSERT without ORM won't fail NOT NULL
  BUG-02: UserTagPreference UniqueConstraint(user_id, tag) — prevents duplicate tags per user
  BUG-03: ARRAY columns get server_default=text("'{}'") — raw SQL INSERT gets [] not NULL
  BUG-04: AuditLog.user_id ForeignKey gets ondelete='SET NULL' — user delete won't violate FK
  BUG-05: Post.tags, Post.body made nullable=False with proper defaults for ORM + raw SQL safety
"""

import uuid
from sqlalchemy import (
    Column, String, Boolean, Integer, Text, DateTime, ForeignKey,
    Enum, ARRAY, Numeric, BigInteger, UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import UUID, INET, JSONB
from sqlalchemy.orm import relationship, DeclarativeBase
from sqlalchemy.sql import func, text
import enum


class Base(DeclarativeBase):
    pass


# ── Enums ──────────────────────────────────────────────────────

class UserRole(str, enum.Enum):
    practitioner = "practitioner"
    admin        = "admin"
    viewer       = "viewer"

class PostStatus(str, enum.Enum):
    draft     = "draft"
    generated = "generated"
    approved  = "approved"
    scheduled = "scheduled"
    published = "published"
    failed    = "failed"

class ChannelType(str, enum.Enum):
    linkedin   = "linkedin"
    twitter    = "twitter"
    substack   = "substack"
    slack      = "slack"
    newsletter = "newsletter"

class UrgencyLevel(str, enum.Enum):
    CRITICAL = "CRITICAL"
    HIGH     = "HIGH"
    MEDIUM   = "MEDIUM"
    LOW      = "LOW"

class CTAType(str, enum.Enum):
    cost_plan      = "cost_plan"
    shadow_audit   = "shadow_audit"
    workshop       = "workshop"
    roi_assessment = "roi_assessment"


# ── Models ─────────────────────────────────────────────────────

class User(Base):
    __tablename__ = "users"

    id              = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    email           = Column(String, unique=True, nullable=False, index=True)
    hashed_password = Column(String, nullable=False)
    full_name       = Column(String)
    company         = Column(String)
    role            = Column(Enum(UserRole), nullable=False, default=UserRole.practitioner)
    is_active       = Column(Boolean, nullable=False, default=True)
    created_at      = Column(DateTime(timezone=True), server_default=func.now())
    updated_at      = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())
    last_login_at   = Column(DateTime(timezone=True))

    target_persona = Column(String, default="CISO / IT Security Director")
    industry_focus = Column(String, default="B2B / Enterprise")
    content_freq   = Column(String, default="3x per week")
    timezone       = Column(String, default="UTC")

    # FIX-02 (original): lazy="selectin" for async-safe eager loading
    posts               = relationship("Post", back_populates="user", cascade="all, delete-orphan", lazy="selectin")
    channel_configs     = relationship("ChannelConfig", back_populates="user", cascade="all, delete-orphan", lazy="selectin")
    tag_preferences     = relationship("UserTagPreference", back_populates="user", cascade="all, delete-orphan", lazy="selectin")
    convergence_history = relationship("ConvergenceHistory", back_populates="user", lazy="selectin")


class Feed(Base):
    __tablename__ = "feeds"

    id         = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    feed_key   = Column(String, unique=True, nullable=False, index=True)
    tag        = Column(String, nullable=False)
    color      = Column(String, nullable=False)
    icon       = Column(String)
    title      = Column(String, nullable=False)
    summary    = Column(Text, nullable=False)
    urgency    = Column(Enum(UrgencyLevel), nullable=False, default=UrgencyLevel.MEDIUM)
    is_active  = Column(Boolean, nullable=False, default=True)
    is_system  = Column(Boolean, nullable=False, default=False)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())
    created_by = Column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=True)

    stats      = relationship("FeedStat",      back_populates="feed", cascade="all, delete-orphan", lazy="selectin")
    sources    = relationship("FeedSource",    back_populates="feed", cascade="all, delete-orphan", lazy="selectin")
    frameworks = relationship("FeedFramework", back_populates="feed", cascade="all, delete-orphan", lazy="selectin")
    posts      = relationship("Post",          back_populates="feed", lazy="selectin")


class FeedStat(Base):
    __tablename__ = "feed_stats"
    id         = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    feed_id    = Column(UUID(as_uuid=True), ForeignKey("feeds.id", ondelete="CASCADE"), nullable=False)
    stat_text  = Column(String, nullable=False)
    sort_order = Column(Integer, default=0)
    feed       = relationship("Feed", back_populates="stats")


class FeedSource(Base):
    __tablename__ = "feed_sources"
    id          = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    feed_id     = Column(UUID(as_uuid=True), ForeignKey("feeds.id", ondelete="CASCADE"), nullable=False)
    source_name = Column(String, nullable=False)
    source_url  = Column(String)
    sort_order  = Column(Integer, default=0)
    feed        = relationship("Feed", back_populates="sources")


class FeedFramework(Base):
    __tablename__ = "feed_frameworks"
    id             = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    feed_id        = Column(UUID(as_uuid=True), ForeignKey("feeds.id", ondelete="CASCADE"), nullable=False)
    framework_name = Column(String, nullable=False)
    sort_order     = Column(Integer, default=0)
    feed           = relationship("Feed", back_populates="frameworks")


class ChannelConfig(Base):
    __tablename__ = "channel_configs"

    # FIX-04 (original): UniqueConstraint prevents duplicate channel rows under race conditions
    __table_args__ = (
        UniqueConstraint("user_id", "channel", name="uq_channel_configs_user_channel"),
    )

    id                = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id           = Column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    channel           = Column(Enum(ChannelType), nullable=False)
    is_enabled        = Column(Boolean, nullable=False, default=False)

    api_key_enc       = Column(Text)
    api_secret_enc    = Column(Text)
    access_token_enc  = Column(Text)
    refresh_token_enc = Column(Text)
    token_expires_at  = Column(DateTime(timezone=True))

    profile_name  = Column(String)
    profile_url   = Column(String)
    audience_size = Column(Integer)

    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())

    user = relationship("User", back_populates="channel_configs")


class Post(Base):
    __tablename__ = "posts"

    id      = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id = Column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    feed_id = Column(UUID(as_uuid=True), ForeignKey("feeds.id"), nullable=True)
    channel = Column(Enum(ChannelType), nullable=False)
    status  = Column(Enum(PostStatus),  nullable=False, default=PostStatus.draft)

    # Content
    # BUG-01 FIX: server_default='' ensures raw SQL INSERT won't fail NOT NULL
    body      = Column(Text, nullable=False, default="", server_default=text("''"))
    cta_type  = Column(Enum(CTAType))
    cta_text  = Column(Text)
    # BUG-03 FIX: server_default="'{}'" ensures PostgreSQL gives [] not NULL on raw INSERT
    tags      = Column(ARRAY(String), nullable=False, default=list, server_default=text("'{}'"))
    full_text = Column(Text)

    tone              = Column(String)
    model             = Column(String, default="claude-sonnet-4-20250514")
    prompt_tokens     = Column(Integer, default=0)
    completion_tokens = Column(Integer, default=0)
    generation_ms     = Column(Integer)

    convergence_score = Column(Integer)
    manually_edited   = Column(Boolean, nullable=False, default=False)

    scheduled_at     = Column(DateTime(timezone=True))
    published_at     = Column(DateTime(timezone=True))
    platform_post_id = Column(String)
    publish_error    = Column(Text)

    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())

    user      = relationship("User", back_populates="posts")
    feed      = relationship("Feed", back_populates="posts")
    analytics = relationship("PostAnalytics", back_populates="post", cascade="all, delete-orphan", lazy="selectin")


class GenerationSession(Base):
    __tablename__ = "generation_sessions"

    id      = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id = Column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    feed_id = Column(UUID(as_uuid=True), ForeignKey("feeds.id"), nullable=True)
    tone    = Column(String)

    # BUG-03 FIX: server_default for ARRAY columns
    channels = Column(ARRAY(String), nullable=False, default=list, server_default=text("'{}'"))
    # FIX-03 (original): ARRAY(String) not ARRAY(UUID) — asyncpg driver compatibility
    post_ids = Column(ARRAY(String), nullable=False, default=list, server_default=text("'{}'"))

    convergence_score = Column(Integer)
    total_tokens      = Column(Integer, default=0)
    duration_ms       = Column(Integer)
    created_at        = Column(DateTime(timezone=True), server_default=func.now())


class ConvergenceHistory(Base):
    __tablename__ = "convergence_history"

    id            = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id       = Column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    session_id    = Column(UUID(as_uuid=True), ForeignKey("generation_sessions.id"), nullable=True)
    feed_id       = Column(UUID(as_uuid=True), ForeignKey("feeds.id"), nullable=True)
    score         = Column(Integer, nullable=False)
    tone          = Column(String)
    channels      = Column(String)
    feedback      = Column(Text)
    looped_to_rag = Column(Boolean, default=False)
    created_at    = Column(DateTime(timezone=True), server_default=func.now())

    user = relationship("User", back_populates="convergence_history", lazy="selectin")


class RAGDocument(Base):
    __tablename__ = "rag_documents"

    id              = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id         = Column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=True)
    title           = Column(String, nullable=False)
    source_url      = Column(String)
    content         = Column(Text, nullable=False)
    chunk_index     = Column(Integer, nullable=False, default=0)
    pinecone_id     = Column(String, unique=True, index=True)
    embedding_model = Column(String, default="text-embedding-3-small")
    # BUG-03 FIX: server_default for ARRAY
    feed_tags       = Column(ARRAY(String), default=list, server_default=text("'{}'"))
    created_at      = Column(DateTime(timezone=True), server_default=func.now())
    refreshed_at    = Column(DateTime(timezone=True))


class UserTagPreference(Base):
    __tablename__ = "user_tag_preferences"

    # BUG-02 FIX: UniqueConstraint prevents duplicate tags per user
    __table_args__ = (
        UniqueConstraint("user_id", "tag", name="uq_user_tag"),
    )

    id         = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id    = Column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    tag        = Column(String, nullable=False)
    category   = Column(String)
    is_pinned  = Column(Boolean, default=False)
    use_count  = Column(Integer, default=0)
    created_at = Column(DateTime(timezone=True), server_default=func.now())

    user = relationship("User", back_populates="tag_preferences")


class CTATemplate(Base):
    __tablename__ = "cta_templates"

    id            = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id       = Column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=True)
    cta_key       = Column(String, nullable=False)
    label         = Column(String, nullable=False)
    short_label   = Column(String)
    channel       = Column(Enum(ChannelType), nullable=False)
    template_text = Column(Text, nullable=False)
    is_active     = Column(Boolean, default=True)
    use_count     = Column(Integer, default=0)
    created_at    = Column(DateTime(timezone=True), server_default=func.now())


class PublishQueue(Base):
    __tablename__ = "publish_queue"

    id             = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    post_id        = Column(UUID(as_uuid=True), ForeignKey("posts.id", ondelete="CASCADE"), nullable=False)
    user_id        = Column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=False)
    channel        = Column(Enum(ChannelType), nullable=False)
    celery_task_id = Column(String)
    scheduled_at   = Column(DateTime(timezone=True))
    attempt_count  = Column(Integer, nullable=False, default=0)
    max_attempts   = Column(Integer, nullable=False, default=3)
    last_error     = Column(Text)
    created_at     = Column(DateTime(timezone=True), server_default=func.now())
    processed_at   = Column(DateTime(timezone=True))


class PostAnalytics(Base):
    __tablename__ = "post_analytics"

    id          = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    post_id     = Column(UUID(as_uuid=True), ForeignKey("posts.id", ondelete="CASCADE"), nullable=False)
    user_id     = Column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=False)
    channel     = Column(Enum(ChannelType), nullable=False)
    measured_at = Column(DateTime(timezone=True), server_default=func.now())

    impressions     = Column(Integer, default=0)
    clicks          = Column(Integer, default=0)
    likes           = Column(Integer, default=0)
    shares          = Column(Integer, default=0)
    comments        = Column(Integer, default=0)
    profile_visits  = Column(Integer, default=0)
    engagement_rate = Column(Numeric(5, 2))
    cta_clicks      = Column(Integer, default=0)

    post = relationship("Post", back_populates="analytics")


class AuditLog(Base):
    __tablename__ = "audit_log"

    id            = Column(BigInteger, primary_key=True, autoincrement=True)
    # BUG-04 FIX: ondelete='SET NULL' — user deletion won't violate FK or cascade delete audit trail
    user_id       = Column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    action        = Column(String, nullable=False, index=True)
    resource_type = Column(String)
    resource_id   = Column(UUID(as_uuid=True))
    # FIX-01 (original): renamed 'metadata' → 'event_data' (shadowed Base.metadata)
    event_data    = Column(JSONB, nullable=True)
    ip_address    = Column(INET)
    created_at    = Column(DateTime(timezone=True), server_default=func.now(), index=True)
