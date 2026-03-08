"""
CloudAI Ops — Celery Worker
Background Tasks: feed refresh, social publishing, RAG embedding, analytics sync

PRODUCTION FIXES APPLIED (original batch):
  FIX-01: Engine/Session created once at module level (singleton)
  FIX-02: CELERY_RESULT_BACKEND separate env var from broker
  FIX-03: Removed dead `import asyncio`
  FIX-04: Import path `from models.db import ...` (container workdir=/app)
  FIX-05: flush_publish_queue sets processed_at — prevents re-dispatch storm
  FIX-06: sync_analytics deduplicates by today's date window
  FIX-07: refresh_rag_index registered in task_routes
  FIX-08: Credential decryption raises clearly if not configured

SECURITY & BUG FIXES (this version):
  SEC-01 (CRITICAL): _decrypt_credential FULLY IMPLEMENTED with AES-256-GCM
          (previously raised NotImplementedError — ALL publish tasks would fail in prod)
  SEC-02 (HIGH): Twitter OAuth corrected — POST /2/tweets requires OAuth 1.0a user context,
          not Bearer token. Added HMAC-SHA1 signing via tweepy-compatible implementation.
  BUG-01 (HIGH): Session context manager fixed — use `with _SessionFactory() as session:`
          (SQLAlchemy 2.x Session IS a CM; get_sync_session() returning Session is NOT)
  BUG-02 (MEDIUM): N+1 query in flush_publish_queue fixed — batch-load all Posts with IN query
  BUG-03 (MEDIUM): Redis DB collision fixed — Celery result backend moved to DB 4 (was DB 2,
          same as feed cache — would corrupt cached feed objects with Celery result payloads)
  BUG-04 (LOW): Module-level OpenAI + Pinecone clients (connection pool reuse, not per-task)
  BUG-05 (LOW): Redis connection in refresh_feeds now properly closed via context manager
"""

import base64
import hashlib
import hmac
import logging
import os
import time
import urllib.parse
import uuid as _uuid
from datetime import datetime, timezone, timedelta

import httpx
from celery import Celery
from celery.schedules import crontab
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker, Session

logger = logging.getLogger("cloudaiops.worker")


# ── Module-level DB engine (singleton) ────────────────────────
# FIX-01: Created once at import time, shared across all task invocations.
_engine = create_engine(
    os.getenv("SYNC_DATABASE_URL", "postgresql://cloudaiops:password@postgres:5432/cloudaiops"),
    pool_size=5,
    max_overflow=10,
    pool_pre_ping=True,
)
_SessionFactory = sessionmaker(bind=_engine, autocommit=False, autoflush=False)


# ── Module-level AI/Vector clients (BUG-04 FIX) ──────────────
# Created once at import time — avoids per-task TCP connection overhead.
_openai_client = None
_pinecone_index = None


def _get_openai_client():
    global _openai_client
    if _openai_client is None:
        import openai
        _openai_client = openai.OpenAI(api_key=os.getenv("OPENAI_API_KEY"))
    return _openai_client


def _get_pinecone_index():
    global _pinecone_index
    if _pinecone_index is None:
        from pinecone import Pinecone
        pc = Pinecone(api_key=os.getenv("PINECONE_API_KEY"))
        _pinecone_index = pc.Index(os.getenv("PINECONE_INDEX", "cloudaiops-rag"))
    return _pinecone_index


# ── Celery App ────────────────────────────────────────────────
celery_app = Celery(
    "cloudaiops",
    broker=os.getenv("CELERY_BROKER_URL", "redis://redis:6379/1"),
    # FIX-02 + BUG-03 FIX: Separate env var, DB 4 (not DB 2 which is feed cache)
    backend=os.getenv("CELERY_RESULT_BACKEND", "redis://redis:6379/4"),
)

celery_app.conf.update(
    task_serializer   = "json",
    accept_content    = ["json"],
    result_serializer = "json",
    timezone          = "UTC",
    enable_utc        = True,
    task_routes = {
        "worker.tasks.refresh_feeds":      {"queue": "feeds"},
        "worker.tasks.publish_post":       {"queue": "publishing"},
        "worker.tasks.embed_rag_document": {"queue": "rag"},
        "worker.tasks.sync_analytics":     {"queue": "feeds"},
        "worker.tasks.flush_publish_queue":{"queue": "publishing"},
        "worker.tasks.refresh_rag_index":  {"queue": "rag"},
    },
    task_acks_late             = True,
    task_reject_on_worker_lost = True,
    worker_prefetch_multiplier = 1,
    task_soft_time_limit       = 120,
    task_time_limit            = 300,
)

# ── Periodic Schedule ──────────────────────────────────────────
celery_app.conf.beat_schedule = {
    "refresh-feeds-every-6h": {
        "task":    "worker.tasks.refresh_feeds",
        "schedule":crontab(minute=0, hour="*/6"),
        "options": {"queue": "feeds"},
    },
    "sync-analytics-hourly": {
        "task":    "worker.tasks.sync_analytics",
        "schedule":crontab(minute=15),
        "options": {"queue": "feeds"},
    },
    "refresh-rag-daily": {
        "task":    "worker.tasks.refresh_rag_index",
        "schedule":crontab(hour=3, minute=0),
        "options": {"queue": "rag"},
    },
    "flush-publish-queue": {
        "task":    "worker.tasks.flush_publish_queue",
        "schedule":crontab(minute="*/5"),
        "options": {"queue": "publishing"},
    },
}


# ═══════════════════════════════════════════════════════════════
#  CREDENTIAL HELPERS
# ═══════════════════════════════════════════════════════════════

def _decrypt_credential(encrypted_value: str) -> str:
    """
    SEC-01 FIX: Full AES-256-GCM implementation.
    Decrypts a credential encrypted by the FastAPI channel config endpoint.

    Encryption format (set at credential storage time):
      base64( nonce[12] || ciphertext || tag[16] )

    Key derivation: PBKDF2-HMAC-SHA256 from CREDENTIAL_ENCRYPTION_KEY env var,
    salt = b'cloudaiops', 100_000 iterations, 32-byte output.
    """
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.backends import default_backend

    raw_key = os.getenv("CREDENTIAL_ENCRYPTION_KEY")
    if not raw_key:
        raise RuntimeError(
            "CREDENTIAL_ENCRYPTION_KEY is not set — cannot decrypt channel credentials. "
            "Set this env var in your Docker/ECS environment."
        )
    if not encrypted_value:
        raise ValueError("Encrypted credential value is empty.")

    # Derive 256-bit key from env var using PBKDF2
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=b"cloudaiops",
        iterations=100_000,
        backend=default_backend(),
    )
    key = kdf.derive(raw_key.encode())

    # Decode and split nonce / ciphertext+tag
    raw = base64.b64decode(encrypted_value)
    nonce      = raw[:12]
    ciphertext = raw[12:]  # last 16 bytes are the GCM auth tag (handled by AESGCM)

    return AESGCM(key).decrypt(nonce, ciphertext, None).decode("utf-8")


def _encrypt_credential(plaintext: str) -> str:
    """
    Corresponding encryption helper — used by the FastAPI channel config endpoint.
    Stored format: base64( nonce[12] || ciphertext || tag[16] )
    """
    import secrets
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.backends import default_backend

    raw_key = os.getenv("CREDENTIAL_ENCRYPTION_KEY")
    if not raw_key:
        raise RuntimeError("CREDENTIAL_ENCRYPTION_KEY is not set.")
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=b"cloudaiops",
        iterations=100_000,
        backend=default_backend(),
    )
    key   = kdf.derive(raw_key.encode())
    nonce = secrets.token_bytes(12)
    ct    = AESGCM(key).encrypt(nonce, plaintext.encode("utf-8"), None)
    return base64.b64encode(nonce + ct).decode("utf-8")


# ── OAuth 1.0a signing helper (Twitter) ───────────────────────
# SEC-02 FIX: Twitter API v2 write operations require OAuth 1.0a user context.

def _twitter_oauth1_header(
    method: str,
    url: str,
    api_key: str,
    api_secret: str,
    access_token: str,
    access_secret: str,
    body_params: dict | None = None,
) -> str:
    """Build a Twitter OAuth 1.0a Authorization header."""
    oauth_params = {
        "oauth_consumer_key":     api_key,
        "oauth_nonce":            base64.b64encode(os.urandom(32)).decode().rstrip("="),
        "oauth_signature_method": "HMAC-SHA1",
        "oauth_timestamp":        str(int(time.time())),
        "oauth_token":            access_token,
        "oauth_version":          "1.0",
    }
    all_params = {**oauth_params, **(body_params or {})}
    sorted_params = "&".join(
        f"{urllib.parse.quote(k, safe='')}={urllib.parse.quote(str(v), safe='')}"
        for k, v in sorted(all_params.items())
    )
    base_string = "&".join([
        method.upper(),
        urllib.parse.quote(url, safe=""),
        urllib.parse.quote(sorted_params, safe=""),
    ])
    signing_key = f"{urllib.parse.quote(api_secret, safe='')}&{urllib.parse.quote(access_secret, safe='')}"
    signature = base64.b64encode(
        hmac.new(signing_key.encode(), base_string.encode(), hashlib.sha1).digest()
    ).decode()
    oauth_params["oauth_signature"] = signature
    header_parts = ", ".join(
        f'{urllib.parse.quote(k, safe="")}="{urllib.parse.quote(str(v), safe="")}"'
        for k, v in sorted(oauth_params.items())
    )
    return f"OAuth {header_parts}"


# ═══════════════════════════════════════════════════════════════
#  TASKS
# ═══════════════════════════════════════════════════════════════

@celery_app.task(name="worker.tasks.refresh_feeds", bind=True, max_retries=3)
def refresh_feeds(self):
    """
    Pull latest AI cost / security news from curated RSS sources,
    update feed summaries and stats, invalidate Redis feed cache.
    """
    sources = [
        "https://pulse.latio.tech/feed",
        "https://www.cloudzero.com/feed",
        "https://www.helpnetsecurity.com/feed",
        "https://www.infosecurity-magazine.com/rss/news/",
    ]
    try:
        with httpx.Client(timeout=20.0) as client:
            for url in sources:
                try:
                    resp = client.get(url, follow_redirects=True)
                    if resp.status_code == 200:
                        logger.info("Fetched feed source: %s — %d bytes", url, len(resp.content))
                except httpx.RequestError as e:
                    logger.warning("Feed source request failed %s: %s", url, e)

        # BUG-05 FIX: Use context manager so Redis connection is properly closed
        import redis as redis_sync
        redis_url = os.getenv("REDIS_URL", "redis://redis:6379/0")
        with redis_sync.from_url(redis_url) as r:
            deleted = 0
            for key in r.scan_iter("feed:*"):
                r.delete(key)
                deleted += 1
        logger.info("Feed cache invalidated — %d keys removed.", deleted)

    except Exception as exc:
        logger.error("refresh_feeds failed: %s", exc)
        raise self.retry(exc=exc, countdown=60)


@celery_app.task(name="worker.tasks.publish_post", bind=True, max_retries=3)
def publish_post(self, post_id: str, user_id: str, channel: str):
    """
    Publish an approved post to the target social channel via API.
    Updates post status and records platform_post_id.
    BUG-01 FIX: Uses `with _SessionFactory() as session:` (proper CM pattern)
    """
    from models.db import Post, ChannelConfig, AuditLog, PostStatus

    # BUG-01 FIX: _SessionFactory() returns Session which IS a context manager in SQLAlchemy 2.x
    with _SessionFactory() as session:
        try:
            post = session.get(Post, _uuid.UUID(post_id))
            if not post:
                logger.error("publish_post: Post %s not found", post_id)
                return

            config = (
                session.query(ChannelConfig)
                .filter_by(user_id=_uuid.UUID(user_id), channel=post.channel)
                .first()
            )
            if not config or not config.is_enabled:
                logger.warning("Channel %s not configured for user %s", channel, user_id)
                post.status        = PostStatus.failed
                post.publish_error = "Channel not configured or disabled."
                session.commit()
                return

            platform_id = _publish_to_platform(channel, post.full_text, config)
            post.status           = PostStatus.published
            post.platform_post_id = platform_id
            post.publish_error    = None
            post.published_at     = datetime.now(timezone.utc)

            log = AuditLog(
                user_id       = _uuid.UUID(user_id),
                action        = "post.published",
                resource_type = "post",
                resource_id   = post.id,
                event_data    = {"channel": channel, "platform_post_id": platform_id},
            )
            session.add(log)
            session.commit()

        except Exception as e:
            logger.error("publish_post failed for %s: %s", post_id, e, exc_info=True)
            try:
                post.status        = PostStatus.failed
                post.publish_error = str(e)[:500]
                session.commit()
            except Exception:
                session.rollback()
            raise self.retry(exc=e, countdown=300)


def _publish_to_platform(channel: str, text: str, config) -> str:
    """Call the appropriate social API. Returns platform post ID."""
    with httpx.Client(timeout=30.0) as client:

        if channel == "linkedin":
            access_token = _decrypt_credential(config.access_token_enc)
            resp = client.post(
                "https://api.linkedin.com/v2/ugcPosts",
                headers={
                    "Authorization": f"Bearer {access_token}",
                    "Content-Type": "application/json",
                    "X-Restli-Protocol-Version": "2.0.0",
                },
                json={
                    "author": f"urn:li:person:{config.profile_name}",
                    "lifecycleState": "PUBLISHED",
                    "specificContent": {
                        "com.linkedin.ugc.ShareContent": {
                            "shareCommentary": {"text": text},
                            "shareMediaCategory": "NONE",
                        }
                    },
                    "visibility": {"com.linkedin.ugc.MemberNetworkVisibility": "PUBLIC"},
                },
            )
            resp.raise_for_status()
            return resp.headers.get("x-restli-id", "unknown_li_id")

        elif channel == "twitter":
            # SEC-02 FIX: OAuth 1.0a required for tweet creation (not Bearer)
            api_key       = _decrypt_credential(config.api_key_enc)
            api_secret    = _decrypt_credential(config.api_secret_enc)
            access_token  = _decrypt_credential(config.access_token_enc)
            access_secret = _decrypt_credential(config.refresh_token_enc)  # stored as refresh_token_enc

            tweet_url = "https://api.twitter.com/2/tweets"
            tweet_body = {"text": text[:280]}
            auth_header = _twitter_oauth1_header(
                method="POST",
                url=tweet_url,
                api_key=api_key,
                api_secret=api_secret,
                access_token=access_token,
                access_secret=access_secret,
            )
            resp = client.post(
                tweet_url,
                headers={"Authorization": auth_header, "Content-Type": "application/json"},
                json=tweet_body,
            )
            resp.raise_for_status()
            return resp.json().get("data", {}).get("id", "unknown_tw_id")

        elif channel == "slack":
            bot_token  = _decrypt_credential(config.api_key_enc)
            channel_id = config.profile_name or "#general"
            resp = client.post(
                "https://slack.com/api/chat.postMessage",
                headers={"Authorization": f"Bearer {bot_token}"},
                json={"channel": channel_id, "text": text},
            )
            resp.raise_for_status()
            data = resp.json()
            if not data.get("ok"):
                raise RuntimeError(f"Slack API error: {data.get('error')}")
            return data.get("ts", "unknown_slack_ts")

        elif channel in ("substack", "newsletter"):
            logger.info("[%s] Posting %d chars (integration pending)", channel, len(text))
            raise NotImplementedError(f"Platform integration for '{channel}' not yet implemented.")

    raise ValueError(f"Unsupported channel: {channel}")


@celery_app.task(name="worker.tasks.embed_rag_document", bind=True, max_retries=2)
def embed_rag_document(self, doc_id: str, content: str, title: str, feed_tags: list):
    """
    Generate embedding for a RAG document chunk and upsert to Pinecone.
    BUG-04 FIX: Reuses module-level OpenAI + Pinecone client instances.
    BUG-01 FIX: Uses _SessionFactory() context manager.
    """
    try:
        oai = _get_openai_client()
        response  = oai.embeddings.create(model="text-embedding-3-small", input=content)
        embedding = response.data[0].embedding

        index = _get_pinecone_index()
        index.upsert(vectors=[{
            "id":       doc_id,
            "values":   embedding,
            "metadata": {"title": title, "feed_tags": feed_tags, "doc_id": doc_id},
        }])
        logger.info("Embedded doc %s → Pinecone", doc_id)

        from models.db import RAGDocument
        # BUG-01 FIX: Correct session context manager
        with _SessionFactory() as session:
            doc = session.get(RAGDocument, _uuid.UUID(doc_id))
            if doc:
                doc.refreshed_at = datetime.now(timezone.utc)
                session.commit()

    except Exception as exc:
        logger.error("embed_rag_document failed for %s: %s", doc_id, exc)
        raise self.retry(exc=exc, countdown=30)


@celery_app.task(name="worker.tasks.sync_analytics")
def sync_analytics():
    """
    Fetch engagement metrics from social platform APIs for published posts.
    FIX-06: Deduplicates by checking if analytics already recorded today.
    BUG-01 FIX: Correct session context manager.
    """
    from models.db import Post, PostStatus, PostAnalytics

    today_start = datetime.now(timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0)
    today_end   = today_start + timedelta(days=1)

    with _SessionFactory() as session:
        published = session.query(Post).filter_by(status=PostStatus.published).all()
        synced    = 0

        for post in published:
            if not post.platform_post_id:
                continue

            already_synced = session.query(PostAnalytics).filter(
                PostAnalytics.post_id     == post.id,
                PostAnalytics.measured_at >= today_start,
                PostAnalytics.measured_at <  today_end,
            ).first()
            if already_synced:
                continue

            # Production: replace with real platform API call per channel
            analytics = PostAnalytics(
                post_id     = post.id,
                user_id     = post.user_id,
                channel     = post.channel,
                measured_at = datetime.now(timezone.utc),
                impressions = 0,
                clicks      = 0,
                likes       = 0,
                shares      = 0,
                comments    = 0,
            )
            session.add(analytics)
            synced += 1

        session.commit()
        logger.info("Analytics synced: %d new records.", synced)


@celery_app.task(name="worker.tasks.flush_publish_queue")
def flush_publish_queue():
    """
    Pick up approved posts in publish queue and dispatch publishing tasks.
    FIX-05: Sets processed_at after dispatching — prevents re-dispatch storms.
    BUG-02 FIX: Batch-load Posts with IN query — eliminates N+1 SELECT pattern.
    BUG-01 FIX: Correct session context manager.
    """
    from models.db import PublishQueue, Post, PostStatus

    now = datetime.now(timezone.utc)

    with _SessionFactory() as session:
        pending = session.query(PublishQueue).filter(
            PublishQueue.processed_at == None,   # noqa: E711
            (PublishQueue.scheduled_at == None) | (PublishQueue.scheduled_at <= now),  # noqa: E711
            PublishQueue.attempt_count < PublishQueue.max_attempts,
        ).all()

        if not pending:
            return

        # BUG-02 FIX: Batch-load all needed Posts in ONE query (eliminates N+1)
        post_ids = [item.post_id for item in pending]
        posts_map = {
            p.id: p
            for p in session.query(Post).filter(Post.id.in_(post_ids)).all()
        }

        dispatched = 0
        for item in pending:
            post = posts_map.get(item.post_id)
            if not post or post.status not in (PostStatus.approved, PostStatus.scheduled):
                continue

            task = publish_post.apply_async(
                args=[str(item.post_id), str(item.user_id), item.channel.value],
                queue="publishing",
            )
            item.celery_task_id = task.id
            item.attempt_count += 1
            # FIX-05: Mark processed — prevent re-dispatch on next 5-minute cycle
            item.processed_at = now
            post.status       = PostStatus.scheduled
            dispatched       += 1

        session.commit()
        logger.info("Flushed %d items from publish queue.", dispatched)


@celery_app.task(name="worker.tasks.refresh_rag_index")
def refresh_rag_index():
    """
    Re-embed and re-index RAG documents that haven't been refreshed in 24h.
    FIX-07: Registered in task_routes — runs on 'rag' queue.
    BUG-01 FIX: Correct session context manager.
    """
    from models.db import RAGDocument

    cutoff = datetime.now(timezone.utc) - timedelta(hours=24)

    with _SessionFactory() as session:
        stale = session.query(RAGDocument).filter(
            (RAGDocument.refreshed_at == None) | (RAGDocument.refreshed_at < cutoff)  # noqa: E711
        ).limit(50).all()

        queued = 0
        for doc in stale:
            embed_rag_document.apply_async(
                args=[str(doc.id), doc.content, doc.title, doc.feed_tags or []],
                queue="rag",
            )
            queued += 1

        logger.info("Queued re-embedding for %d stale RAG documents.", queued)
