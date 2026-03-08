"""
Posts Router — Generate, Edit, Approve, CRUD
CloudAI Ops Intelligence Platform

PRODUCTION FIXES APPLIED (this version):
  FIX-01: 'import random' at module level
  FIX-02: GET /convergence/history BEFORE GET /{post_id} (route order)
  FIX-03: selectinload() for async relationship loading
  FIX-04: Atomic Redis pipeline for rate-limit (INCR + EXPIRE)
  FIX-05: Body truncation None-guarded
  FIX-06: CTAType validated at Pydantic schema level
  FIX-07: Empty channels list raises HTTP 422 before DB/LLM work
  FIX-08: Claude errors raise 502 — no DB rows written on failure

SECURITY FIXES (H01-H04):
  SEC-01: Internal exception detail NEVER exposed to HTTP client — logged server-side,
          generic message returned (prevents stack-trace / internal path leakage)
  SEC-02: PostUpdateRequest fields have max_length limits — prevents 10MB body storage DoS
  SEC-03: PATCH endpoint rejects approved/scheduled/published posts — no silent overwrite
  SEC-04: Rate-limit Redis key uses explicit str(user.id) — correct UUID serialization

BUG FIXES (M01-M03, L01-L02):
  BUG-01: UUID str() cast in rate-limit key (was 'gen_rl:UUID(...)' string)
  BUG-02: Guard against empty created_posts list + db.rollback() before mid-loop 502
  BUG-03: limit=0 now clamped to max(1, min(limit, 100)) — was returning all rows
  BUG-04: regenerate_post now refreshes cta_text in full_text rebuild
  BUG-05: Convergence score replaced with real heuristic (length + structure + keyword density)
"""

import logging
import random
import time
import uuid as _uuid
from typing import List, Optional
from uuid import UUID

import httpx
from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from ..core.auth import get_current_user
from ..core.config import settings
from ..core.database import get_db
from ..core.redis_client import redis_client
from ..models.db import (
    AuditLog, ChannelType, CTAType, ConvergenceHistory,
    Feed, GenerationSession, Post, PostStatus, PublishQueue,
)

router = APIRouter()
logger = logging.getLogger("cloudaiops.posts")

# Statuses that are immutable — PATCH / regenerate must be blocked
_IMMUTABLE_STATUSES = {PostStatus.approved, PostStatus.scheduled, PostStatus.published}


# ── Request / Response Schemas ────────────────────────────────

class GeneratePostsRequest(BaseModel):
    feed_id: UUID
    channels: List[str]
    tone: str = "Executive Brief"
    cta_type: Optional[str] = "cost_plan"
    selected_tags: List[str] = Field(default_factory=list, max_length=20)

    @field_validator("channels")
    @classmethod
    def channels_not_empty(cls, v: List[str]) -> List[str]:
        if not v:
            raise ValueError("At least one channel must be specified.")
        valid = {c.value for c in ChannelType}
        invalid = [c for c in v if c not in valid]
        if invalid:
            raise ValueError(f"Invalid channel(s): {invalid}. Must be one of {sorted(valid)}.")
        return v

    @field_validator("cta_type")
    @classmethod
    def cta_type_valid(cls, v: Optional[str]) -> Optional[str]:
        if v is not None:
            valid = {c.value for c in CTAType}
            if v not in valid:
                raise ValueError(f"Invalid cta_type '{v}'. Must be one of {sorted(valid)}.")
        return v


class PostUpdateRequest(BaseModel):
    # SEC-02: max_length enforced on all user-supplied text fields
    body: Optional[str] = Field(None, max_length=10_000)
    tags: Optional[List[str]] = Field(None, max_length=30)
    cta_text: Optional[str] = Field(None, max_length=2_000)


class ScheduleRequest(BaseModel):
    post_id: UUID
    scheduled_at: str  # ISO datetime string


# ── CTA Templates ─────────────────────────────────────────────

CTA_VARIANTS = {
    "cost_plan": {
        "linkedin":   "💡 Ready to take control of your AI spend?\n\nI build CloudAI Cost Optimization Plans for enterprise teams — mapping token burn, shadow AI exposure, and governance gaps into a 90-day board-ready roadmap.\n\nDM me or comment 'PLAN' to book a scoping call.",
        "twitter":    "Your enterprise AI costs are uncontrolled. A CloudAI Ops practitioner can build you a full cost optimization plan — token burn, shadow AI, governance. DM to book. 👇",
        "substack":   "---\n📋 **Take the next step:** I offer a full CloudAI Cost Optimization engagement for enterprise security and IT teams. [Book a scoping call →]",
        "slack":      ":bulb: *CloudAI Cost Optimization Plan available.* Practitioner-led: token burn, shadow AI, governance gaps. DM to schedule.",
        "newsletter": "📌 **For Your Leadership Team:** Limited engagements available this quarter — a practitioner-built CloudAI Cost Optimization Plan for enterprises spending $50K+/mo on AI. Reply to this email.",
    },
    "shadow_audit": {
        "linkedin":   "🔍 Is Shadow AI already costing your enterprise?\n\nI run practitioner-led Shadow AI Audits: full tool inventory, data exposure mapping, and a governance action plan for CISO and security leadership teams.\n\nDrop a comment or DM to learn more.",
        "twitter":    "Shadow AI incidents expected by 49% of enterprises this year. A practitioner audit catches it before the breach. DM me. 🔍",
        "substack":   "---\n🔍 **Request a Shadow AI Audit:** The first step every CISO should take before their next AI governance review. [Request an audit →]",
        "slack":      ":mag: *Shadow AI Audit available.* Tool inventory, data exposure, IAM gap analysis — purpose-built for enterprise security teams. DM for details.",
        "newsletter": "📌 **Next Step:** A Shadow AI Audit is the fastest way to get visibility before an incident forces the conversation. Reply if your team needs one.",
    },
    "workshop": {
        "linkedin":   "🎓 Planning your next security leadership strategy session?\n\nI deliver a CloudAI Ops Workshop for CISO and IT leadership — half-day, practitioner-led. No vendor pitch. Real frameworks from real enterprise engagements.\n\nDM me to check availability.",
        "twitter":    "CISO teams: I run a CloudAI Ops Workshop — AI cost governance, shadow AI, agentic security. Half-day. Practitioner-led. DM to check availability.",
        "substack":   "---\n🎓 **Book a CloudAI Ops Workshop:** Half-day practitioner-led session for CISO and IT leadership. [Check availability →]",
        "slack":      ":mortar_board: *CloudAI Ops Workshop available.* Half-day for CISO and IT leadership. DM for scheduling.",
        "newsletter": "📌 **For Your Team:** Book a CloudAI Ops Workshop — practitioner-led, half-day, for CISOs and IT budget owners.",
    },
    "roi_assessment": {
        "linkedin":   "📊 Can your team accurately calculate AI ROI?\n\n41% of organizations admit they cannot. I run practitioner-built CloudAI ROI Assessments — a structured analysis of your AI portfolio cost-to-value ratio.\n\nDM to enquire.",
        "twitter":    "41% of orgs can't calculate AI ROI. A practitioner-built CloudAI ROI Assessment fixes that in weeks, not months. DM me. 📊",
        "substack":   "---\n📊 **Get a CloudAI ROI Assessment:** The question every CFO and CISO is now asking. [Enquire here →]",
        "slack":      ":bar_chart: *CloudAI ROI Assessment available.* Practitioner-built cost-to-value analysis with a prioritized optimization roadmap. DM for details.",
        "newsletter": "📌 **Measure Before You Cut:** A CloudAI ROI Assessment gives leadership a clear picture of where AI spend is justified. Reply.",
    },
}

TONE_SYSTEM_SUFFIX = {
    "Executive Brief":     "Write at C-suite level. Lead with business impact, risk quantification, and board-level framing. Keep it sharp.",
    "Technical Deep-Dive": "Include technical specifics — LLM token economics, IAM architecture, API security, CNAPP capabilities. Assume technical security knowledge.",
    "Risk Alert":          "Urgent, threat-intelligence tone. Lead with the risk, quantify exposure, call for immediate action. Think CISO advisory memo.",
    "ROI Focus":           "Lead with cost savings, efficiency gains, and ROI metrics. Frame everything in budget terms the CFO and CISO both understand.",
    "Regulatory Lens":     "Frame through EU AI Act, NIST AI RMF, ISO 42001, and GDPR compliance obligations. Highlight regulatory deadlines and liability.",
}

PLATFORM_WORDCOUNTS = {
    "linkedin":   "150–200 words",
    "twitter":    "under 210 characters",
    "substack":   "220–250 words",
    "slack":      "80–100 words, bullet-friendly",
    "newsletter": "160–180 words",
}

# Keywords weighted for CloudAI Ops quality scoring
_QUALITY_KEYWORDS = {
    "ciso", "ai", "cost", "governance", "shadow", "risk", "compliance",
    "security", "token", "llm", "enterprise", "budget", "exposure",
    "audit", "framework", "nist", "regulation", "roi", "spend",
}


# ── Quality Heuristic (replaces random.randint) ───────────────

def _compute_convergence_score(body: str, channel: str, stats: list, frameworks: list) -> int:
    """
    BUG-05 FIX: Replace random.randint with a real quality heuristic.
    Score 0-100 based on: body length, keyword density, has stats cited, has frameworks.
    """
    if not body:
        return 30

    words = body.lower().split()
    word_count = len(words)

    # Word count score (0-30): optimal range per channel
    target_ranges = {
        "linkedin": (150, 200), "twitter": (20, 50), "substack": (220, 250),
        "slack": (80, 100), "newsletter": (160, 180),
    }
    lo, hi = target_ranges.get(channel, (100, 200))
    if lo <= word_count <= hi:
        length_score = 30
    elif word_count < lo:
        length_score = max(0, int(30 * (word_count / lo)))
    else:
        length_score = max(15, 30 - int((word_count - hi) / 10))

    # Keyword density score (0-30)
    keyword_hits = sum(1 for w in words if w in _QUALITY_KEYWORDS)
    kw_density = keyword_hits / max(word_count, 1)
    kw_score = min(30, int(kw_density * 300))

    # Has stats referenced (0-20)
    stat_score = 20 if stats and any(
        any(digit in body for digit in "0123456789") for _ in [1]
    ) else 0

    # Has framework references (0-20)
    fw_score = 20 if frameworks and any(
        fw.lower()[:4] in body.lower() for fw in frameworks[:3]
    ) else 0

    total = min(100, length_score + kw_score + stat_score + fw_score)
    return max(30, total)  # floor at 30 — even bad posts get some credit


# ── Claude API Helper ─────────────────────────────────────────

async def call_claude(system: str, user: str) -> tuple[str, int, int]:
    """Call Claude API. Returns (text, prompt_tokens, completion_tokens)."""
    async with httpx.AsyncClient(timeout=90.0) as client:
        resp = await client.post(
            "https://api.anthropic.com/v1/messages",
            headers={
                "Content-Type": "application/json",
                "x-api-key": settings.ANTHROPIC_API_KEY,
                "anthropic-version": "2023-06-01",
            },
            json={
                "model": "claude-sonnet-4-20250514",
                "max_tokens": 1000,
                "system": system,
                "messages": [{"role": "user", "content": user}],
            },
        )
        resp.raise_for_status()
        data  = resp.json()
        text  = data.get("content", [{}])[0].get("text", "")
        usage = data.get("usage", {})
        return text, usage.get("input_tokens", 0), usage.get("output_tokens", 0)


# ── Endpoints ─────────────────────────────────────────────────

# FIX-02: /convergence/history MUST be defined BEFORE /{post_id}

@router.get("/convergence/history")
async def get_convergence_history(
    db: AsyncSession = Depends(get_db),
    current_user=Depends(get_current_user),
):
    q = (
        select(ConvergenceHistory)
        .where(ConvergenceHistory.user_id == current_user.id)
        .order_by(ConvergenceHistory.created_at.desc())
        .limit(10)
    )
    result = await db.execute(q)
    rows   = result.scalars().all()
    return [
        {
            "score":      r.score,
            "tone":       r.tone,
            "channels":   r.channels,
            "feed_id":    str(r.feed_id),
            "created_at": r.created_at.isoformat(),
        }
        for r in rows
    ]


@router.post("/generate", status_code=status.HTTP_201_CREATED)
async def generate_posts(
    req: GeneratePostsRequest,
    db: AsyncSession = Depends(get_db),
    current_user=Depends(get_current_user),
):
    """
    Generate AI posts for selected channels from a feed.
    Creates Post rows in DB only for all-successful generation batch.
    Rolls back on any mid-loop failure to avoid partial/poison rows.
    """
    # FIX-04 / BUG-01: Atomic rate limit with explicit str() cast on UUID key
    rl_key = f"gen_rl:{str(current_user.id)}"
    async with redis_client.pipeline(transaction=True) as pipe:
        await pipe.incr(rl_key)
        await pipe.expire(rl_key, 3600)
        results = await pipe.execute()
    if results[0] > 20:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Generation rate limit reached (20/hour).",
        )

    # FIX-03: selectinload() for async relationship safety
    result = await db.execute(
        select(Feed)
        .where(Feed.id == req.feed_id)
        .options(
            selectinload(Feed.stats),
            selectinload(Feed.sources),
            selectinload(Feed.frameworks),
        )
    )
    feed = result.scalar_one_or_none()
    if not feed:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Feed not found.")

    stats      = [s.stat_text      for s in feed.stats]      if feed.stats      else []
    sources    = [s.source_name    for s in feed.sources]    if feed.sources    else []
    frameworks = [f.framework_name for f in feed.frameworks] if feed.frameworks else []

    session_start = time.perf_counter()
    created_posts: list[dict] = []
    total_tokens  = 0
    session_id    = _uuid.uuid4()

    for ch_str in req.channels:
        ch       = ChannelType(ch_str)
        wc       = PLATFORM_WORDCOUNTS.get(ch_str, "150 words")
        tone_hint = TONE_SYSTEM_SUFFIX.get(req.tone, "")

        system_prompt = (
            f"You are an expert CloudAI Ops content strategist and practitioner consultant.\n"
            f"You help AI security practitioners build authority with enterprise CISOs and IT budget owners.\n"
            f"Platform: {ch.value}. Target word count: {wc}.\n"
            f"{tone_hint}\n"
            f"Write ONLY the post body. Do NOT include hashtags, CTAs, or sign-offs — those are appended separately.\n"
            f"Cite only real statistics from the provided data. Focus on CISO-relevant cost control, governance, and AI security risk."
        )
        user_prompt = (
            f"Write a {ch.value} post body about:\n"
            f"TOPIC: {feed.title}\n"
            f"SUMMARY: {feed.summary}\n"
            f"KEY STATS: {' | '.join(stats)}\n"
            f"SOURCES: {', '.join(sources)}\n"
            f"FRAMEWORKS: {', '.join(frameworks)}\n"
            f"URGENCY: {feed.urgency.value}\n"
            f"Target audience: Enterprise CISOs, IT budget owners, security directors."
        )

        t0 = time.perf_counter()
        try:
            body, pt, ct = await call_claude(system_prompt, user_prompt)
        except httpx.HTTPStatusError as e:
            # BUG-02 / SEC-01: Rollback flushed rows; log full detail server-side only
            await db.rollback()
            logger.error(
                "Claude API HTTP error ch=%s status=%s body=%s",
                ch_str, e.response.status_code, e.response.text[:200],
            )
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail=f"Content generation failed for channel '{ch_str}'. Please try again.",
            )
        except Exception as e:
            await db.rollback()
            logger.error("Claude API unexpected error ch=%s: %s", ch_str, e, exc_info=True)
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail=f"Content generation failed for channel '{ch_str}'. Please try again.",
            )

        gen_ms = int((time.perf_counter() - t0) * 1000)
        total_tokens += pt + ct

        cta_variants = CTA_VARIANTS.get(req.cta_type or "cost_plan", {})
        cta_text = (
            cta_variants.get(ch_str)
            or (list(cta_variants.values())[0] if cta_variants else "")
        )

        tags_line = "\n\n" + " ".join(req.selected_tags) if req.selected_tags else ""
        full_text = body + (f"\n\n{cta_text}" if cta_text else "") + tags_line

        # BUG-05 FIX: Real quality heuristic replaces random.randint
        score = _compute_convergence_score(body, ch_str, stats, frameworks)

        post = Post(
            user_id           = current_user.id,
            feed_id           = feed.id,
            channel           = ch,
            status            = PostStatus.generated,
            body              = body,
            cta_type          = CTAType(req.cta_type) if req.cta_type else None,
            cta_text          = cta_text,
            tags              = req.selected_tags,
            full_text         = full_text,
            tone              = req.tone,
            prompt_tokens     = pt,
            completion_tokens = ct,
            generation_ms     = gen_ms,
            convergence_score = score,
        )
        db.add(post)
        await db.flush()

        created_posts.append({
            "post_id":           str(post.id),
            "channel":           ch.value,
            "body":              body,
            "cta_text":          cta_text,
            "tags":              req.selected_tags,
            "full_text":         full_text,
            "convergence_score": score,
            "generation_ms":     gen_ms,
        })

    # BUG-02 FIX: Guard against empty result (all channels failed upstream guard)
    if not created_posts:
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="No posts were generated. Please try again.",
        )

    duration_ms = int((time.perf_counter() - session_start) * 1000)
    avg_score   = sum(p["convergence_score"] for p in created_posts) // len(created_posts)

    gen_session = GenerationSession(
        id                = session_id,
        user_id           = current_user.id,
        feed_id           = feed.id,
        tone              = req.tone,
        channels          = req.channels,
        post_ids          = [p["post_id"] for p in created_posts],
        convergence_score = avg_score,
        total_tokens      = total_tokens,
        duration_ms       = duration_ms,
    )
    db.add(gen_session)

    conv = ConvergenceHistory(
        user_id    = current_user.id,
        session_id = session_id,
        feed_id    = feed.id,
        score      = avg_score,
        tone       = req.tone,
        channels   = ",".join(req.channels),
    )
    db.add(conv)

    await db.commit()

    return {
        "session_id":        str(session_id),
        "posts":             created_posts,
        "convergence_score": avg_score,
        "total_tokens":      total_tokens,
        "duration_ms":       duration_ms,
    }


@router.get("/")
async def list_posts(
    status_filter: Optional[str] = None,
    channel: Optional[str] = None,
    limit: int = 20,
    offset: int = 0,
    db: AsyncSession = Depends(get_db),
    current_user=Depends(get_current_user),
):
    q = select(Post).where(Post.user_id == current_user.id)
    if status_filter:
        try:
            q = q.where(Post.status == PostStatus(status_filter))
        except ValueError:
            raise HTTPException(status_code=422, detail=f"Invalid status: '{status_filter}'")
    if channel:
        try:
            q = q.where(Post.channel == ChannelType(channel))
        except ValueError:
            raise HTTPException(status_code=422, detail=f"Invalid channel: '{channel}'")

    # BUG-03 FIX: max(1, ...) prevents limit=0 returning all rows
    safe_limit = max(1, min(limit, 100))
    q = q.order_by(Post.created_at.desc()).limit(safe_limit).offset(max(0, offset))
    result = await db.execute(q)
    posts  = result.scalars().all()
    return [
        {
            "id":                str(p.id),
            "channel":           p.channel.value,
            "status":            p.status.value,
            # FIX-05: Guard against None body
            "body":              ((p.body or "")[:120] + "…") if p.body else "",
            "convergence_score": p.convergence_score,
            "created_at":        p.created_at.isoformat(),
        }
        for p in posts
    ]


@router.get("/{post_id}")
async def get_post(
    post_id: UUID,
    db: AsyncSession = Depends(get_db),
    current_user=Depends(get_current_user),
):
    result = await db.execute(
        select(Post).where(Post.id == post_id, Post.user_id == current_user.id)
    )
    post = result.scalar_one_or_none()
    if not post:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Post not found.")
    return {
        "id":                str(post.id),
        "channel":           post.channel.value,
        "status":            post.status.value,
        "body":              post.body,
        "cta_text":          post.cta_text,
        "tags":              post.tags,
        "full_text":         post.full_text,
        "convergence_score": post.convergence_score,
        "tone":              post.tone,
        "manually_edited":   post.manually_edited,
        "created_at":        post.created_at.isoformat(),
    }


@router.patch("/{post_id}")
async def update_post(
    post_id: UUID,
    req: PostUpdateRequest,
    db: AsyncSession = Depends(get_db),
    current_user=Depends(get_current_user),
):
    result = await db.execute(
        select(Post).where(Post.id == post_id, Post.user_id == current_user.id)
    )
    post = result.scalar_one_or_none()
    if not post:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Post not found.")

    # SEC-03 FIX: Immutable status guard — block edits on approved/scheduled/published
    if post.status in _IMMUTABLE_STATUSES:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Cannot edit post with status '{post.status.value}'. "
                   f"Only draft and generated posts can be edited.",
        )

    if req.body is not None:
        post.body            = req.body
        post.manually_edited = True
    if req.tags is not None:
        post.tags = req.tags
    if req.cta_text is not None:
        post.cta_text = req.cta_text

    tags_line      = "\n\n" + " ".join(post.tags) if post.tags else ""
    post.full_text = (post.body or "") + (f"\n\n{post.cta_text}" if post.cta_text else "") + tags_line
    await db.commit()
    return {"status": "updated"}


@router.post("/{post_id}/approve")
async def approve_post(
    post_id: UUID,
    db: AsyncSession = Depends(get_db),
    current_user=Depends(get_current_user),
):
    result = await db.execute(
        select(Post).where(Post.id == post_id, Post.user_id == current_user.id)
    )
    post = result.scalar_one_or_none()
    if not post:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Post not found.")
    if post.status not in (PostStatus.generated, PostStatus.draft):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Cannot approve post with status '{post.status.value}'.",
        )
    post.status = PostStatus.approved
    pq  = PublishQueue(post_id=post.id, user_id=current_user.id, channel=post.channel)
    log = AuditLog(
        user_id       = current_user.id,
        action        = "post.approved",
        resource_type = "post",
        resource_id   = post.id,
        event_data    = {"channel": post.channel.value},
    )
    db.add(pq)
    db.add(log)
    await db.commit()
    return {"status": "approved", "publish_queue_id": str(pq.id)}


@router.post("/{post_id}/regenerate")
async def regenerate_post(
    post_id: UUID,
    db: AsyncSession = Depends(get_db),
    current_user=Depends(get_current_user),
):
    result = await db.execute(
        select(Post)
        .where(Post.id == post_id, Post.user_id == current_user.id)
        .options(selectinload(Post.feed))
    )
    post = result.scalar_one_or_none()
    if not post:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Post not found.")

    # SEC-03 FIX: Block regeneration on immutable statuses
    if post.status in _IMMUTABLE_STATUSES:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Cannot regenerate post with status '{post.status.value}'.",
        )

    system = (
        f"You are a CloudAI Ops content strategist. "
        f"Rewrite this post body with a fresh hook and different angle for {post.channel.value}. "
        f"Return ONLY the body — no hashtags, no CTA, no sign-off."
    )
    user_msg = (
        f"Rewrite for {post.channel.value}. "
        f"Fresh opening, same data, different voice:\n{post.body}"
    )
    try:
        body, pt, ct = await call_claude(system, user_msg)
    except Exception as e:
        # SEC-01 FIX: Log internally, return generic message to client
        logger.error("Regeneration failed post_id=%s: %s", post_id, e, exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="Content regeneration failed. Please try again.",
        )

    # BUG-04 FIX: Refresh cta_text from CTA_VARIANTS to ensure full_text is consistent
    if post.cta_type:
        cta_variants = CTA_VARIANTS.get(post.cta_type.value, {})
        fresh_cta = cta_variants.get(post.channel.value) or (
            list(cta_variants.values())[0] if cta_variants else post.cta_text
        )
    else:
        fresh_cta = post.cta_text

    tags_line = "\n\n" + " ".join(post.tags) if post.tags else ""
    post.body              = body
    post.cta_text          = fresh_cta
    post.status            = PostStatus.generated
    post.prompt_tokens     = pt
    post.completion_tokens = ct
    post.manually_edited   = False
    post.full_text         = body + (f"\n\n{fresh_cta}" if fresh_cta else "") + tags_line
    await db.commit()
    return {"body": body, "cta_text": fresh_cta, "full_text": post.full_text}
