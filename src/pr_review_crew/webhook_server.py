"""
FastAPI GitHub Webhook Server for Automated PR & Code Review Crew.
Receives GitHub 'pull_request' webhooks, authenticates via HMAC-SHA256,
and executes asynchronous multi-agent code reviews with PR comment reporting.
"""

import os
import sys
import time
import hmac
import hashlib
import logging
from pathlib import Path
from typing import Dict, Any, Optional
from functools import lru_cache
import inspect

# Ensure project root is in sys.path regardless of working directory
PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.pr_review_crew.security.file_security import load_secure_dotenv
load_secure_dotenv(PROJECT_ROOT / ".env")

from fastapi import FastAPI, Request, HTTPException, BackgroundTasks, Header, status
from fastapi.responses import JSONResponse
import uvicorn

from src.pr_review_crew.crew import PRReviewCrew
from src.pr_review_crew.tools.github_diff_tool import (
    GitHubPRDiffTool,
    PostGitHubCommentTool,
    UpdatePRDescriptionTool,
    update_pr_description_async,
    UpdatePRTitleTool,
    update_pr_title_async,
    AddPRLabelsTool,
    add_pr_labels_async,
    build_inline_comments,
    parse_valid_diff_lines,
)
from src.pr_review_crew.auth.github_app import app_auth_manager
from src.pr_review_crew.schemas import PullRequestReviewOutput, PRDiffMetadata
from src.pr_review_crew.main import format_markdown_review

# Configure structured logging
logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s [%(levelname)s] [%(name)s]: %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger("pr_review_webhook")
logging.getLogger("crewai.llms.base_llm").setLevel(logging.ERROR)

from contextlib import asynccontextmanager


@asynccontextmanager
async def lifespan(app_instance: FastAPI):
    from src.pr_review_crew.auth.github_app import set_server_event_loop
    set_server_event_loop(asyncio.get_running_loop())
    logger.info("Registered main server event loop for threadsafe token execution.")
    yield


# Initialize FastAPI application
app = FastAPI(
    title="Automated PR Review Crew Webhook Service",
    description="Production-grade webhook receiver for automated PR code reviews using CrewAI.",
    version="1.0.0",
    lifespan=lifespan,
)

from collections import OrderedDict
import re
import asyncio
from concurrent.futures import ThreadPoolExecutor

# Configuration settings
WEBHOOK_SECRET = os.getenv("GITHUB_WEBHOOK_SECRET", "")
COOLDOWN_SECONDS = int(os.getenv("WEBHOOK_COOLDOWN_SECONDS", "180"))  # 3-minute cooldown default
MAX_BODY_SIZE = int(os.getenv("MAX_WEBHOOK_BODY_SIZE", 1024 * 1024))  # 1 MiB payload limit default (SEC-05)
MAX_CONCURRENT_REVIEWS = int(os.getenv("MAX_CONCURRENT_REVIEWS", "3"))  # Bounded concurrency
SERVER_PORT = int(os.getenv("PORT", "8000"))
SERVER_HOST = os.getenv("HOST", "0.0.0.0")

# Comment command settings (SEC-04 Hardening: Role authorization & rate limiting)
COMMENT_COOLDOWN_SECONDS = int(os.getenv("COMMENT_COOLDOWN_SECONDS", "30"))
DEFAULT_ALLOWED_COMMENT_ROLES = frozenset({"OWNER", "MEMBER", "COLLABORATOR"})


def get_allowed_comment_roles() -> set[str]:
    """Returns the set of authorized GitHub author_association roles allowed to trigger bot commands."""
    raw = os.getenv("ALLOWED_COMMENT_ROLES")
    if raw:
        return {r.strip().upper() for r in raw.split(",") if r.strip()}
    return set(DEFAULT_ALLOWED_COMMENT_ROLES)

# Concurrency controls:
# 1. Global asyncio.Semaphore(3) to limit concurrent CrewAI executions
_global_review_semaphore = asyncio.Semaphore(3)
_review_semaphore = _global_review_semaphore  # backward-compatible alias


@lru_cache(maxsize=1024)
def get_pr_lock(pr_key: str) -> asyncio.Lock:
    """Retrieves or creates a dedicated bounded asyncio.Lock for the specified PR identifier."""
    return asyncio.Lock()


_review_executor = ThreadPoolExecutor(
    max_workers=MAX_CONCURRENT_REVIEWS,
    thread_name_prefix="pr_review_worker",
)



# Strict repository pattern to prevent SSRF and path traversal
REPO_NAME_PATTERN = re.compile(r"^(?!.*\.\.)[a-zA-Z0-9_.\-]+/[a-zA-Z0-9_.\-]+$")


def validate_repo_name(repo_name: str) -> bool:
    """Validates that repository matches GitHub's 'owner/repo' format."""
    return bool(repo_name and REPO_NAME_PATTERN.match(repo_name))


import threading


class BoundedTTLCache:
    """
    Thread-safe O(1) bounded in-memory cache with chronological TTL expiration using OrderedDict.
    Protected by threading.RLock to prevent concurrent mutation collisions across worker threads.
    Enforces maxsize and instant O(1) eviction of the oldest entries, avoiding O(N) dict scans.
    """
    def __init__(self, maxsize: int = 1000, ttl: int = 180):
        self.maxsize = maxsize
        self.ttl = ttl
        self._cache: OrderedDict[str, float] = OrderedDict()
        self._lock = threading.RLock()

    def _evict_expired(self, current_time: float) -> None:
        """Evicts expired entries in chronological O(1) order from the front of OrderedDict."""
        while self._cache:
            oldest_key, oldest_ts = next(iter(self._cache.items()))
            if current_time - oldest_ts >= self.ttl:
                self._cache.pop(oldest_key)
            else:
                break

    def get(self, key: str, default: float = 0.0) -> float:
        now = time.time()
        with self._lock:
            self._evict_expired(now)
            if key in self._cache:
                ts = self._cache[key]
                if now - ts < self.ttl:
                    return ts
                del self._cache[key]
            return default

    def set(self, key: str, value: Optional[float] = None) -> None:
        now = time.time()
        val = value if value is not None else now
        with self._lock:
            if key in self._cache:
                del self._cache[key]
            elif len(self._cache) >= self.maxsize:
                self._cache.popitem(last=False)  # O(1) eviction of the oldest entry
            self._cache[key] = val

    def __getitem__(self, key: str) -> float:
        with self._lock:
            return self._cache[key]

    def __setitem__(self, key: str, value: float) -> None:
        self.set(key, value)

    def __len__(self) -> int:
        now = time.time()
        with self._lock:
            self._evict_expired(now)
            return len(self._cache)

    def __contains__(self, key: str) -> bool:
        now = time.time()
        with self._lock:
            self._evict_expired(now)
            if key in self._cache:
                if now - self._cache[key] < self.ttl:
                    return True
                del self._cache[key]
            return False

    def __delitem__(self, key: str) -> None:
        with self._lock:
            if key in self._cache:
                del self._cache[key]

    def pop(self, key: str, default: Any = None) -> Any:
        now = time.time()
        with self._lock:
            self._evict_expired(now)
            if key in self._cache:
                val = self._cache.pop(key)
                if now - val < self.ttl:
                    return val
            return default

    def clear(self) -> None:
        with self._lock:
            self._cache.clear()


class BoundedLRUCache:
    """
    Thread-safe O(1) bounded LRU cache using OrderedDict.
    Protected by threading.RLock to safely track metadata (e.g. latest commit SHAs) across threads.
    """

    def __init__(self, maxsize: int = 1000):
        self.maxsize = maxsize
        self._cache: OrderedDict[str, Any] = OrderedDict()
        self._lock = threading.RLock()

    def get(self, key: str, default: Any = None) -> Any:
        with self._lock:
            if key in self._cache:
                self._cache.move_to_end(key)
                return self._cache[key]
            return default

    def set(self, key: str, value: Any) -> None:
        with self._lock:
            if key in self._cache:
                self._cache.move_to_end(key)
            elif len(self._cache) >= self.maxsize:
                self._cache.popitem(last=False)
            self._cache[key] = value

    def __getitem__(self, key: str) -> Any:
        val = self.get(key)
        if val is None:
            raise KeyError(key)
        return val

    def __setitem__(self, key: str, value: Any) -> None:
        self.set(key, value)

    def __contains__(self, key: str) -> bool:
        with self._lock:
            return key in self._cache

    def pop(self, key: str, default: Any = None) -> Any:
        with self._lock:
            return self._cache.pop(key, default)

    def clear(self) -> None:
        with self._lock:
            self._cache.clear()

    def __len__(self) -> int:
        with self._lock:
            return len(self._cache)


# Bounded in-memory cooldown cache (max 1000 PRs, 3-minute TTL)
_pr_cooldown_cache = BoundedTTLCache(maxsize=1000, ttl=COOLDOWN_SECONDS)
# Tracks the last reviewed commit SHA per PR to enable immediate re-reviews on new commits
_pr_last_reviewed_sha = BoundedLRUCache(maxsize=1000)
# Tracks the latest target commit SHA queued per PR to gracefully drop superseded intermediate jobs
_pr_target_sha = BoundedLRUCache(maxsize=1000)
# Tracks the latest structured review output per PR to avoid duplicate expensive LLM review runs on @hyperion apply-fixes
_pr_last_review_output = BoundedLRUCache(maxsize=1000)
# Tracks command invocation timestamps per PR/command to prevent rapid duplicate command spam (SEC-04)
_comment_cooldown_cache = BoundedTTLCache(maxsize=1000, ttl=COMMENT_COOLDOWN_SECONDS)




def verify_signature(payload_body: bytes, signature_header: Optional[str], secret: Optional[str] = None) -> bool:
    """
    Verifies that the incoming GitHub webhook payload signature matches HMAC-SHA256.
    Uses constant-time comparison (hmac.compare_digest) and the GITHUB_WEBHOOK_SECRET
    environment variable to prevent timing attacks.
    """
    webhook_secret = secret if secret is not None else os.getenv("GITHUB_WEBHOOK_SECRET", "")
    if not webhook_secret:
        logger.error("GITHUB_WEBHOOK_SECRET is not configured on the server.")
        return False

    if not signature_header:
        logger.warning("Missing X-Hub-Signature-256 header in webhook request.")
        return False

    if not signature_header.startswith("sha256="):
        logger.warning("Invalid format for X-Hub-Signature-256 header.")
        return False

    computed_hash = hmac.new(
        key=webhook_secret.encode("utf-8"),
        msg=payload_body,
        digestmod=hashlib.sha256,
    ).hexdigest()

    expected_signature = f"sha256={computed_hash}"
    return hmac.compare_digest(expected_signature, signature_header)


async def read_limited_request_body(request: Request, max_size: int = MAX_BODY_SIZE) -> bytes:
    """
    Safely reads request body with incremental streaming size enforcement (SEC-05).
    Rejects payloads exceeding max_size immediately without buffering excess bytes into RAM,
    preventing memory exhaustion DoS from chunked transfer payloads.
    Caches the body into request._body for downstream Starlette/FastAPI reuse.
    """
    # 1. Fast path: check Content-Length header if present
    content_length_header = request.headers.get("Content-Length")
    if content_length_header is not None:
        try:
            content_length = int(content_length_header)
            if content_length < 0:
                logger.warning(f"Payload rejected: Negative Content-Length ({content_length}).")
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Invalid Content-Length header: value cannot be negative.",
                )
            if content_length > max_size:
                logger.warning(f"Payload rejected: Content-Length ({content_length}) exceeds {max_size} bytes limit.")
                raise HTTPException(
                    status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                    detail="Payload size exceeds 1 MiB limit.",
                )
        except ValueError:
            logger.warning(f"Payload rejected: Non-numeric Content-Length ('{content_length_header}').")
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid Content-Length header: must be an integer.",
            )

    # 2. Check if body was already read and cached on request
    if hasattr(request, "_body") and request._body is not None:
        if len(request._body) > max_size:
            logger.warning(f"Payload rejected: Cached body length ({len(request._body)}) exceeds {max_size} bytes.")
            raise HTTPException(
                status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                detail="Payload size exceeds 1 MiB limit.",
            )
        return request._body

    # 3. Stream incrementally enforcing max_size byte-by-byte
    chunks = []
    total_bytes = 0
    async for chunk in request.stream():
        total_bytes += len(chunk)
        if total_bytes > max_size:
            logger.warning(f"Payload rejected: Streamed body exceeded limit of {max_size} bytes.")
            raise HTTPException(
                status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                detail="Payload size exceeds 1 MiB limit.",
            )
        chunks.append(chunk)

    raw_body = b"".join(chunks)
    request._body = raw_body
    return raw_body


async def run_crew_kickoff_in_executor(crew_instance: Any, inputs: dict) -> Any:
    """
    Wraps all CrewAI kickoff calls in a ThreadPoolExecutor using loop.run_in_executor
    to prevent event-loop blocking.
    """
    loop = asyncio.get_running_loop()
    return await loop.run_in_executor(_review_executor, crew_instance.kickoff, inputs)


class PRReviewProgressTracker:
    """
    Manages live streaming progress updates to the GitHub in-progress review comment.
    Features:
    - 4-step structured checklist with status icons (⏳, 🔄, ✅, ⚪).
    - Throttled updates (minimum 2.0s between calls) to prevent GitHub secondary rate limits.
    - Graceful error recovery: failure to update progress never interrupts the review pipeline.
    """

    def __init__(
        self,
        repo_name: str,
        pr_number: int,
        comment_id: Optional[int],
        auth_token: Optional[str] = None,
        min_interval_sec: float = 2.0,
    ):
        self.repo_name = repo_name
        self.pr_number = pr_number
        self.comment_id = comment_id
        self.auth_token = auth_token
        self.min_interval = min_interval_sec
        self.last_update_time: float = 0.0
        self.steps = [
            ("Fetching PR metadata and git diff hunks", "⚪"),
            ("Security vulnerability & taint analysis", "⚪"),
            ("Algorithmic & database performance audit", "⚪"),
            ("Architectural synthesis & executive verdict", "⚪"),
        ]
        self._comment_tool = PostGitHubCommentTool(auth_token=auth_token)

    def render_body(self) -> str:
        lines = [
            "## ⚡ Hyperion Code Review",
            "",
            "> ⏳ **Review in Progress...**",
            ">",
        ]
        for title, status in self.steps:
            lines.append(f"> - {status} **{title}**")
        lines.extend([
            ">",
            "> ⏱️ *Hang tight! Real-time progress updates are streaming directly to this comment.*",
        ])
        return "\n".join(lines)

    def update_step(self, step_idx: int, status_icon: str, detail_text: str = "") -> None:
        """
        Updates the specified step (0-indexed) with a status icon (e.g. '🔄', '✅')
        and optional detail suffix.
        """
        if not self.comment_id:
            return

        now = time.time()
        elapsed = now - self.last_update_time
        if elapsed < self.min_interval:
            time.sleep(self.min_interval - elapsed)

        if 0 <= step_idx < len(self.steps):
            base_title = self.steps[step_idx][0].split(" — ")[0]
            if detail_text:
                new_title = f"{base_title} — *{detail_text}*"
            else:
                new_title = base_title
            self.steps[step_idx] = (new_title, status_icon)

        body = self.render_body()
        try:
            self._comment_tool.update_review_comment(
                repo_name=self.repo_name,
                pr_number=self.pr_number,
                comment_id=self.comment_id,
                review_body=body,
            )
            self.last_update_time = time.time()
            logger.info(f"Updated live progress on {self.repo_name} PR #{self.pr_number} (Step {step_idx + 1}/4: {status_icon})")
        except Exception as exc:
            logger.warning(f"Failed to update live progress comment #{self.comment_id}: {exc}")

    def advance_step(
        self,
        completed_idx: int,
        completed_detail: str = "",
        next_idx: Optional[int] = None,
        next_detail: str = "",
    ) -> None:
        """
        Atomically marks completed_idx as '✅' and next_idx as '🔄' in a single comment update,
        preventing duplicate throttled HTTP calls and visual stutter in the GitHub UI.
        """
        if not self.comment_id:
            return

        now = time.time()
        elapsed = now - self.last_update_time
        if elapsed < self.min_interval:
            time.sleep(self.min_interval - elapsed)

        if 0 <= completed_idx < len(self.steps):
            base = self.steps[completed_idx][0].split(" — ")[0]
            self.steps[completed_idx] = (f"{base} — *{completed_detail}*" if completed_detail else base, "✅")

        if next_idx is not None and 0 <= next_idx < len(self.steps):
            base = self.steps[next_idx][0].split(" — ")[0]
            self.steps[next_idx] = (f"{base} — *{next_detail}*" if next_detail else base, "🔄")

        body = self.render_body()
        try:
            self._comment_tool.update_review_comment(
                repo_name=self.repo_name,
                pr_number=self.pr_number,
                comment_id=self.comment_id,
                review_body=body,
            )
            self.last_update_time = time.time()
            logger.info(
                f"Advanced live progress on {self.repo_name} PR #{self.pr_number} "
                f"(Step {completed_idx + 1} ✅ -> Step {(next_idx or 0) + 1} 🔄)"
            )
        except Exception as exc:
            logger.warning(f"Failed to advance live progress comment #{self.comment_id}: {exc}")

    def render_completed_audit_badge(self) -> str:
        """Renders a collapsible audit summary showing that all 4 specialist reviews completed successfully."""
        lines = [
            "<details>",
            "<summary>📋 <b>Specialist Review Pipeline · 4/4 Steps Completed</b> (Click to expand)</summary>",
            "",
        ]
        for title, status in self.steps:
            clean_title = title.replace("*", "")
            lines.append(f"- ✅ **{clean_title}**")
        lines.extend([
            "</details>",
            "",
        ])
        return "\n".join(lines)


def is_pr_description_empty(body: Optional[str]) -> bool:
    """
    Returns True if the PR description is empty, whitespace-only, or consists
    solely of a previously generated Hyperion AI description marker.
    """
    if not body or not body.strip():
        return True
    clean = body.split("<!-- hyperion-ai-description -->")[0].strip()
    return clean == ""


def has_breaking_changes(value: Optional[str]) -> bool:
    """
    Returns True if value contains an actual breaking change description,
    and False if it is None, empty, or an LLM negative response (e.g. 'None', 'N/A', 'No breaking changes').
    """
    if not value or not isinstance(value, str):
        return False
    text = value.strip()
    if not text:
        return False
    lower_text = text.lower().rstrip(".").strip()
    negative_literals = {
        "none",
        "null",
        "nil",
        "n/a",
        "na",
        "no",
        "false",
        "[]",
        "not applicable",
    }
    if lower_text in negative_literals:
        return False
    negative_prefixes = (
        "no breaking",
        "none detected",
        "none observed",
        "none identified",
        "there are no breaking",
        "no backward",
        "no backwards",
    )
    if lower_text.startswith(negative_prefixes):
        return False
    # Check backward-compatible statements that lack incompatibility indicators
    has_compat_term = any(term in lower_text for term in ("backward-compatible", "backwards-compatible", "backward compatible", "backwards compatible"))
    has_incompat_term = any(term in lower_text for term in ("not backward", "not backwards", "incompatible", "non-backward", "non-backwards"))
    if has_compat_term and not has_incompat_term:
        return False
    return True


def _build_pr_description_body(
    pr_title: str,
    pydantic_output: PullRequestReviewOutput,
    diff_meta: PRDiffMetadata,
    original_body: str = "",
) -> str:
    """
    Builds a clean, focused PR description explaining precisely what the PR code changes do.
    Focuses solely on the description of the change without extraneous metrics or tables.
    Preserves any non-bot original author text above a demarcated separator.
    """
    lines: List[str] = []

    # Clean and preserve any existing non-bot original author text
    if original_body and original_body.strip():
        clean_original = original_body.split("<!-- hyperion-ai-description -->")[0].rstrip()
        if clean_original:
            lines.append(clean_original)
            lines.append("")
            lines.append("---")

    summary_text = pydantic_output.pr_summary.strip()

    lines.extend([
        "<!-- hyperion-ai-description -->",
        "## 📝 Description",
        "",
    ])

    # Inject breaking change alert only if genuine breaking changes are detected
    breaking_text = getattr(pydantic_output, "breaking_changes", None)
    if has_breaking_changes(breaking_text):
        clean_break = breaking_text.strip()
        lines.extend([
            "> [!WARNING]",
            f"> **Breaking Change:** {clean_break}",
            "",
        ])

    lines.append(summary_text)

    return "\n".join(lines)


def is_generic_pr_title(title: str) -> bool:
    """
    Returns True if a PR title is uninformative or lacks Conventional Commit syntax.
    Examples: 'Update file.py', 'WIP', 'Fixes', 'Changes', 'Patch', or bare branch name.
    """
    if not title or not title.strip():
        return True
    clean = title.strip().lower()
    generic_words = {"update", "changes", "patch", "wip", "fix", "fixes", "bugfix", "chore", "new", "test"}
    if clean in generic_words or clean.startswith("update ") or len(clean) < 8:
        return True
    # Check if it lacks conventional commit pattern e.g. 'feat(...):' or 'fix:'
    has_conventional = bool(re.match(r"^[a-z]+(\([a-zA-Z0-9_\-.]+\))?:\s+\S+", title.strip()))
    return not has_conventional


def _maybe_update_pr_title_and_labels(
    repo_name: str,
    pr_number: int,
    current_title: str,
    pydantic_output: PullRequestReviewOutput,
    auth_token: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Conditionally standardizes the PR title and applies semantic labels.
    - Title updating controlled by AUTO_UPDATE_PR_TITLE ('generic' [default], 'always', or 'false').
    - Labeling controlled by AUTO_APPLY_PR_LABELS (default: 'true').
    """
    results: Dict[str, Any] = {"title_updated": False, "labels_applied": False, "labels": []}

    # 1. Update Title
    title_mode = os.getenv("AUTO_UPDATE_PR_TITLE", "generic").lower().strip()
    suggested_title = getattr(pydantic_output, "suggested_pr_title", None)
    if suggested_title and suggested_title.strip() and title_mode != "false":
        should_update = (title_mode == "always") or (
            title_mode == "generic" and is_generic_pr_title(current_title)
        )
        clean_suggested = suggested_title.strip()
        if should_update and clean_suggested.lower() != current_title.strip().lower():
            logger.info(
                f"Standardizing PR #{pr_number} title on {repo_name} from '{current_title}' to '{clean_suggested}'"
            )
            from src.pr_review_crew.tools.github_diff_tool import _run_async_safely
            res = _run_async_safely(
                update_pr_title_async(
                    repo_name=repo_name,
                    pr_number=pr_number,
                    new_title=clean_suggested,
                    auth_token=auth_token,
                )
            )
            if res.get("success"):
                results["title_updated"] = True
                results["new_title"] = clean_suggested
            else:
                logger.warning(f"Failed to update title for PR #{pr_number} on {repo_name}: {res.get('error')}")

    # 2. Add Labels
    if os.getenv("AUTO_APPLY_PR_LABELS", "true").lower() in ("true", "1", "yes"):
        labels = list(getattr(pydantic_output, "suggested_labels", []) or [])
        # If genuine breaking changes detected, enforce breaking-change label
        breaking_val = getattr(pydantic_output, "breaking_changes", None)
        if has_breaking_changes(breaking_val):
            if "breaking-change" not in labels:
                labels.append("breaking-change")
        else:
            # Strip breaking-change label if no breaking changes exist
            labels = [lbl for lbl in labels if lbl != "breaking-change"]
        if labels:
            logger.info(f"Applying semantic labels {labels} to PR #{pr_number} on {repo_name}")
            from src.pr_review_crew.tools.github_diff_tool import _run_async_safely
            res = _run_async_safely(
                add_pr_labels_async(
                    repo_name=repo_name,
                    pr_number=pr_number,
                    labels=labels,
                    auth_token=auth_token,
                )
            )
            if res.get("success"):
                results["labels_applied"] = True
                results["labels"] = labels
            else:
                logger.warning(f"Failed to apply labels to PR #{pr_number} on {repo_name}: {res.get('error')}")

    return results


def _maybe_update_pr_description(
    repo_name: str,
    pr_number: int,
    pr_title: str,
    pydantic_output: Any,
    diff_meta: PRDiffMetadata,
    auth_token: Optional[str] = None,
) -> bool:
    """
    Conditionally updates the PR description (body) using PATCH API.
    Honors UPDATE_PR_DESCRIPTION (default: 'true') and UPDATE_PR_DESCRIPTION_MODE (default: 'empty').
    When mode == 'empty', strictly preserves author-written descriptions and only updates
    if the PR description is empty/blank or was previously generated by the bot.
    Returns True if description was updated, False otherwise.
    """
    enabled = os.getenv("UPDATE_PR_DESCRIPTION", "true").lower() in ("true", "1", "yes")
    if not enabled:
        logger.info(f"PR description update disabled via UPDATE_PR_DESCRIPTION for {repo_name} PR #{pr_number}.")
        return False

    if not isinstance(pydantic_output, PullRequestReviewOutput):
        logger.warning("No structured PullRequestReviewOutput available; skipping PR description update.")
        return False

    mode = os.getenv("UPDATE_PR_DESCRIPTION_MODE", "empty").lower().strip()
    original_body = getattr(diff_meta, "pr_body", None)

    # If diff_meta did not have body captured, fetch it via API
    if original_body is None:
        try:
            comment_tool = PostGitHubCommentTool(auth_token=auth_token)
            pr_details = comment_tool.get_pr_details(repo_name, pr_number, auth_token=auth_token)
            if pr_details and isinstance(pr_details, dict):
                original_body = pr_details.get("body") or ""
            else:
                original_body = ""
        except Exception as fetch_exc:
            logger.debug(f"Could not fetch PR details for description check: {fetch_exc}")
            original_body = ""

    if mode == "empty" and not is_pr_description_empty(original_body):
        logger.info(
            f"Preserving author description for {repo_name} PR #{pr_number} (mode='empty' and author text present)."
        )
        return False

    new_body = _build_pr_description_body(
        pr_title=pr_title,
        pydantic_output=pydantic_output,
        diff_meta=diff_meta,
        original_body=original_body,
    )

    from src.pr_review_crew.tools.github_diff_tool import _run_async_safely
    res = _run_async_safely(
        update_pr_description_async(
            repo_name=repo_name,
            pr_number=pr_number,
            new_body=new_body,
            auth_token=auth_token,
        )
    )

    if res.get("success"):
        logger.info(f"✅ Successfully updated PR description for {repo_name} PR #{pr_number}.")
        return True
    else:
        logger.warning(
            f"⚠️ Failed to update PR description for {repo_name} PR #{pr_number}: {res.get('error')}"
        )
        return False


def process_pr_review_job(repo_name: str, pr_number: int, pr_title: str, installation_id: Optional[int] = None) -> None:
    """
    Background worker task:
    1. Resolves GitHub App installation token (or falls back to GITHUB_TOKEN).
    2. Posts an initial 'review in progress' comment to the PR.
    3. Streams live progress updates as each specialist agent runs.
    4. Fetches PR unified diff via non-blocking httpx.AsyncClient.
    5. Runs the multi-agent PRReviewCrew pipeline with task callbacks.
    6. Formats Pydantic review output into GitHub Markdown with full Audit Telemetry.
    7. Edits the initial comment in-place with the comprehensive review.
    """
    start_time = time.perf_counter()
    auth_token = app_auth_manager.get_active_token(installation_id)
    logger.info(
        f"▶️ Starting automated review job for {repo_name} PR #{pr_number}: '{pr_title}' "
        f"(App Mode: {bool(installation_id)})"
    )
    comment_tool = PostGitHubCommentTool(auth_token=auth_token)
    comment_id = comment_tool.post_initial_review_comment(repo_name, pr_number)
    if comment_id and isinstance(comment_id, int):
        logger.info(f"Posted initial in-progress comment (ID: {comment_id}) on {repo_name} PR #{pr_number}")
    else:
        logger.warning(f"Could not post initial in-progress comment on {repo_name} PR #{pr_number} (comment_id={comment_id})")

    progress = PRReviewProgressTracker(repo_name, pr_number, comment_id, auth_token=auth_token)
    progress.update_step(0, "🔄", "Contacting GitHub API...")

    try:
        # Step 1: Fetch PR unified diff & metadata
        diff_tool = GitHubPRDiffTool(auth_token=auth_token)
        diff_content = diff_tool._run(repo_name=repo_name, pr_number=pr_number)
        diff_meta = diff_tool.last_metadata or PRDiffMetadata()

        if not diff_content or diff_content.startswith("Error"):
            logger.error(f"Failed to fetch diff for {repo_name} PR #{pr_number}: {diff_content}")
            if comment_id and isinstance(comment_id, int):
                comment_tool.update_review_comment(
                    repo_name, pr_number, comment_id, f"## ⚡ Hyperion Code Review\n\n❌ **Analysis aborted:** {diff_content}"
                )
            return

        logger.info(f"Successfully retrieved diff for {repo_name} PR #{pr_number} ({len(diff_content)} bytes)")
        progress.update_step(0, "✅", f"{diff_meta.changed_files_count} files (+{diff_meta.total_additions}/-{diff_meta.total_deletions})")
        progress.update_step(1, "🔄", "Security Auditor running deep taint analysis...")

        # Step 2: Run PRReviewCrew orchestration with task callbacks
        crew_runner = PRReviewCrew()

        def on_security_done(task_output):
            progress.advance_step(
                completed_idx=1,
                completed_detail="Security audit complete",
                next_idx=2,
                next_detail="Evaluating async I/O & query cascades...",
            )

        def on_perf_done(task_output):
            progress.advance_step(
                completed_idx=2,
                completed_detail="Performance audit complete",
                next_idx=3,
                next_detail="Synthesizing final executive verdict...",
            )

        crew_runner.security_callback = on_security_done
        crew_runner.performance_callback = on_perf_done

        crew_instance = crew_runner.crew()

        # Explicitly wire callbacks to crew_instance tasks to bypass CrewBase memoization
        for t in crew_instance.tasks:
            task_name = getattr(t, "name", "") or ""
            desc = str(getattr(t, "description", ""))
            if task_name == "security_audit_task" or "realistic, grounded" in desc:
                t.callback = on_security_done
            elif task_name == "performance_audit_task" or "algorithmic" in desc:
                t.callback = on_perf_done

        crew_result = crew_instance.kickoff(inputs={"diff_content": diff_content})
        diff_meta.execution_duration_sec = time.perf_counter() - start_time

        # Step 4 complete: Update synthesis to finished
        progress.update_step(3, "✅", "Architectural synthesis complete")

        # Step 3: Format review output with audit telemetry
        pydantic_output = getattr(crew_result, "pydantic", None)
        pr_identifier = f"{repo_name} PR #{pr_number}"

        if isinstance(pydantic_output, PullRequestReviewOutput):
            review_markdown = format_markdown_review(pydantic_output, pr_identifier, diff_metadata=diff_meta)
            # Cache the structured review output for fast, consistent retrieval during auto-fix
            cache_key = f"{repo_name}#{pr_number}"
            current_head = _pr_last_reviewed_sha.get(cache_key)
            _pr_last_review_output.set(cache_key, (current_head, pydantic_output))
        else:
            review_markdown = str(crew_result)

        # Prepend the collapsible completed audit checklist so users see 4/4 verified checks
        final_review_body = f"{progress.render_completed_audit_badge()}\n{review_markdown}"

        # Step 4: Edit initial comment in-place with final review (or post new if none existed)
        if comment_id and isinstance(comment_id, int):
            post_response = comment_tool.update_review_comment(
                repo_name=repo_name,
                pr_number=pr_number,
                comment_id=comment_id,
                review_body=final_review_body,
            )
            if "Error" in post_response:
                logger.error(f"Failed to update comment {comment_id}: {post_response}. Falling back to posting new comment...")
                post_response = comment_tool._run(
                    repo_name=repo_name,
                    pr_number=pr_number,
                    comment_body=review_markdown,
                )
                logger.info(f"Fallback comment post response: {post_response}")
            else:
                logger.info(f"✅ Successfully updated review comment {comment_id} on {repo_name} PR #{pr_number}.")
        else:
            post_response = comment_tool._run(
                repo_name=repo_name,
                pr_number=pr_number,
                comment_body=review_markdown,
            )
            if "Error" in post_response:
                logger.error(f"Failed to post review comment for {repo_name} PR #{pr_number}: {post_response}")
            else:
                logger.info(f"✅ Successfully posted new review comment for {repo_name} PR #{pr_number}. Response: {post_response}")

        # Step 4a: Update PR description with AI summary if enabled and empty
        if isinstance(pydantic_output, PullRequestReviewOutput):
            try:
                _maybe_update_pr_description(
                    repo_name=repo_name,
                    pr_number=pr_number,
                    pr_title=pr_title,
                    pydantic_output=pydantic_output,
                    diff_meta=diff_meta,
                    auth_token=auth_token,
                )
            except Exception as desc_exc:
                logger.warning(
                    f"Non-fatal error updating PR description for {repo_name} PR #{pr_number}: {desc_exc}"
                )

            # Step 4b: Standardize PR title and apply semantic labels
            try:
                _maybe_update_pr_title_and_labels(
                    repo_name=repo_name,
                    pr_number=pr_number,
                    current_title=pr_title,
                    pydantic_output=pydantic_output,
                    auth_token=auth_token,
                )
            except Exception as title_label_exc:
                logger.warning(
                    f"Non-fatal error updating title or labels for {repo_name} PR #{pr_number}: {title_label_exc}"
                )

        # Step 5: If there are line-specific issues, submit inline annotations via GitHub Reviews API
        if isinstance(pydantic_output, PullRequestReviewOutput) and pydantic_output.issues:
            valid_diff_lines = parse_valid_diff_lines(diff_content) if diff_content else None
            inline_comments = build_inline_comments(
                pydantic_output.issues,
                valid_diff_lines=valid_diff_lines,
                diff_text=diff_content,
            )
            if inline_comments:
                review_event = "REQUEST_CHANGES" if pydantic_output.merge_recommendation == "REQUEST_CHANGES" else "COMMENT"
                try:
                    review_res = comment_tool.submit_pr_review(
                        repo_name=repo_name,
                        pr_number=pr_number,
                        review_body=f"## ⚡ Hyperion Code Review · Line Findings\n\nIdentified {len(inline_comments)} inline issue(s) with recommended 1-click fixes below.",
                        event=review_event,
                        comments=inline_comments,
                    )
                    logger.info(f"Submitted inline PR review for {repo_name} PR #{pr_number}: {review_res}")
                except Exception as rev_exc:
                    logger.warning(f"Could not submit inline PR review: {rev_exc}")

    except Exception as exc:
        logger.exception(f"❌ Error during PR review execution for {repo_name} PR #{pr_number}: {exc}")
        if comment_id and isinstance(comment_id, int):
            try:
                failure_body = (
                    f"## ⚡ Hyperion Code Review\n\n"
                    f"⚠️ *An error occurred while analyzing this pull request.*\n\n"
                    f"**Details:** Internal review pipeline failure. Please check logs."
                )
                comment_tool.update_review_comment(repo_name, pr_number, comment_id, failure_body)
            except Exception:
                pass


def generate_patched_file_content(
    file_path: str,
    original_content: str,
    issues: list,
    agent_fix_instructions: Optional[str] = None,
) -> str:
    """
    Synthesizes the updated file content by applying suggested fixes and architectural remediation directives to the original file.
    Validates Python files with AST parsing before returning.
    """
    from crewai import LLM
    issues_desc_parts = []
    for i in issues:
        line_num = getattr(i, "line_number", None)
        line_str = f"Line {line_num}: " if line_num else ""
        category = getattr(i, "category", "SECURITY")
        severity = getattr(i, "severity", "CRITICAL")
        title = getattr(i, "title", "Issue")
        impact = getattr(i, "exploit_or_impact", "")
        fix = (getattr(i, "suggested_fix", "") or "").strip()

        desc = f"- {line_str}[{severity} - {category}] {title}"
        if impact:
            desc += f"\n  Root Cause / Impact: {impact}"
        if fix:
            desc += f"\n  Suggested Replacement:\n{fix}"
        issues_desc_parts.append(desc)

    issues_desc = "\n\n".join(issues_desc_parts) if issues_desc_parts else "- Remediate security vulnerabilities, backdoors, and performance bottlenecks."

    instructions_section = ""
    if agent_fix_instructions:
        instructions_section = f"### ARCHITECTURAL REMEDIATION DIRECTIVES:\n{agent_fix_instructions}\n\n"

    prompt = (
        f"You are Hyperion's automated code refactoring engine.\n"
        f"Apply the following security, performance, and architecture remediations to '{file_path}'.\n\n"
        f"{instructions_section}"
        f"### ISSUES TO REMEDIATE:\n{issues_desc}\n\n"
        f"### ORIGINAL FILE CONTENT:\n```\n{original_content}\n```\n\n"
        f"CRITICAL RULES:\n"
        f"1. Return the COMPLETE, ENTIRE updated file content with all fixes cleanly incorporated.\n"
        f"2. REMOVAL OF BACKDOORS & UNSAFE DIAGNOSTICS: If the issues or directives identify unsafe backdoor functions, unvalidated diagnostic endpoints, or dangerous eval/exec/os.system calls, remove them cleanly from the file.\n"
        f"3. CREDENTIAL SECURITY: If hardcoded API keys or secrets are identified, remove them and replace them with standard environment variable lookups (e.g., os.getenv(...)).\n"
        f"4. NON-BLOCKING ASYNC: If blocking synchronous I/O exists inside async routes, refactor to proper async calls or thread pool offloading.\n"
        f"5. Preserve all legitimate, safe functions, routes, comments, and structure.\n"
        f"6. Ensure the code is syntactically valid and has no compile or syntax errors.\n"
        f"7. Do NOT wrap your response in markdown code blocks or backticks. Output ONLY the raw file content."
    )
    model_name = os.getenv("SYNTH_AGENT_MODEL", "gemini/gemini-2.5-flash")
    llm = LLM(model=model_name)
    patched = llm.call(prompt).strip()

    if patched.startswith("```"):
        first_newline = patched.find("\n")
        if first_newline != -1:
            patched = patched[first_newline + 1:]
    if patched.endswith("```"):
        patched = patched[:-3].rstrip()

    if file_path.endswith(".py"):
        import ast
        try:
            ast.parse(patched)
        except SyntaxError as e:
            logger.warning(f"Patched Python file {file_path} failed AST check: {e}. Falling back to original.")
            return original_content

    return patched


def determine_companion_test_path(source_file_path: str) -> Optional[str]:
    """
    Determines an idiomatic companion test file path for a modified source file.
    Returns None if the source file is already a test, documentation, or non-code file.
    Enforces strict path sanitization.
    """
    from src.pr_review_crew.security.path_validator import validate_and_sanitize_repo_path
    safe_source = validate_and_sanitize_repo_path(source_file_path)
    if not safe_source:
        return None

    clean = safe_source
    parts = clean.split("/")
    filename = parts[-1]
    name_without_ext, ext = os.path.splitext(filename)
    ext_lower = ext.lower()

    if ext_lower not in {".py", ".js", ".ts", ".jsx", ".tsx", ".go"}:
        return None

    if "test" in filename.lower() or "tests" in parts or "spec" in filename.lower():
        return None

    if ext_lower == ".py":
        candidate = f"tests/test_autofix_{name_without_ext}.py"
    elif ext_lower in {".js", ".ts", ".jsx", ".tsx"}:
        candidate = f"tests/test_autofix_{name_without_ext}.test{ext_lower}"
    elif ext_lower == ".go":
        candidate = f"{os.path.dirname(clean)}/{name_without_ext}_autofix_test.go" if os.path.dirname(clean) else f"{name_without_ext}_autofix_test.go"
    else:
        return None

    return validate_and_sanitize_repo_path(candidate)


def generate_companion_unit_test(
    file_path: str,
    original_content: str,
    patched_content: str,
    issues: list,
    existing_test_content: Optional[str] = None,
    agent_fix_instructions: Optional[str] = None,
) -> Optional[str]:
    """
    Generates or updates a focused companion unit test suite verifying the fixes applied to file_path.
    Validates Python test files with AST parsing to guarantee zero syntax errors.
    """
    from crewai import LLM
    issues_summary_parts = []
    for i in issues:
        line_num = getattr(i, "line_number", None)
        line_str = f"Line {line_num}: " if line_num else ""
        category = getattr(i, "category", "SECURITY")
        severity = getattr(i, "severity", "CRITICAL")
        title = getattr(i, "title", "Issue")
        impact = getattr(i, "exploit_or_impact", "")
        fix = (getattr(i, "suggested_fix", "") or "").strip()

        desc = f"- {line_str}[{severity}] {title}\n  Impact: {impact}"
        if fix:
            desc += f"\n  Suggested Fix:\n{fix}"
        issues_summary_parts.append(desc)

    issues_summary = "\n\n".join(issues_summary_parts) if issues_summary_parts else "- Security & reliability fixes applied."

    instructions_prompt = ""
    if agent_fix_instructions:
        instructions_prompt = f"### REMEDIATION DIRECTIVES APPLIED:\n{agent_fix_instructions}\n\n"

    prompt = (
        f"You are Hyperion's automated QA & Security Verification Engine.\n"
        f"A code patch was just applied to '{file_path}' to remediate the following security/performance issues:\n\n"
        f"{instructions_prompt}"
        f"### RESOLVED ISSUES:\n{issues_summary}\n\n"
        f"### PATCHED SOURCE CODE ({file_path}):\n```\n{patched_content[:8000]}\n```\n\n"
    )
    if existing_test_content:
        prompt += f"### EXISTING COMPANION TEST CONTENT:\n```\n{existing_test_content[:4000]}\n```\n\n"
        prompt += "Update the existing companion test to add new test cases verifying the remediated flaws.\n"
    else:
        prompt += (
            f"Generate a concise, self-contained companion test suite using pytest.\n"
            f"Objectives:\n"
            f"1. VULNERABILITY REPRODUCTION & REGRESSION ASSERTION: Include test cases specifically asserting that the vulnerability/bottleneck is neutralized (e.g., malicious inputs like SQLi, SSRF, path traversal '../', or bad bounds are safely rejected or handled, and removed backdoor/unsafe endpoints return 404 or cannot be called).\n"
            f"2. HAPPY-PATH INVARIANT: Assert that legitimate, valid inputs and safe production endpoints continue to function as expected without regression.\n"
            f"3. ISOLATED & HERMETIC: Mock any external network, file I/O, or database calls using unittest.mock or pytest fixtures so the test executes instantly in CI without external dependencies.\n"
        )
    prompt += (
        f"\nCRITICAL RULES:\n"
        f"1. Return ONLY the raw, executable Python test code.\n"
        f"2. Do NOT wrap your response in markdown code blocks or backticks.\n"
        f"3. Ensure the test code has valid imports and syntax with zero compilation errors."
    )

    try:
        model_name = os.getenv("SYNTH_AGENT_MODEL", "gemini/gemini-2.5-flash")
        llm = LLM(model=model_name)
        test_code = llm.call(prompt).strip()

        if test_code.startswith("```"):
            first_newline = test_code.find("\n")
            if first_newline != -1:
                test_code = test_code[first_newline + 1:]
        if test_code.endswith("```"):
            test_code = test_code[:-3].rstrip()

        if file_path.endswith(".py"):
            from src.pr_review_crew.security.code_sandbox import CodeSecurityValidator
            is_safe, violations = CodeSecurityValidator.validate(test_code)
            if not is_safe:
                logger.warning(f"Generated companion test for {file_path} failed security/AST check: {violations}")
                return None
        return test_code
    except Exception as exc:
        logger.exception(f"Failed to generate companion test for {file_path}: {exc}")
        return None


def _safe_generate_patched_content(
    file_path: str, original_content: str, issues: list, instructions: Optional[str] = None
) -> str:
    """Invokes generate_patched_file_content safely supporting optional agent directives across test mocks."""
    sig = inspect.signature(generate_patched_file_content)
    if "agent_fix_instructions" in sig.parameters or any(p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values()):
        try:
            return generate_patched_file_content(file_path, original_content, issues, agent_fix_instructions=instructions)
        except TypeError:
            pass
    return generate_patched_file_content(file_path, original_content, issues)


def _safe_generate_companion_test(
    file_path: str,
    original_content: str,
    patched_content: str,
    issues: list,
    existing_test: Optional[str] = None,
    instructions: Optional[str] = None,
) -> Optional[str]:
    """Invokes generate_companion_unit_test safely supporting optional agent directives across test mocks."""
    sig = inspect.signature(generate_companion_unit_test)
    if "agent_fix_instructions" in sig.parameters or any(p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values()):
        try:
            return generate_companion_unit_test(
                file_path,
                original_content,
                patched_content,
                issues,
                existing_test_content=existing_test,
                agent_fix_instructions=instructions,
            )
        except TypeError:
            pass
    return generate_companion_unit_test(file_path, original_content, patched_content, issues, existing_test_content=existing_test)


def process_explain_job(repo_name: str, pr_number: int, query: str, requester: str, installation_id: Optional[int] = None) -> None:
    """Answers developer questions about the PR review findings using LLM."""
    auth_token = app_auth_manager.get_active_token(installation_id)
    # Sanitize and bound query to prevent prompt injection and token exhaustion (SEC-04)
    sanitized_query = re.sub(r"[\r\n\t]+", " ", str(query)).strip()[:500]
    if not sanitized_query:
        sanitized_query = "Explain the findings and recommendations on this pull request."

    logger.info(f"💡 Processing @hyperion-code-review explain for {repo_name} PR #{pr_number} by @{requester}: '{sanitized_query}'")
    comment_tool = PostGitHubCommentTool(auth_token=auth_token)
    try:
        diff_tool = GitHubPRDiffTool(auth_token=auth_token)
        diff_content = diff_tool._run(repo_name=repo_name, pr_number=pr_number)

        prompt = (
            f"You are Hyperion, an expert Principal Security & Architecture Reviewer.\n"
            f"A developer (@{requester}) asked on PR #{pr_number}: '{sanitized_query}'\n\n"
            f"Here is the pull request diff for context:\n{diff_content[:10000]}\n\n"
            f"Provide a helpful, concise, constructive response answering their question. "
            f"Explain the technical reasoning clearly and provide actionable recommendations. "
            f"Keep the response under 3-4 paragraphs. Use markdown formatting with code examples if helpful."
        )
        from crewai import LLM
        model_name = os.getenv("SYNTH_AGENT_MODEL", "gemini/gemini-2.5-flash")
        llm = LLM(model=model_name)
        explanation = llm.call(prompt)
        reply_body = (
            f"## ⚡ Hyperion Code Review · Q&A\n\n"
            f"@{requester} asked: *\"{sanitized_query}\"*\n\n"
            f"---\n\n"
            f"{explanation}"
        )
        comment_tool._run(repo_name=repo_name, pr_number=pr_number, comment_body=reply_body)
        logger.info(f"Posted explanation reply on {repo_name} PR #{pr_number}")
    except Exception as exc:
        logger.exception(f"Failed to generate explanation for {repo_name} PR #{pr_number}: {exc}")


def process_autofix_job(repo_name: str, pr_number: int, requester: str, installation_id: Optional[int] = None) -> None:
    """
    Generates recommended code fixes and companion unit tests for review issues, commits them to a dedicated
    remediation branch (hyperion/fixes-pr-<number>), and opens a Pull Request targeting the PR branch.
    Guarantees zero risk of unwanted or unreviewed direct modifications to the developer's working branch.
    """
    auth_token = app_auth_manager.get_active_token(installation_id)
    logger.info(f"🛠️ Starting Auto-Fix job for {repo_name} PR #{pr_number} requested by @{requester}")
    comment_tool = PostGitHubCommentTool(auth_token=auth_token)

    # 1. Fetch PR details (branch name, repo, head commit sha)
    pr_details = comment_tool.get_pr_details(repo_name, pr_number)
    if not pr_details:
        comment_tool._run(
            repo_name=repo_name,
            pr_number=pr_number,
            comment_body="## ⚡ Hyperion Code Review · Auto-Fix\n\n❌ **Failed to retrieve PR branch details.** Cannot apply fixes.",
        )
        return

    head_ref = pr_details.get("head_ref")
    head_sha = pr_details.get("head_sha")
    head_repo = pr_details.get("head_repo", repo_name)

    if not head_ref or not head_sha:
        comment_tool._run(
            repo_name=repo_name,
            pr_number=pr_number,
            comment_body="## ⚡ Hyperion Code Review · Auto-Fix\n\n❌ **Failed to retrieve branch HEAD commit SHA.** Cannot prepare fixes.",
        )
        return

    # 2. Post initial in-progress comment
    status_comment_id = comment_tool.post_initial_review_comment(repo_name, pr_number)

    try:
        # 3. Retrieve review findings: reuse cached review for this head_sha if available, or kickoff review crew
        cache_key = f"{repo_name}#{pr_number}"
        cached_entry = _pr_last_review_output.get(cache_key)
        pydantic_output = None
        if cached_entry and isinstance(cached_entry, tuple) and len(cached_entry) == 2:
            cached_sha, cached_review = cached_entry
            if cached_sha and cached_sha == head_sha and isinstance(cached_review, PullRequestReviewOutput):
                logger.info(f"⚡ Reusing cached review findings for {repo_name} PR #{pr_number}@{head_sha[:7]}")
                pydantic_output = cached_review

        if not pydantic_output:
            diff_tool = GitHubPRDiffTool(auth_token=auth_token)
            diff_content = diff_tool._run(repo_name=repo_name, pr_number=pr_number)
            crew_runner = PRReviewCrew()
            crew_result = crew_runner.crew().kickoff(inputs={"diff_content": diff_content})
            pydantic_output = getattr(crew_result, "pydantic", None)

        if not isinstance(pydantic_output, PullRequestReviewOutput) or not pydantic_output.issues:
            msg = f"## ⚡ Hyperion Code Review · Auto-Fix\n\n🎉 **No actionable issues detected to remediate on `{head_ref}`.**"
            if status_comment_id and isinstance(status_comment_id, int):
                comment_tool.update_review_comment(repo_name, pr_number, status_comment_id, msg)
            else:
                comment_tool._run(repo_name, pr_number, msg)
            return

        # 4. Group issues by file_path (strictly sanitizing and verifying paths)
        from src.pr_review_crew.security.path_validator import validate_and_sanitize_repo_path
        issues_by_file: Dict[str, list] = {}
        for issue in pydantic_output.issues:
            if issue.file_path:
                clean_path = validate_and_sanitize_repo_path(issue.file_path)
                if not clean_path:
                    logger.warning(f"Skipping autofix issue with invalid/traversing file_path: '{issue.file_path}'")
                    continue
                issues_by_file.setdefault(clean_path, []).append(issue)

        # Incorporate target_files and directives from agent_fix_prompt
        agent_instructions = ""
        if pydantic_output.agent_fix_prompt:
            agent_instructions = getattr(pydantic_output.agent_fix_prompt, "prompt_instructions", "") or ""
            target_files = getattr(pydantic_output.agent_fix_prompt, "target_files", []) or []
            for tf in target_files:
                clean_tf = validate_and_sanitize_repo_path(str(tf))
                if not clean_tf:
                    logger.warning(f"Skipping autofix target_file with invalid/traversing path: '{tf}'")
                    continue
                if clean_tf not in issues_by_file:
                    issues_by_file[clean_tf] = []

        if not issues_by_file:
            msg = f"## ⚡ Hyperion Code Review · Auto-Fix\n\n🎉 **No actionable issues detected to remediate on `{head_ref}`.**"
            if status_comment_id and isinstance(status_comment_id, int):
                comment_tool.update_review_comment(repo_name, pr_number, status_comment_id, msg)
            else:
                comment_tool._run(repo_name, pr_number, msg)
            return

        # 5. Create a dedicated remediation branch off head_sha (zero modification to developer's branch)
        fix_branch = f"hyperion/fixes-pr-{pr_number}"
        branch_res = comment_tool.create_branch(
            repo_name=head_repo,
            branch_name=fix_branch,
            from_sha=head_sha,
        )
        if not branch_res.get("success"):
            err_msg = (
                f"## ⚡ Hyperion Code Review · Auto-Fix\n\n"
                f"❌ **Could not create remediation branch `{fix_branch}`:** {branch_res.get('error')}"
            )
            if status_comment_id and isinstance(status_comment_id, int):
                comment_tool.update_review_comment(repo_name, pr_number, status_comment_id, err_msg)
            else:
                comment_tool._run(repo_name, pr_number, err_msg)
            return

        # 6. For each file, fetch current content from GitHub, generate patch, and commit to fix_branch
        committed_files = []
        suggested_companion_tests = []
        for file_path, issues in issues_by_file.items():
            file_data = comment_tool.get_file_content_and_sha(head_repo, file_path, fix_branch)
            if not file_data:
                logger.warning(f"Could not fetch {file_path} from {head_repo}@{fix_branch}")
                continue

            original_content, blob_sha = file_data
            updated_content = _safe_generate_patched_content(file_path, original_content, issues, agent_instructions)

            if updated_content == original_content:
                logger.info(f"No changes generated for {file_path}")
                continue

            commit_res = comment_tool.commit_file_to_branch(
                repo_name=head_repo,
                branch=fix_branch,
                file_path=file_path,
                new_content=updated_content,
                blob_sha=blob_sha,
                message=f"fix(hyperion): resolve code review issues in {file_path}",
            )

            if commit_res.get("success"):
                committed_files.append((file_path, commit_res.get("commit_sha", "")[:7], "Source Fix 🛠️"))

                # Generate companion unit test
                test_file_path = determine_companion_test_path(file_path)
                if test_file_path:
                    existing_test_data = comment_tool.get_file_content_and_sha(head_repo, test_file_path, fix_branch)
                    existing_test_content = existing_test_data[0] if existing_test_data else None
                    existing_test_sha = existing_test_data[1] if existing_test_data else None

                    companion_test_code = _safe_generate_companion_test(
                        file_path=file_path,
                        original_content=original_content,
                        patched_content=updated_content,
                        issues=issues,
                        existing_test=existing_test_content,
                        instructions=agent_instructions,
                    )

                    if companion_test_code:
                        auto_commit_tests = os.getenv("AUTO_COMMIT_COMPANION_TESTS", "true").lower() in ("true", "1", "yes")
                        if auto_commit_tests:
                            test_commit_res = comment_tool.commit_file_to_branch(
                                repo_name=head_repo,
                                branch=fix_branch,
                                file_path=test_file_path,
                                new_content=companion_test_code,
                                blob_sha=existing_test_sha,
                                message=f"test(hyperion): add companion regression tests for {file_path}",
                            )
                            if test_commit_res.get("success"):
                                committed_files.append((test_file_path, test_commit_res.get("commit_sha", "")[:7], "Companion Test 🧪"))
                        else:
                            suggested_companion_tests.append((test_file_path, companion_test_code))

        # 7. Create Pull Request from fix_branch targeting head_ref and post final confirmation comment
        if committed_files:
            summary_lines = "\n".join([f"- `{f}` (commit: `{sha}`) — *{role}*" for f, sha, role in committed_files])
            pr_title = f"🤖 [Hyperion Fixes] Automated remediations for PR #{pr_number}"
            pr_body = (
                f"## ⚡ Hyperion Automated Remediation Pull Request\n\n"
                f"This pull request contains proposed automated fixes and companion unit tests generated by Hyperion for **PR #{pr_number}**.\n\n"
                f"### 🛠️ Included Fixes & Companion Tests:\n"
                f"{summary_lines}\n\n"
                f"### 🛡️ Why Review via Pull Request?\n"
                f"- **Zero Risk:** Your working branch `{head_ref}` was not directly modified.\n"
                f"- **Full Inspection:** You can review the diff, run automated CI checks, and merge or close as you see fit.\n\n"
                f"---\n*Generated automatically by Hyperion AI Code Reviewer in response to `@hyperion-code-review apply-fixes`.*"
            )
            if suggested_companion_tests:
                test_sections = [
                    f"<details>\n<summary><code>{tp}</code> (Click to inspect)</summary>\n\n```python\n{tc}\n```\n</details>"
                    for tp, tc in suggested_companion_tests
                ]
                pr_body += "\n\n### 🧪 Suggested Companion Unit Tests (Review & Copy):\n" + "\n\n".join(test_sections)
            pr_res = comment_tool.create_pull_request(
                repo_name=head_repo,
                title=pr_title,
                head_branch=fix_branch,
                base_branch=head_ref,
                body=pr_body,
            )

            if pr_res.get("success"):
                new_pr_num = pr_res.get("pr_number")
                new_pr_url = pr_res.get("pr_url")
                final_body = (
                    f"## ⚡ Hyperion Code Review · Remediation PR Created\n\n"
                    f"✅ **Automated fixes and companion unit tests have been prepared in a dedicated Pull Request!**\n\n"
                    f"👉 **[PR #{new_pr_num}: {pr_title}]({new_pr_url})**\n"
                    f"*(Targeting `{head_ref}` from `{fix_branch}`)*\n\n"
                    f"### 🛠️ Remediated Files & Test Suites:\n"
                    f"{summary_lines}\n\n"
                    f"> 💡 *Review the proposed fixes in [PR #{new_pr_num}]({new_pr_url}) and merge when satisfied to apply them to `{head_ref}` without direct push risks.*"
                )
            else:
                final_body = (
                    f"## ⚡ Hyperion Code Review · Fixes Committed to Branch\n\n"
                    f"✅ **Fixes committed to remediation branch `{fix_branch}`!**\n\n"
                    f"⚠️ *Could not automatically open PR targeting `{head_ref}` ({pr_res.get('error')}). You can create a PR manually from `{fix_branch}`.*"
                )
        else:
            final_body = f"## ⚡ Hyperion Code Review · Auto-Fix\n\n❌ **Could not apply fixes.** Files could not be updated on `{fix_branch}`."

        if status_comment_id and isinstance(status_comment_id, int):
            comment_tool.update_review_comment(repo_name, pr_number, status_comment_id, final_body)
        else:
            comment_tool._run(repo_name, pr_number, final_body)

    except Exception as exc:
        logger.exception(f"Error during Auto-Fix execution on {repo_name} PR #{pr_number}: {exc}")
        err_msg = f"## ⚡ Hyperion Code Review · Auto-Fix\n\n⚠️ *An error occurred while applying fixes:* `{str(exc)}`"
        if status_comment_id and isinstance(status_comment_id, int):
            comment_tool.update_review_comment(repo_name, pr_number, status_comment_id, err_msg)
        else:
            comment_tool._run(repo_name, pr_number, err_msg)



@app.get("/", summary="Root Health Status")
async def root():
    return {
        "service": "PR Review Crew Webhook Service",
        "status": "online",
        "docs_url": "/docs",
        "health_url": "/health",
    }


@app.get("/health", summary="Health Check")
async def health_check():
    """Returns runtime health status and configuration readiness."""
    secret_configured = bool(os.getenv("GITHUB_WEBHOOK_SECRET"))
    token_configured = bool(os.getenv("GITHUB_TOKEN"))
    app_configured = app_auth_manager.is_configured
    return {
        "status": "healthy" if (secret_configured and (token_configured or app_configured)) else "degraded",
        "webhook_secret_set": secret_configured,
        "github_token_set": token_configured,
        "github_app_configured": app_configured,
        "cooldown_seconds": COOLDOWN_SECONDS,
        "comment_cooldown_seconds": COMMENT_COOLDOWN_SECONDS,
        "active_cooldowns_tracked": len(_pr_cooldown_cache),
        "active_comment_cooldowns_tracked": len(_comment_cooldown_cache),
        "active_prs_tracked": len(_pr_last_reviewed_sha),
    }


@app.post("/webhook", summary="GitHub Webhook Ingestion", status_code=status.HTTP_202_ACCEPTED)
@app.post("/webhooks/github", summary="GitHub Webhook Ingestion (Alias)", status_code=status.HTTP_202_ACCEPTED)
async def github_webhook(
    request: Request,
    background_tasks: BackgroundTasks,
    x_github_event: Optional[str] = Header(None, alias="X-GitHub-Event"),
    x_hub_signature_256: Optional[str] = Header(None, alias="X-Hub-Signature-256"),
):
    """
    Ingests and processes GitHub webhooks.
    - Validates HMAC-SHA256 signature against GITHUB_WEBHOOK_SECRET.
    - Acknowledges ping events with 200 OK.
    - Filters pull_request events ('opened', 'synchronize', 'reopened').
    - Dispatches async background review task and immediately responds with 202 Accepted.
    """
    # 0. Payload Size Protection (Reject bodies > 1 MiB with streaming protection against chunked DoS, SEC-05)
    raw_body = await read_limited_request_body(request, MAX_BODY_SIZE)

    # 1. Signature Verification using hmac.compare_digest and GITHUB_WEBHOOK_SECRET
    current_secret = os.getenv("GITHUB_WEBHOOK_SECRET") or WEBHOOK_SECRET
    if not verify_signature(raw_body, x_hub_signature_256, current_secret):
        logger.warning("Webhook rejected: Unauthorized signature.")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing X-Hub-Signature-256 HMAC-SHA256 signature.",
        )

    # 2. Handle 'ping' event from GitHub webhook creation
    if x_github_event == "ping":
        logger.info("Received GitHub ping event. Webhook connection confirmed.")
        return JSONResponse(status_code=status.HTTP_200_OK, content={"message": "Pong! Webhook configured successfully."})

    # 2.0 Handle GitHub App lifecycle events
    if x_github_event in ("installation", "installation_repositories"):
        try:
            payload = await request.json()
        except Exception:
            payload = {}
        action = payload.get("action")
        inst = payload.get("installation", {})
        inst_id = inst.get("id")
        account = inst.get("account", {}).get("login", "unknown")

        if x_github_event == "installation":
            if action == "deleted" and inst_id:
                app_auth_manager.invalidate_installation_token(inst_id)
                logger.info(f"GitHub App uninstalled by @{account} (Installation ID: {inst_id}). Evicted cached token.")
            else:
                logger.info(f"GitHub App installation event '{action}' from @{account} (Installation ID: {inst_id})")
            return JSONResponse(
                status_code=status.HTTP_200_OK,
                content={"status": "handled", "event": "installation", "action": action, "installation_id": inst_id},
            )
        elif x_github_event == "installation_repositories":
            repos_added = [r.get("full_name") for r in payload.get("repositories_added", [])]
            repos_removed = [r.get("full_name") for r in payload.get("repositories_removed", [])]
            logger.info(
                f"GitHub App installation repositories updated for @{account} (ID: {inst_id}): "
                f"added={repos_added}, removed={repos_removed}"
            )
            return JSONResponse(
                status_code=status.HTTP_200_OK,
                content={"status": "handled", "event": "installation_repositories", "action": action},
            )

    # 2.1 Handle 'issue_comment' event for @hyperion-code-review commands
    if x_github_event == "issue_comment":
        try:
            payload = await request.json()
        except Exception as exc:
            logger.error(f"Failed to parse JSON body for issue_comment: {exc}")
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid JSON payload.")

        action = payload.get("action")
        if action != "created":
            return JSONResponse(
                status_code=status.HTTP_200_OK,
                content={"status": "ignored", "reason": f"issue_comment action '{action}' is not monitored."},
            )

        issue_data = payload.get("issue", {})
        # Must be a PR comment (not a plain issue)
        if not issue_data.get("pull_request"):
            return JSONResponse(
                status_code=status.HTTP_200_OK,
                content={"status": "ignored", "reason": "Comment is on an issue, not a pull request."},
            )

        repo_info = payload.get("repository", {})
        repo_name = repo_info.get("full_name")
        pr_number = issue_data.get("number")
        comment_data = payload.get("comment", {})
        comment_body = comment_data.get("body", "").strip()
        sender_info = payload.get("sender", {})
        sender_login = sender_info.get("login", "")
        author_association = comment_data.get("author_association", "")
        installation_data = payload.get("installation", {})
        installation_id = installation_data.get("id") if isinstance(installation_data, dict) else None

        # Anti-loop: ignore bot comments
        if sender_login.endswith("[bot]"):
            return JSONResponse(
                status_code=status.HTTP_200_OK,
                content={"status": "ignored", "reason": f"Bot comment by '{sender_login}' ignored."},
            )

        # Check repository validity
        if not repo_name or not pr_number or not validate_repo_name(repo_name):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid repository format or missing PR number.",
            )

        # Check authorization: user must have a trusted maintainer role (SEC-04: Least privilege)
        allowed_roles = get_allowed_comment_roles()
        if author_association not in allowed_roles:
            logger.warning(f"Unauthorized @hyperion-code-review command attempt by '{sender_login}' (role: {author_association})")
            return JSONResponse(
                status_code=status.HTTP_403_FORBIDDEN,
                content={"status": "rejected", "reason": f"User '{sender_login}' is not authorized to execute bot commands."},
            )

        # Command matching:
        # 1. @hyperion-code-review apply-fixes (also accepts @hyperion)
        if re.search(r"@(?:hyperion-code-review|hyperion)\s+apply-fixes\b", comment_body, re.I):
            cmd_type = "apply-fixes"
            cmd_cache_key = f"{repo_name}#{pr_number}#{cmd_type}"
            now = time.time()
            last_cmd_time = _comment_cooldown_cache.get(cmd_cache_key, 0.0)
            if now - last_cmd_time < COMMENT_COOLDOWN_SECONDS:
                remaining = int(COMMENT_COOLDOWN_SECONDS - (now - last_cmd_time))
                logger.warning(f"Cooldown active for '{cmd_type}' on {repo_name} PR #{pr_number} ({remaining}s remaining). Skipping.")
                return JSONResponse(
                    status_code=status.HTTP_200_OK,
                    content={
                        "status": "skipped",
                        "reason": f"Command '{cmd_type}' cooldown active ({remaining}s remaining). Rapid duplicate requests ignored.",
                        "repository": repo_name,
                        "pr_number": pr_number,
                    },
                )
            _comment_cooldown_cache[cmd_cache_key] = now

            logger.info(f"Received '@hyperion-code-review apply-fixes' command from {sender_login} on {repo_name} PR #{pr_number}")

            async def async_command_autofix_dispatcher(repo: str, pr: int, requester: str, inst_id: Optional[int] = None) -> None:
                pr_key = f"{repo}#{pr}"
                pr_lock = get_pr_lock(pr_key)
                async with pr_lock:
                    async with _global_review_semaphore:
                        loop = asyncio.get_running_loop()
                        try:
                            if inst_id is not None:
                                await loop.run_in_executor(_review_executor, process_autofix_job, repo, pr, requester, inst_id)
                            else:
                                await loop.run_in_executor(_review_executor, process_autofix_job, repo, pr, requester)
                        except Exception as exc:
                            logger.exception(f"Background autofix failed for {repo} PR #{pr}: {exc}")

            background_tasks.add_task(async_command_autofix_dispatcher, repo_name, pr_number, sender_login, installation_id)
            return {
                "status": "accepted",
                "command": "apply-fixes",
                "repository": repo_name,
                "pr_number": pr_number,
                "installation_id": installation_id,
                "message": f"Auto-fix job queued for {repo_name} PR #{pr_number}",
            }

        # 2. @hyperion-code-review review / re-review (also accepts @hyperion)
        elif re.search(r"@(?:hyperion-code-review|hyperion)\s+(?:review|re-review)\b", comment_body, re.I):
            cmd_type = "review"
            cmd_cache_key = f"{repo_name}#{pr_number}#{cmd_type}"
            now = time.time()
            last_cmd_time = _comment_cooldown_cache.get(cmd_cache_key, 0.0)
            if now - last_cmd_time < COMMENT_COOLDOWN_SECONDS:
                remaining = int(COMMENT_COOLDOWN_SECONDS - (now - last_cmd_time))
                logger.warning(f"Cooldown active for '{cmd_type}' on {repo_name} PR #{pr_number} ({remaining}s remaining). Skipping.")
                return JSONResponse(
                    status_code=status.HTTP_200_OK,
                    content={
                        "status": "skipped",
                        "reason": f"Command '{cmd_type}' cooldown active ({remaining}s remaining). Rapid duplicate requests ignored.",
                        "repository": repo_name,
                        "pr_number": pr_number,
                    },
                )
            _comment_cooldown_cache[cmd_cache_key] = now

            logger.info(f"Received '@hyperion-code-review review' command from {sender_login} on {repo_name} PR #{pr_number}")
            cache_key = f"{repo_name}#{pr_number}"
            if cache_key in _pr_cooldown_cache:
                del _pr_cooldown_cache[cache_key]
            _pr_last_reviewed_sha.pop(cache_key, None)
            _pr_target_sha.pop(cache_key, None)

            pr_title = issue_data.get("title", f"PR #{pr_number}")

            async def async_command_review_dispatcher(repo: str, pr: int, title: str, inst_id: Optional[int] = None) -> None:
                pr_key = f"{repo}#{pr}"
                pr_lock = get_pr_lock(pr_key)
                async with pr_lock:
                    async with _global_review_semaphore:
                        loop = asyncio.get_running_loop()
                        try:
                            if inst_id is not None:
                                await loop.run_in_executor(_review_executor, process_pr_review_job, repo, pr, title, inst_id)
                            else:
                                await loop.run_in_executor(_review_executor, process_pr_review_job, repo, pr, title)
                        except Exception as exc:
                            logger.exception(f"Background command review failed for {repo} PR #{pr}: {exc}")

            background_tasks.add_task(async_command_review_dispatcher, repo_name, pr_number, pr_title, installation_id)
            return {
                "status": "accepted",
                "command": "review",
                "repository": repo_name,
                "pr_number": pr_number,
                "installation_id": installation_id,
                "message": f"On-demand review queued for {repo_name} PR #{pr_number}",
            }

        # 3. @hyperion-code-review explain <topic> (also accepts @hyperion, multiline support via re.DOTALL)
        explain_match = re.search(r"@(?:hyperion-code-review|hyperion)\s+explain(?:\s+(.+))?$", comment_body, re.IGNORECASE | re.DOTALL)
        if explain_match:
            cmd_type = "explain"
            cmd_cache_key = f"{repo_name}#{pr_number}#{cmd_type}"
            now = time.time()
            last_cmd_time = _comment_cooldown_cache.get(cmd_cache_key, 0.0)
            if now - last_cmd_time < COMMENT_COOLDOWN_SECONDS:
                remaining = int(COMMENT_COOLDOWN_SECONDS - (now - last_cmd_time))
                logger.warning(f"Cooldown active for '{cmd_type}' on {repo_name} PR #{pr_number} ({remaining}s remaining). Skipping.")
                return JSONResponse(
                    status_code=status.HTTP_200_OK,
                    content={
                        "status": "skipped",
                        "reason": f"Command '{cmd_type}' cooldown active ({remaining}s remaining). Rapid duplicate requests ignored.",
                        "repository": repo_name,
                        "pr_number": pr_number,
                    },
                )
            _comment_cooldown_cache[cmd_cache_key] = now

            raw_query = explain_match.group(1) or "Explain the findings and recommendations on this pull request."
            query = re.sub(r"[\r\n\t]+", " ", raw_query).strip()[:500]
            if not query:
                query = "Explain the findings and recommendations on this pull request."

            logger.info(f"Received '@hyperion-code-review explain' from {sender_login} on {repo_name} PR #{pr_number}: {query}")

            async def async_command_explain_dispatcher(repo: str, pr: int, q: str, requester: str, inst_id: Optional[int] = None) -> None:
                pr_key = f"{repo}#{pr}"
                pr_lock = get_pr_lock(pr_key)
                async with pr_lock:
                    async with _global_review_semaphore:
                        loop = asyncio.get_running_loop()
                        try:
                            if inst_id is not None:
                                await loop.run_in_executor(_review_executor, process_explain_job, repo, pr, q, requester, inst_id)
                            else:
                                await loop.run_in_executor(_review_executor, process_explain_job, repo, pr, q, requester)
                        except Exception as exc:
                            logger.exception(f"Background explain failed for {repo} PR #{pr}: {exc}")

            background_tasks.add_task(async_command_explain_dispatcher, repo_name, pr_number, query, sender_login, installation_id)
            return {
                "status": "accepted",
                "command": "explain",
                "repository": repo_name,
                "pr_number": pr_number,
                "installation_id": installation_id,
                "message": f"Explanation job queued for {repo_name} PR #{pr_number}",
            }

        # Unrecognized @hyperion-code-review command or general mention
        if "@hyperion-code-review" in comment_body.lower() or "@hyperion" in comment_body.lower():
            return JSONResponse(
                status_code=status.HTTP_200_OK,
                content={
                    "status": "ignored",
                    "reason": "Unrecognized @hyperion-code-review command. Supported: @hyperion-code-review apply-fixes, @hyperion-code-review review, @hyperion-code-review explain <query>",
                },
            )

        return JSONResponse(
            status_code=status.HTTP_200_OK,
            content={"status": "ignored", "reason": "Comment does not mention @hyperion-code-review."},
        )

    # 3. Handle non-PR events
    if x_github_event != "pull_request":
        logger.info(f"Ignored event type: {x_github_event}")
        return JSONResponse(
            status_code=status.HTTP_200_OK,
            content={"status": "ignored", "reason": f"Event '{x_github_event}' is not monitored."},
        )

    # 4. Parse payload
    try:
        payload = await request.json()
    except Exception as exc:
        logger.error(f"Failed to parse JSON body: {exc}")
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid JSON payload.")

    action = payload.get("action")

    # Anti-loop protection: if the PR description/body was edited, skip to avoid review loops
    if action == "edited" and payload.get("changes", {}).get("body"):
        pr_num = payload.get("pull_request", {}).get("number")
        logger.info(f"Skipping 'edited/body' event for PR #{pr_num} to prevent review loop.")
        return JSONResponse(
            status_code=status.HTTP_200_OK,
            content={"status": "ignored", "reason": "PR body edit event skipped to prevent review loop."},
        )

    allowed_actions = {"opened", "synchronize", "reopened"}

    if action not in allowed_actions:
        logger.info(f"Ignored pull_request action: '{action}'. Only {allowed_actions} are reviewed.")
        return JSONResponse(
            status_code=status.HTTP_200_OK,
            content={"status": "ignored", "reason": f"Action '{action}' does not trigger a code review."},
        )

    # 5. Extract PR metadata
    repo_info = payload.get("repository", {})
    repo_name = repo_info.get("full_name")
    pr_data = payload.get("pull_request", {})
    pr_number = pr_data.get("number")
    pr_title = pr_data.get("title", "Untitled PR")
    sender_info = payload.get("sender", {})
    sender_login = sender_info.get("login", "")
    installation_info = payload.get("installation", {})
    installation_id = installation_info.get("id") if isinstance(installation_info, dict) else None

    if not repo_name or not pr_number:
        logger.error("Missing repository or pull_request data in payload.")
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Payload missing repository full_name or pull_request number.",
        )

    # 5.1 Strict Repository Identifier Validation (Prevent SSRF / Path Traversal)
    if not validate_repo_name(repo_name):
        logger.warning(f"Rejected payload: invalid repository format '{repo_name}'.")
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid repository identifier '{repo_name}'. Expected 'owner/repo' format.",
        )

    # 6. Anti-loop protection: ignore PR updates from bot accounts if applicable
    if sender_login.endswith("[bot]"):
        logger.info(f"Skipping PR #{pr_number} action '{action}' triggered by bot '{sender_login}'.")
        return JSONResponse(
            status_code=status.HTTP_200_OK,
            content={"status": "ignored", "reason": f"Bot triggered event by '{sender_login}' ignored."},
        )

    # 7. Cooldown / Rate Limiting Deduplication (SHA-aware)
    head_sha = pr_data.get("head", {}).get("sha") or payload.get("after") or ""
    cache_key = f"{repo_name}#{pr_number}"
    current_time = time.time()
    last_processed = _pr_cooldown_cache.get(cache_key, 0.0)
    last_sha = _pr_last_reviewed_sha.get(cache_key)

    # A commit is genuinely new if head_sha is provided, a previous SHA was recorded,
    # and the new head_sha differs from the previous one.
    is_new_commit = bool(head_sha and last_sha and head_sha != last_sha)

    # Cooldown applies only if this is NOT a new commit (i.e. identical commit repeated or SHA unavailable)
    if not is_new_commit and (current_time - last_processed < COOLDOWN_SECONDS):
        remaining = int(COOLDOWN_SECONDS - (current_time - last_processed))
        logger.warning(
            f"Cooldown active for {cache_key} (commit: {head_sha[:8] if head_sha else 'unknown'}). "
            f"Remaining: {remaining}s. Skipping duplicate review."
        )
        return JSONResponse(
            status_code=status.HTTP_200_OK,
            content={
                "status": "skipped",
                "reason": f"Cooldown active ({remaining}s remaining). Rapid duplicate push ignored.",
                "pr": pr_number,
                "repo": repo_name,
                "head_sha": head_sha,
            },
        )

    # Update cooldown timestamp and track the current target SHA
    _pr_cooldown_cache[cache_key] = current_time
    if head_sha:
        _pr_last_reviewed_sha.set(cache_key, head_sha)
        _pr_target_sha.set(cache_key, head_sha)

    # 8. Queue async review task in dedicated bounded ThreadPoolExecutor (<100ms response)
    async def async_review_dispatcher(
        repo: str, pr: int, title: str, inst_id: Optional[int] = None, target_sha: Optional[str] = None
    ) -> None:
        """Executes review pipeline: serialized per PR using dictionary-based Lock and bounded by Semaphore(3)."""
        pr_key = f"{repo}#{pr}"
        pr_lock = get_pr_lock(pr_key)

        async with pr_lock:
            # Check if superseded by a newer commit pushed while waiting in queue
            if target_sha:
                latest_target = _pr_target_sha.get(pr_key)
                if latest_target and latest_target != target_sha:
                    logger.info(
                        f"Skipping superseded review for {pr_key} at commit {target_sha[:8]} "
                        f"(superseded by {latest_target[:8]})."
                    )
                    return

            async with _global_review_semaphore:
                loop = asyncio.get_running_loop()
                try:
                    if inst_id is not None:
                        await loop.run_in_executor(_review_executor, process_pr_review_job, repo, pr, title, inst_id)
                    else:
                        await loop.run_in_executor(_review_executor, process_pr_review_job, repo, pr, title)
                except Exception as exc:
                    logger.exception(f"Background review failed for {repo} PR #{pr}: {exc}")

    background_tasks.add_task(async_review_dispatcher, repo_name, pr_number, pr_title, installation_id, head_sha)
    logger.info(
        f"Queued background review job for {repo_name} PR #{pr_number} "
        f"(installation_id={installation_id}, sha={head_sha[:8] if head_sha else 'unknown'})"
    )

    return {
        "status": "accepted",
        "action": action,
        "repository": repo_name,
        "pr_number": pr_number,
        "installation_id": installation_id,
        "message": f"PR Review queued for {repo_name} #{pr_number}",
    }


def start_server():
    """Runs the webhook server using uvicorn."""
    logger.info(f"Starting Webhook Server on {SERVER_HOST}:{SERVER_PORT}...")
    uvicorn.run(
        "src.pr_review_crew.webhook_server:app",
        host=SERVER_HOST,
        port=SERVER_PORT,
        reload=False,
    )


if __name__ == "__main__":
    start_server()
