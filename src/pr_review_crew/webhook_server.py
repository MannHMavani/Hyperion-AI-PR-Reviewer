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

# Ensure project root is in sys.path regardless of working directory
PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from dotenv import load_dotenv
load_dotenv(PROJECT_ROOT / ".env")

from fastapi import FastAPI, Request, HTTPException, BackgroundTasks, Header, status
from fastapi.responses import JSONResponse
import uvicorn

from src.pr_review_crew.crew import PRReviewCrew
from src.pr_review_crew.tools.github_diff_tool import GitHubPRDiffTool, PostGitHubCommentTool
from src.pr_review_crew.schemas import PullRequestReviewOutput
from src.pr_review_crew.main import format_markdown_review

# Configure structured logging
logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s [%(levelname)s] [%(name)s]: %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger("pr_review_webhook")

# Initialize FastAPI application
app = FastAPI(
    title="Automated PR Review Crew Webhook Service",
    description="Production-grade webhook receiver for automated PR code reviews using CrewAI.",
    version="1.0.0",
)

from collections import OrderedDict
import re
import asyncio
from concurrent.futures import ThreadPoolExecutor

# Configuration settings
WEBHOOK_SECRET = os.getenv("GITHUB_WEBHOOK_SECRET", "")
COOLDOWN_SECONDS = int(os.getenv("WEBHOOK_COOLDOWN_SECONDS", "180"))  # 3-minute cooldown default
MAX_BODY_SIZE = 1024 * 1024  # 1 MiB payload limit to prevent memory exhaustion DoS
MAX_CONCURRENT_REVIEWS = int(os.getenv("MAX_CONCURRENT_REVIEWS", "3"))  # Bounded concurrency
SERVER_PORT = int(os.getenv("PORT", "8000"))
SERVER_HOST = os.getenv("HOST", "0.0.0.0")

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
REPO_NAME_PATTERN = re.compile(r"^[a-zA-Z0-9_.\-]+/[a-zA-Z0-9_.\-]+$")


def validate_repo_name(repo_name: str) -> bool:
    """Validates that repository matches GitHub's 'owner/repo' format."""
    return bool(repo_name and REPO_NAME_PATTERN.match(repo_name))


class BoundedTTLCache:
    """
    O(1) bounded in-memory cache with chronological TTL expiration using OrderedDict.
    Enforces maxsize and instant O(1) eviction of the oldest entries, avoiding O(N) dict scans.
    """
    def __init__(self, maxsize: int = 1000, ttl: int = 180):
        self.maxsize = maxsize
        self.ttl = ttl
        self._cache: OrderedDict[str, float] = OrderedDict()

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
        if key in self._cache:
            del self._cache[key]
        elif len(self._cache) >= self.maxsize:
            self._cache.popitem(last=False)  # O(1) eviction of the oldest entry
        self._cache[key] = val

    def __getitem__(self, key: str) -> float:
        return self._cache[key]

    def __setitem__(self, key: str, value: float) -> None:
        self.set(key, value)

    def __len__(self) -> int:
        self._evict_expired(time.time())
        return len(self._cache)

    def clear(self) -> None:
        self._cache.clear()


# Bounded in-memory cooldown cache (max 1000 PRs, 3-minute TTL)
_pr_cooldown_cache = BoundedTTLCache(maxsize=1000, ttl=COOLDOWN_SECONDS)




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


async def run_crew_kickoff_in_executor(crew_instance: Any, inputs: dict) -> Any:
    """
    Wraps all CrewAI kickoff calls in a ThreadPoolExecutor using loop.run_in_executor
    to prevent event-loop blocking.
    """
    loop = asyncio.get_running_loop()
    return await loop.run_in_executor(_review_executor, crew_instance.kickoff, inputs)


def process_pr_review_job(repo_name: str, pr_number: int, pr_title: str) -> None:
    """
    Background worker task:
    1. Posts an initial 'review in progress' comment to the PR.
    2. Fetches PR unified diff via PyGithub.
    3. Runs the multi-agent PRReviewCrew pipeline.
    4. Formats Pydantic review output into GitHub Markdown.
    5. Edits the initial comment in-place with the comprehensive review.
    """
    logger.info(f"▶️ Starting automated review job for {repo_name} PR #{pr_number}: '{pr_title}'")
    comment_tool = PostGitHubCommentTool()
    comment_id = comment_tool.post_initial_review_comment(repo_name, pr_number)
    if comment_id and isinstance(comment_id, int):
        logger.info(f"Posted initial in-progress comment (ID: {comment_id}) on {repo_name} PR #{pr_number}")
    else:
        logger.warning(f"Could not post initial in-progress comment on {repo_name} PR #{pr_number} (comment_id={comment_id})")

    try:
        # Step 1: Fetch PR unified diff
        diff_tool = GitHubPRDiffTool()
        diff_content = diff_tool._run(repo_name=repo_name, pr_number=pr_number)

        if not diff_content or diff_content.startswith("Error"):
            logger.error(f"Failed to fetch diff for {repo_name} PR #{pr_number}: {diff_content}")
            if comment_id and isinstance(comment_id, int):
                comment_tool.update_review_comment(
                    repo_name, pr_number, comment_id, f"## ⚡ Hyperion · AI Code Review\n\n❌ **Analysis aborted:** {diff_content}"
                )
            return

        logger.info(f"Successfully retrieved diff for {repo_name} PR #{pr_number} ({len(diff_content)} bytes)")

        # Step 2: Run PRReviewCrew orchestration
        crew_runner = PRReviewCrew()
        crew_result = crew_runner.crew().kickoff(inputs={"diff_content": diff_content})

        # Step 3: Format review output
        pydantic_output = getattr(crew_result, "pydantic", None)
        pr_identifier = f"{repo_name} PR #{pr_number}"

        if isinstance(pydantic_output, PullRequestReviewOutput):
            review_markdown = format_markdown_review(pydantic_output, pr_identifier)
        else:
            review_markdown = str(crew_result)

        # Step 4: Edit initial comment in-place with final review (or post new if none existed)
        if comment_id and isinstance(comment_id, int):
            post_response = comment_tool.update_review_comment(
                repo_name=repo_name,
                pr_number=pr_number,
                comment_id=comment_id,
                review_body=review_markdown,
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

    except Exception as exc:
        logger.exception(f"❌ Error during PR review execution for {repo_name} PR #{pr_number}: {exc}")
        if comment_id and isinstance(comment_id, int):
            try:
                failure_body = (
                    f"## ⚡ Hyperion · AI Code Review\n\n"
                    f"⚠️ *An error occurred while analyzing this pull request.*\n\n"
                    f"**Details:** Internal review pipeline failure. Please check logs."
                )
                comment_tool.update_review_comment(repo_name, pr_number, comment_id, failure_body)
            except Exception:
                pass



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
    return {
        "status": "healthy" if (secret_configured and token_configured) else "degraded",
        "webhook_secret_set": secret_configured,
        "github_token_set": token_configured,
        "cooldown_seconds": COOLDOWN_SECONDS,
        "active_cooldowns_tracked": len(_pr_cooldown_cache),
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
    # 0. Payload Size Protection (Reject bodies > 1 MiB)
    content_length = request.headers.get("Content-Length")
    if content_length and int(content_length) > MAX_BODY_SIZE:
        logger.warning(f"Payload rejected: Content-Length ({content_length}) exceeds {MAX_BODY_SIZE} bytes.")
        raise HTTPException(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            detail="Payload size exceeds 1 MiB limit.",
        )

    raw_body = await request.body()
    if len(raw_body) > MAX_BODY_SIZE:
        logger.warning(f"Payload rejected: body length ({len(raw_body)}) exceeds {MAX_BODY_SIZE} bytes.")
        raise HTTPException(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            detail="Payload size exceeds 1 MiB limit.",
        )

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

    # 7. Cooldown / Rate Limiting Deduplication
    cache_key = f"{repo_name}#{pr_number}"
    current_time = time.time()
    last_processed = _pr_cooldown_cache.get(cache_key, 0)

    if current_time - last_processed < COOLDOWN_SECONDS:
        remaining = int(COOLDOWN_SECONDS - (current_time - last_processed))
        logger.warning(f"Cooldown active for {cache_key}. Remaining: {remaining}s. Skipping duplicate review.")
        return JSONResponse(
            status_code=status.HTTP_200_OK,
            content={
                "status": "skipped",
                "reason": f"Cooldown active ({remaining}s remaining). Rapid duplicate push ignored.",
                "pr": pr_number,
                "repo": repo_name,
            },
        )

    # Update cooldown timestamp
    _pr_cooldown_cache[cache_key] = current_time

    # 8. Queue async review task in dedicated bounded ThreadPoolExecutor (<100ms response)
    async def async_review_dispatcher(repo: str, pr: int, title: str) -> None:
        """Executes review pipeline: serialized per PR using dictionary-based Lock and bounded by Semaphore(3)."""
        pr_key = f"{repo}#{pr}"
        pr_lock = get_pr_lock(pr_key)

        async with pr_lock:
            async with _global_review_semaphore:
                loop = asyncio.get_running_loop()
                try:
                    await loop.run_in_executor(_review_executor, process_pr_review_job, repo, pr, title)
                except Exception as exc:
                    logger.exception(f"Background review failed for {repo} PR #{pr}: {exc}")

    background_tasks.add_task(async_review_dispatcher, repo_name, pr_number, pr_title)
    logger.info(f"Queued background review job for {repo_name} PR #{pr_number}")

    return {
        "status": "accepted",
        "action": action,
        "repository": repo_name,
        "pr_number": pr_number,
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
