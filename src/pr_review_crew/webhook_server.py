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
from fastapi.responses import JSONResponse, HTMLResponse
from pydantic import BaseModel
from datetime import datetime, timezone
import uvicorn

from src.pr_review_crew.crew import PRReviewCrew
from src.pr_review_crew.tools.github_diff_tool import (
    GitHubPRDiffTool,
    PostGitHubCommentTool,
    build_inline_comments,
    parse_valid_diff_lines,
)
from src.pr_review_crew.auth.github_app import app_auth_manager
from src.pr_review_crew.schemas import PullRequestReviewOutput, PRDiffMetadata
from src.pr_review_crew.main import format_markdown_review
from src.pr_review_crew.audit_store import audit_store, AuditRecord
from src.pr_review_crew.dashboard import get_dashboard_html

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
    # Startup Background Hydration from GitHub API (Zero Database)
    asyncio.create_task(audit_store.sync_recent_github_reviews_async())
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
            progress.update_step(1, "✅", "Security audit complete")
            progress.update_step(2, "🔄", "Performance Optimizer evaluating async I/O & query cascades...")

        def on_perf_done(task_output):
            progress.update_step(2, "✅", "Performance audit complete")
            progress.update_step(3, "🔄", "Principal Architect synthesizing final review...")

        crew_runner.security_callback = on_security_done
        crew_runner.performance_callback = on_perf_done

        crew_result = crew_runner.crew().kickoff(inputs={"diff_content": diff_content})
        diff_meta.execution_duration_sec = time.perf_counter() - start_time

        # Step 3: Format review output with audit telemetry
        pydantic_output = getattr(crew_result, "pydantic", None)
        pr_identifier = f"{repo_name} PR #{pr_number}"

        if isinstance(pydantic_output, PullRequestReviewOutput):
            review_markdown = format_markdown_review(pydantic_output, pr_identifier, diff_metadata=diff_meta)
            # Record in-memory audit stats (Zero Database)
            audit_store.add_record(
                AuditRecord(
                    id=f"{repo_name}#{pr_number}",
                    repo_name=repo_name,
                    pr_number=pr_number,
                    pr_title=pr_title,
                    merge_recommendation=pydantic_output.merge_recommendation,
                    security_score=pydantic_output.security_score,
                    performance_score=pydantic_output.performance_score,
                    confidence_score=pydantic_output.confidence_score,
                    issues_count=len(pydantic_output.issues),
                    pr_summary=pydantic_output.pr_summary,
                    created_at=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
                    duration_sec=diff_meta.execution_duration_sec,
                    changed_files_count=diff_meta.changed_files_count,
                    total_additions=diff_meta.total_additions,
                    total_deletions=diff_meta.total_deletions,
                    html_url=f"https://github.com/{repo_name}/pull/{pr_number}",
                    raw_markdown=review_markdown,
                )
            )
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

        # Step 5: If there are line-specific issues, submit inline annotations via GitHub Reviews API
        if isinstance(pydantic_output, PullRequestReviewOutput) and pydantic_output.issues:
            valid_diff_lines = parse_valid_diff_lines(diff_content) if diff_content else None
            inline_comments = build_inline_comments(pydantic_output.issues, valid_diff_lines=valid_diff_lines)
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


def generate_patched_file_content(file_path: str, original_content: str, issues: list) -> str:
    """
    Synthesizes the updated file content by applying suggested fixes to the original file.
    Validates Python files with AST parsing before returning.
    """
    from crewai import LLM
    issues_desc = "\n".join([
        f"- Line {getattr(i, 'line_number', '?')}: {getattr(i, 'title', '')}\n  Suggested fix:\n{getattr(i, 'suggested_fix', '')}"
        for i in issues
    ])
    prompt = (
        f"You are Hyperion's automated code refactoring engine.\n"
        f"Apply the following security and performance fixes to the file '{file_path}'.\n\n"
        f"### ISSUES & SUGGESTED FIXES:\n{issues_desc}\n\n"
        f"### ORIGINAL FILE CONTENT:\n```\n{original_content}\n```\n\n"
        f"CRITICAL RULES:\n"
        f"1. Return the COMPLETE, ENTIRE updated file content with the fixes cleanly incorporated.\n"
        f"2. Preserve all existing unaffected code, functions, comments, and structure.\n"
        f"3. Ensure the code is syntactically valid and has no compile or syntax errors.\n"
        f"4. Do NOT wrap your response in markdown code blocks or backticks. Output ONLY the raw file content."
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
    """
    clean = source_file_path.strip().replace("\\", "/")
    parts = clean.split("/")
    filename = parts[-1]
    name_without_ext, ext = os.path.splitext(filename)
    ext_lower = ext.lower()

    if ext_lower not in {".py", ".js", ".ts", ".jsx", ".tsx", ".go"}:
        return None

    if "test" in filename.lower() or "tests" in parts or "spec" in filename.lower():
        return None

    if ext_lower == ".py":
        return f"tests/test_autofix_{name_without_ext}.py"
    elif ext_lower in {".js", ".ts", ".jsx", ".tsx"}:
        return f"tests/test_autofix_{name_without_ext}.test{ext_lower}"
    elif ext_lower == ".go":
        return f"{os.path.dirname(clean)}/{name_without_ext}_autofix_test.go" if os.path.dirname(clean) else f"{name_without_ext}_autofix_test.go"

    return None


def generate_companion_unit_test(
    file_path: str,
    original_content: str,
    patched_content: str,
    issues: list,
    existing_test_content: Optional[str] = None,
) -> Optional[str]:
    """
    Generates or updates a focused companion unit test suite verifying the fixes applied to file_path.
    Validates Python test files with AST parsing to guarantee zero syntax errors.
    """
    from crewai import LLM
    issues_summary = "\n".join([
        f"- Line {getattr(i, 'line_number', '?')}: [{getattr(i, 'severity', 'HIGH')}] {getattr(i, 'title', '')}\n"
        f"  Impact: {getattr(i, 'exploit_or_impact', '')}\n"
        f"  Suggested Fix:\n{getattr(i, 'suggested_fix', '')}"
        for i in issues
    ])

    prompt = (
        f"You are Hyperion's automated QA & Security Verification Engine.\n"
        f"A code patch was just applied to '{file_path}' to remediate the following security/performance issues:\n\n"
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
            f"1. VULNERABILITY REPRODUCTION & REGRESSION ASSERTION: Include test cases specifically asserting that the vulnerability/bottleneck is neutralized (e.g., malicious inputs like SQLi, SSRF, path traversal '../', or bad bounds are safely rejected or handled).\n"
            f"2. HAPPY-PATH INVARIANT: Assert that legitimate, valid inputs continue to function as expected without regression.\n"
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
            import ast
            try:
                ast.parse(test_code)
            except SyntaxError as e:
                logger.warning(f"Generated companion test for {file_path} failed AST check: {e}")
                return None
        return test_code
    except Exception as exc:
        logger.exception(f"Failed to generate companion test for {file_path}: {exc}")
        return None


def process_explain_job(repo_name: str, pr_number: int, query: str, requester: str, installation_id: Optional[int] = None) -> None:
    """Answers developer questions about the PR review findings using LLM."""
    auth_token = app_auth_manager.get_active_token(installation_id)
    logger.info(f"💡 Processing @hyperion explain for {repo_name} PR #{pr_number} by @{requester}: '{query}'")
    comment_tool = PostGitHubCommentTool(auth_token=auth_token)
    diff_tool = GitHubPRDiffTool(auth_token=auth_token)
    diff_content = diff_tool._run(repo_name=repo_name, pr_number=pr_number)

    prompt = (
        f"You are Hyperion, an expert Principal Security & Architecture Reviewer.\n"
        f"A developer (@{requester}) asked on PR #{pr_number}: '{query}'\n\n"
        f"Here is the pull request diff for context:\n{diff_content[:10000]}\n\n"
        f"Provide a helpful, concise, constructive response answering their question. "
        f"Explain the technical reasoning clearly and provide actionable recommendations. "
        f"Keep the response under 3-4 paragraphs. Use markdown formatting with code examples if helpful."
    )
    try:
        from crewai import LLM
        model_name = os.getenv("SYNTH_AGENT_MODEL", "gemini/gemini-2.5-flash")
        llm = LLM(model=model_name)
        explanation = llm.call(prompt)
        reply_body = (
            f"## ⚡ Hyperion Code Review · Q&A\n\n"
            f"@{requester} asked: *\"{query}\"*\n\n"
            f"---\n\n"
            f"{explanation}"
        )
        comment_tool._run(repo_name=repo_name, pr_number=pr_number, comment_body=reply_body)
        logger.info(f"Posted explanation reply on {repo_name} PR #{pr_number}")
    except Exception as exc:
        logger.exception(f"Failed to generate explanation for {repo_name} PR #{pr_number}: {exc}")


def process_autofix_job(repo_name: str, pr_number: int, requester: str, installation_id: Optional[int] = None) -> None:
    """
    Applies recommended code fixes directly to the PR's current feature branch (head.ref).
    Does NOT open a new PR. Commits directly to the existing PR branch, accompanied by companion unit tests.
    """
    auth_token = app_auth_manager.get_active_token(installation_id)
    logger.info(f"🛠️ Starting Auto-Fix job for {repo_name} PR #{pr_number} requested by @{requester}")
    comment_tool = PostGitHubCommentTool(auth_token=auth_token)

    # 1. Fetch PR details (branch name, repo)
    pr_details = comment_tool.get_pr_details(repo_name, pr_number)
    if not pr_details:
        comment_tool._run(
            repo_name=repo_name,
            pr_number=pr_number,
            comment_body="## ⚡ Hyperion Code Review · Auto-Fix\n\n❌ **Failed to retrieve PR branch details.** Cannot apply fixes.",
        )
        return

    head_ref = pr_details.get("head_ref")
    head_repo = pr_details.get("head_repo", repo_name)

    # 2. Safety check: prevent committing directly to protected branches
    if head_ref in {"main", "master", "develop", "production"}:
        comment_tool._run(
            repo_name=repo_name,
            pr_number=pr_number,
            comment_body=f"## ⚡ Hyperion Code Review · Auto-Fix\n\n⚠️ **Refusing direct commit:** The PR branch `{head_ref}` is a protected branch.",
        )
        return

    # 3. Post initial in-progress comment
    status_comment_id = comment_tool.post_initial_review_comment(repo_name, pr_number)

    try:
        # 4. Fetch PR diff & run review crew to discover findings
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

        # 5. Group issues by file_path
        issues_by_file: Dict[str, list] = {}
        for issue in pydantic_output.issues:
            if issue.file_path and issue.suggested_fix:
                issues_by_file.setdefault(issue.file_path, []).append(issue)

        if not issues_by_file:
            msg = f"## ⚡ Hyperion Code Review · Auto-Fix\n\n⚠️ **No code replacements available in review findings.**"
            if status_comment_id and isinstance(status_comment_id, int):
                comment_tool.update_review_comment(repo_name, pr_number, status_comment_id, msg)
            else:
                comment_tool._run(repo_name, pr_number, msg)
            return

        # 6. For each file, fetch current content from GitHub, generate patch, and commit directly to head_ref
        committed_files = []
        for file_path, issues in issues_by_file.items():
            file_data = comment_tool.get_file_content_and_sha(head_repo, file_path, head_ref)
            if not file_data:
                logger.warning(f"Could not fetch {file_path} from {head_repo}@{head_ref}")
                continue

            original_content, blob_sha = file_data
            updated_content = generate_patched_file_content(file_path, original_content, issues)

            if updated_content == original_content:
                logger.info(f"No changes generated for {file_path}")
                continue

            commit_res = comment_tool.commit_file_to_branch(
                repo_name=head_repo,
                branch=head_ref,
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
                    existing_test_data = comment_tool.get_file_content_and_sha(head_repo, test_file_path, head_ref)
                    existing_test_content = existing_test_data[0] if existing_test_data else None
                    existing_test_sha = existing_test_data[1] if existing_test_data else None

                    companion_test_code = generate_companion_unit_test(
                        file_path=file_path,
                        original_content=original_content,
                        patched_content=updated_content,
                        issues=issues,
                        existing_test_content=existing_test_content,
                    )

                    if companion_test_code:
                        test_commit_res = comment_tool.commit_file_to_branch(
                            repo_name=head_repo,
                            branch=head_ref,
                            file_path=test_file_path,
                            new_content=companion_test_code,
                            blob_sha=existing_test_sha,
                            message=f"test(hyperion): add companion regression tests for {file_path}",
                        )
                        if test_commit_res.get("success"):
                            committed_files.append((test_file_path, test_commit_res.get("commit_sha", "")[:7], "Companion Test 🧪"))

        # 7. Post final confirmation comment
        if committed_files:
            summary_lines = "\n".join([f"- `{f}` (commit: `{sha}`) — *{role}*" for f, sha, role in committed_files])
            final_body = (
                f"## ⚡ Hyperion Code Review · Fixes & Companion Tests Applied\n\n"
                f"✅ **Successfully committed fixes directly to branch `{head_ref}`!**\n\n"
                f"### 🛠️ Updated Files & Test Suites:\n"
                f"{summary_lines}\n\n"
                f"> 💡 *The pull request diff and automated CI tests have been updated with these companion verification tests.*"
            )
        else:
            final_body = f"## ⚡ Hyperion Code Review · Auto-Fix\n\n❌ **Could not apply fixes.** Files could not be updated on `{head_ref}`."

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



class SandboxReviewRequest(BaseModel):
    diff_content: str


@app.get("/", summary="Root Health Status")
async def root():
    return {
        "service": "PR Review Crew Webhook Service",
        "status": "online",
        "dashboard_url": "/dashboard",
        "docs_url": "/docs",
        "health_url": "/health",
    }


@app.get("/dashboard", summary="Hyperion Web Dashboard", response_class=HTMLResponse)
async def dashboard_page():
    """Serves the standalone Hyperion Web Dashboard UI."""
    return HTMLResponse(content=get_dashboard_html(), status_code=200)


@app.get("/api/dashboard/stats", summary="Dashboard KPI Metrics & History")
async def dashboard_stats():
    """Returns in-memory KPI metrics and chronological audit feed (Zero Database)."""
    return {
        "stats": audit_store.get_stats(),
        "reviews": [r.model_dump() for r in audit_store.get_all()],
    }


@app.post("/api/dashboard/sync", summary="Trigger On-Demand GitHub Review Sync")
async def dashboard_sync():
    """Pulls recent Hyperion review comments from GitHub into the in-memory ring buffer."""
    synced = await audit_store.sync_recent_github_reviews_async()
    return {
        "status": "success",
        "synced_count": synced,
        "stats": audit_store.get_stats(),
    }


@app.post("/api/dashboard/sandbox", summary="Run Sandbox Diff Review")
async def dashboard_sandbox(payload: SandboxReviewRequest):
    """Executes the 3-agent crew directly on a user-submitted unified diff from the dashboard."""
    if not payload.diff_content.strip():
        raise HTTPException(status_code=400, detail="Empty git diff provided.")

    start_time = time.perf_counter()
    crew_runner = PRReviewCrew()
    crew_result = await run_crew_kickoff_in_executor(crew_runner.crew(), {"diff_content": payload.diff_content})
    duration = time.perf_counter() - start_time

    pydantic_out = getattr(crew_result, "pydantic", None)
    if isinstance(pydantic_out, PullRequestReviewOutput):
        rec = AuditRecord(
            id=f"sandbox#{int(time.time())}",
            repo_name="sandbox/local-diff",
            pr_number=0,
            pr_title="Sandbox Interactive Review",
            merge_recommendation=pydantic_out.merge_recommendation,
            security_score=pydantic_out.security_score,
            performance_score=pydantic_out.performance_score,
            confidence_score=pydantic_out.confidence_score,
            issues_count=len(pydantic_out.issues),
            pr_summary=pydantic_out.pr_summary,
            duration_sec=duration,
            html_url=None,
            raw_markdown=str(crew_result),
        )
        audit_store.add_record(rec)
        return {"status": "success", "review": pydantic_out.model_dump()}

    return {"status": "error", "detail": str(crew_result)}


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

    # 2.1 Handle 'issue_comment' event for @hyperion commands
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

        # Check authorization: user must be collaborator, member, owner, or author
        allowed_roles = {"OWNER", "MEMBER", "COLLABORATOR", "CONTRIBUTOR", "FIRST_TIME_CONTRIBUTOR"}
        if author_association not in allowed_roles:
            logger.warning(f"Unauthorized @hyperion command attempt by '{sender_login}' (role: {author_association})")
            return JSONResponse(
                status_code=status.HTTP_403_FORBIDDEN,
                content={"status": "rejected", "reason": f"User '{sender_login}' is not authorized to execute bot commands."},
            )

        # Command matching:
        # 1. @hyperion apply-fixes
        if re.search(r"@hyperion\s+apply-fixes\b", comment_body, re.I):
            logger.info(f"Received '@hyperion apply-fixes' command from {sender_login} on {repo_name} PR #{pr_number}")
            if installation_id is not None:
                background_tasks.add_task(process_autofix_job, repo_name, pr_number, sender_login, installation_id)
            else:
                background_tasks.add_task(process_autofix_job, repo_name, pr_number, sender_login)
            return {
                "status": "accepted",
                "command": "apply-fixes",
                "repository": repo_name,
                "pr_number": pr_number,
                "installation_id": installation_id,
                "message": f"Auto-fix job queued for {repo_name} PR #{pr_number}",
            }

        # 2. @hyperion review / re-review
        elif re.search(r"@hyperion\s+(?:review|re-review)\b", comment_body, re.I):
            logger.info(f"Received '@hyperion review' command from {sender_login} on {repo_name} PR #{pr_number}")
            cache_key = f"{repo_name}#{pr_number}"
            if cache_key in _pr_cooldown_cache:
                del _pr_cooldown_cache[cache_key]

            pr_title = issue_data.get("title", f"PR #{pr_number}")

            async def async_command_review_dispatcher(repo: str, pr: int, title: str, inst_id: Optional[int] = None) -> None:
                pr_key = f"{repo}#{pr}"
                pr_lock = get_pr_lock(pr_key)
                async with pr_lock:
                    async with _global_review_semaphore:
                        loop = asyncio.get_running_loop()
                        if inst_id is not None:
                            await loop.run_in_executor(_review_executor, process_pr_review_job, repo, pr, title, inst_id)
                        else:
                            await loop.run_in_executor(_review_executor, process_pr_review_job, repo, pr, title)

            background_tasks.add_task(async_command_review_dispatcher, repo_name, pr_number, pr_title, installation_id)
            return {
                "status": "accepted",
                "command": "review",
                "repository": repo_name,
                "pr_number": pr_number,
                "installation_id": installation_id,
                "message": f"On-demand review queued for {repo_name} PR #{pr_number}",
            }

        # 3. @hyperion explain <topic>
        explain_match = re.search(r"@hyperion\s+explain(?:\s+(.+))?$", comment_body, re.I)
        if explain_match:
            query = explain_match.group(1) or "Explain the findings and recommendations on this pull request."
            logger.info(f"Received '@hyperion explain' from {sender_login} on {repo_name} PR #{pr_number}: {query}")
            if installation_id is not None:
                background_tasks.add_task(process_explain_job, repo_name, pr_number, query, sender_login, installation_id)
            else:
                background_tasks.add_task(process_explain_job, repo_name, pr_number, query, sender_login)
            return {
                "status": "accepted",
                "command": "explain",
                "repository": repo_name,
                "pr_number": pr_number,
                "installation_id": installation_id,
                "message": f"Explanation job queued for {repo_name} PR #{pr_number}",
            }

        # Unrecognized @hyperion command or general mention
        if "@hyperion" in comment_body.lower():
            return JSONResponse(
                status_code=status.HTTP_200_OK,
                content={
                    "status": "ignored",
                    "reason": "Unrecognized @hyperion command. Supported: @hyperion apply-fixes, @hyperion review, @hyperion explain <query>",
                },
            )

        return JSONResponse(
            status_code=status.HTTP_200_OK,
            content={"status": "ignored", "reason": "Comment does not mention @hyperion."},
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
    async def async_review_dispatcher(repo: str, pr: int, title: str, inst_id: Optional[int] = None) -> None:
        """Executes review pipeline: serialized per PR using dictionary-based Lock and bounded by Semaphore(3)."""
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
                    logger.exception(f"Background review failed for {repo} PR #{pr}: {exc}")

    background_tasks.add_task(async_review_dispatcher, repo_name, pr_number, pr_title, installation_id)
    logger.info(f"Queued background review job for {repo_name} PR #{pr_number} (installation_id={installation_id})")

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
