"""
Unit tests for the FastAPI GitHub Webhook Server.
Tests HMAC-SHA256 signature verification, event routing, cooldown deduplication, and background task dispatch.
"""

import os
import sys
import json
import hmac
import hashlib
import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

# Add project root to sys.path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from src.pr_review_crew.webhook_server import (
    app,
    _pr_cooldown_cache,
    _comment_cooldown_cache,
    _pr_last_reviewed_sha,
    _pr_target_sha,
    BoundedLRUCache,
)

TEST_SECRET = "test_webhook_secret_key_12345"

client = TestClient(app)


@pytest.fixture(autouse=True)
def setup_environment(monkeypatch):
    """Ensure consistent test environment."""
    monkeypatch.setenv("GITHUB_WEBHOOK_SECRET", TEST_SECRET)
    monkeypatch.setattr("src.pr_review_crew.webhook_server.WEBHOOK_SECRET", TEST_SECRET)
    _pr_cooldown_cache.clear()
    _comment_cooldown_cache.clear()
    _pr_last_reviewed_sha.clear()
    _pr_target_sha.clear()


def generate_signature(payload_bytes: bytes, secret: str = TEST_SECRET) -> str:
    """Helper to generate valid X-Hub-Signature-256 header value."""
    digest = hmac.new(secret.encode("utf-8"), payload_bytes, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def test_root_endpoint():
    """Verify root endpoint returns basic service metadata."""
    response = client.get("/")
    assert response.status_code == 200
    data = response.json()
    assert data["service"] == "PR Review Crew Webhook Service"
    assert data["status"] == "online"


def test_health_check_endpoint():
    """Verify health endpoint reports configuration readiness."""
    response = client.get("/health")
    assert response.status_code == 200
    data = response.json()
    assert data["webhook_secret_set"] is True
    assert "cooldown_seconds" in data


def test_webhook_missing_signature():
    """Webhook must reject requests without signature header."""
    payload = {"zen": "Keep it logically awesome."}
    response = client.post(
        "/webhook",
        json=payload,
        headers={"X-GitHub-Event": "ping"},
    )
    assert response.status_code == 401
    assert "Invalid or missing" in response.json()["detail"]


def test_webhook_invalid_signature():
    """Webhook must reject requests with invalid signature header."""
    payload = {"zen": "Keep it logically awesome."}
    response = client.post(
        "/webhook",
        json=payload,
        headers={
            "X-GitHub-Event": "ping",
            "X-Hub-Signature-256": "sha256=invalidhexcode1234567890",
        },
    )
    assert response.status_code == 401


def test_webhook_ping_event():
    """GitHub 'ping' event should be acknowledged with 200 OK."""
    payload = {"zen": "Keep it logically awesome.", "hook_id": 999}
    body = json.dumps(payload).encode("utf-8")
    sig = generate_signature(body)

    response = client.post(
        "/webhook",
        content=body,
        headers={
            "Content-Type": "application/json",
            "X-GitHub-Event": "ping",
            "X-Hub-Signature-256": sig,
        },
    )
    assert response.status_code == 200
    assert "Pong" in response.json()["message"]


def test_webhook_ignored_event():
    """Non-PR events (e.g. 'issues', 'push') should be safely ignored."""
    payload = {"action": "created", "issue": {"number": 1}}
    body = json.dumps(payload).encode("utf-8")
    sig = generate_signature(body)

    response = client.post(
        "/webhook",
        content=body,
        headers={
            "Content-Type": "application/json",
            "X-GitHub-Event": "issues",
            "X-Hub-Signature-256": sig,
        },
    )
    assert response.status_code == 200
    assert response.json()["status"] == "ignored"


def test_webhook_ignored_pr_action():
    """Pull request actions other than opened/synchronize/reopened should be ignored."""
    payload = {
        "action": "closed",
        "repository": {"full_name": "mannmavani1/ai-pr-reviewer"},
        "pull_request": {"number": 12, "title": "Close test"},
    }
    body = json.dumps(payload).encode("utf-8")
    sig = generate_signature(body)

    response = client.post(
        "/webhook",
        content=body,
        headers={
            "Content-Type": "application/json",
            "X-GitHub-Event": "pull_request",
            "X-Hub-Signature-256": sig,
        },
    )
    assert response.status_code == 200
    assert response.json()["status"] == "ignored"


def test_webhook_bot_event_skipped():
    """PR events triggered by bots should be ignored to prevent feedback loops."""
    payload = {
        "action": "opened",
        "repository": {"full_name": "mannmavani1/ai-pr-reviewer"},
        "pull_request": {"number": 15, "title": "Dependabot bump"},
        "sender": {"login": "dependabot[bot]"},
    }
    body = json.dumps(payload).encode("utf-8")
    sig = generate_signature(body)

    response = client.post(
        "/webhook",
        content=body,
        headers={
            "Content-Type": "application/json",
            "X-GitHub-Event": "pull_request",
            "X-Hub-Signature-256": sig,
        },
    )
    assert response.status_code == 200
    assert response.json()["status"] == "ignored"


def test_webhook_valid_pr_opened_dispatches_task(monkeypatch):
    """Valid opened PR event returns 202 Accepted and queues background task."""
    called_jobs = []

    def mock_job(repo, pr_num, title):
        called_jobs.append((repo, pr_num, title))

    monkeypatch.setattr("src.pr_review_crew.webhook_server.process_pr_review_job", mock_job)

    payload = {
        "action": "opened",
        "repository": {"full_name": "mannmavani1/ai-pr-reviewer"},
        "pull_request": {"number": 1, "title": "Add feature X"},
        "sender": {"login": "mannmavani1"},
    }
    body = json.dumps(payload).encode("utf-8")
    sig = generate_signature(body)

    response = client.post(
        "/webhook",
        content=body,
        headers={
            "Content-Type": "application/json",
            "X-GitHub-Event": "pull_request",
            "X-Hub-Signature-256": sig,
        },
    )
    assert response.status_code == 202
    data = response.json()
    assert data["status"] == "accepted"
    assert data["pr_number"] == 1
    assert data["repository"] == "mannmavani1/ai-pr-reviewer"
    assert len(called_jobs) == 1
    assert called_jobs[0] == ("mannmavani1/ai-pr-reviewer", 1, "Add feature X")


def test_webhook_cooldown_deduplication(monkeypatch):
    """Rapid duplicate pushes to the same PR are deduplicated by cooldown."""
    called_jobs = []

    def mock_job(repo, pr_num, title):
        called_jobs.append((repo, pr_num, title))

    monkeypatch.setattr("src.pr_review_crew.webhook_server.process_pr_review_job", mock_job)

    payload = {
        "action": "synchronize",
        "repository": {"full_name": "mannmavani1/ai-pr-reviewer"},
        "pull_request": {"number": 2, "title": "Update commit"},
        "sender": {"login": "mannmavani1"},
    }
    body = json.dumps(payload).encode("utf-8")
    sig = generate_signature(body)

    headers = {
        "Content-Type": "application/json",
        "X-GitHub-Event": "pull_request",
        "X-Hub-Signature-256": sig,
    }

    # First attempt: Accepted (202)
    res1 = client.post("/webhook", content=body, headers=headers)
    assert res1.status_code == 202
    assert res1.json()["status"] == "accepted"
    assert len(called_jobs) == 1

    # Second immediate attempt: Skipped due to cooldown (200)
    res2 = client.post("/webhook", content=body, headers=headers)
    assert res2.status_code == 200
    assert res2.json()["status"] == "skipped"
    assert "Cooldown active" in res2.json()["reason"]
    # Background job should still only have run once
    assert len(called_jobs) == 1


def test_webhook_oversized_payload_rejected():
    """Payloads exceeding MAX_BODY_SIZE (1 MiB) must be rejected with 413."""
    oversized_body = b"A" * (1024 * 1024 + 10)  # > 1 MiB
    sig = generate_signature(oversized_body)

    response = client.post(
        "/webhook",
        content=oversized_body,
        headers={
            "Content-Type": "application/json",
            "Content-Length": str(len(oversized_body)),
            "X-GitHub-Event": "pull_request",
            "X-Hub-Signature-256": sig,
        },
    )
    assert response.status_code == 413
    assert "exceeds 1 MiB limit" in response.json()["detail"]


@pytest.mark.anyio
async def test_webhook_chunked_streaming_oversized_payload_rejected():
    """SEC-05: Chunked streaming payload without Content-Length is rejected with 413 without full buffering."""
    from httpx import AsyncClient, ASGITransport

    async def chunk_generator():
        # Yield two 600KB chunks (total 1.2 MB > 1 MiB)
        yield b"X" * (600 * 1024)
        yield b"Y" * (600 * 1024)

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        response = await ac.post(
            "/webhook",
            content=chunk_generator(),
            headers={
                "Content-Type": "application/json",
                "X-GitHub-Event": "pull_request",
                "X-Hub-Signature-256": "sha256=invalid",
            },
        )
    # The size limit check happens BEFORE signature verification, so it aborts with 413
    assert response.status_code == 413
    assert "exceeds 1 MiB limit" in response.json()["detail"]


def test_webhook_invalid_content_length_rejected():
    """SEC-05: Non-numeric or negative Content-Length returns 400 Bad Request."""
    # 1. Non-numeric Content-Length
    res1 = client.post(
        "/webhook",
        content=b"{}",
        headers={
            "Content-Type": "application/json",
            "Content-Length": "not-an-integer",
            "X-GitHub-Event": "pull_request",
        },
    )
    assert res1.status_code == 400
    assert "Content-Length" in res1.json()["detail"]

    # 2. Negative Content-Length
    res2 = client.post(
        "/webhook",
        content=b"{}",
        headers={
            "Content-Type": "application/json",
            "Content-Length": "-50",
            "X-GitHub-Event": "pull_request",
        },
    )
    assert res2.status_code == 400
    assert "cannot be negative" in res2.json()["detail"]


@pytest.mark.anyio
async def test_read_limited_request_body_early_termination():
    """SEC-05: Stream reader terminates immediately and never requests remaining chunks."""
    from starlette.requests import Request
    from src.pr_review_crew.webhook_server import read_limited_request_body

    chunks_yielded = []

    async def mock_receive():
        # First chunk 600 KB
        if len(chunks_yielded) == 0:
            chunks_yielded.append(1)
            return {"type": "http.request", "body": b"A" * 600000, "more_body": True}
        # Second chunk 600 KB (overflows 1 MB)
        elif len(chunks_yielded) == 1:
            chunks_yielded.append(2)
            return {"type": "http.request", "body": b"B" * 600000, "more_body": True}
        # Third chunk should NEVER be reached!
        else:
            chunks_yielded.append(3)
            return {"type": "http.request", "body": b"C" * 600000, "more_body": False}

    scope = {
        "type": "http",
        "method": "POST",
        "path": "/webhook",
        "headers": [],
    }
    mock_request = Request(scope, receive=mock_receive)

    with pytest.raises(HTTPException) as exc_info:
        await read_limited_request_body(mock_request, max_size=1024 * 1024)

    assert exc_info.value.status_code == 413
    assert 3 not in chunks_yielded  # Chunk 3 was never read or requested!


def test_bounded_ttl_cache_eviction():
    """Verify BoundedTTLCache respects maxsize and evicts entries without memory leaks."""
    from src.pr_review_crew.webhook_server import BoundedTTLCache
    cache = BoundedTTLCache(maxsize=3, ttl=10)
    cache.set("pr#1")
    cache.set("pr#2")
    cache.set("pr#3")
    assert len(cache) == 3

    # Adding a 4th entry must evict the oldest entry ("pr#1")
    cache.set("pr#4")
    assert len(cache) == 3
    assert cache.get("pr#1") == 0.0
    assert cache.get("pr#4") > 0.0


def test_webhook_invalid_repo_name_rejected():
    """Malformed or SSRF-probing repository names must be rejected with 400 Bad Request."""
    invalid_payload = {
        "action": "opened",
        "repository": {"full_name": "http://169.254.169.254/evil"},
        "pull_request": {"number": 1, "title": "SSRF test"},
    }
    body = json.dumps(invalid_payload).encode("utf-8")
    sig = generate_signature(body)

    response = client.post(
        "/webhook",
        content=body,
        headers={
            "Content-Type": "application/json",
            "X-GitHub-Event": "pull_request",
            "X-Hub-Signature-256": sig,
        },
    )
    assert response.status_code == 400
    assert "Invalid repository identifier" in response.json()["detail"]


@pytest.mark.anyio
async def test_pr_lock_and_concurrency_semaphore():
    """Verify dictionary-based lock serializes processing per PR and semaphore limits concurrent execution."""
    from src.pr_review_crew.webhook_server import get_pr_lock, _global_review_semaphore

    lock1 = get_pr_lock("octocat/Hello-World#42")
    lock2 = get_pr_lock("octocat/Hello-World#42")
    lock3 = get_pr_lock("octocat/Hello-World#99")

    # Lock identity: same PR gets the exact same Lock object
    assert lock1 is lock2
    assert lock1 is not lock3

    # Semaphore limit: initialized with 3
    assert _global_review_semaphore._value == 3


def test_bounded_lru_cache():
    """Verify BoundedLRUCache respects maxsize, maintains LRU eviction, and handles cache ops."""
    cache = BoundedLRUCache(maxsize=3)
    cache.set("a", "sha_a")
    cache.set("b", "sha_b")
    cache.set("c", "sha_c")
    assert len(cache) == 3
    assert "a" in cache

    # Access "a" to mark it recently used
    _ = cache.get("a")

    # Add 4th item -> should evict "b" (oldest unaccessed item)
    cache.set("d", "sha_d")
    assert len(cache) == 3
    assert "b" not in cache
    assert cache.get("a") == "sha_a"
    assert cache.get("c") == "sha_c"
    assert cache.get("d") == "sha_d"

    # Pop and clear
    assert cache.pop("c") == "sha_c"
    assert len(cache) == 2
    cache.clear()
    assert len(cache) == 0


def test_webhook_synchronize_with_new_commit_bypasses_cooldown(monkeypatch):
    """
    Pushing a new commit SHA to a PR must immediately trigger a review without
    being blocked by the 180s cooldown, while duplicate requests for the same SHA are skipped.
    """
    called_jobs = []

    def mock_job(repo, pr_num, title):
        called_jobs.append((repo, pr_num, title))

    monkeypatch.setattr("src.pr_review_crew.webhook_server.process_pr_review_job", mock_job)

    def make_request(head_sha: str):
        payload = {
            "action": "synchronize",
            "repository": {"full_name": "mannmavani1/MetroPulse"},
            "pull_request": {
                "number": 1,
                "title": "Feature/initial setup",
                "head": {"sha": head_sha},
            },
            "sender": {"login": "mannmavani1"},
        }
        body = json.dumps(payload).encode("utf-8")
        sig = generate_signature(body)
        headers = {
            "Content-Type": "application/json",
            "X-GitHub-Event": "pull_request",
            "X-Hub-Signature-256": sig,
        }
        return client.post("/webhook", content=body, headers=headers)

    # 1. Initial push with commit SHA 'sha_commit_1' -> Accepted (202)
    res1 = make_request("sha_commit_1")
    assert res1.status_code == 202
    assert res1.json()["status"] == "accepted"
    assert len(called_jobs) == 1

    # 2. Duplicate webhook for the exact same 'sha_commit_1' -> Skipped due to cooldown (200)
    res2 = make_request("sha_commit_1")
    assert res2.status_code == 200
    assert res2.json()["status"] == "skipped"
    assert "Cooldown active" in res2.json()["reason"]
    assert len(called_jobs) == 1

    # 3. New commit 'sha_commit_2' pushed within the 180s cooldown window -> Accepted (202)!
    # Must NOT be blocked by cooldown because head_sha has changed.
    res3 = make_request("sha_commit_2")
    assert res3.status_code == 202
    assert res3.json()["status"] == "accepted"
    assert len(called_jobs) == 2

    # 4. Duplicate webhook for 'sha_commit_2' -> Skipped due to cooldown (200)
    res4 = make_request("sha_commit_2")
    assert res4.status_code == 200
    assert res4.json()["status"] == "skipped"
    assert "Cooldown active" in res4.json()["reason"]
    assert len(called_jobs) == 2


def test_progress_tracker_advance_step_and_completed_badge(monkeypatch):
    """Verify PRReviewProgressTracker atomically advances steps and renders a completed audit badge."""
    from src.pr_review_crew.webhook_server import PRReviewProgressTracker

    tracker = PRReviewProgressTracker("mannmavani1/test-repo", 42, comment_id=999, min_interval_sec=0.0)
    posted_bodies = []

    def mock_update(self, repo_name, pr_number, comment_id, review_body):
        posted_bodies.append(review_body)
        return "Success"

    from src.pr_review_crew.tools.github_diff_tool import PostGitHubCommentTool
    monkeypatch.setattr(PostGitHubCommentTool, "update_review_comment", mock_update)

    # Step 0 -> in progress
    tracker.update_step(0, "🔄", "Contacting GitHub API...")
    assert len(posted_bodies) == 1
    assert "🔄 **Fetching PR metadata and git diff hunks — *Contacting GitHub API...***" in posted_bodies[-1]

    # Advance Step 0 to ✅ and Step 1 to 🔄 atomically
    tracker.advance_step(
        completed_idx=0,
        completed_detail="2 files (+10/-2)",
        next_idx=1,
        next_detail="Security Auditor running deep taint analysis...",
    )
    assert len(posted_bodies) == 2
    assert "✅ **Fetching PR metadata and git diff hunks — *2 files (+10/-2)***" in posted_bodies[-1]
    assert "🔄 **Security vulnerability & taint analysis — *Security Auditor running deep taint analysis...***" in posted_bodies[-1]

    # Completed badge formatting
    badge = tracker.render_completed_audit_badge()
    assert "<details>" in badge
    assert "4/4 Steps Completed" in badge
    assert "- ✅ **Fetching PR metadata and git diff hunks" in badge





