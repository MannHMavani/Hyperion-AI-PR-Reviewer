"""
Tests for Hyperion Interactive PR Review Suite (Sprint 3):
- Inline Diff Reviews API & 1-Click Suggestions
- Issue Comment Command Router (@hyperion apply-fixes, @hyperion review, @hyperion explain)
- Direct Branch Commits & Protected Branch Safety Checks
"""

import os
import sys
import json
import hmac
import hashlib
import pytest
from unittest.mock import patch, AsyncMock
from httpx import AsyncClient, ASGITransport

# Add project root to sys.path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from src.pr_review_crew.webhook_server import app, WEBHOOK_SECRET, _pr_cooldown_cache
from src.pr_review_crew.schemas import CodeIssue
from src.pr_review_crew.tools.github_diff_tool import (
    build_inline_comments,
    parse_valid_diff_lines,
    submit_github_pr_review_async,
    commit_file_to_branch_async,
    PostGitHubCommentTool,
)

TEST_SECRET = "test_webhook_secret_key_12345"


def create_signature(body: bytes, secret: str = TEST_SECRET) -> str:
    hash_obj = hmac.new(secret.encode("utf-8"), body, hashlib.sha256)
    return f"sha256={hash_obj.hexdigest()}"


def test_build_inline_comments_with_suggestions():
    """Verify CodeIssue objects are formatted into GitHub review inline comments with ```suggestion blocks."""
    issues = [
        CodeIssue(
            file_path="src/service.py",
            line_number=42,
            category="SECURITY",
            severity="HIGH",
            title="SSRF Vulnerability",
            exploit_or_impact="Allows fetching metadata service.",
            suggested_fix="client = httpx.AsyncClient(transport=PinningTransport())",
        ),
        CodeIssue(
            file_path="src/service.py",
            line_number=None,  # Issue without line number should be skipped from inline
            category="PERFORMANCE",
            severity="LOW",
            title="General cleanup",
            exploit_or_impact="Minor nit.",
            suggested_fix="pass",
        ),
    ]

    inline = build_inline_comments(issues)
    assert len(inline) == 1
    comment = inline[0]
    assert comment["path"] == "src/service.py"
    assert comment["line"] == 42
    assert comment["side"] == "RIGHT"
    assert "```suggestion" in comment["body"]
    assert "PinningTransport" in comment["body"]

    # Test with diff filtering
    sample_diff = (
        "--- a/src/service.py\n"
        "+++ b/src/service.py\n"
        "@@ -40,5 +40,10 @@\n"
        " context\n"
    )
    valid_map = parse_valid_diff_lines(sample_diff)
    filtered_inline = build_inline_comments(issues, valid_diff_lines=valid_map)
    assert len(filtered_inline) == 1
    assert filtered_inline[0]["line"] == 42

    # Issue outside diff range [40, 50) must be skipped
    issues_outside = [
        CodeIssue(
            file_path="src/service.py",
            line_number=999,
            category="SECURITY",
            severity="HIGH",
            title="Outside Diff",
            exploit_or_impact="None",
            suggested_fix="pass",
        )
    ]
    assert len(build_inline_comments(issues_outside, valid_diff_lines=valid_map)) == 0

    # Natural language prose advice should NOT be wrapped in ```suggestion
    prose_issue = [
        CodeIssue(
            file_path="src/service.py",
            line_number=42,
            category="PERFORMANCE",
            severity="HIGH",
            title="Event-Loop Starvation",
            exploit_or_impact="Blocks the event loop.",
            suggested_fix="Refactor all tool methods to be fully async and remove blocking calls like asyncio.run inside the request handler.",
        )
    ]
    prose_inline = build_inline_comments(prose_issue, valid_diff_lines=valid_map)
    assert len(prose_inline) == 1
    assert "```suggestion" not in prose_inline[0]["body"]
    assert "- **Recommended Fix:** Refactor all tool methods" in prose_inline[0]["body"]


@pytest.mark.anyio
async def test_commit_file_to_branch_protected_branch_safety():
    """Verify direct branch commit rejects protected branches like main and develop."""
    res = await commit_file_to_branch_async(
        repo_name="octocat/Hello-World",
        branch="main",
        file_path="test.py",
        new_content="print(1)",
        blob_sha="abc1234",
    )
    assert res["success"] is False
    assert "Refusing to commit directly to protected branch" in res["error"]

    res_dev = await commit_file_to_branch_async(
        repo_name="octocat/Hello-World",
        branch="develop",
        file_path="test.py",
        new_content="print(1)",
        blob_sha="abc1234",
    )
    assert res_dev["success"] is False
    assert "Refusing to commit directly to protected branch" in res_dev["error"]


@pytest.mark.anyio
async def test_submit_github_pr_review_own_pr_fallback(monkeypatch):
    """Verify that 422 'own pull request' falls back to 'COMMENT' and preserves inline comments."""
    monkeypatch.setenv("GITHUB_TOKEN", "mock_token")

    first_call = True

    async def mock_post(url, headers, json):
        nonlocal first_call
        if first_call:
            first_call = False
            # Simulate GitHub rejecting REQUEST_CHANGES on own PR
            class MockResp1:
                status_code = 422
                text = '{"message":"Unprocessable Entity","errors":["Review Can not request changes on your own pull request"]}'
                def json(self):
                    return {"errors": ["Review Can not request changes on your own pull request"]}
            return MockResp1()
        else:
            # Second call with COMMENT should succeed
            assert json["event"] == "COMMENT"
            assert "comments" in json
            class MockResp2:
                status_code = 200
                text = '{"id": 999}'
                def json(self):
                    return {"id": 999, "html_url": "https://github.com/octocat/Hello-World/pull/1#pullrequestreview-999"}
            return MockResp2()

    with patch("httpx.AsyncClient.post", side_effect=mock_post):
        res = await submit_github_pr_review_async(
            repo_name="octocat/Hello-World",
            pr_number=1,
            review_body="Summary",
            event="REQUEST_CHANGES",
            comments=[{"path": "test.py", "line": 1, "body": "fix"}],
        )

    assert res["success"] is True
    assert res["review_id"] == 999


@pytest.mark.anyio
async def test_issue_comment_ignored_if_not_pull_request(monkeypatch):
    """Verify issue_comment on an Issue without pull_request is ignored."""
    monkeypatch.setenv("GITHUB_WEBHOOK_SECRET", TEST_SECRET)

    payload = {
        "action": "created",
        "issue": {"number": 10},  # No 'pull_request' key
        "comment": {"body": "@hyperion review", "author_association": "OWNER"},
        "repository": {"full_name": "octocat/Hello-World"},
        "sender": {"login": "octocat"},
    }
    body_bytes = json.dumps(payload).encode("utf-8")
    sig = create_signature(body_bytes, TEST_SECRET)

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        resp = await client.post(
            "/webhook",
            content=body_bytes,
            headers={
                "X-GitHub-Event": "issue_comment",
                "X-Hub-Signature-256": sig,
                "Content-Type": "application/json",
            },
        )
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "ignored"
    assert "Comment is on an issue, not a pull request" in data["reason"]


@pytest.mark.anyio
async def test_issue_comment_unauthorized_user_rejected(monkeypatch):
    """Verify unauthorized commenters are rejected with 403."""
    monkeypatch.setenv("GITHUB_WEBHOOK_SECRET", TEST_SECRET)

    payload = {
        "action": "created",
        "issue": {"number": 42, "pull_request": {"url": "https://api.github.com/pulls/42"}},
        "comment": {"body": "@hyperion apply-fixes", "author_association": "NONE"},
        "repository": {"full_name": "octocat/Hello-World"},
        "sender": {"login": "random_attacker"},
    }
    body_bytes = json.dumps(payload).encode("utf-8")
    sig = create_signature(body_bytes, TEST_SECRET)

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        resp = await client.post(
            "/webhook",
            content=body_bytes,
            headers={
                "X-GitHub-Event": "issue_comment",
                "X-Hub-Signature-256": sig,
                "Content-Type": "application/json",
            },
        )
    assert resp.status_code == 403
    data = resp.json()
    assert data["status"] == "rejected"
    assert "not authorized" in data["reason"]


@pytest.mark.anyio
async def test_issue_comment_apply_fixes_command(monkeypatch):
    """Verify '@hyperion apply-fixes' triggers the auto-fix task."""
    monkeypatch.setenv("GITHUB_WEBHOOK_SECRET", TEST_SECRET)

    payload = {
        "action": "created",
        "issue": {"number": 42, "pull_request": {"url": "https://api.github.com/pulls/42"}},
        "comment": {"body": "@hyperion apply-fixes", "author_association": "OWNER"},
        "repository": {"full_name": "octocat/Hello-World"},
        "sender": {"login": "octocat"},
    }
    body_bytes = json.dumps(payload).encode("utf-8")
    sig = create_signature(body_bytes, TEST_SECRET)

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        resp = await client.post(
            "/webhook",
            content=body_bytes,
            headers={
                "X-GitHub-Event": "issue_comment",
                "X-Hub-Signature-256": sig,
                "Content-Type": "application/json",
            },
        )
    assert resp.status_code == 202
    data = resp.json()
    assert data["status"] == "accepted"
    assert data["command"] == "apply-fixes"
    assert data["pr_number"] == 42


@pytest.mark.anyio
async def test_issue_comment_review_command(monkeypatch):
    """Verify '@hyperion review' clears cooldown and queues review."""
    monkeypatch.setenv("GITHUB_WEBHOOK_SECRET", TEST_SECRET)

    # Set active cooldown
    cache_key = "octocat/Hello-World#42"
    _pr_cooldown_cache[cache_key] = 9999999999.0

    payload = {
        "action": "created",
        "issue": {"number": 42, "title": "Test PR", "pull_request": {"url": "https://api.github.com/pulls/42"}},
        "comment": {"body": "@hyperion review", "author_association": "MEMBER"},
        "repository": {"full_name": "octocat/Hello-World"},
        "sender": {"login": "octocat"},
    }
    body_bytes = json.dumps(payload).encode("utf-8")
    sig = create_signature(body_bytes, TEST_SECRET)

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        resp = await client.post(
            "/webhook",
            content=body_bytes,
            headers={
                "X-GitHub-Event": "issue_comment",
                "X-Hub-Signature-256": sig,
                "Content-Type": "application/json",
            },
        )
    assert resp.status_code == 202
    data = resp.json()
    assert data["status"] == "accepted"
    assert data["command"] == "review"
    # Cooldown should be cleared
    assert cache_key not in _pr_cooldown_cache


@pytest.mark.anyio
async def test_issue_comment_explain_command(monkeypatch):
    """Verify '@hyperion explain <query>' parses query and queues explanation job."""
    monkeypatch.setenv("GITHUB_WEBHOOK_SECRET", TEST_SECRET)

    payload = {
        "action": "created",
        "issue": {"number": 42, "pull_request": {"url": "https://api.github.com/pulls/42"}},
        "comment": {"body": "@hyperion explain why is this an SSRF risk?", "author_association": "COLLABORATOR"},
        "repository": {"full_name": "octocat/Hello-World"},
        "sender": {"login": "octocat"},
    }
    body_bytes = json.dumps(payload).encode("utf-8")
    sig = create_signature(body_bytes, TEST_SECRET)

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        resp = await client.post(
            "/webhook",
            content=body_bytes,
            headers={
                "X-GitHub-Event": "issue_comment",
                "X-Hub-Signature-256": sig,
                "Content-Type": "application/json",
            },
        )
    assert resp.status_code == 202
    data = resp.json()
    assert data["status"] == "accepted"
    assert data["command"] == "explain"
