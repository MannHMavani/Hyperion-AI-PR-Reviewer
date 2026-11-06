"""
Unit and Integration Tests for PR Description Auto-Update Feature.
Verifies async GitHub PATCH operations, 'only when empty' filtering,
marker deduplication, anti-loop webhook filtering, and tool integrations.
"""

import os
import sys
from pathlib import Path

# Add project root to sys.path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import pytest
from unittest.mock import AsyncMock, patch, MagicMock
from fastapi.testclient import TestClient

from src.pr_review_crew.schemas import PullRequestReviewOutput, AgentFixPrompt, PRDiffMetadata
from src.pr_review_crew.tools.github_diff_tool import (
    update_pr_description_async,
    UpdatePRDescriptionTool,
    PostGitHubCommentTool,
)
from src.pr_review_crew.webhook_server import (
    app,
    is_pr_description_empty,
    _build_pr_description_body,
    _maybe_update_pr_description,
)


@pytest.fixture
def mock_pydantic_output():
    return PullRequestReviewOutput(
        pr_summary="Adds non-blocking connection pooling and resolves memory leaks.",
        merge_recommendation="APPROVE",
        confidence_score=95,
        security_score=90,
        performance_score=92,
        issues=[],
        agent_fix_prompt=AgentFixPrompt(
            target_files=[],
            prompt_instructions="No changes needed.",
            verification_checklist=["Verify all tests pass"],
        ),
        positive_highlights=["Excellent test coverage and clean separation of concerns."],
    )


@pytest.fixture
def mock_diff_metadata():
    return PRDiffMetadata(
        total_additions=45,
        total_deletions=12,
        changed_files_count=2,
        changed_files=[
            {"filename": "src/connection.py", "additions": 40, "deletions": 10, "status": "modified"},
            {"filename": "tests/test_connection.py", "additions": 5, "deletions": 2, "status": "modified"},
        ],
        raw_diff_bytes=1024,
        input_tokens=250,
        execution_duration_sec=3.5,
        pr_body="",
    )


# -----------------------------------------------------------------------------
# 1. Tests for is_pr_description_empty
# -----------------------------------------------------------------------------

def test_is_pr_description_empty_variants():
    # None or whitespace
    assert is_pr_description_empty(None) is True
    assert is_pr_description_empty("") is True
    assert is_pr_description_empty("   \n\t  ") is True

    # User authored description
    assert is_pr_description_empty("Implements OAuth2 PKCE login") is False
    assert is_pr_description_empty("Fixes #42\nDetails about the patch.") is False

    # Previous bot-generated description only
    bot_only = (
        "<!-- hyperion-ai-description -->\n"
        "## 🤖 AI-Generated PR Summary\n"
        "> Summary of changes"
    )
    assert is_pr_description_empty(bot_only) is True

    # User description followed by bot description
    user_plus_bot = (
        "This PR fixes the login bug.\n\n"
        "---\n"
        "<!-- hyperion-ai-description -->\n"
        "## 🤖 AI-Generated PR Summary"
    )
    assert is_pr_description_empty(user_plus_bot) is False


# -----------------------------------------------------------------------------
# 2. Tests for _build_pr_description_body
# -----------------------------------------------------------------------------

def test_build_pr_description_body_when_originally_empty(mock_pydantic_output, mock_diff_metadata):
    body = _build_pr_description_body(
        pr_title="feat: connection pooling",
        pydantic_output=mock_pydantic_output,
        diff_meta=mock_diff_metadata,
        original_body="",
    )
    assert "<!-- hyperion-ai-description -->" in body
    assert "## 🤖 AI-Generated PR Summary" in body
    assert "Adds non-blocking connection pooling" in body
    assert "| **Files Changed** | `2` |" in body
    assert "| **Line Delta** | `+45 / -12` |" in body
    assert "| **Security Health** | `90/100` |" in body
    assert "| **Performance Health** | `92/100` |" in body
    assert "APPROVE" in body
    assert "src/connection.py" in body


def test_build_pr_description_body_preserves_author_text(mock_pydantic_output, mock_diff_metadata):
    author_text = "### Author Notes\nPlease review the connection timeout settings carefully."
    body = _build_pr_description_body(
        pr_title="feat: connection pooling",
        pydantic_output=mock_pydantic_output,
        diff_meta=mock_diff_metadata,
        original_body=author_text,
    )
    assert author_text in body
    assert "---" in body
    assert "<!-- hyperion-ai-description -->" in body
    assert body.index(author_text) < body.index("<!-- hyperion-ai-description -->")


def test_build_pr_description_body_deduplicates_previous_marker(mock_pydantic_output, mock_diff_metadata):
    prior_body = (
        "Original author description.\n\n"
        "---\n"
        "<!-- hyperion-ai-description -->\n"
        "## 🤖 AI-Generated PR Summary\n"
        "Old outdated summary."
    )
    body = _build_pr_description_body(
        pr_title="feat: connection pooling",
        pydantic_output=mock_pydantic_output,
        diff_meta=mock_diff_metadata,
        original_body=prior_body,
    )
    assert body.count("<!-- hyperion-ai-description -->") == 1
    assert "Old outdated summary." not in body
    assert "Original author description." in body
    assert "Adds non-blocking connection pooling" in body


# -----------------------------------------------------------------------------
# 3. Tests for update_pr_description_async
# -----------------------------------------------------------------------------

@pytest.mark.anyio
async def test_update_pr_description_async_success():
    mock_response = MagicMock()
    mock_response.status_code = 200

    with patch("httpx.AsyncClient.patch", new_callable=AsyncMock, return_value=mock_response) as mock_patch:
        res = await update_pr_description_async(
            repo_name="octocat/Hello-World",
            pr_number=42,
            new_body="Updated PR body",
            auth_token="ghp_testtoken123",
        )
        assert res == {"success": True}
        mock_patch.assert_called_once()
        call_url = mock_patch.call_args[0][0]
        assert call_url == "https://api.github.com/repos/octocat/Hello-World/pulls/42"
        assert mock_patch.call_args[1]["json"] == {"body": "Updated PR body"}


@pytest.mark.anyio
async def test_update_pr_description_async_invalid_repo():
    res = await update_pr_description_async(
        repo_name="invalid..name/repo!bad",
        pr_number=42,
        new_body="Test",
        auth_token="ghp_test",
    )
    assert res["success"] is False
    assert "Invalid repository format" in res["error"]


@pytest.mark.anyio
async def test_update_pr_description_async_no_token(monkeypatch):
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    res = await update_pr_description_async(
        repo_name="octocat/Hello-World",
        pr_number=42,
        new_body="Test",
        auth_token=None,
    )
    assert res["success"] is False
    assert "No GitHub authentication token" in res["error"]


@pytest.mark.anyio
async def test_update_pr_description_async_api_error():
    mock_response = MagicMock()
    mock_response.status_code = 403
    mock_response.text = "Resource not accessible by integration"

    with patch("httpx.AsyncClient.patch", new_callable=AsyncMock, return_value=mock_response):
        res = await update_pr_description_async(
            repo_name="octocat/Hello-World",
            pr_number=42,
            new_body="Test",
            auth_token="ghp_test",
        )
        assert res["success"] is False
        assert "HTTP 403" in res["error"]


# -----------------------------------------------------------------------------
# 4. Tests for Tools: UpdatePRDescriptionTool & PostGitHubCommentTool
# -----------------------------------------------------------------------------

def test_update_pr_description_tool_sync():
    tool = UpdatePRDescriptionTool(auth_token="ghp_test")
    with patch("src.pr_review_crew.tools.github_diff_tool.update_pr_description_async", new_callable=AsyncMock) as mock_func:
        mock_func.return_value = {"success": True}
        res = tool._run(repo_name="octocat/Hello-World", pr_number=42, new_body="Test body")
        assert "✅ PR #42 description updated" in res


def test_post_github_comment_tool_update_pr_description():
    tool = PostGitHubCommentTool(auth_token="ghp_test")
    with patch("src.pr_review_crew.tools.github_diff_tool.update_pr_description_async", new_callable=AsyncMock) as mock_func:
        mock_func.return_value = {"success": True}
        res = tool.update_pr_description("octocat/Hello-World", 42, "Test body")
        assert res == {"success": True}


# -----------------------------------------------------------------------------
# 5. Tests for _maybe_update_pr_description (Policy Logic)
# -----------------------------------------------------------------------------

def test_maybe_update_pr_description_disabled(monkeypatch, mock_pydantic_output, mock_diff_metadata):
    monkeypatch.setenv("UPDATE_PR_DESCRIPTION", "false")
    res = _maybe_update_pr_description(
        repo_name="octocat/Hello-World",
        pr_number=42,
        pr_title="test",
        pydantic_output=mock_pydantic_output,
        diff_meta=mock_diff_metadata,
        auth_token="token",
    )
    assert res is False


def test_maybe_update_pr_description_preserves_author_text_in_empty_mode(
    monkeypatch, mock_pydantic_output, mock_diff_metadata
):
    monkeypatch.setenv("UPDATE_PR_DESCRIPTION", "true")
    monkeypatch.setenv("UPDATE_PR_DESCRIPTION_MODE", "empty")

    mock_diff_metadata.pr_body = "User authored description that must NOT be overwritten."

    with patch("src.pr_review_crew.tools.github_diff_tool.update_pr_description_async", new_callable=AsyncMock) as mock_patch:
        res = _maybe_update_pr_description(
            repo_name="octocat/Hello-World",
            pr_number=42,
            pr_title="test",
            pydantic_output=mock_pydantic_output,
            diff_meta=mock_diff_metadata,
            auth_token="token",
        )
        assert res is False
        mock_patch.assert_not_called()


def test_maybe_update_pr_description_updates_when_empty_in_empty_mode(
    monkeypatch, mock_pydantic_output, mock_diff_metadata
):
    monkeypatch.setenv("UPDATE_PR_DESCRIPTION", "true")
    monkeypatch.setenv("UPDATE_PR_DESCRIPTION_MODE", "empty")

    mock_diff_metadata.pr_body = ""

    with patch("src.pr_review_crew.webhook_server.update_pr_description_async", new_callable=AsyncMock) as mock_patch:
        mock_patch.return_value = {"success": True}
        res = _maybe_update_pr_description(
            repo_name="octocat/Hello-World",
            pr_number=42,
            pr_title="test",
            pydantic_output=mock_pydantic_output,
            diff_meta=mock_diff_metadata,
            auth_token="token",
        )
        assert res is True
        mock_patch.assert_called_once()


def test_maybe_update_pr_description_always_mode_appends(
    monkeypatch, mock_pydantic_output, mock_diff_metadata
):
    monkeypatch.setenv("UPDATE_PR_DESCRIPTION", "true")
    monkeypatch.setenv("UPDATE_PR_DESCRIPTION_MODE", "always")

    mock_diff_metadata.pr_body = "Initial notes"

    with patch("src.pr_review_crew.webhook_server.update_pr_description_async", new_callable=AsyncMock) as mock_patch:
        mock_patch.return_value = {"success": True}
        res = _maybe_update_pr_description(
            repo_name="octocat/Hello-World",
            pr_number=42,
            pr_title="test",
            pydantic_output=mock_pydantic_output,
            diff_meta=mock_diff_metadata,
            auth_token="token",
        )
        assert res is True
        mock_patch.assert_called_once()
        new_body = mock_patch.call_args[1]["new_body"]
        assert "Initial notes" in new_body
        assert "<!-- hyperion-ai-description -->" in new_body


# -----------------------------------------------------------------------------
# 6. Webhook Anti-Loop Filter Test
# -----------------------------------------------------------------------------

def test_webhook_edited_body_event_skipped(monkeypatch):
    """Verifies that PR 'edited' event with changes.body is ignored to prevent loops."""
    client = TestClient(app)
    import hmac
    import hashlib

    secret = "test_webhook_secret"
    monkeypatch.setenv("GITHUB_WEBHOOK_SECRET", secret)

    payload = {
        "action": "edited",
        "changes": {
            "body": {
                "from": "Old body content"
            }
        },
        "pull_request": {
            "number": 42,
            "title": "Test PR",
        },
        "repository": {
            "full_name": "octocat/Hello-World",
        },
        "sender": {
            "login": "octocat",
        },
    }
    import json
    body_bytes = json.dumps(payload).encode("utf-8")
    signature = "sha256=" + hmac.new(secret.encode("utf-8"), body_bytes, hashlib.sha256).hexdigest()

    response = client.post(
        "/webhook",
        content=body_bytes,
        headers={
            "X-GitHub-Event": "pull_request",
            "X-Hub-Signature-256": signature,
            "Content-Type": "application/json",
        },
    )
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "ignored"
    assert "PR body edit event skipped" in data["reason"]


# -----------------------------------------------------------------------------
# 7. CLI Argument & Integration Test
# -----------------------------------------------------------------------------

def test_cli_update_description_flag(monkeypatch):
    """Verifies that the CLI accepts --update-description and passes it through."""
    from unittest.mock import patch
    import sys
    from src.pr_review_crew.main import run

    monkeypatch.setattr(
        sys,
        "argv",
        ["main.py", "--repo", "octocat/Hello-World", "--pr", "42", "--update-description"],
    )

    with patch("src.pr_review_crew.tools.github_diff_tool.GitHubPRDiffTool._run", return_value="fake diff") as mock_diff_tool, \
         patch("src.pr_review_crew.main.PRReviewCrew") as mock_crew_cls, \
         patch("src.pr_review_crew.webhook_server._maybe_update_pr_description") as mock_maybe_update:

        mock_crew_instance = MagicMock()
        mock_result = MagicMock()
        mock_result.pydantic = PullRequestReviewOutput(
            pr_summary="Summary of PR",
            merge_recommendation="APPROVE",
            confidence_score=95,
            security_score=90,
            performance_score=95,
            issues=[],
            agent_fix_prompt=AgentFixPrompt(prompt_instructions="done", verification_checklist=[]),
            positive_highlights=[],
        )
        mock_crew_instance.crew.return_value.kickoff.return_value = mock_result
        mock_crew_cls.return_value = mock_crew_instance

        run()

        mock_diff_tool.assert_called_once_with(repo_name="octocat/Hello-World", pr_number=42)
        mock_maybe_update.assert_called_once()
        assert mock_maybe_update.call_args[1]["repo_name"] == "octocat/Hello-World"
        assert mock_maybe_update.call_args[1]["pr_number"] == 42

