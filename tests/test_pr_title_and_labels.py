"""
Unit and Integration Tests for Breaking Changes Alert and PR Title & Label Automation.
Verifies breaking changes alert rendering, generic title detection, PATCH title updating,
and POST label management.
"""

import os
import sys
from pathlib import Path
from unittest.mock import AsyncMock, patch, MagicMock
import pytest

# Add project root to sys.path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from src.pr_review_crew.schemas import PullRequestReviewOutput, AgentFixPrompt, PRDiffMetadata
from src.pr_review_crew.tools.github_diff_tool import (
    update_pr_title_async,
    add_pr_labels_async,
    UpdatePRTitleTool,
    AddPRLabelsTool,
    PostGitHubCommentTool,
)
from src.pr_review_crew.webhook_server import (
    _build_pr_description_body,
    is_generic_pr_title,
    _maybe_update_pr_title_and_labels,
)


@pytest.fixture
def base_pydantic_output():
    return PullRequestReviewOutput(
        pr_summary="This pull request makes the translations field mandatory in ContentAddPayloadModel.",
        merge_recommendation="APPROVE",
        confidence_score=95,
        security_score=95,
        performance_score=90,
        issues=[],
        agent_fix_prompt=AgentFixPrompt(
            target_files=[],
            prompt_instructions="No changes required.",
            verification_checklist=["Run all test suites"],
        ),
        positive_highlights=["Clean schema definition."],
        breaking_changes="The translations field within ContentAddPayloadModel is now mandatory.",
        suggested_pr_title="feat(models): mandate translations field in ContentAddPayloadModel",
        suggested_labels=["feature", "schema"],
    )


@pytest.fixture
def base_diff_meta():
    return PRDiffMetadata(
        total_additions=15,
        total_deletions=2,
        changed_files_count=1,
        changed_files=[{"filename": "src/models.py", "additions": 15, "deletions": 2, "status": "modified"}],
        raw_diff_bytes=256,
        input_tokens=100,
        execution_duration_sec=1.5,
        pr_body="",
    )


# -----------------------------------------------------------------------------
# 1. Tests for Breaking Changes Alert in Description
# -----------------------------------------------------------------------------

def test_breaking_changes_alert_rendered_in_description(base_pydantic_output, base_diff_meta):
    body = _build_pr_description_body(
        pr_title="feat: translations update",
        pydantic_output=base_pydantic_output,
        diff_meta=base_diff_meta,
        original_body="",
    )
    assert "> [!WARNING]" in body
    assert "**Breaking Change:** The translations field within ContentAddPayloadModel is now mandatory." in body
    assert "This pull request makes the translations field mandatory" in body


def test_breaking_changes_alert_omitted_when_none(base_pydantic_output, base_diff_meta):
    base_pydantic_output.breaking_changes = None
    body = _build_pr_description_body(
        pr_title="feat: translations update",
        pydantic_output=base_pydantic_output,
        diff_meta=base_diff_meta,
        original_body="",
    )
    assert "> [!WARNING]" not in body
    assert "**Breaking Change:**" not in body


@pytest.mark.parametrize(
    "negative_val",
    [
        "None",
        "none",
        "null",
        "N/A",
        "n/a",
        "NA",
        "nil",
        "No breaking changes.",
        "no breaking change",
        "There are no breaking changes in this PR.",
        "None detected.",
        "The changes are fully backward-compatible.",
        "   ",
    ],
)
def test_breaking_changes_alert_omitted_for_negative_string_values(
    base_pydantic_output, base_diff_meta, negative_val
):
    """Verify that string representations of None / N/A / No breaking changes do NOT render a warning box."""
    base_pydantic_output.breaking_changes = negative_val
    body = _build_pr_description_body(
        pr_title="feat: translations update",
        pydantic_output=base_pydantic_output,
        diff_meta=base_diff_meta,
        original_body="",
    )
    assert "> [!WARNING]" not in body
    assert "**Breaking Change:**" not in body


# -----------------------------------------------------------------------------
# 2. Tests for is_generic_pr_title
# -----------------------------------------------------------------------------

def test_is_generic_pr_title():
    # Generic titles -> True
    assert is_generic_pr_title("") is True
    assert is_generic_pr_title("   ") is True
    assert is_generic_pr_title("WIP") is True
    assert is_generic_pr_title("Update") is True
    assert is_generic_pr_title("Update file.py") is True
    assert is_generic_pr_title("Update models.py") is True
    assert is_generic_pr_title("Changes") is True
    assert is_generic_pr_title("Patch") is True
    assert is_generic_pr_title("Fix bug") is True
    assert is_generic_pr_title("random_title_without_colon") is True

    # Standardized Conventional Commits titles -> False
    assert is_generic_pr_title("feat(api): require translations in ContentAddPayloadModel") is False
    assert is_generic_pr_title("fix: resolve database connection timeout") is False
    assert is_generic_pr_title("refactor(core): optimize vector search index") is False
    assert is_generic_pr_title("chore(deps): bump httpx from 0.27.0 to 0.28.0") is False


# -----------------------------------------------------------------------------
# 3. Tests for update_pr_title_async & add_pr_labels_async
# -----------------------------------------------------------------------------

@pytest.mark.anyio
async def test_update_pr_title_async_success():
    mock_resp = MagicMock()
    mock_resp.status_code = 200

    with patch("httpx.AsyncClient.patch", new_callable=AsyncMock, return_value=mock_resp) as mock_patch:
        res = await update_pr_title_async(
            repo_name="octocat/Hello-World",
            pr_number=42,
            new_title="feat(api): new standardized title",
            auth_token="ghp_mock_token",
        )
        assert res == {"success": True}
        mock_patch.assert_called_once()
        assert mock_patch.call_args[1]["json"] == {"title": "feat(api): new standardized title"}


@pytest.mark.anyio
async def test_update_pr_title_async_invalid_repo():
    res = await update_pr_title_async(
        repo_name="invalid_repo_without_slash",
        pr_number=42,
        new_title="Test",
        auth_token="ghp_mock_token",
    )
    assert res["success"] is False
    assert "Invalid repository format" in res["error"]


@pytest.mark.anyio
async def test_add_pr_labels_async_success():
    mock_resp = MagicMock()
    mock_resp.status_code = 200

    with patch("httpx.AsyncClient.post", new_callable=AsyncMock, return_value=mock_resp) as mock_post:
        res = await add_pr_labels_async(
            repo_name="octocat/Hello-World",
            pr_number=42,
            labels=["feature", "breaking-change"],
            auth_token="ghp_mock_token",
        )
        assert res == {"success": True, "labels": ["feature", "breaking-change"]}
        mock_post.assert_called_once()
        assert mock_post.call_args[1]["json"] == {"labels": ["feature", "breaking-change"]}


@pytest.mark.anyio
async def test_add_pr_labels_async_empty():
    res = await add_pr_labels_async(
        repo_name="octocat/Hello-World",
        pr_number=42,
        labels=[],
        auth_token="ghp_mock_token",
    )
    assert res == {"success": True, "labels": []}


# -----------------------------------------------------------------------------
# 4. Tests for _maybe_update_pr_title_and_labels
# -----------------------------------------------------------------------------

def test_maybe_update_pr_title_generic_mode_updates_generic(monkeypatch, base_pydantic_output):
    monkeypatch.setenv("AUTO_UPDATE_PR_TITLE", "generic")
    monkeypatch.setenv("AUTO_APPLY_PR_LABELS", "false")

    with patch("src.pr_review_crew.webhook_server.update_pr_title_async", new_callable=AsyncMock) as mock_update:
        mock_update.return_value = {"success": True}
        res = _maybe_update_pr_title_and_labels(
            repo_name="octocat/Hello-World",
            pr_number=42,
            current_title="Update models.py",
            pydantic_output=base_pydantic_output,
            auth_token="token",
        )
        assert res["title_updated"] is True
        assert res["new_title"] == "feat(models): mandate translations field in ContentAddPayloadModel"
        mock_update.assert_called_once()


def test_maybe_update_pr_title_generic_mode_preserves_custom(monkeypatch, base_pydantic_output):
    monkeypatch.setenv("AUTO_UPDATE_PR_TITLE", "generic")
    monkeypatch.setenv("AUTO_APPLY_PR_LABELS", "false")

    with patch("src.pr_review_crew.webhook_server.update_pr_title_async", new_callable=AsyncMock) as mock_update:
        res = _maybe_update_pr_title_and_labels(
            repo_name="octocat/Hello-World",
            pr_number=42,
            current_title="feat(custom): my carefully chosen title",
            pydantic_output=base_pydantic_output,
            auth_token="token",
        )
        assert res["title_updated"] is False
        mock_update.assert_not_called()


def test_maybe_update_pr_title_disabled(monkeypatch, base_pydantic_output):
    monkeypatch.setenv("AUTO_UPDATE_PR_TITLE", "false")
    monkeypatch.setenv("AUTO_APPLY_PR_LABELS", "false")

    with patch("src.pr_review_crew.webhook_server.update_pr_title_async", new_callable=AsyncMock) as mock_update:
        res = _maybe_update_pr_title_and_labels(
            repo_name="octocat/Hello-World",
            pr_number=42,
            current_title="Update models.py",
            pydantic_output=base_pydantic_output,
            auth_token="token",
        )
        assert res["title_updated"] is False
        mock_update.assert_not_called()


def test_maybe_update_pr_labels_enforces_breaking_change(monkeypatch, base_pydantic_output):
    monkeypatch.setenv("AUTO_UPDATE_PR_TITLE", "false")
    monkeypatch.setenv("AUTO_APPLY_PR_LABELS", "true")

    base_pydantic_output.suggested_labels = ["feature"]
    base_pydantic_output.breaking_changes = "Mandatory translations added"

    with patch("src.pr_review_crew.webhook_server.add_pr_labels_async", new_callable=AsyncMock) as mock_labels:
        mock_labels.return_value = {"success": True, "labels": ["feature", "breaking-change"]}
        res = _maybe_update_pr_title_and_labels(
            repo_name="octocat/Hello-World",
            pr_number=42,
            current_title="test",
            pydantic_output=base_pydantic_output,
            auth_token="token",
        )
        assert res["labels_applied"] is True
        assert "breaking-change" in res["labels"]
        mock_labels.assert_called_once()
        applied_labels = mock_labels.call_args[1]["labels"]
        assert "breaking-change" in applied_labels
        assert "feature" in applied_labels


def test_maybe_update_pr_labels_strips_breaking_change_when_negative(monkeypatch, base_pydantic_output):
    monkeypatch.setenv("AUTO_UPDATE_PR_TITLE", "false")
    monkeypatch.setenv("AUTO_APPLY_PR_LABELS", "true")

    # LLM hallucinated breaking-change label but breaking_changes is "None"
    base_pydantic_output.suggested_labels = ["feature", "breaking-change"]
    base_pydantic_output.breaking_changes = "None"

    with patch("src.pr_review_crew.webhook_server.add_pr_labels_async", new_callable=AsyncMock) as mock_labels:
        mock_labels.return_value = {"success": True, "labels": ["feature"]}
        res = _maybe_update_pr_title_and_labels(
            repo_name="octocat/Hello-World",
            pr_number=42,
            current_title="test",
            pydantic_output=base_pydantic_output,
            auth_token="token",
        )
        assert res["labels_applied"] is True
        assert "breaking-change" not in res["labels"]
        mock_labels.assert_called_once()
        applied_labels = mock_labels.call_args[1]["labels"]
        assert "breaking-change" not in applied_labels
        assert "feature" in applied_labels


# -----------------------------------------------------------------------------
# 5. Tests for Tools & Helper Methods
# -----------------------------------------------------------------------------

def test_tools_update_title_and_add_labels_sync():
    title_tool = UpdatePRTitleTool(auth_token="token")
    with patch("src.pr_review_crew.tools.github_diff_tool.update_pr_title_async", new_callable=AsyncMock) as mock_func:
        mock_func.return_value = {"success": True}
        res = title_tool._run(repo_name="octocat/Hello-World", pr_number=42, new_title="feat: title")
        assert "✅ PR #42 title updated" in res

    labels_tool = AddPRLabelsTool(auth_token="token")
    with patch("src.pr_review_crew.tools.github_diff_tool.add_pr_labels_async", new_callable=AsyncMock) as mock_func:
        mock_func.return_value = {"success": True, "labels": ["feature"]}
        res = labels_tool._run(repo_name="octocat/Hello-World", pr_number=42, labels=["feature"])
        assert "✅ Applied labels ['feature']" in res


def test_post_github_comment_tool_title_and_labels_helpers():
    tool = PostGitHubCommentTool(auth_token="token")
    with patch("src.pr_review_crew.tools.github_diff_tool.update_pr_title_async", new_callable=AsyncMock) as mock_title, \
         patch("src.pr_review_crew.tools.github_diff_tool.add_pr_labels_async", new_callable=AsyncMock) as mock_labels:
        mock_title.return_value = {"success": True}
        mock_labels.return_value = {"success": True, "labels": ["bug"]}

        t_res = tool.update_pr_title("octocat/Hello-World", 42, "new title")
        assert t_res == {"success": True}

        l_res = tool.add_pr_labels("octocat/Hello-World", 42, ["bug"])
        assert l_res == {"success": True, "labels": ["bug"]}


# -----------------------------------------------------------------------------
# 6. Tests for CLI Flags (--update-title & --apply-labels)
# -----------------------------------------------------------------------------

def test_cli_update_title_and_apply_labels(monkeypatch, base_pydantic_output):
    import sys
    from src.pr_review_crew.main import run

    monkeypatch.setattr(
        sys,
        "argv",
        ["main.py", "--repo", "octocat/Hello-World", "--pr", "42", "--update-title", "--apply-labels"],
    )

    with patch("src.pr_review_crew.tools.github_diff_tool.GitHubPRDiffTool._run", return_value="fake diff"), \
         patch("src.pr_review_crew.main.PRReviewCrew") as mock_crew_cls, \
         patch("src.pr_review_crew.webhook_server._maybe_update_pr_title_and_labels") as mock_title_labels:

        mock_crew_instance = MagicMock()
        mock_result = MagicMock()
        mock_result.pydantic = base_pydantic_output
        mock_crew_instance.crew.return_value.kickoff.return_value = mock_result
        mock_crew_cls.return_value = mock_crew_instance

        mock_title_labels.return_value = {
            "title_updated": True,
            "new_title": "feat(api): new title",
            "labels_applied": True,
            "labels": ["feature", "breaking-change"],
        }

        run()

        mock_title_labels.assert_called_once()
        assert mock_title_labels.call_args[1]["repo_name"] == "octocat/Hello-World"
        assert mock_title_labels.call_args[1]["pr_number"] == 42

