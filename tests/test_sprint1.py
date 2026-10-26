"""
Sprint 1 Smoke & Unit Tests for PR Review Crew
Validates Schemas, Custom Tools, YAML Configs, and Crew Orchestration.
"""

import os
import sys
import pytest

# Add project root to sys.path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from src.pr_review_crew.schemas import CodeIssue, AgentFixPrompt, PullRequestReviewOutput
from src.pr_review_crew.tools.local_git_tool import LocalGitDiffTool
from src.pr_review_crew.tools.github_diff_tool import GitHubPRDiffTool, PostGitHubCommentTool
from src.pr_review_crew.crew import PRReviewCrew, is_safe_repository_url



def test_schemas_instantiation_and_serialization():
    """Verify Pydantic models validate and serialize correctly."""
    issue = CodeIssue(
        file_path="src/auth/service.py",
        line_number=42,
        category="SECURITY",
        severity="CRITICAL",
        title="Check-then-act race condition in wallet checkout",
        exploit_or_impact="Concurrent requests can double-spend balances before state is committed.",
        suggested_fix="UPDATE accounts SET balance = balance - %s WHERE user_id = %s AND balance >= %s"
    )
    assert issue.severity == "CRITICAL"
    assert issue.category == "SECURITY"

    fix_prompt = AgentFixPrompt(
        target_files=["src/auth/service.py"],
        prompt_instructions="1. Replace read-modify-write with atomic SQL update.\n2. Add idempotency check on order_id.",
        verification_checklist=[
            "Balance deduction is atomic",
            "Double-spend attempt fails in concurrency test"
        ]
    )
    assert len(fix_prompt.verification_checklist) == 2

    review_output = PullRequestReviewOutput(
        pr_summary="Adds payment processing with severe concurrency flaws.",
        merge_recommendation="REQUEST_CHANGES",
        confidence_score=95,
        security_score=20,
        performance_score=40,
        issues=[issue],
        agent_fix_prompt=fix_prompt,
        positive_highlights=["Clean docstrings", "Type annotations present"]
    )
    assert review_output.merge_recommendation == "REQUEST_CHANGES"
    assert len(review_output.issues) == 1
    
    # Test JSON serialization
    json_data = review_output.model_dump_json()
    assert "REQUEST_CHANGES" in json_data
    assert "race condition" in json_data


def test_local_git_diff_tool():
    """Verify LocalGitDiffTool runs and handles repository inspection."""
    tool = LocalGitDiffTool()
    res = tool._run(repo_path=".", base_branch="HEAD")
    assert isinstance(res, str)
    # Even if no diff against HEAD, it should return a valid string report
    assert "No diff detected" in res or "Local Git Diff Review" in res


def test_github_diff_tool_without_token():
    """Verify GitHubPRDiffTool handles missing token gracefully."""
    orig_token = os.environ.get("GITHUB_TOKEN")
    if "GITHUB_TOKEN" in os.environ:
        del os.environ["GITHUB_TOKEN"]
    
    tool = GitHubPRDiffTool()
    res = tool._run(repo_name="octocat/Hello-World", pr_number=1)
    assert "GITHUB_TOKEN environment variable is not set" in res
    
    if orig_token:
        os.environ["GITHUB_TOKEN"] = orig_token


def test_crew_instantiation_and_yaml_loading():
    """Verify PRReviewCrew parses agents.yaml and tasks.yaml cleanly."""
    crew_instance = PRReviewCrew()
    
    # Check agents
    sec_agent = crew_instance.security_auditor()
    assert sec_agent.role is not None
    assert "Security" in sec_agent.role
    
    perf_agent = crew_instance.performance_optimizer()
    assert perf_agent.role is not None
    assert "Performance" in perf_agent.role
    
    tech_lead = crew_instance.tech_lead()
    assert tech_lead.role is not None
    assert "Architect" in tech_lead.role

    # Check tasks
    sec_task = crew_instance.security_audit_task()
    assert sec_task.description is not None
    
    perf_task = crew_instance.performance_audit_task()
    assert perf_task.description is not None
    
    synth_task = crew_instance.synthesis_task()
    assert synth_task.output_pydantic == PullRequestReviewOutput

    # Check crew
    crew = crew_instance.crew()
    assert len(crew.agents) == 3
    assert len(crew.tasks) == 3
    print("\n✅ All Sprint 1 checks passed successfully!")


def test_is_safe_repository_url():
    """Verify SSRF protection and repository URL allowlisting."""
    assert is_safe_repository_url("https://github.com/mannmavani1/ai-pr-reviewer.git") is True
    assert is_safe_repository_url("https://gitlab.com/group/repo.git") is True
    # Disallowed domains
    assert is_safe_repository_url("https://evil-attacker.com/repo.git") is False
    # Non-HTTP schemes
    assert is_safe_repository_url("file:///etc/passwd") is False
    assert is_safe_repository_url("ftp://github.com/repo") is False
    # Metadata / loopback / private IP SSRF
    assert is_safe_repository_url("http://169.254.169.254/latest/meta-data") is False
    assert is_safe_repository_url("http://127.0.0.1:8000/internal") is False
    assert is_safe_repository_url("http://localhost/repo") is False
    assert is_safe_repository_url("") is False
    assert is_safe_repository_url(None) is False


def test_pinning_transport():
    """Verify PinningTransport forces connection to resolved IP and blocks loopback and private IPs."""
    import httpx
    from src.pr_review_crew.crew import PinningTransport

    client = httpx.Client(transport=PinningTransport())
    with pytest.raises(httpx.ConnectError) as exc_info:
        client.get("http://127.0.0.1:8000")
    assert "SSRF blocked" in str(exc_info.value)

    with pytest.raises(httpx.ConnectError) as exc_info2:
        client.get("http://169.254.169.254/latest/meta-data")
    assert "SSRF blocked" in str(exc_info2.value)


def test_post_github_comment_tool_sync_execution():
    """Verify PostGitHubCommentTool sync methods execute synchronously and never return un-awaited coroutines."""
    import asyncio
    from unittest.mock import patch, AsyncMock
    from src.pr_review_crew.tools.github_diff_tool import PostGitHubCommentTool

    tool = PostGitHubCommentTool()
    with patch("src.pr_review_crew.tools.github_diff_tool.post_initial_review_comment_async", new=AsyncMock(return_value=12345)):
        res = tool.post_initial_review_comment("octocat/Hello-World", 42)
        assert res == 12345
        assert not asyncio.iscoroutine(res)

    with patch("src.pr_review_crew.tools.github_diff_tool.post_or_edit_github_comment_async", new=AsyncMock(return_value="Successfully updated")):
        res2 = tool.update_review_comment("octocat/Hello-World", 42, 12345, "Review Content")
        assert res2 == "Successfully updated"
        assert not asyncio.iscoroutine(res2)


if __name__ == "__main__":
    test_schemas_instantiation_and_serialization()
    test_local_git_diff_tool()
    test_github_diff_tool_without_token()
    test_crew_instantiation_and_yaml_loading()
    test_is_safe_repository_url()
    test_pinning_transport()
    test_post_github_comment_tool_sync_execution()

