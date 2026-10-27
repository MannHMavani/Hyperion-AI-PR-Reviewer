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


def test_determine_companion_test_path():
    """Verify companion test path mapping for diverse file types and safety guards."""
    from src.pr_review_crew.webhook_server import determine_companion_test_path

    # Python source files
    assert determine_companion_test_path("src/database.py") == "tests/test_autofix_database.py"
    assert determine_companion_test_path("app/auth/service.py") == "tests/test_autofix_service.py"

    # TypeScript / JavaScript
    assert determine_companion_test_path("frontend/src/utils.ts") == "tests/test_autofix_utils.test.ts"
    assert determine_companion_test_path("components/Button.jsx") == "tests/test_autofix_Button.test.jsx"

    # Go source files
    assert determine_companion_test_path("pkg/api/client.go") == "pkg/api/client_autofix_test.go"

    # Test files themselves should be ignored (never generate a test for a test)
    assert determine_companion_test_path("tests/test_auth.py") is None
    assert determine_companion_test_path("src/auth_test.go") is None
    assert determine_companion_test_path("specs/service_spec.js") is None

    # Documentation and configs should be ignored
    assert determine_companion_test_path("README.md") is None
    assert determine_companion_test_path("config.yaml") is None
    assert determine_companion_test_path("Dockerfile") is None


def test_generate_companion_unit_test_ast_validation(monkeypatch):
    """Verify companion unit test generation strips markdown fences and validates AST syntax."""
    from src.pr_review_crew.webhook_server import generate_companion_unit_test
    from src.pr_review_crew.schemas import CodeIssue

    mock_issue = CodeIssue(
        file_path="src/calc.py",
        line_number=10,
        category="LOGIC",
        severity="HIGH",
        title="ZeroDivisionError",
        exploit_or_impact="Division by zero crash",
        suggested_fix="if b == 0: raise ValueError('Cannot divide by zero')",
    )

    # 1. Valid Python code output from LLM (wrapped in markdown fences)
    valid_test_output = """```python
import pytest

def test_division_by_zero_handled():
    assert True
```"""
    class MockLLMValid:
        def __init__(self, *args, **kwargs):
            pass
        def call(self, prompt):
            return valid_test_output

    monkeypatch.setattr("crewai.LLM", MockLLMValid)
    res = generate_companion_unit_test(
        file_path="src/calc.py",
        original_content="def div(a, b): return a / b",
        patched_content="def div(a, b):\n    if b == 0: raise ValueError()\n    return a / b",
        issues=[mock_issue],
    )
    assert res is not None
    assert "def test_division_by_zero_handled():" in res
    assert not res.startswith("```")

    # 2. Syntax-error output from LLM should fail AST validation and safely return None
    broken_test_output = """```python
def test_syntax_error(
    # missing closing parenthesis and invalid syntax
    if True
```"""
    class MockLLMBroken:
        def __init__(self, *args, **kwargs):
            pass
        def call(self, prompt):
            return broken_test_output

    monkeypatch.setattr("crewai.LLM", MockLLMBroken)
    res_broken = generate_companion_unit_test(
        file_path="src/calc.py",
        original_content="def div(a, b): return a / b",
        patched_content="def div(a, b): return a / b",
        issues=[mock_issue],
    )
    assert res_broken is None


def test_process_autofix_job_commits_companion_test(monkeypatch):
    """Verify process_autofix_job commits both source fix and companion unit test directly to head_ref."""
    from src.pr_review_crew.webhook_server import process_autofix_job
    from src.pr_review_crew.schemas import PullRequestReviewOutput, CodeIssue, AgentFixPrompt

    # Mock PR Details
    monkeypatch.setattr(
        "src.pr_review_crew.tools.github_diff_tool.PostGitHubCommentTool.get_pr_details",
        lambda self, repo, pr: {
            "head_ref": "feature/fix-auth",
            "head_repo": "octocat/Hello-World",
            "base_ref": "develop",
        },
    )
    # Mock Initial Status Comment
    monkeypatch.setattr(
        "src.pr_review_crew.tools.github_diff_tool.PostGitHubCommentTool.post_initial_review_comment",
        lambda self, repo, pr: 999,
    )
    # Mock Diff
    monkeypatch.setattr(
        "src.pr_review_crew.tools.github_diff_tool.GitHubPRDiffTool._run",
        lambda self, repo_name, pr_number: "diff --git a/src/auth.py b/src/auth.py\n+ def login(): pass",
    )

    # Mock Crew Kickoff returning 1 actionable issue
    class MockCrewResult:
        pydantic = PullRequestReviewOutput(
            pr_summary="Vulnerability detected",
            security_score=50,
            performance_score=80,
            confidence_score=95,
            merge_recommendation="REQUEST_CHANGES",
            issues=[
                CodeIssue(
                    file_path="src/auth.py",
                    line_number=5,
                    category="SECURITY",
                    severity="HIGH",
                    title="Insecure Token Comparison",
                    exploit_or_impact="Timing attack",
                    suggested_fix="import hmac\nhmac.compare_digest(a, b)",
                )
            ],
            agent_fix_prompt=AgentFixPrompt(
                prompt_instructions="1. Fix token comparison",
                verification_checklist=["- [ ] Check timing safety"],
            ),
        )

    class MockCrewRunner:
        def crew(self):
            class MockCrew:
                def kickoff(self, inputs):
                    return MockCrewResult()
            return MockCrew()

    monkeypatch.setattr("src.pr_review_crew.webhook_server.PRReviewCrew", MockCrewRunner)

    # Mock fetching file content: source file exists, test file does not exist yet
    def mock_get_file(repo, file_path, ref):
        if file_path == "src/auth.py":
            return ("def check(a, b):\n    return a == b\n", "sha_source_123")
        elif file_path == "tests/test_autofix_auth.py":
            return None  # Brand new test file
        return None

    monkeypatch.setattr(
        "src.pr_review_crew.tools.github_diff_tool.PostGitHubCommentTool.get_file_content_and_sha",
        lambda self, repo, file_path, ref: mock_get_file(repo, file_path, ref),
    )

    # Mock Patched File & Companion Test Generation
    monkeypatch.setattr(
        "src.pr_review_crew.webhook_server.generate_patched_file_content",
        lambda file_path, original_content, issues: "import hmac\ndef check(a, b):\n    return hmac.compare_digest(a, b)\n",
    )
    monkeypatch.setattr(
        "src.pr_review_crew.webhook_server.generate_companion_unit_test",
        lambda file_path, original_content, patched_content, issues, existing_test_content=None: "def test_timing_attack_neutralized(): assert True\n",
    )

    commits_made = []
    def mock_commit(repo_name, branch, file_path, new_content, blob_sha=None, message=""):
        commits_made.append({
            "file_path": file_path,
            "branch": branch,
            "blob_sha": blob_sha,
            "message": message,
        })
        return {"success": True, "commit_sha": f"sha_{len(commits_made)}123456"}

    monkeypatch.setattr(
        "src.pr_review_crew.tools.github_diff_tool.PostGitHubCommentTool.commit_file_to_branch",
        lambda self, repo_name, branch, file_path, new_content, blob_sha=None, message="": mock_commit(
            repo_name, branch, file_path, new_content, blob_sha, message
        ),
    )

    updated_comments = []
    monkeypatch.setattr(
        "src.pr_review_crew.tools.github_diff_tool.PostGitHubCommentTool.update_review_comment",
        lambda self, repo, pr, comment_id, body: updated_comments.append(body),
    )

    # Execute Autofix Job
    process_autofix_job(repo_name="octocat/Hello-World", pr_number=42, requester="octocat")

    # Assert 2 commits were made: source fix and companion unit test
    assert len(commits_made) == 2
    assert commits_made[0]["file_path"] == "src/auth.py"
    assert commits_made[0]["blob_sha"] == "sha_source_123"
    assert commits_made[0]["branch"] == "feature/fix-auth"

    assert commits_made[1]["file_path"] == "tests/test_autofix_auth.py"
    assert commits_made[1]["blob_sha"] is None  # New file creation!
    assert commits_made[1]["branch"] == "feature/fix-auth"

    # Assert PR status comment was updated with both files
    assert len(updated_comments) == 1
    assert "`src/auth.py`" in updated_comments[0]
    assert "`tests/test_autofix_auth.py`" in updated_comments[0]
    assert "Companion Test 🧪" in updated_comments[0]

