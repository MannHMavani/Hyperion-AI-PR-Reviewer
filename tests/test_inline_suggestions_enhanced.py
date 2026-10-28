"""
Unit and integration tests for Hyperion's Enhanced Inline Suggestions.
Validates:
1. Multi-line replacement ranges (start_line -> line)
2. Auto-indentation matching against PR diff hunks
3. Resilient HTTP 422 error recovery with selective comment filtering
4. Prerequisite import detection and alerts
5. Standardized CWE / OWASP badges and fix rationale
"""

import os
import sys
import pytest
from unittest.mock import patch, MagicMock, AsyncMock
import httpx

# Add project root to sys.path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from src.pr_review_crew.schemas import CodeIssue
from src.pr_review_crew.tools.github_diff_tool import (
    extract_hunk_line_indent,
    reindent_code_suggestion,
    detect_prerequisite_imports,
    build_inline_comments,
    parse_valid_diff_lines,
    submit_github_pr_review_async,
)


SAMPLE_DIFF = """diff --git a/backend/routes.py b/backend/routes.py
index 1234567..89abcdef 100644
--- a/backend/routes.py
+++ b/backend/routes.py
@@ -10,6 +10,12 @@ def calculate_metrics():
     pass
 
+def unsafe_run(user_input):
+        # Nested function indent
+        cmd = f"echo {user_input}"
+        res = subprocess.Popen(cmd, shell=True)
+        return res
+
 def safe_handler():
     return True
"""


# ---------------------------------------------------------------------------
# Test 1: Auto-Indentation Snapping Engine
# ---------------------------------------------------------------------------

def test_extract_hunk_line_indent():
    # Line 14 in target file is `        cmd = f"echo {user_input}"` (8 spaces)
    indent = extract_hunk_line_indent(SAMPLE_DIFF, "backend/routes.py", 14)
    assert indent == "        "

    # Line 12 is `def unsafe_run(user_input):` (0 spaces)
    indent_top = extract_hunk_line_indent(SAMPLE_DIFF, "backend/routes.py", 12)
    assert indent_top == ""

    # Line outside diff returns empty string
    assert extract_hunk_line_indent(SAMPLE_DIFF, "backend/routes.py", 999) == ""
    assert extract_hunk_line_indent(SAMPLE_DIFF, "other.py", 14) == ""


def test_reindent_code_suggestion():
    # Fix generated with 0-indent by LLM
    raw_fix = "result = await anyio.to_thread.run_sync(\n    lambda: run_safe(cmd)\n)"
    target_indent = "        "  # 8 spaces
    reindented = reindent_code_suggestion(raw_fix, target_indent)
    
    expected = (
        "        result = await anyio.to_thread.run_sync(\n"
        "            lambda: run_safe(cmd)\n"
        "        )"
    )
    assert reindented == expected


# ---------------------------------------------------------------------------
# Test 2: Prerequisite Import Detection
# ---------------------------------------------------------------------------

def test_detect_prerequisite_imports():
    # Code using anyio without import
    code = "res = await anyio.to_thread.run_sync(task)"
    prereqs = detect_prerequisite_imports(code)
    assert "import anyio" in prereqs

    # Code already importing anyio
    code_with_import = "import anyio\nres = await anyio.to_thread.run_sync(task)"
    assert "import anyio" not in detect_prerequisite_imports(code_with_import)

    # Explicit imports from issue are preserved
    explicit = ["import custom_sec"]
    prereqs_explicit = detect_prerequisite_imports(code, explicit_imports=explicit)
    assert "import custom_sec" in prereqs_explicit
    assert "import anyio" in prereqs_explicit


# ---------------------------------------------------------------------------
# Test 3: Multi-Line Ranges and Comment Formatting
# ---------------------------------------------------------------------------

def test_build_inline_comments_multiline_and_formatting():
    valid_lines = parse_valid_diff_lines(SAMPLE_DIFF)

    # Issue spanning lines 14 to 17 (nested block replacement)
    issue = CodeIssue(
        file_path="backend/routes.py",
        start_line=14,
        line_number=17,
        category="SECURITY",
        severity="CRITICAL",
        title="Command Injection Vulnerability",
        cwe_or_owasp="CWE-78",
        exploit_or_impact="Direct shell command injection via untrusted user_input",
        fix_rationale="Uses safe subprocess argument list and thread offloading",
        suggested_fix="args = ['echo', user_input]\nres = await anyio.to_thread.run_sync(lambda: subprocess.run(args))\nreturn res",
        required_imports=["import subprocess"]
    )

    comments = build_inline_comments([issue], valid_diff_lines=valid_lines, diff_text=SAMPLE_DIFF)
    assert len(comments) == 1
    c = comments[0]

    # Verify Multi-line attributes for GitHub API
    assert c["path"] == "backend/routes.py"
    assert c["line"] == 17
    assert c["start_line"] == 14
    assert c["start_side"] == "RIGHT"
    assert c["side"] == "RIGHT"

    # Verify Body Formatting
    body = c["body"]
    assert "### 🔒 [CRITICAL] `CWE-78` Command Injection Vulnerability" in body
    assert "- **Impact:** Direct shell command injection" in body
    assert "- **Why this fix works:** Uses safe subprocess argument list" in body
    assert "> [!IMPORTANT]" in body
    assert "**Prerequisite:** Ensure `import subprocess`, `import anyio` is added" in body
    assert "```suggestion" in body
    # Verify auto-indentation: start_line is 14 which has 8 spaces
    assert "        args = ['echo', user_input]" in body


def test_build_inline_comments_outside_diff_hunk_skipped():
    valid_lines = parse_valid_diff_lines(SAMPLE_DIFF)

    # Line 50 is outside the diff hunk
    issue = CodeIssue(
        file_path="backend/routes.py",
        line_number=50,
        category="PERFORMANCE",
        severity="MEDIUM",
        title="Uncached Lookup",
        exploit_or_impact="Repeated DB hits",
        suggested_fix="cached_query()"
    )
    comments = build_inline_comments([issue], valid_diff_lines=valid_lines, diff_text=SAMPLE_DIFF)
    assert len(comments) == 0


def test_build_inline_comments_partial_multiline_fallback():
    valid_lines = parse_valid_diff_lines(SAMPLE_DIFF)

    # start_line=5 (outside diff hunk), line_number=15 (inside diff hunk)
    # Should safely fallback to single-line comment on line 15 rather than failing
    issue = CodeIssue(
        file_path="backend/routes.py",
        start_line=5,
        line_number=15,
        category="SECURITY",
        severity="HIGH",
        title="Insecure Line",
        exploit_or_impact="Bad code",
        suggested_fix="safe_code()"
    )
    comments = build_inline_comments([issue], valid_diff_lines=valid_lines, diff_text=SAMPLE_DIFF)
    assert len(comments) == 1
    assert comments[0]["line"] == 15
    assert "start_line" not in comments[0]  # Safely omitted since 5 was outside diff


# ---------------------------------------------------------------------------
# Test 4: Resilient HTTP 422 Error Recovery
# ---------------------------------------------------------------------------

@pytest.mark.anyio
async def test_submit_github_pr_review_resilient_422_recovery():
    """
    Simulates GitHub returning HTTP 422 for comments[1] (invalid line).
    Verifies that submit_github_pr_review_async automatically strips comments[1]
    and retries with comments[0], successfully posting the review.
    """
    review_comments = [
        {"path": "routes.py", "line": 15, "body": "valid comment 0"},
        {"path": "routes.py", "line": 999, "body": "invalid comment 1 outside hunk"}
    ]

    first_resp = MagicMock(spec=httpx.Response)
    first_resp.status_code = 422
    first_resp.text = '{"message": "Validation Failed", "errors": [{"field": "comments[1].line", "code": "invalid"}]}'

    second_resp = MagicMock(spec=httpx.Response)
    second_resp.status_code = 200
    second_resp.json.return_value = {"id": 9901, "html_url": "https://github.com/test/pull/1#review-9901"}

    call_count = 0
    async def mock_post(*args, **kwargs):
        nonlocal call_count
        call_count += 1
        if call_count == 1:
            return first_resp
        return second_resp

    with patch("src.pr_review_crew.tools.github_diff_tool._resolve_token", return_value="fake_token"):
        with patch("httpx.AsyncClient.post", new=mock_post):
            res = await submit_github_pr_review_async(
                repo_name="test-org/test-repo",
                pr_number=1,
                review_body="Summary review",
                comments=review_comments
            )

            assert res["success"] is True
            assert res["review_id"] == 9901
            assert call_count == 2
