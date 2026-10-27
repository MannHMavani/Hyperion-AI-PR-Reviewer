"""
Unit & Integration Tests for Hyperion Web Dashboard and In-Memory Audit Store.
Tests in-memory ring buffer bounds, comment parsing, KPI calculations, and FastAPI endpoints.
"""

import os
import sys
import pytest
from httpx import AsyncClient, ASGITransport

# Add project root to sys.path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from src.pr_review_crew.webhook_server import app
from src.pr_review_crew.audit_store import (
    AuditRecord,
    AuditHistoryStore,
    parse_review_comment_to_record,
)


def test_audit_store_add_and_stats():
    """Verify thread-safe in-memory ring buffer behavior and aggregate KPI calculation."""
    store = AuditHistoryStore(max_records=3)

    r1 = AuditRecord(
        id="repo#1",
        repo_name="octocat/Hello-World",
        pr_number=1,
        merge_recommendation="APPROVE",
        security_score=100,
        performance_score=95,
        confidence_score=95,
        duration_sec=5.0,
        total_additions=50,
        total_deletions=10,
    )
    r2 = AuditRecord(
        id="repo#2",
        repo_name="octocat/Hello-World",
        pr_number=2,
        merge_recommendation="REQUEST_CHANGES",
        security_score=40,
        performance_score=80,
        confidence_score=90,
        duration_sec=7.0,
        total_additions=120,
        total_deletions=30,
    )

    store.add_record(r1)
    store.add_record(r2)

    records = store.get_all()
    assert len(records) == 2
    # Verify descending chronological order (most recent first)
    assert records[0].id == "repo#2"
    assert records[1].id == "repo#1"

    stats = store.get_stats()
    assert stats["total_reviews"] == 2
    assert stats["approved_count"] == 1
    assert stats["changes_requested_count"] == 1
    assert stats["approval_rate_pct"] == 50.0
    assert stats["avg_security_score"] == 70.0
    assert stats["avg_performance_score"] == 87.5
    assert stats["avg_latency_sec"] == 6.0
    assert stats["total_lines_inspected"] == 210

    # Test ring buffer bound eviction (max_records=3)
    r3 = AuditRecord(id="repo#3", repo_name="test/repo", pr_number=3)
    r4 = AuditRecord(id="repo#4", repo_name="test/repo", pr_number=4)
    store.add_record(r3)
    store.add_record(r4)

    records = store.get_all()
    assert len(records) == 3
    assert records[0].id == "repo#4"
    assert records[1].id == "repo#3"
    assert records[2].id == "repo#2"  # repo#1 evicted


def test_parse_review_comment_to_record():
    """Verify parsing of formatted Hyperion GitHub review comments into AuditRecords."""
    sample_comment = """## ⚡ Hyperion AI Code Review · ✅ APPROVE

> 🤖 **PR Overview:** The PR implements secure WorkOS authentication and async pooling.

### 📊 Review Health Matrix

| Metric | Score | Assessment | Status |
| :--- | :---: | :--- | :---: |
| 🛡️ **Security Health** | `95/100` | 🟢 Excellent | 🟢 |
| ⚡ **Performance Health** | `90/100` | 🟢 Optimal | 🟢 |
| 🎯 **Review Confidence** | `98%` | High verification signal | 🟢 |

<details>
<summary>🔍 <b>Hyperion Audit Telemetry & Diff Scope</b></summary>

| Metric | Measurement | Assessment |
| :--- | :--- | :--- |
| **Files Audited** | `12 files` | 100% of PR diff evaluated |
| **Lines Inspected** | `+340 / -85` | Complete unified git hunks |
| **Pipeline Latency** | `6.25s` | Non-blocking async execution |
</details>
"""
    record = parse_review_comment_to_record(
        repo_name="mannmavani1/Content_Research_Agent",
        pr_number=8,
        comment_body=sample_comment,
        comment_id=12345,
    )

    assert record is not None
    assert record.repo_name == "mannmavani1/Content_Research_Agent"
    assert record.pr_number == 8
    assert record.merge_recommendation == "APPROVE"
    assert record.security_score == 95
    assert record.performance_score == 90
    assert record.confidence_score == 98
    assert record.changed_files_count == 12
    assert record.total_additions == 340
    assert record.total_deletions == 85
    assert record.duration_sec == 6.25
    assert "WorkOS authentication" in record.pr_summary


def test_parse_review_comment_ignores_in_progress():
    """Verify in-progress comments are not treated as completed reviews."""
    in_progress = """## ⚡ Hyperion Code Review
> ⏳ **Review in Progress...**
> - 🔄 Step 1/4: Fetching diff...
"""
    rec = parse_review_comment_to_record("test/repo", 1, in_progress)
    assert rec is None


@pytest.mark.anyio
async def test_dashboard_endpoints():
    """Test GET /dashboard HTML and /api/dashboard/stats JSON endpoints."""
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        # 1. Test HTML Dashboard
        resp_html = await client.get("/dashboard")
        assert resp_html.status_code == 200
        assert "text/html" in resp_html.headers.get("content-type", "")
        assert "Hyperion Code Review" in resp_html.text
        assert "id=\"sync-btn\"" in resp_html.text

        # 2. Test Stats API
        resp_stats = await client.get("/api/dashboard/stats")
        assert resp_stats.status_code == 200
        data = resp_stats.json()
        assert "stats" in data
        assert "reviews" in data
        assert "total_reviews" in data["stats"]

        # 3. Test Sandbox empty diff validation
        resp_sandbox = await client.post("/api/dashboard/sandbox", json={"diff_content": "   "})
        assert resp_sandbox.status_code == 400
        assert "Empty git diff provided" in resp_sandbox.json()["detail"]
