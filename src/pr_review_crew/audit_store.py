"""
In-Memory Audit Store & GitHub Startup Sync for Hyperion.
Maintains a thread-safe, bounded ring buffer of recent PR reviews in memory (Zero Database).
Hydrates automatically on container startup from the GitHub API, providing persistent-like
dashboard history across Render free-tier spin-downs without violating the No-Database rule.
"""

import os
import re
import time
import logging
import threading
from typing import List, Dict, Any, Optional
from collections import deque
from datetime import datetime, timezone
import httpx
from pydantic import BaseModel, Field

from src.pr_review_crew.tools.github_diff_tool import SSRFBlockingTransport

logger = logging.getLogger("hyperion_audit_store")


class AuditRecord(BaseModel):
    id: str = Field(..., description="Unique record identifier, e.g. 'repo#pr'")
    repo_name: str = Field(..., description="GitHub repository name, e.g. 'owner/repo'")
    pr_number: int = Field(..., description="Pull request number")
    pr_title: str = Field("Pull Request Review", description="PR title or summary headline")
    merge_recommendation: str = Field("APPROVE", description="APPROVE, REQUEST_CHANGES, or COMMENT")
    security_score: int = Field(100, ge=0, le=100)
    performance_score: int = Field(100, ge=0, le=100)
    confidence_score: int = Field(100, ge=0, le=100)
    issues_count: int = Field(0, ge=0)
    pr_summary: str = Field("", description="Executive summary of the PR")
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"))
    duration_sec: float = Field(0.0, description="Pipeline review latency in seconds")
    changed_files_count: int = Field(0)
    total_additions: int = Field(0)
    total_deletions: int = Field(0)
    html_url: Optional[str] = Field(None, description="Direct URL to the PR on GitHub")
    raw_markdown: Optional[str] = Field(None, description="Full formatted review markdown")


def parse_review_comment_to_record(
    repo_name: str,
    pr_number: int,
    comment_body: str,
    comment_id: Optional[int] = None,
    created_at: Optional[str] = None,
    html_url: Optional[str] = None,
) -> Optional[AuditRecord]:
    """
    Parses a GitHub review comment posted by Hyperion into an AuditRecord.
    Returns None if the comment is not a completed Hyperion review.
    """
    if not comment_body or "## ⚡ Hyperion AI Code Review" not in comment_body:
        return None

    # Ignore in-progress comments
    if "Review in Progress..." in comment_body:
        return None

    # 1. Recommendation
    rec_match = re.search(r"## ⚡ Hyperion AI Code Review · .*?\b(APPROVE|REQUEST CHANGES|COMMENT)\b", comment_body)
    rec = rec_match.group(1).replace(" ", "_") if rec_match else "APPROVE"

    # 2. PR Summary
    sum_match = re.search(r"> 🤖 \*\*PR Overview:\*\* (.*?)(?:\n\n|\n>|\n###|$)", comment_body, re.DOTALL)
    pr_summary = sum_match.group(1).strip() if sum_match else "Automated PR review complete."

    # 3. Health Scores
    sec_match = re.search(r"🛡️ \*\*Security Health\*\* \| `(\d+)/100`", comment_body)
    perf_match = re.search(r"⚡ \*\*Performance Health\*\* \| `(\d+)/100`", comment_body)
    conf_match = re.search(r"🎯 \*\*Review Confidence\*\* \| `(\d+)%`", comment_body)

    sec_score = int(sec_match.group(1)) if sec_match else 100
    perf_score = int(perf_match.group(1)) if perf_match else 100
    conf_score = int(conf_match.group(1)) if conf_match else 100

    # 4. Telemetry metrics
    files_match = re.search(r"\*\*Files Audited\*\* \| `(\d+) files`", comment_body)
    lines_match = re.search(r"\*\*Lines Inspected\*\* \| `\+(\d+) / -(\d+)`", comment_body)
    latency_match = re.search(r"\*\*Pipeline Latency\*\* \| `([\d\.]+)s`", comment_body)

    files_count = int(files_match.group(1)) if files_match else 0
    adds = int(lines_match.group(1)) if lines_match else 0
    dels = int(lines_match.group(2)) if lines_match else 0
    latency = float(latency_match.group(1)) if latency_match else 0.0

    # 5. Issues Count (count detected issue details boxes)
    issues_count = len(re.findall(r"<summary>.*?<b>\d+\.\s*\[(CRITICAL|HIGH|MEDIUM|LOW)\]", comment_body))

    rec_id = f"{repo_name}#{pr_number}" if not comment_id else f"{repo_name}#{pr_number}-{comment_id}"
    pr_url = html_url or f"https://github.com/{repo_name}/pull/{pr_number}"

    return AuditRecord(
        id=rec_id,
        repo_name=repo_name,
        pr_number=pr_number,
        pr_title=f"Review for #{pr_number}",
        merge_recommendation=rec,
        security_score=sec_score,
        performance_score=perf_score,
        confidence_score=conf_score,
        issues_count=issues_count,
        pr_summary=pr_summary,
        created_at=created_at or datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        duration_sec=latency,
        changed_files_count=files_count,
        total_additions=adds,
        total_deletions=dels,
        html_url=pr_url,
        raw_markdown=comment_body,
    )


class AuditHistoryStore:
    """
    Thread-safe in-memory ring buffer (default maxlen=50) for tracking PR audit metrics.
    Completely database-free; safely hydrated on-demand or at container startup from GitHub API.
    """

    def __init__(self, max_records: int = 50):
        self._max_records = max_records
        self._records: deque = deque(maxlen=max_records)
        self._lock = threading.Lock()
        self._last_sync_time: Optional[float] = None
        self._sync_in_progress = False

    def add_record(self, record: AuditRecord) -> None:
        """Adds or updates an audit record in the in-memory ring buffer."""
        with self._lock:
            # Avoid duplicate records for the same repo#pr
            filtered = [r for r in self._records if r.id != record.id]
            self._records = deque(filtered, maxlen=self._max_records)
            self._records.appendleft(record)

    def get_all(self) -> List[AuditRecord]:
        """Returns all audit records in descending chronological order."""
        with self._lock:
            return list(self._records)

    def get_stats(self) -> Dict[str, Any]:
        """Calculates aggregate metrics for the dashboard KPI cards."""
        with self._lock:
            records = list(self._records)

        total_reviews = len(records)
        if total_reviews == 0:
            return {
                "total_reviews": 0,
                "approved_count": 0,
                "changes_requested_count": 0,
                "approval_rate_pct": 100.0,
                "avg_security_score": 100.0,
                "avg_performance_score": 100.0,
                "avg_latency_sec": 0.0,
                "total_lines_inspected": 0,
                "last_sync_time": self._last_sync_time,
                "sync_in_progress": self._sync_in_progress,
            }

        approved = sum(1 for r in records if r.merge_recommendation == "APPROVE")
        changes_req = sum(1 for r in records if r.merge_recommendation == "REQUEST_CHANGES")
        avg_sec = sum(r.security_score for r in records) / total_reviews
        avg_perf = sum(r.performance_score for r in records) / total_reviews
        avg_latency = sum(r.duration_sec for r in records) / total_reviews
        total_lines = sum(r.total_additions + r.total_deletions for r in records)

        return {
            "total_reviews": total_reviews,
            "approved_count": approved,
            "changes_requested_count": changes_req,
            "approval_rate_pct": round((approved / total_reviews) * 100.0, 1),
            "avg_security_score": round(avg_sec, 1),
            "avg_performance_score": round(avg_perf, 1),
            "avg_latency_sec": round(avg_latency, 2),
            "total_lines_inspected": total_lines,
            "last_sync_time": self._last_sync_time,
            "sync_in_progress": self._sync_in_progress,
        }

    async def sync_recent_github_reviews_async(self, target_repos: Optional[List[str]] = None) -> int:
        """
        Synchronizes historical Hyperion review comments directly from GitHub into RAM.
        Can be executed on container boot or on-demand via the dashboard 'Sync' button.
        Zero Database touches; purely hydrates RAM.
        """
        if self._sync_in_progress:
            logger.info("GitHub review sync already in progress. Skipping duplicate run.")
            return 0

        self._sync_in_progress = True
        synced_count = 0
        try:
            from src.pr_review_crew.auth.github_app import app_auth_manager

            # Determine repositories to inspect
            repos = list(target_repos or [])
            if not repos:
                env_repo = os.getenv("GITHUB_REPOSITORY")
                if env_repo:
                    repos.append(env_repo)
                # Known default repositories
                repos.extend(["mannmavani1/Content_Research_Agent", "mannmavani1/ai-pr-reviewer"])
            
            # Deduplicate while preserving order
            unique_repos = []
            for r in repos:
                if r and r not in unique_repos:
                    unique_repos.append(r)

            token = app_auth_manager.get_active_token()
            if not token:
                logger.info("No GitHub token available for startup sync. Proceeding with clean buffer.")
                return 0

            headers = {
                "Authorization": f"Bearer {token}",
                "Accept": "application/vnd.github.v3+json",
                "User-Agent": "Hyperion-Audit-Dashboard",
            }

            async with httpx.AsyncClient(transport=SSRFBlockingTransport(), timeout=12.0, follow_redirects=False) as client:
                for repo in unique_repos[:5]:  # Limit to top 5 repos to avoid latency spikes on boot
                    try:
                        # Fetch recent issue comments containing Hyperion reviews
                        url = f"https://api.github.com/repos/{repo}/issues/comments?sort=updated&direction=desc&per_page=20"
                        resp = await client.get(url, headers=headers)
                        if resp.status_code != 200:
                            continue

                        comments = resp.json()
                        if not isinstance(comments, list):
                            continue

                        for c in comments:
                            body = c.get("body", "")
                            if "## ⚡ Hyperion AI Code Review" not in body:
                                continue

                            # Extract PR number from issue_url (e.g. .../issues/42)
                            issue_url = c.get("issue_url", "")
                            pr_num = int(issue_url.split("/")[-1]) if issue_url and issue_url.split("/")[-1].isdigit() else 0
                            if not pr_num:
                                continue

                            record = parse_review_comment_to_record(
                                repo_name=repo,
                                pr_number=pr_num,
                                comment_body=body,
                                comment_id=c.get("id"),
                                created_at=c.get("created_at"),
                                html_url=c.get("html_url"),
                            )
                            if record:
                                self.add_record(record)
                                synced_count += 1
                    except Exception as repo_err:
                        logger.warning(f"Failed to sync reviews for repo {repo}: {repo_err}")

            self._last_sync_time = time.time()
            logger.info(f"✅ Successfully hydrated {synced_count} historical reviews into in-memory store from GitHub.")
            return synced_count
        except Exception as exc:
            logger.error(f"Error during GitHub review sync: {exc}")
            return synced_count
        finally:
            self._sync_in_progress = False


# Global singleton in-memory audit store
audit_store = AuditHistoryStore(max_records=50)
