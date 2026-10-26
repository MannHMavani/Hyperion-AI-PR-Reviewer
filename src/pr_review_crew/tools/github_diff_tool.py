"""
GitHub Diff & Comment Tools for PR Review Crew.
Refactored to use httpx.AsyncClient with strict 15s timeouts for non-blocking GitHub API operations.
Security Note: Strictly operates via HTTPS APIs; never invokes raw subprocess commands or shell=True.
"""

import os
import re
import asyncio
import logging
import concurrent.futures
from typing import Type, Optional, Dict
import httpx
from pydantic import BaseModel, Field
from crewai.tools import BaseTool

logger = logging.getLogger("pr_review_tools")

# Strict pattern for repository identifiers to prevent SSRF and path traversal
REPO_NAME_PATTERN = re.compile(r"^[a-zA-Z0-9_.\-]+/[a-zA-Z0-9_.\-]+$")


def _get_github_headers(token: str, accept: str = "application/vnd.github.v3+json") -> Dict[str, str]:
    return {
        "Authorization": f"Bearer {token}",
        "Accept": accept,
        "User-Agent": "AI-PR-Reviewer-Hyperion",
        "X-GitHub-Api-Version": "2022-11-28",
    }


def _run_async_safely(coro):
    """Safely executes an async coroutine from synchronous contexts without event-loop collision."""
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        loop = None

    if loop and loop.is_running():
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
            return pool.submit(asyncio.run, coro).result()
    else:
        return asyncio.run(coro)


async def fetch_github_pr_diff_async(repo_name: str, pr_number: int) -> str:
    """Fetches PR metadata and unified diff asynchronously using httpx.AsyncClient."""
    if not repo_name or not REPO_NAME_PATTERN.match(repo_name):
        return f"Error: Invalid repository format '{repo_name}'. Expected 'owner/repo'."

    github_token = os.getenv("GITHUB_TOKEN")
    if not github_token:
        return (
            "Error: GITHUB_TOKEN environment variable is not set. "
            "Please configure a GitHub Personal Access Token in your .env file."
        )

    try:
        async with httpx.AsyncClient(timeout=15.0, follow_redirects=True) as client:
            meta_url = f"https://api.github.com/repos/{repo_name}/pulls/{pr_number}"
            meta_resp = await client.get(meta_url, headers=_get_github_headers(github_token))
            if meta_resp.status_code != 200:
                return (
                    f"Error fetching GitHub PR #{pr_number} metadata from '{repo_name}': "
                    f"HTTP {meta_resp.status_code} - {meta_resp.text}"
                )
            meta = meta_resp.json()

            files_url = f"https://api.github.com/repos/{repo_name}/pulls/{pr_number}/files"
            files_resp = await client.get(files_url, headers=_get_github_headers(github_token))
            files = files_resp.json() if files_resp.status_code == 200 and isinstance(files_resp.json(), list) else []

            files_summary = [
                f"- `{f.get('filename')}` (+{f.get('additions', 0)}, -{f.get('deletions', 0)}, status: {f.get('status', 'modified')})"
                for f in files
            ]
            total_additions = meta.get("additions", 0)
            total_deletions = meta.get("deletions", 0)

            diff_resp = await client.get(
                meta_url,
                headers=_get_github_headers(github_token, accept="application/vnd.github.v3.diff"),
            )
            full_diff = (
                diff_resp.text
                if diff_resp.status_code == 200 and diff_resp.text.strip()
                else "(No textual diff available, e.g. binary files or empty commit)"
            )

            output = (
                f"# PR #{meta.get('number', pr_number)}: {meta.get('title', '')}\n"
                f"**Author:** @{meta.get('user', {}).get('login', 'unknown')} | "
                f"**Base:** `{meta.get('base', {}).get('ref', '')}` ← **Head:** `{meta.get('head', {}).get('ref', '')}`\n"
                f"**Changes:** +{total_additions} / -{total_deletions} across {len(files_summary)} files\n\n"
                f"## Changed Files:\n" + "\n".join(files_summary) + "\n\n"
                f"## Unified Git Diff:\n```diff\n{full_diff}\n```"
            )
            return output
    except Exception as e:
        return f"Error fetching GitHub PR #{pr_number} from '{repo_name}': {str(e)}"


async def post_or_edit_github_comment_async(
    repo_name: str,
    pr_number: int,
    comment_body: str,
    comment_id: Optional[int] = None,
) -> str:
    """Posts or updates an issue comment asynchronously using httpx.AsyncClient."""
    if not repo_name or not REPO_NAME_PATTERN.match(repo_name):
        return f"Error: Invalid repository format '{repo_name}'. Expected 'owner/repo'."

    github_token = os.getenv("GITHUB_TOKEN")
    if not github_token:
        return "Error: GITHUB_TOKEN environment variable is not set."

    try:
        async with httpx.AsyncClient(timeout=15.0, follow_redirects=True) as client:
            if comment_id:
                url = f"https://api.github.com/repos/{repo_name}/issues/comments/{comment_id}"
                resp = await client.patch(
                    url,
                    headers=_get_github_headers(github_token),
                    json={"body": comment_body},
                )
                if resp.status_code in (200, 201):
                    return f"Successfully updated review comment (ID: {comment_id}) on {repo_name} PR #{pr_number}."
                return f"Error updating review comment {comment_id}: HTTP {resp.status_code} - {resp.text}"
            else:
                url = f"https://api.github.com/repos/{repo_name}/issues/{pr_number}/comments"
                resp = await client.post(
                    url,
                    headers=_get_github_headers(github_token),
                    json={"body": comment_body},
                )
                if resp.status_code in (200, 201):
                    data = resp.json()
                    return f"Successfully posted review comment to {repo_name} PR #{pr_number} (Comment ID: {data.get('id')})."
                return f"Error posting review comment to {repo_name} PR #{pr_number}: HTTP {resp.status_code} - {resp.text}"
    except Exception as e:
        return f"Error posting/updating review comment to {repo_name} PR #{pr_number}: {str(e)}"


async def post_initial_review_comment_async(repo_name: str, pr_number: int) -> Optional[int]:
    """Posts the initial in-progress comment asynchronously and returns the comment ID."""
    github_token = os.getenv("GITHUB_TOKEN")
    if not github_token:
        logger.error("GITHUB_TOKEN environment variable is not set; cannot post initial comment.")
        return None
    if not REPO_NAME_PATTERN.match(repo_name):
        logger.error(f"Invalid repo_name '{repo_name}' for post_initial_review_comment.")
        return None

    initial_body = (
        "## ⚡ Hyperion · AI Code Review\n\n"
        "> ⏳ **Reviewing your changes...**\n"
        ">\n"
        "> Running 3 automated audits on this pull request:\n"
        "> - 🔒 **Security** — Checking for leaked secrets, vulnerabilities & injection risks\n"
        "> - ⚡ **Performance** — Spotting slow queries, memory leaks & blocking calls\n"
        "> - 🛠️ **Code Health** — Reviewing architecture, best practices & ready-to-use fixes\n"
        ">\n"
        "> ⏱️ *Hang tight! This comment will update automatically once the review is ready.*"
    )
    try:
        async with httpx.AsyncClient(timeout=15.0, follow_redirects=True) as client:
            url = f"https://api.github.com/repos/{repo_name}/issues/{pr_number}/comments"
            resp = await client.post(
                url,
                headers=_get_github_headers(github_token),
                json={"body": initial_body},
            )
            if resp.status_code in (200, 201):
                comment_id = resp.json().get("id")
                logger.info(f"Successfully posted initial review comment #{comment_id} on {repo_name} PR #{pr_number}")
                return comment_id
            logger.warning(
                f"Failed to post initial review comment to {repo_name} PR #{pr_number}: "
                f"HTTP {resp.status_code} - {resp.text}"
            )
            return None
    except Exception as exc:
        logger.error(f"Exception posting initial review comment to {repo_name} PR #{pr_number}: {exc}")
        return None


class GitHubPRDiffInput(BaseModel):
    repo_name: str = Field(description="Full repository name, e.g. 'octocat/Hello-World'")
    pr_number: int = Field(description="Pull request number, e.g. 42")


class GitHubPRDiffTool(BaseTool):
    name: str = "fetch_github_pr_diff"
    description: str = (
        "Fetches the unified git diff and changed files metadata for a specific GitHub pull request via non-blocking httpx.AsyncClient. "
        "Returns file paths, additions, deletions, and the patch diff content."
    )
    args_schema: Type[BaseModel] = GitHubPRDiffInput

    def _run(self, repo_name: str, pr_number: int) -> str:
        return _run_async_safely(fetch_github_pr_diff_async(repo_name, pr_number))

    async def _arun(self, repo_name: str, pr_number: int) -> str:
        return await fetch_github_pr_diff_async(repo_name, pr_number)


class PostGitHubCommentInput(BaseModel):
    repo_name: str = Field(description="Full repository name, e.g. 'octocat/Hello-World'")
    pr_number: int = Field(description="Pull request number, e.g. 42")
    comment_body: str = Field(description="Markdown body of the review comment to post")
    comment_id: Optional[int] = Field(default=None, description="Optional GitHub issue comment ID to edit in-place")


class PostGitHubCommentTool(BaseTool):
    name: str = "post_github_pr_comment"
    description: str = (
        "Posts or updates a Markdown review comment to a GitHub pull request using non-blocking httpx.AsyncClient. "
        "Strictly read-only with respect to code: does NOT approve, merge, or close the PR."
    )
    args_schema: Type[BaseModel] = PostGitHubCommentInput

    def _run(self, repo_name: str, pr_number: int, comment_body: str, comment_id: Optional[int] = None) -> str:
        return _run_async_safely(post_or_edit_github_comment_async(repo_name, pr_number, comment_body, comment_id))

    async def _arun(self, repo_name: str, pr_number: int, comment_body: str, comment_id: Optional[int] = None) -> str:
        return await post_or_edit_github_comment_async(repo_name, pr_number, comment_body, comment_id)

    def post_initial_review_comment(self, repo_name: str, pr_number: int) -> Optional[int]:
        """Synchronously posts initial in-progress comment (safe to call from sync worker threads)."""
        res = _run_async_safely(post_initial_review_comment_async(repo_name, pr_number))
        return res if isinstance(res, int) else None

    def update_review_comment(self, repo_name: str, pr_number: int, comment_id: int, review_body: str) -> str:
        """Synchronously updates an existing comment (safe to call from sync worker threads)."""
        return _run_async_safely(post_or_edit_github_comment_async(repo_name, pr_number, review_body, comment_id=comment_id))

    async def apost_initial_review_comment(self, repo_name: str, pr_number: int) -> Optional[int]:
        """Asynchronously posts initial in-progress comment."""
        return await post_initial_review_comment_async(repo_name, pr_number)

    async def aupdate_review_comment(self, repo_name: str, pr_number: int, comment_id: int, review_body: str) -> str:
        """Asynchronously updates an existing comment."""
        return await post_or_edit_github_comment_async(repo_name, pr_number, review_body, comment_id=comment_id)
