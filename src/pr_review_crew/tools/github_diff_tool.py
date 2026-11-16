"""
GitHub Diff & Comment Tools for PR Review Crew.
Refactored to use httpx.AsyncClient with strict 15s timeouts for non-blocking GitHub API operations.
Security Note: Strictly operates via HTTPS APIs; never invokes raw subprocess commands or shell=True.
"""

import os
import re
import base64
import asyncio
import logging
import socket
import ipaddress
import concurrent.futures
import textwrap
from typing import Type, Optional, Dict, List, Any, Tuple, Set
import httpx
from pydantic import BaseModel, Field
from crewai.tools import BaseTool
from src.pr_review_crew.schemas import PRDiffMetadata

logger = logging.getLogger("pr_review_tools")

# Strict pattern for repository identifiers to prevent SSRF and path traversal
REPO_NAME_PATTERN = re.compile(r"^(?!.*\.\.)[a-zA-Z0-9_.\-]+/[a-zA-Z0-9_.\-]+$")


class SSRFBlockingTransport(httpx.AsyncHTTPTransport):
    """
    SSRF-hardened AsyncHTTPTransport using ipaddress and socket.gethostbyname
    to validate host IPs before request execution.
    Rejects private, loopback, link-local, reserved, and multicast IP ranges.
    """

    def __init__(self, *args, **kwargs):
        kwargs.setdefault("verify", True)
        super().__init__(*args, **kwargs)

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        host = request.url.host
        try:
            resolved_ip = socket.gethostbyname(host)
            ip_obj = ipaddress.ip_address(resolved_ip)
            if (
                ip_obj.is_private
                or ip_obj.is_loopback
                or ip_obj.is_link_local
                or ip_obj.is_reserved
                or ip_obj.is_multicast
            ):
                raise httpx.ConnectError(
                    f"SSRF blocked: Host '{host}' resolved to forbidden IP '{resolved_ip}'"
                )
        except (socket.gaierror, socket.error) as exc:
            raise httpx.ConnectError(f"DNS resolution failed for '{host}': {exc}")

        return await super().handle_async_request(request)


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


def _resolve_token(auth_token: Optional[str] = None) -> Optional[str]:
    """Resolves active GitHub token: custom auth_token -> GITHUB_TOKEN environment variable."""
    return auth_token or os.getenv("GITHUB_TOKEN")


async def fetch_github_pr_diff_with_metadata_async(
    repo_name: str, pr_number: int, auth_token: Optional[str] = None
) -> Tuple[str, PRDiffMetadata]:
    """Fetches PR metadata and unified diff asynchronously, returning both formatted diff text and PRDiffMetadata."""
    if not repo_name or not REPO_NAME_PATTERN.match(repo_name):
        err = f"Error: Invalid repository format '{repo_name}'. Expected 'owner/repo'."
        return err, PRDiffMetadata()

    github_token = _resolve_token(auth_token)
    if not github_token:
        err = (
            "Error: GITHUB_TOKEN environment variable is not set and GitHub App token is not available. "
            "Please configure GITHUB_TOKEN or install the GitHub App."
        )
        return err, PRDiffMetadata()

    try:
        async with httpx.AsyncClient(transport=SSRFBlockingTransport(), timeout=15.0, follow_redirects=False) as client:
            meta_url = f"https://api.github.com/repos/{repo_name}/pulls/{pr_number}"
            meta_resp = await client.get(meta_url, headers=_get_github_headers(github_token))
            if meta_resp.status_code != 200:
                err = (
                    f"Error fetching GitHub PR #{pr_number} metadata from '{repo_name}': "
                    f"HTTP {meta_resp.status_code} - {meta_resp.text}"
                )
                return err, PRDiffMetadata()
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

            diff_metadata = PRDiffMetadata(
                total_additions=total_additions,
                total_deletions=total_deletions,
                changed_files_count=len(files),
                changed_files=[
                    {
                        "filename": f.get("filename", ""),
                        "additions": f.get("additions", 0),
                        "deletions": f.get("deletions", 0),
                        "status": f.get("status", "modified"),
                    }
                    for f in files
                ],
                raw_diff_bytes=len(full_diff.encode("utf-8")),
                input_tokens=(len(output) + 3) // 4,
                pr_body=meta.get("body") or "",
                head_branch=meta.get("head", {}).get("ref", ""),
                base_branch=meta.get("base", {}).get("ref", ""),
            )
            return output, diff_metadata
    except Exception as e:
        err = f"Error fetching GitHub PR #{pr_number} from '{repo_name}': {str(e)}"
        return err, PRDiffMetadata()


async def fetch_github_pr_diff_async(repo_name: str, pr_number: int, auth_token: Optional[str] = None) -> str:
    """Fetches PR metadata and unified diff asynchronously using httpx.AsyncClient."""
    diff_text, _ = await fetch_github_pr_diff_with_metadata_async(repo_name, pr_number, auth_token=auth_token)
    return diff_text


async def post_or_edit_github_comment_async(
    repo_name: str,
    pr_number: int,
    comment_body: str,
    comment_id: Optional[int] = None,
    auth_token: Optional[str] = None,
) -> str:
    """Posts or updates an issue comment asynchronously using httpx.AsyncClient."""
    if not repo_name or not REPO_NAME_PATTERN.match(repo_name):
        return f"Error: Invalid repository format '{repo_name}'. Expected 'owner/repo'."

    github_token = _resolve_token(auth_token)
    if not github_token:
        return "Error: Neither GitHub App token nor GITHUB_TOKEN is available."

    try:
        async with httpx.AsyncClient(transport=SSRFBlockingTransport(), timeout=15.0, follow_redirects=False) as client:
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


async def post_initial_review_comment_async(
    repo_name: str,
    pr_number: int,
    auth_token: Optional[str] = None,
) -> Optional[int]:
    """Posts the initial in-progress comment asynchronously and returns the comment ID."""
    github_token = _resolve_token(auth_token)
    if not github_token:
        logger.error("No valid GitHub token available; cannot post initial comment.")
        return None
    if not REPO_NAME_PATTERN.match(repo_name):
        logger.error(f"Invalid repo_name '{repo_name}' for post_initial_review_comment.")
        return None

    initial_body = (
        "## ⚡ Hyperion Code Review\n\n"
        "> ⏳ **Review in Progress...**\n"
        ">\n"
        "> - 🔄 **Step 1/4:** Fetching PR metadata and git diff hunks...\n"
        "> - ⚪ **Step 2/4:** Security vulnerability & taint analysis\n"
        "> - ⚪ **Step 3/4:** Algorithmic & database performance audit\n"
        "> - ⚪ **Step 4/4:** Architectural synthesis & executive verdict\n"
        ">\n"
        "> ⏱️ *Hang tight! Real-time progress updates are streaming directly to this comment.*"
    )
    try:
        async with httpx.AsyncClient(transport=SSRFBlockingTransport(), timeout=15.0, follow_redirects=False) as client:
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
    auth_token: Optional[str] = None
    last_metadata: Optional[PRDiffMetadata] = None

    def _run(self, repo_name: str, pr_number: int, auth_token: Optional[str] = None) -> str:
        tok = auth_token or self.auth_token
        output, meta = _run_async_safely(fetch_github_pr_diff_with_metadata_async(repo_name, pr_number, auth_token=tok))
        self.last_metadata = meta
        return output

    async def _arun(self, repo_name: str, pr_number: int, auth_token: Optional[str] = None) -> str:
        tok = auth_token or self.auth_token
        output, meta = await fetch_github_pr_diff_with_metadata_async(repo_name, pr_number, auth_token=tok)
        self.last_metadata = meta
        return output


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
    auth_token: Optional[str] = None

    def _run(self, repo_name: str, pr_number: int, comment_body: str, comment_id: Optional[int] = None, auth_token: Optional[str] = None) -> str:
        tok = auth_token or self.auth_token
        return _run_async_safely(post_or_edit_github_comment_async(repo_name, pr_number, comment_body, comment_id, auth_token=tok))

    async def _arun(self, repo_name: str, pr_number: int, comment_body: str, comment_id: Optional[int] = None, auth_token: Optional[str] = None) -> str:
        tok = auth_token or self.auth_token
        return await post_or_edit_github_comment_async(repo_name, pr_number, comment_body, comment_id, auth_token=tok)

    def post_initial_review_comment(self, repo_name: str, pr_number: int, auth_token: Optional[str] = None) -> Optional[int]:
        """Synchronously posts initial in-progress comment (safe to call from sync worker threads)."""
        tok = auth_token or self.auth_token
        res = _run_async_safely(post_initial_review_comment_async(repo_name, pr_number, auth_token=tok))
        return res if isinstance(res, int) else None

    def update_review_comment(self, repo_name: str, pr_number: int, comment_id: int, review_body: str, auth_token: Optional[str] = None) -> str:
        """Synchronously updates an existing comment (safe to call from sync worker threads)."""
        tok = auth_token or self.auth_token
        return _run_async_safely(post_or_edit_github_comment_async(repo_name, pr_number, review_body, comment_id=comment_id, auth_token=tok))

    async def apost_initial_review_comment(self, repo_name: str, pr_number: int, auth_token: Optional[str] = None) -> Optional[int]:
        """Asynchronously posts initial in-progress comment."""
        tok = auth_token or self.auth_token
        return await post_initial_review_comment_async(repo_name, pr_number, auth_token=tok)

    async def aupdate_review_comment(self, repo_name: str, pr_number: int, comment_id: int, review_body: str, auth_token: Optional[str] = None) -> str:
        """Asynchronously updates an existing comment."""
        tok = auth_token or self.auth_token
        return await post_or_edit_github_comment_async(repo_name, pr_number, review_body, comment_id=comment_id, auth_token=tok)

    def submit_pr_review(
        self,
        repo_name: str,
        pr_number: int,
        review_body: str,
        event: str = "COMMENT",
        comments: Optional[List[Dict[str, Any]]] = None,
        commit_id: Optional[str] = None,
        auth_token: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Synchronously submits a GitHub Pull Request Review (with inline diff comments)."""
        tok = auth_token or self.auth_token
        return _run_async_safely(
            submit_github_pr_review_async(
                repo_name=repo_name,
                pr_number=pr_number,
                review_body=review_body,
                event=event,
                comments=comments,
                commit_id=commit_id,
                auth_token=tok,
            )
        )

    def get_pr_details(self, repo_name: str, pr_number: int, auth_token: Optional[str] = None) -> Optional[Dict[str, Any]]:
        """Synchronously retrieves PR metadata (head branch, commit SHA, base branch)."""
        tok = auth_token or self.auth_token
        return _run_async_safely(get_pr_details_async(repo_name, pr_number, auth_token=tok))

    def get_file_content_and_sha(self, repo_name: str, file_path: str, ref: str, auth_token: Optional[str] = None) -> Optional[Tuple[str, str]]:
        """Synchronously fetches file content and blob SHA from GitHub API."""
        tok = auth_token or self.auth_token
        return _run_async_safely(get_file_content_and_sha_async(repo_name, file_path, ref, auth_token=tok))

    def commit_file_to_branch(
        self,
        repo_name: str,
        branch: str,
        file_path: str,
        new_content: str,
        blob_sha: Optional[str] = None,
        message: str = "fix(hyperion): apply recommended code review fixes",
        auth_token: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Synchronously commits updated file content directly to the target PR branch."""
        tok = auth_token or self.auth_token
        return _run_async_safely(
            commit_file_to_branch_async(
                repo_name=repo_name,
                branch=branch,
                file_path=file_path,
                new_content=new_content,
                blob_sha=blob_sha,
                message=message,
                auth_token=tok,
            )
        )

    def create_branch(
        self,
        repo_name: str,
        branch_name: str,
        from_sha: str,
        auth_token: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Synchronously creates or updates a branch pointing to from_sha."""
        tok = auth_token or self.auth_token
        return _run_async_safely(
            create_branch_async(repo_name=repo_name, branch_name=branch_name, from_sha=from_sha, auth_token=tok)
        )

    def create_pull_request(
        self,
        repo_name: str,
        title: str,
        head_branch: str,
        base_branch: str,
        body: str = "",
        draft: bool = False,
        auth_token: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Synchronously creates a new Pull Request targeting base_branch."""
        tok = auth_token or self.auth_token
        return _run_async_safely(
            create_pull_request_async(
                repo_name=repo_name,
                title=title,
                head_branch=head_branch,
                base_branch=base_branch,
                body=body,
                draft=draft,
                auth_token=tok,
            )
        )

    def update_pr_description(
        self,
        repo_name: str,
        pr_number: int,
        new_body: str,
        auth_token: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Synchronously updates a PR description (body field)."""
        tok = auth_token or self.auth_token
        return _run_async_safely(
            update_pr_description_async(
                repo_name=repo_name,
                pr_number=pr_number,
                new_body=new_body,
                auth_token=tok,
            )
        )

    async def aupdate_pr_description(
        self,
        repo_name: str,
        pr_number: int,
        new_body: str,
        auth_token: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Asynchronously updates a PR description (body field)."""
        tok = auth_token or self.auth_token
        return await update_pr_description_async(
            repo_name=repo_name,
            pr_number=pr_number,
            new_body=new_body,
            auth_token=tok,
        )

    def update_pr_title(
        self, repo_name: str, pr_number: int, new_title: str, auth_token: Optional[str] = None
    ) -> Dict[str, Any]:
        """Synchronously updates a PR title."""
        tok = auth_token or self.auth_token
        return _run_async_safely(update_pr_title_async(repo_name, pr_number, new_title, auth_token=tok))

    async def aupdate_pr_title(
        self, repo_name: str, pr_number: int, new_title: str, auth_token: Optional[str] = None
    ) -> Dict[str, Any]:
        """Asynchronously updates a PR title."""
        tok = auth_token or self.auth_token
        return await update_pr_title_async(repo_name, pr_number, new_title, auth_token=tok)

    def add_pr_labels(
        self, repo_name: str, pr_number: int, labels: List[str], auth_token: Optional[str] = None
    ) -> Dict[str, Any]:
        """Synchronously applies labels to a PR."""
        tok = auth_token or self.auth_token
        return _run_async_safely(add_pr_labels_async(repo_name, pr_number, labels, auth_token=tok))

    async def aadd_pr_labels(
        self, repo_name: str, pr_number: int, labels: List[str], auth_token: Optional[str] = None
    ) -> Dict[str, Any]:
        """Asynchronously applies labels to a PR."""
        tok = auth_token or self.auth_token
        return await add_pr_labels_async(repo_name, pr_number, labels, auth_token=tok)



async def get_pr_details_async(repo_name: str, pr_number: int, auth_token: Optional[str] = None) -> Optional[Dict[str, Any]]:
    """Fetches PR metadata including head branch ref, commit SHA, and base branch."""
    if not repo_name or not REPO_NAME_PATTERN.match(repo_name):
        return None
    github_token = _resolve_token(auth_token)
    if not github_token:
        return None

    try:
        async with httpx.AsyncClient(transport=SSRFBlockingTransport(), timeout=15.0, follow_redirects=False) as client:
            url = f"https://api.github.com/repos/{repo_name}/pulls/{pr_number}"
            resp = await client.get(url, headers=_get_github_headers(github_token))
            if resp.status_code == 200:
                data = resp.json()
                return {
                    "number": pr_number,
                    "title": data.get("title", ""),
                    "head_ref": data.get("head", {}).get("ref", ""),
                    "head_sha": data.get("head", {}).get("sha", ""),
                    "base_ref": data.get("base", {}).get("ref", ""),
                    "head_repo": data.get("head", {}).get("repo", {}).get("full_name", repo_name),
                    "author": data.get("user", {}).get("login", ""),
                    "state": data.get("state", "open"),
                }
            logger.warning(f"Failed to fetch PR #{pr_number} details from {repo_name}: HTTP {resp.status_code}")
            return None
    except Exception as exc:
        logger.error(f"Exception fetching PR #{pr_number} details: {exc}")
        return None


async def submit_github_pr_review_async(
    repo_name: str,
    pr_number: int,
    review_body: str,
    event: str = "COMMENT",  # "COMMENT", "REQUEST_CHANGES", "APPROVE"
    comments: Optional[List[Dict[str, Any]]] = None,
    commit_id: Optional[str] = None,
    auth_token: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Submits a GitHub PR review with optional inline line comments using POST /repos/{owner}/{repo}/pulls/{pr_number}/reviews.
    If GitHub rejects inline comments with 422 (e.g. line outside diff hunk), automatically falls back to summary review.
    """
    if not repo_name or not REPO_NAME_PATTERN.match(repo_name):
        return {"success": False, "error": f"Invalid repository format '{repo_name}'."}

    github_token = _resolve_token(auth_token)
    if not github_token:
        return {"success": False, "error": "No GitHub authentication token available."}

    payload: Dict[str, Any] = {
        "body": review_body,
        "event": event,
    }
    if commit_id:
        payload["commit_id"] = commit_id
    if comments:
        payload["comments"] = comments

    try:
        async with httpx.AsyncClient(transport=SSRFBlockingTransport(), timeout=15.0, follow_redirects=False) as client:
            url = f"https://api.github.com/repos/{repo_name}/pulls/{pr_number}/reviews"
            resp = await client.post(url, headers=_get_github_headers(github_token), json=payload)
            if resp.status_code in (200, 201):
                data = resp.json()
                logger.info(f"Successfully submitted GitHub review #{data.get('id')} on {repo_name} PR #{pr_number}")
                return {"success": True, "review_id": data.get("id"), "html_url": data.get("html_url")}

            # Handle GitHub constraint: Cannot submit REQUEST_CHANGES or APPROVE on own pull request
            if resp.status_code == 422 and "own pull request" in resp.text.lower():
                logger.warning(
                    f"GitHub rejected '{payload.get('event')}' on own PR #{pr_number}. "
                    "Retrying review with 'COMMENT' event to preserve inline suggestions..."
                )
                payload["event"] = "COMMENT"
                retry_resp = await client.post(url, headers=_get_github_headers(github_token), json=payload)
                if retry_resp.status_code in (200, 201):
                    data = retry_resp.json()
                    logger.info(f"Successfully submitted GitHub review #{data.get('id')} as COMMENT on {repo_name} PR #{pr_number}")
                    return {"success": True, "review_id": data.get("id"), "html_url": data.get("html_url")}
                resp = retry_resp

            # Fallback if comments were rejected (e.g. line outside diff hunk)
            if resp.status_code == 422 and "comments" in payload and payload["comments"]:
                # Attempt granular recovery: identify which comments caused 422 and preserve the rest
                bad_indices = set(map(int, re.findall(r"comments\[(\d+)\]", resp.text)))
                if bad_indices:
                    remaining_comments = [c for idx, c in enumerate(payload["comments"]) if idx not in bad_indices]
                    if remaining_comments and len(remaining_comments) < len(payload["comments"]):
                        logger.warning(
                            f"GitHub rejected {len(bad_indices)} comment(s) at indices {bad_indices} with 422. "
                            f"Retrying review with {len(remaining_comments)} remaining valid inline comments..."
                        )
                        payload["comments"] = remaining_comments
                        retry_resp = await client.post(url, headers=_get_github_headers(github_token), json=payload)
                        if retry_resp.status_code in (200, 201):
                            data = retry_resp.json()
                            logger.info(f"Successfully submitted GitHub review #{data.get('id')} with {len(remaining_comments)} filtered comments on {repo_name} PR #{pr_number}")
                            return {"success": True, "review_id": data.get("id"), "html_url": data.get("html_url")}
                        resp = retry_resp

                logger.warning(f"Review with inline comments rejected (422). Retrying with summary body only...")
                payload.pop("comments", None)
                payload["event"] = "COMMENT"
                retry_resp = await client.post(url, headers=_get_github_headers(github_token), json=payload)
                if retry_resp.status_code in (200, 201):
                    data = retry_resp.json()
                    return {"success": True, "review_id": data.get("id"), "html_url": data.get("html_url")}
                return {"success": False, "error": f"HTTP {retry_resp.status_code} - {retry_resp.text}"}
            else:
                logger.error(f"Failed to submit review: HTTP {resp.status_code} - {resp.text}")
                return {"success": False, "error": f"HTTP {resp.status_code} - {resp.text}"}
    except Exception as exc:
        logger.error(f"Exception submitting GitHub review: {exc}")
        return {"success": False, "error": str(exc)}


async def get_file_content_and_sha_async(
    repo_name: str,
    file_path: str,
    ref: str,
    auth_token: Optional[str] = None,
) -> Optional[Tuple[str, str]]:
    """
    Fetches the raw file content and its blob SHA from GitHub API at the specified ref/branch.
    Returns (raw_content_str, blob_sha) or None if not found.
    Enforces strict path sanitization to eliminate path traversal.
    """
    if not repo_name or not REPO_NAME_PATTERN.match(repo_name):
        return None
    github_token = _resolve_token(auth_token)
    if not github_token:
        return None

    from src.pr_review_crew.security.path_validator import validate_and_sanitize_repo_path
    safe_path = validate_and_sanitize_repo_path(file_path)
    if not safe_path:
        logger.error(f"Rejected invalid or traversing file_path '{file_path}' in get_file_content_and_sha_async.")
        return None

    from urllib.parse import quote
    clean_ref = quote(ref, safe="")

    try:
        async with httpx.AsyncClient(transport=SSRFBlockingTransport(), timeout=15.0, follow_redirects=False) as client:
            url = f"https://api.github.com/repos/{repo_name}/contents/{safe_path}?ref={clean_ref}"
            resp = await client.get(url, headers=_get_github_headers(github_token))
            if resp.status_code == 200:
                data = resp.json()
                blob_sha = data.get("sha", "")
                raw_b64 = data.get("content", "")
                content = base64.b64decode(raw_b64).decode("utf-8", errors="replace")
                return content, blob_sha
            logger.warning(f"File {safe_path} not found at {ref} in {repo_name} (HTTP {resp.status_code})")
            return None
    except Exception as exc:
        logger.error(f"Exception fetching file {safe_path}: {exc}")
        return None


async def commit_file_to_branch_async(
    repo_name: str,
    branch: str,
    file_path: str,
    new_content: str,
    blob_sha: str,
    message: str = "fix(hyperion): apply recommended code review fixes",
    auth_token: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Commits an updated file directly to a branch via GitHub Contents API PUT /repos/{owner}/{repo}/contents/{path}.
    Returns {"success": True, "commit_sha": str} or {"success": False, "error": str}.
    Enforces strict path sanitization to eliminate path traversal.
    """
    if not repo_name or not REPO_NAME_PATTERN.match(repo_name):
        return {"success": False, "error": f"Invalid repository format '{repo_name}'."}

    from src.pr_review_crew.security.path_validator import validate_and_sanitize_repo_path
    safe_path = validate_and_sanitize_repo_path(file_path)
    if not safe_path:
        logger.error(f"Rejected invalid or traversing file_path '{file_path}' in commit_file_to_branch_async.")
        return {"success": False, "error": f"Invalid or disallowed file path: '{file_path}'"}

    # Safety check: prevent direct commits to default protected branches
    if branch.strip().lower() in {"main", "master", "develop", "production"}:
        return {
            "success": False,
            "error": f"Refusing to commit directly to protected branch '{branch}'. Please target a feature branch.",
        }

    github_token = _resolve_token(auth_token)
    if not github_token:
        return {"success": False, "error": "No GitHub authentication token available."}

    b64_content = base64.b64encode(new_content.encode("utf-8")).decode("utf-8")

    payload: Dict[str, Any] = {
        "message": message,
        "content": b64_content,
        "branch": branch,
    }
    if blob_sha:
        payload["sha"] = blob_sha

    try:
        async with httpx.AsyncClient(transport=SSRFBlockingTransport(), timeout=15.0, follow_redirects=False) as client:
            url = f"https://api.github.com/repos/{repo_name}/contents/{safe_path}"
            resp = await client.put(url, headers=_get_github_headers(github_token), json=payload)
            if resp.status_code in (200, 201):
                data = resp.json()
                commit_sha = data.get("commit", {}).get("sha", "")
                logger.info(f"Successfully committed {safe_path} to {branch} in {repo_name} (Commit: {commit_sha[:7]})")
                return {"success": True, "commit_sha": commit_sha, "commit_url": data.get("commit", {}).get("html_url")}
            else:
                logger.error(f"Failed to commit {safe_path} to {branch}: HTTP {resp.status_code} - {resp.text}")
                return {"success": False, "error": f"HTTP {resp.status_code} - {resp.text}"}
    except Exception as exc:
        logger.error(f"Exception committing {safe_path} to {branch}: {exc}")
        return {"success": False, "error": str(exc)}


async def create_branch_async(
    repo_name: str,
    branch_name: str,
    from_sha: str,
    auth_token: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Creates a new git branch in repo_name pointing to from_sha.
    If the branch already exists, updates it to point to from_sha.
    Returns {"success": True, "branch": branch_name} or {"success": False, "error": str}.
    """
    if not repo_name or not REPO_NAME_PATTERN.match(repo_name):
        return {"success": False, "error": f"Invalid repository format '{repo_name}'."}

    github_token = _resolve_token(auth_token)
    if not github_token:
        return {"success": False, "error": "No GitHub authentication token available."}

    clean_branch = branch_name.removeprefix("refs/heads/")
    ref_path = f"refs/heads/{clean_branch}"

    try:
        async with httpx.AsyncClient(transport=SSRFBlockingTransport(), timeout=15.0, follow_redirects=False) as client:
            url = f"https://api.github.com/repos/{repo_name}/git/refs"
            payload = {"ref": ref_path, "sha": from_sha}
            resp = await client.post(url, headers=_get_github_headers(github_token), json=payload)
            if resp.status_code == 201:
                logger.info(f"Successfully created branch '{clean_branch}' in {repo_name} from {from_sha[:8]}")
                return {"success": True, "branch": clean_branch, "sha": from_sha}
            elif resp.status_code == 422:
                # Branch might already exist -> update reference
                patch_url = f"https://api.github.com/repos/{repo_name}/git/refs/heads/{clean_branch}"
                patch_resp = await client.patch(
                    patch_url,
                    headers=_get_github_headers(github_token),
                    json={"sha": from_sha, "force": True},
                )
                if patch_resp.status_code in (200, 201):
                    logger.info(f"Updated existing branch '{clean_branch}' in {repo_name} to {from_sha[:8]}")
                    return {"success": True, "branch": clean_branch, "sha": from_sha}
                else:
                    err = f"Failed to update existing branch '{clean_branch}': HTTP {patch_resp.status_code} - {patch_resp.text}"
                    logger.error(err)
                    return {"success": False, "error": err}
            else:
                err = f"Failed to create branch '{clean_branch}': HTTP {resp.status_code} - {resp.text}"
                logger.error(err)
                return {"success": False, "error": err}
    except Exception as exc:
        logger.error(f"Exception creating branch '{clean_branch}' in {repo_name}: {exc}")
        return {"success": False, "error": str(exc)}


async def create_pull_request_async(
    repo_name: str,
    title: str,
    head_branch: str,
    base_branch: str,
    body: str = "",
    draft: bool = False,
    auth_token: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Creates a new Pull Request on repo_name from head_branch targeting base_branch.
    If a PR already exists between these branches, returns the existing PR.
    Returns {"success": True, "pr_number": int, "pr_url": str, "title": str} or {"success": False, "error": str}.
    """
    if not repo_name or not REPO_NAME_PATTERN.match(repo_name):
        return {"success": False, "error": f"Invalid repository format '{repo_name}'."}

    github_token = _resolve_token(auth_token)
    if not github_token:
        return {"success": False, "error": "No GitHub authentication token available."}

    clean_head = head_branch.removeprefix("refs/heads/")
    clean_base = base_branch.removeprefix("refs/heads/")

    try:
        async with httpx.AsyncClient(transport=SSRFBlockingTransport(), timeout=15.0, follow_redirects=False) as client:
            url = f"https://api.github.com/repos/{repo_name}/pulls"
            payload = {
                "title": title,
                "head": clean_head,
                "base": clean_base,
                "body": body,
                "draft": draft,
            }
            resp = await client.post(url, headers=_get_github_headers(github_token), json=payload)
            if resp.status_code in (200, 201):
                data = resp.json()
                logger.info(f"Successfully created PR #{data.get('number')} on {repo_name} ({clean_head} -> {clean_base})")
                return {
                    "success": True,
                    "pr_number": data.get("number"),
                    "pr_url": data.get("html_url", ""),
                    "title": data.get("title", ""),
                }
            elif resp.status_code == 422:
                # Check if a PR already exists for this head/base pair
                list_url = f"https://api.github.com/repos/{repo_name}/pulls?state=open"
                list_resp = await client.get(list_url, headers=_get_github_headers(github_token))
                if list_resp.status_code == 200:
                    for pr_item in list_resp.json():
                        pr_head = pr_item.get("head", {}).get("ref", "")
                        pr_base = pr_item.get("base", {}).get("ref", "")
                        if pr_head == clean_head and pr_base == clean_base:
                            logger.info(f"Found existing open PR #{pr_item.get('number')} for {clean_head} -> {clean_base}")
                            if body:
                                patch_url = f"https://api.github.com/repos/{repo_name}/pulls/{pr_item.get('number')}"
                                await client.patch(
                                    patch_url,
                                    headers=_get_github_headers(github_token),
                                    json={"body": body, "title": title},
                                )
                            return {
                                "success": True,
                                "pr_number": pr_item.get("number"),
                                "pr_url": pr_item.get("html_url", ""),
                                "title": pr_item.get("title", ""),
                                "already_exists": True,
                            }
                err = f"Failed to create PR ({clean_head} -> {clean_base}): HTTP {resp.status_code} - {resp.text}"
                logger.error(err)
                return {"success": False, "error": err}
            else:
                err = f"Failed to create PR ({clean_head} -> {clean_base}): HTTP {resp.status_code} - {resp.text}"
                logger.error(err)
                return {"success": False, "error": err}
    except Exception as exc:
        logger.error(f"Exception creating PR on {repo_name}: {exc}")
        return {"success": False, "error": str(exc)}


async def update_pr_description_async(
    repo_name: str,
    pr_number: int,
    new_body: str,
    auth_token: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Updates the PR description (body field) using PATCH /repos/{repo}/pulls/{pr_number}.
    Uses SSRFBlockingTransport and _get_github_headers.
    Returns {"success": True} or {"success": False, "error": str}.
    """
    if not repo_name or not REPO_NAME_PATTERN.match(repo_name):
        return {"success": False, "error": f"Invalid repository format '{repo_name}'."}

    github_token = _resolve_token(auth_token)
    if not github_token:
        return {"success": False, "error": "No GitHub authentication token available."}

    try:
        async with httpx.AsyncClient(
            transport=SSRFBlockingTransport(), timeout=15.0, follow_redirects=False
        ) as client:
            url = f"https://api.github.com/repos/{repo_name}/pulls/{pr_number}"
            resp = await client.patch(
                url,
                headers=_get_github_headers(github_token),
                json={"body": new_body},
            )
            if resp.status_code == 200:
                logger.info(f"Successfully updated PR #{pr_number} description on {repo_name}.")
                return {"success": True}
            else:
                err = (
                    f"Failed to update PR #{pr_number} description on '{repo_name}': "
                    f"HTTP {resp.status_code} - {resp.text}"
                )
                logger.error(err)
                return {"success": False, "error": err}
    except Exception as exc:
        logger.error(f"Exception updating PR #{pr_number} description on {repo_name}: {exc}")
        return {"success": False, "error": str(exc)}


class UpdatePRDescriptionInput(BaseModel):
    repo_name: str = Field(description="Full repository name, e.g. 'octocat/Hello-World'")
    pr_number: int = Field(description="Pull request number, e.g. 42")
    new_body: str = Field(description="New markdown body to set as the PR description")


class UpdatePRDescriptionTool(BaseTool):
    name: str = "update_pr_description"
    description: str = (
        "Updates the GitHub pull request description (body) field directly via the GitHub API. "
        "Call this to set or update the PR's description with an informative summary."
    )
    args_schema: Type[BaseModel] = UpdatePRDescriptionInput
    auth_token: Optional[str] = None

    def _run(
        self, repo_name: str, pr_number: int, new_body: str, auth_token: Optional[str] = None
    ) -> str:
        tok = auth_token or self.auth_token
        result = _run_async_safely(
            update_pr_description_async(repo_name, pr_number, new_body, auth_token=tok)
        )
        if result.get("success"):
            return f"✅ PR #{pr_number} description updated on {repo_name}."
        return f"❌ {result.get('error', 'Unknown error')}"

    async def _arun(
        self, repo_name: str, pr_number: int, new_body: str, auth_token: Optional[str] = None
    ) -> str:
        tok = auth_token or self.auth_token
        result = await update_pr_description_async(repo_name, pr_number, new_body, auth_token=tok)
        if result.get("success"):
            return f"✅ PR #{pr_number} description updated on {repo_name}."
        return f"❌ {result.get('error', 'Unknown error')}"


async def update_pr_title_async(
    repo_name: str,
    pr_number: int,
    new_title: str,
    auth_token: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Updates the PR title using PATCH /repos/{repo}/pulls/{pr_number}.
    Uses SSRFBlockingTransport and _get_github_headers.
    Returns {"success": True} or {"success": False, "error": str}.
    """
    if not repo_name or not REPO_NAME_PATTERN.match(repo_name):
        return {"success": False, "error": f"Invalid repository format '{repo_name}'."}

    github_token = _resolve_token(auth_token)
    if not github_token:
        return {"success": False, "error": "No GitHub authentication token available."}

    try:
        async with httpx.AsyncClient(
            transport=SSRFBlockingTransport(), timeout=15.0, follow_redirects=False
        ) as client:
            url = f"https://api.github.com/repos/{repo_name}/pulls/{pr_number}"
            resp = await client.patch(
                url,
                headers=_get_github_headers(github_token),
                json={"title": new_title},
            )
            if resp.status_code == 200:
                logger.info(f"Successfully updated PR #{pr_number} title on {repo_name} to '{new_title}'.")
                return {"success": True}
            else:
                err = (
                    f"Failed to update PR #{pr_number} title on '{repo_name}': "
                    f"HTTP {resp.status_code} - {resp.text}"
                )
                logger.error(err)
                return {"success": False, "error": err}
    except Exception as exc:
        logger.error(f"Exception updating PR #{pr_number} title on {repo_name}: {exc}")
        return {"success": False, "error": str(exc)}


async def add_pr_labels_async(
    repo_name: str,
    pr_number: int,
    labels: List[str],
    auth_token: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Adds labels to a PR using POST /repos/{repo}/issues/{pr_number}/labels.
    Uses SSRFBlockingTransport and _get_github_headers.
    Returns {"success": True, "labels": [...]} or {"success": False, "error": str}.
    """
    if not repo_name or not REPO_NAME_PATTERN.match(repo_name):
        return {"success": False, "error": f"Invalid repository format '{repo_name}'."}

    if not labels:
        return {"success": True, "labels": []}

    github_token = _resolve_token(auth_token)
    if not github_token:
        return {"success": False, "error": "No GitHub authentication token available."}

    try:
        async with httpx.AsyncClient(
            transport=SSRFBlockingTransport(), timeout=15.0, follow_redirects=False
        ) as client:
            url = f"https://api.github.com/repos/{repo_name}/issues/{pr_number}/labels"
            resp = await client.post(
                url,
                headers=_get_github_headers(github_token),
                json={"labels": labels},
            )
            if resp.status_code in (200, 201):
                logger.info(f"Successfully applied labels {labels} to PR #{pr_number} on {repo_name}.")
                return {"success": True, "labels": labels}
            else:
                err = (
                    f"Failed to add labels to PR #{pr_number} on '{repo_name}': "
                    f"HTTP {resp.status_code} - {resp.text}"
                )
                logger.error(err)
                return {"success": False, "error": err}
    except Exception as exc:
        logger.error(f"Exception adding labels to PR #{pr_number} on {repo_name}: {exc}")
        return {"success": False, "error": str(exc)}


class UpdatePRTitleInput(BaseModel):
    repo_name: str = Field(description="Full repository name, e.g. 'octocat/Hello-World'")
    pr_number: int = Field(description="Pull request number, e.g. 42")
    new_title: str = Field(description="New title to set for the PR")


class UpdatePRTitleTool(BaseTool):
    name: str = "update_pr_title"
    description: str = (
        "Updates the GitHub pull request title directly via the GitHub API. "
        "Use this to standardize the PR title to follow Conventional Commits format."
    )
    args_schema: Type[BaseModel] = UpdatePRTitleInput
    auth_token: Optional[str] = None

    def _run(
        self, repo_name: str, pr_number: int, new_title: str, auth_token: Optional[str] = None
    ) -> str:
        tok = auth_token or self.auth_token
        result = _run_async_safely(
            update_pr_title_async(repo_name, pr_number, new_title, auth_token=tok)
        )
        if result.get("success"):
            return f"✅ PR #{pr_number} title updated on {repo_name}."
        return f"❌ {result.get('error', 'Unknown error')}"

    async def _arun(
        self, repo_name: str, pr_number: int, new_title: str, auth_token: Optional[str] = None
    ) -> str:
        tok = auth_token or self.auth_token
        result = await update_pr_title_async(repo_name, pr_number, new_title, auth_token=tok)
        if result.get("success"):
            return f"✅ PR #{pr_number} title updated on {repo_name}."
        return f"❌ {result.get('error', 'Unknown error')}"


class AddPRLabelsInput(BaseModel):
    repo_name: str = Field(description="Full repository name, e.g. 'octocat/Hello-World'")
    pr_number: int = Field(description="Pull request number, e.g. 42")
    labels: List[str] = Field(description="List of label names to apply to the pull request")


class AddPRLabelsTool(BaseTool):
    name: str = "add_pr_labels"
    description: str = (
        "Applies categorical and semantic labels to a GitHub pull request via the GitHub API. "
        "Labels are automatically created if they do not exist."
    )
    args_schema: Type[BaseModel] = AddPRLabelsInput
    auth_token: Optional[str] = None

    def _run(
        self, repo_name: str, pr_number: int, labels: List[str], auth_token: Optional[str] = None
    ) -> str:
        tok = auth_token or self.auth_token
        result = _run_async_safely(
            add_pr_labels_async(repo_name, pr_number, labels, auth_token=tok)
        )
        if result.get("success"):
            return f"✅ Applied labels {labels} to PR #{pr_number} on {repo_name}."
        return f"❌ {result.get('error', 'Unknown error')}"

    async def _arun(
        self, repo_name: str, pr_number: int, labels: List[str], auth_token: Optional[str] = None
    ) -> str:
        tok = auth_token or self.auth_token
        result = await add_pr_labels_async(repo_name, pr_number, labels, auth_token=tok)
        if result.get("success"):
            return f"✅ Applied labels {labels} to PR #{pr_number} on {repo_name}."
        return f"❌ {result.get('error', 'Unknown error')}"



def parse_valid_diff_lines(diff_text: str) -> Dict[str, Set[int]]:
    """
    Parses a unified git diff string and returns a mapping of file_path -> set of valid line numbers
    present in the diff hunks (the 'new' file lines, designated by +start,count).
    """
    valid_map: Dict[str, Set[int]] = {}
    current_file: Optional[str] = None
    for line in diff_text.splitlines():
        if line.startswith("+++ b/"):
            current_file = line[6:].strip()
            if current_file not in valid_map:
                valid_map[current_file] = set()
        elif line.startswith("@@") and current_file:
            match = re.search(r"\+(\d+)(?:,(\d+))?", line)
            if match:
                start = int(match.group(1))
                count = int(match.group(2)) if match.group(2) else 1
                valid_map[current_file].update(range(start, start + count))
    return valid_map


def is_code_suggestion(text: str) -> bool:
    """
    Determines if text is a valid code snippet vs natural language prose/instructions.
    Prevents placing English sentences into GitHub ```suggestion blocks.
    """
    text = text.strip()
    if not text:
        return False
    if text.startswith("```"):
        return True
    prose_starters = (
        "replace ", "refactor ", "use ", "ensure ", "remove ",
        "implement ", "avoid ", "do not ", "consider ", "add ",
        "update ", "change ", "make sure ", "wrap ", "switch "
    )
    lower = text.lower()
    for starter in prose_starters:
        if lower.startswith(starter):
            if not any(token in text for token in (" = ", "def ", "class ", "import ", "return ", "async def ", "->", "raise ")):
                return False
    words = text.split()
    if len(words) > 6 and not any(ch in text for ch in ("=", "(", ")", "{", "}", "[", "]", ":", ";", "_")):
        return False
    return True


def extract_hunk_line_indent(diff_text: str, file_path: str, line_num: int) -> str:
    """
    Extracts the leading whitespace (spaces/tabs) of line `line_num` for `file_path`
    from a unified git diff. Returns empty string if not found or if the line has no indentation.
    """
    if not diff_text or not file_path or not line_num or line_num <= 0:
        return ""
    clean_target = file_path.lstrip("./")
    in_file = False
    current_line = 0

    for line in diff_text.splitlines():
        if line.startswith("+++ b/"):
            curr_file = line[6:].strip().lstrip("./")
            in_file = (curr_file == clean_target)
            current_line = 0
        elif in_file and line.startswith("@@"):
            match = re.search(r"\+(\d+)(?:,(\d+))?", line)
            if match:
                current_line = int(match.group(1))
        elif in_file and current_line > 0:
            if line.startswith("-") or line.startswith("\\"):
                continue
            if line.startswith("+") or line.startswith(" ") or line == "":
                if current_line == line_num:
                    content = line[1:] if line else ""
                    indent_len = len(content) - len(content.lstrip())
                    return content[:indent_len]
                current_line += 1
    return ""


def reindent_code_suggestion(suggestion: str, target_indent: str) -> str:
    """
    Aligns a single-line or multi-line code suggestion to `target_indent`.
    Removes existing uniform leading whitespace via textwrap.dedent, then applies
    `target_indent` to each non-empty line.
    """
    if not suggestion or not target_indent:
        return suggestion
    dedented = textwrap.dedent(suggestion)
    lines = dedented.splitlines()
    reindented = [
        (target_indent + line) if line.strip() else ""
        for line in lines
    ]
    return "\n".join(reindented)


def detect_prerequisite_imports(
    suggested_fix: str,
    explicit_imports: Optional[List[str]] = None,
) -> List[str]:
    """
    Identifies common prerequisite library imports required by a suggested code fix.
    Combines explicitly declared imports from the issue schema with standard library/framework detection.
    """
    required = list(explicit_imports or [])
    if not suggested_fix:
        return required

    known_patterns = {
        r"\banyio\b": "import anyio",
        r"\baiofiles\b": "import aiofiles",
        r"\bshutil\b": "import shutil",
        r"\bsecrets\b": "import secrets",
        r"\bhashlib\b": "import hashlib",
        r"\bhtml\.escape\b": "import html",
        r"\btextwrap\b": "import textwrap",
        r"\bos\.path\b|\bos\.getenv\b": "import os",
    }

    lower_fix = suggested_fix.lower()
    for pattern, imp in known_patterns.items():
        if re.search(pattern, suggested_fix):
            pkg = imp.split()[-1]
            if f"import {pkg}" not in lower_fix and f"from {pkg}" not in lower_fix and imp not in required:
                required.append(imp)

    # Deduplicate while preserving order
    seen = set()
    result = []
    for item in required:
        cleaned = item.strip()
        if cleaned and cleaned not in seen:
            seen.add(cleaned)
            result.append(cleaned)
    return result


def build_inline_comments(
    issues: list,
    valid_diff_lines: Optional[Dict[str, Set[int]]] = None,
    diff_text: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """
    Formats CodeIssue objects into GitHub Review inline comment structures with ```suggestion blocks.
    Supports:
    - Multi-line block replacement (start_line -> line)
    - Automatic indentation alignment matching the PR diff hunk
    - Prerequisite import alerts (> [!IMPORTANT])
    - Standardized taxonomy badges (CWE / OWASP) and fix rationale
    - Resilient diff hunk validation to prevent GitHub 422 errors
    """
    comments = []
    for issue in issues:
        file_path = getattr(issue, "file_path", None)
        line_number = getattr(issue, "line_number", None)
        start_line = getattr(issue, "start_line", None)
        if not file_path or not line_number or not isinstance(line_number, int) or line_number <= 0:
            continue

        from src.pr_review_crew.security.path_validator import validate_and_sanitize_repo_path
        clean_path = validate_and_sanitize_repo_path(file_path)
        if not clean_path:
            logger.debug(f"Skipping inline comment for invalid/traversing file_path: '{file_path}'")
            continue
        valid_set = None
        if valid_diff_lines is not None:
            valid_set = valid_diff_lines.get(file_path) or valid_diff_lines.get(clean_path)
            if not valid_set or line_number not in valid_set:
                logger.debug(
                    f"Skipping inline comment for {file_path}:{line_number} - line is outside PR diff hunks."
                )
                continue

        # Check multi-line block validity
        is_multiline = False
        if (
            start_line is not None
            and isinstance(start_line, int)
            and 1 <= start_line < line_number
        ):
            if valid_set is not None:
                # GitHub requires start_line to also be part of the PR diff hunk
                if start_line in valid_set:
                    is_multiline = True
            else:
                is_multiline = True

        category = getattr(issue, "category", "GENERAL")
        severity = getattr(issue, "severity", "MEDIUM")
        title = getattr(issue, "title", "Code Issue")
        cwe_or_owasp = getattr(issue, "cwe_or_owasp", None)
        impact = getattr(issue, "exploit_or_impact", "")
        fix_rationale = getattr(issue, "fix_rationale", None)
        explicit_imports = getattr(issue, "required_imports", []) or []
        fix = (getattr(issue, "suggested_fix", "") or "").strip()

        # Auto-align indentation with target diff line
        anchor_line = start_line if (is_multiline and start_line) else line_number
        if diff_text and fix and is_code_suggestion(fix):
            target_indent = extract_hunk_line_indent(diff_text, clean_path, anchor_line)
            if target_indent:
                fix = reindent_code_suggestion(fix, target_indent)

        category_emoji = {
            "SECURITY": "🔒",
            "PERFORMANCE": "⚡",
            "LOGIC": "🐞",
            "ARCHITECTURE": "🏛️",
            "MAINTAINABILITY": "🛠️",
        }.get(category, "⚠️")

        cwe_badge = f" `{cwe_or_owasp}`" if cwe_or_owasp else ""
        lines = [
            f"### {category_emoji} [{severity}]{cwe_badge} {title}",
            "",
            f"- **Impact:** {impact}",
        ]
        if fix_rationale:
            lines.append(f"- **Why this fix works:** {fix_rationale}")

        prereqs = detect_prerequisite_imports(fix, explicit_imports)
        if prereqs:
            lines.append("")
            lines.append("> [!IMPORTANT]")
            req_str = ", ".join(f"`{p}`" for p in prereqs)
            lines.append(f"> **Prerequisite:** Ensure {req_str} is added to file imports.")

        if fix:
            lines.append("")
            if "```" in fix:
                lines.append(fix)
            elif is_code_suggestion(fix):
                lines.append("```suggestion")
                lines.append(fix)
                lines.append("```")
            else:
                lines.append(f"- **Recommended Fix:** {fix}")

        comment_dict: Dict[str, Any] = {
            "path": clean_path,
            "line": line_number,
            "side": "RIGHT",
            "body": "\n".join(lines),
        }
        if is_multiline and start_line:
            comment_dict["start_line"] = start_line
            comment_dict["start_side"] = "RIGHT"

        comments.append(comment_dict)
    return comments
