"""
GitHub Diff & Comment Tools for PR Review Crew.
Uses the PyGithub REST SDK with strict 15s timeouts to fetch diffs and post review comments.
Security Note: Strictly operates via HTTPS APIs; never invokes raw subprocess commands or shell=True.
"""

import os
import re
from typing import Type, Optional
from pydantic import BaseModel, Field
from crewai.tools import BaseTool

# Strict pattern for repository identifiers to prevent SSRF and path traversal
REPO_NAME_PATTERN = re.compile(r"^[a-zA-Z0-9_.\-]+/[a-zA-Z0-9_.\-]+$")


class GitHubPRDiffInput(BaseModel):
    repo_name: str = Field(description="Full repository name, e.g. 'octocat/Hello-World'")
    pr_number: int = Field(description="Pull request number, e.g. 42")


class GitHubPRDiffTool(BaseTool):
    name: str = "fetch_github_pr_diff"
    description: str = (
        "Fetches the unified git diff and changed files metadata for a specific GitHub pull request. "
        "Returns file paths, additions, deletions, and the patch diff content."
    )
    args_schema: Type[BaseModel] = GitHubPRDiffInput

    def _run(self, repo_name: str, pr_number: int) -> str:
        if not repo_name or not REPO_NAME_PATTERN.match(repo_name):
            return f"Error: Invalid repository format '{repo_name}'. Expected 'owner/repo'."

        github_token = os.getenv("GITHUB_TOKEN")
        if not github_token:
            return (
                "Error: GITHUB_TOKEN environment variable is not set. "
                "Please configure a GitHub Personal Access Token in your .env file."
            )

        try:
            from github import Github, Auth
            auth = Auth.Token(github_token)
            g = Github(auth=auth, timeout=15)
            repo = g.get_repo(repo_name)
            pull = repo.get_pull(pr_number)

            files_summary = []
            diff_chunks = []
            total_additions = 0
            total_deletions = 0

            for f in pull.get_files():
                files_summary.append(f"- `{f.filename}` (+{f.additions}, -{f.deletions}, status: {f.status})")
                total_additions += f.additions
                total_deletions += f.deletions
                if f.patch:
                    diff_chunks.append(f"--- a/{f.filename}\n+++ b/{f.filename}\n{f.patch}")

            full_diff = "\n\n".join(diff_chunks)
            if not full_diff:
                full_diff = "(No textual diff available, e.g. binary files or empty commit)"

            output = (
                f"# PR #{pull.number}: {pull.title}\n"
                f"**Author:** @{pull.user.login} | **Base:** `{pull.base.ref}` ← **Head:** `{pull.head.ref}`\n"
                f"**Changes:** +{total_additions} / -{total_deletions} across {len(files_summary)} files\n\n"
                f"## Changed Files:\n" + "\n".join(files_summary) + "\n\n"
                f"## Unified Git Diff:\n```diff\n{full_diff}\n```"
            )
            return output

        except Exception as e:
            return f"Error fetching GitHub PR #{pr_number} from '{repo_name}': {str(e)}"


class PostGitHubCommentInput(BaseModel):
    repo_name: str = Field(description="Full repository name, e.g. 'octocat/Hello-World'")
    pr_number: int = Field(description="Pull request number, e.g. 42")
    comment_body: str = Field(description="Markdown body of the review comment to post")
    comment_id: Optional[int] = Field(default=None, description="Optional GitHub issue comment ID to edit in-place")


class PostGitHubCommentTool(BaseTool):
    name: str = "post_github_pr_comment"
    description: str = (
        "Posts or updates a Markdown review comment to a GitHub pull request. "
        "Strictly read-only with respect to code: does NOT approve, merge, or close the PR."
    )
    args_schema: Type[BaseModel] = PostGitHubCommentInput

    def _run(self, repo_name: str, pr_number: int, comment_body: str, comment_id: Optional[int] = None) -> str:
        if not repo_name or not REPO_NAME_PATTERN.match(repo_name):
            return f"Error: Invalid repository format '{repo_name}'. Expected 'owner/repo'."

        github_token = os.getenv("GITHUB_TOKEN")
        if not github_token:
            return "Error: GITHUB_TOKEN environment variable is not set."

        try:
            from github import Github, Auth
            auth = Auth.Token(github_token)
            g = Github(auth=auth, timeout=15)
            repo = g.get_repo(repo_name)
            pull = repo.get_pull(pr_number)

            if comment_id:
                comment = pull.get_issue_comment(comment_id)
                comment.edit(comment_body)
                return f"Successfully updated review comment (ID: {comment_id}) on {repo_name} PR #{pr_number}."
            else:
                comment = pull.create_issue_comment(comment_body)
                return f"Successfully posted review comment to {repo_name} PR #{pr_number} (Comment ID: {comment.id})."
        except Exception as e:
            return f"Error posting/updating review comment to {repo_name} PR #{pr_number}: {str(e)}"

    def post_initial_review_comment(self, repo_name: str, pr_number: int) -> Optional[int]:
        """
        Posts an initial 'review in progress' comment to the PR and returns the created comment ID.
        Returns None if posting fails or GITHUB_TOKEN is not configured.
        """
        github_token = os.getenv("GITHUB_TOKEN")
        if not github_token or not REPO_NAME_PATTERN.match(repo_name):
            return None

        initial_body = (
            "## ⚡ Hyperion PR Engine · Deep Diff Inspection\n\n"
            "> 🔭 **Autonomous Review Triad Dispatched**\n"
            "> Deploying specialized audit agents:\n"
            "> - 🔒 **Security Auditor** — Threat vectors, credential leaks, SSRF & privilege escalation\n"
            "> - ⚡ **Performance Optimizer** — Event-loop starvation, query scaling & memory leaks\n"
            "> - 🏛️ **Principal Architect** — Consensus synthesis & turnkey remediation checklist\n>\n"
            "> 📡 *Analyzing AST diffs... This dispatch will automatically update once consensus is reached.*"
        )
        try:
            from github import Github, Auth
            auth = Auth.Token(github_token)
            g = Github(auth=auth, timeout=15)
            repo = g.get_repo(repo_name)
            pull = repo.get_pull(pr_number)
            comment = pull.create_issue_comment(initial_body)
            return comment.id
        except Exception:
            return None

    def update_review_comment(self, repo_name: str, pr_number: int, comment_id: int, review_body: str) -> str:
        """Updates an existing PR review comment with final review results."""
        return self._run(repo_name=repo_name, pr_number=pr_number, comment_body=review_body, comment_id=comment_id)

