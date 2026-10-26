"""
Local Git Diff Tool for PR Review Crew
Uses GitPython to generate unified diffs of local branches against a target base branch (e.g. main).
"""

import os
from typing import Type
from pydantic import BaseModel, Field
from crewai.tools import BaseTool


class LocalGitDiffInput(BaseModel):
    repo_path: str = Field(
        default=".",
        description="Local directory path of the git repository. Defaults to current directory."
    )
    base_branch: str = Field(
        default="main",
        description="Target base branch to diff against (e.g. 'main', 'master', or 'origin/main')."
    )


class LocalGitDiffTool(BaseTool):
    name: str = "fetch_local_git_diff"
    description: str = (
        "Generates a unified git diff of the current working branch against a specified base branch (default: 'main'). "
        "Ideal for pre-commit, pre-push, or offline local code reviews."
    )
    args_schema: Type[BaseModel] = LocalGitDiffInput

    def _run(self, repo_path: str = ".", base_branch: str = "main") -> str:
        try:
            import git
            resolved_path = os.path.abspath(repo_path)
            if not os.path.isdir(resolved_path):
                return f"Error: Repository path '{resolved_path}' does not exist or is not a directory."

            repo = git.Repo(resolved_path)
            if repo.bare:
                return f"Error: '{resolved_path}' is a bare git repository."

            # Verify base branch exists in repo or remotes
            current_branch = repo.active_branch.name if not repo.head.is_detached else "DETACHED_HEAD"
            
            # Fetch unified diff
            try:
                diff_text = repo.git.diff(base_branch)
            except git.exc.GitCommandError as ge:
                # Try origin/<base_branch> if local base branch is not found
                if f"origin/{base_branch}" in [r.name for r in repo.refs]:
                    diff_text = repo.git.diff(f"origin/{base_branch}")
                    base_branch = f"origin/{base_branch}"
                else:
                    return f"Git error comparing '{current_branch}' with '{base_branch}': {str(ge)}"

            if not diff_text.strip():
                return f"No diff detected between current branch '{current_branch}' and '{base_branch}'."

            output = (
                f"# Local Git Diff Review\n"
                f"**Current Branch:** `{current_branch}` ← **Base Branch:** `{base_branch}`\n"
                f"**Repository:** `{resolved_path}`\n\n"
                f"## Unified Git Diff:\n```diff\n{diff_text}\n```"
            )
            return output

        except Exception as e:
            return f"Error reading local git repository at '{repo_path}': {str(e)}"
