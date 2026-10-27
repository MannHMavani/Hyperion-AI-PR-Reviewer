"""
CLI Entry Point for the Automated PR & Code Review Crew.
Supports reviewing GitHub Pull Requests, local git branches, or direct diff files.
"""

import os
import sys
import argparse
from pathlib import Path

# Ensure project root is in sys.path regardless of working directory
PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from dotenv import load_dotenv
load_dotenv(PROJECT_ROOT / ".env")

from src.pr_review_crew.crew import PRReviewCrew
from src.pr_review_crew.tools.github_diff_tool import GitHubPRDiffTool, PostGitHubCommentTool
from src.pr_review_crew.tools.local_git_tool import LocalGitDiffTool
from src.pr_review_crew.schemas import PullRequestReviewOutput


def format_markdown_review(pr_output: PullRequestReviewOutput, pr_identifier: str) -> str:
    """Formats the review payload into a concise, scannable GitHub PR Markdown comment."""
    verdict_badge = {
        "APPROVE": "✅ APPROVE",
        "REQUEST_CHANGES": "🚨 REQUEST CHANGES",
        "COMMENT": "💬 COMMENT",
    }.get(pr_output.merge_recommendation, pr_output.merge_recommendation)

    sec_badge = "🟢" if pr_output.security_score >= 80 else ("🟡" if pr_output.security_score >= 50 else "🔴")
    perf_badge = "🟢" if pr_output.performance_score >= 80 else ("🟡" if pr_output.performance_score >= 50 else "🔴")

    lines = [
        f"## ⚡ Hyperion Code Review: **{verdict_badge}**",
        f"> {pr_output.pr_summary}",
        "",
        f"**Health:** 🔒 Security: {sec_badge} `{pr_output.security_score}/100` · ⚡ Performance: {perf_badge} `{pr_output.performance_score}/100` · 🎯 Confidence: `{pr_output.confidence_score}%`",
        "",
    ]

    if not pr_output.issues:
        lines.append("🎉 **No critical security vulnerabilities or performance bottlenecks detected.**")
    else:
        lines.append(f"### 🚨 Findings ({len(pr_output.issues)})")
        lines.append("")
        for idx, issue in enumerate(pr_output.issues, 1):
            line_cite = f":L{issue.line_number}" if issue.line_number else ""
            lines.append(f"<details open>")
            lines.append(f"<summary><b>{idx}. [{issue.severity}] {issue.title}</b> — <code>{issue.file_path}{line_cite}</code></summary>")
            lines.append("")
            lines.append(f"- **Impact:** {issue.exploit_or_impact}")
            clean_fix = issue.suggested_fix.strip()
            if "```" in clean_fix:
                # Suggested fix is already formatted with markdown/code blocks
                lines.append(clean_fix)
            else:
                # Raw code snippet - wrap cleanly in python code block
                lines.append("```python")
                lines.append(clean_fix)
                lines.append("```")
            lines.append("</details>")
            lines.append("")

    # Format fix_prompt only when issues exist and need remediation
    if pr_output.issues and pr_output.agent_fix_prompt and pr_output.agent_fix_prompt.prompt_instructions.strip():
        raw_prompt = pr_output.agent_fix_prompt.prompt_instructions.strip()
        import re
        formatted_prompt = re.sub(r'(?<=\S)\s+(\d+\.\s)', r'\n\n\1', raw_prompt)

        checklist = [chk.replace("- [ ]", "").replace("[ ]", "").strip() for chk in pr_output.agent_fix_prompt.verification_checklist]

        lines.extend([
            "<details>",
            "<summary>🛠️ <b>Turnkey Agent Fix Prompt & Verification Checklist</b> (Click to expand)</summary>",
            "",
            "> *Copy-paste directly into your AI coding assistant (Antigravity, Cursor, Claude Code):*",
            "",
            "```text",
            formatted_prompt,
            "```",
            "",
            "**Verification Checklist:**",
        ])
        for chk in checklist:
            lines.append(f"- [ ] {chk}")
        lines.append("</details>")
    elif pr_output.agent_fix_prompt and pr_output.agent_fix_prompt.verification_checklist:
        checklist = [chk.replace("- [ ]", "").replace("[ ]", "").strip() for chk in pr_output.agent_fix_prompt.verification_checklist if chk.strip()]
        if checklist:
            lines.extend([
                "<details>",
                "<summary>📋 <b>Verification & Pre-Merge Checklist</b> (Click to expand)</summary>",
                "",
            ])
            for chk in checklist:
                lines.append(f"- [ ] {chk}")
            lines.append("</details>")

    if pr_output.positive_highlights:
        lines.append("")
        lines.append("### 🌟 Highlights")
        for ph in pr_output.positive_highlights[:3]:  # Top 3 highlights max
            lines.append(f"- {ph}")

    return "\n".join(lines)


def run():
    parser = argparse.ArgumentParser(description="Automated PR & Code Review Crew (100% Free LLMs)")
    parser.add_argument("--repo", type=str, help="GitHub repository name (e.g. 'owner/repo')")
    parser.add_argument("--pr", type=int, help="GitHub pull request number (e.g. 42)")
    parser.add_argument("--local", action="store_true", help="Review local working branch against base branch")
    parser.add_argument("--base", type=str, default="main", help="Base branch for local diff (default: 'main')")
    parser.add_argument("--diff-file", type=str, help="Path to a raw git diff file to review")
    parser.add_argument("--post-comment", action="store_true", help="Post review comment directly to GitHub PR")
    parser.add_argument("--server", action="store_true", help="Start the FastAPI GitHub webhook receiver server")
    args = parser.parse_args()

    # Option 0: Start Webhook Server
    if args.server:
        from src.pr_review_crew.webhook_server import start_server
        start_server()
        return

    diff_content = ""
    pr_identifier = "Review"

    # Option 1: GitHub PR
    if args.repo and args.pr:
        pr_identifier = f"{args.repo} PR #{args.pr}"
        print(f"\n📥 Fetching PR diff for {pr_identifier} via PyGithub...")
        tool = GitHubPRDiffTool()
        diff_content = tool._run(repo_name=args.repo, pr_number=args.pr)
        if diff_content.startswith("Error"):
            print(f"❌ {diff_content}")
            sys.exit(1)

    # Option 2: Local Git Diff
    elif args.local:
        pr_identifier = f"Local Branch (vs {args.base})"
        print(f"\n📥 Generating unified diff against '{args.base}' via GitPython...")
        tool = LocalGitDiffTool()
        diff_content = tool._run(repo_path=".", base_branch=args.base)
        if diff_content.startswith("Error"):
            print(f"❌ {diff_content}")
            sys.exit(1)

    # Option 3: Raw Diff File
    elif args.diff_file:
        pr_identifier = f"Diff File: {args.diff_file}"
        print(f"\n📥 Reading diff from '{args.diff_file}'...")
        if not os.path.exists(args.diff_file):
            print(f"❌ File '{args.diff_file}' not found.")
            sys.exit(1)
        with open(args.diff_file, "r") as f:
            diff_content = f.read()

    else:
        print("❌ Error: Must specify either --server, (--repo and --pr), --local, or --diff-file.")
        parser.print_help()
        sys.exit(1)


    print(f"\n🚀 Launching PR Review Crew on {pr_identifier}...")
    print(f"   • Security Auditor: {os.getenv('SECURITY_AGENT_MODEL', 'gemini/gemini-3.1-flash-lite')}")
    print(f"   • Performance Optimizer: {os.getenv('PERF_AGENT_MODEL', 'gemini/gemini-3.1-flash-lite')}")
    print(f"   • Tech Lead Synthesizer: {os.getenv('SYNTH_AGENT_MODEL', 'groq/openai/gpt-oss-120b')}")

    inputs = {"diff_content": diff_content}
    crew_instance = PRReviewCrew()
    result = crew_instance.crew().kickoff(inputs=inputs)

    # Extract Pydantic output
    pydantic_output = getattr(result, "pydantic", None)
    if isinstance(pydantic_output, PullRequestReviewOutput):
        review_md = format_markdown_review(pydantic_output, pr_identifier)
    else:
        # Fallback if raw text returned
        review_md = str(result)

    print("\n" + "=" * 80)
    print("📝 GENERATED PULL REQUEST REVIEW:")
    print("=" * 80)
    print(review_md)
    print("=" * 80)

    # Post comment if requested
    if args.post_comment and args.repo and args.pr:
        print(f"\n📤 Posting review comment to GitHub PR #{args.pr}...")
        comment_tool = PostGitHubCommentTool()
        comment_res = comment_tool._run(
            repo_name=args.repo,
            pr_number=args.pr,
            comment_body=review_md
        )
        print(f"ℹ️ {comment_res}")


if __name__ == "__main__":
    run()
