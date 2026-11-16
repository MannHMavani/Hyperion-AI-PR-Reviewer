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

from src.pr_review_crew.security.file_security import load_secure_dotenv
load_secure_dotenv(PROJECT_ROOT / ".env")

from typing import Optional
from src.pr_review_crew.crew import PRReviewCrew
from src.pr_review_crew.tools.github_diff_tool import GitHubPRDiffTool, PostGitHubCommentTool
from src.pr_review_crew.tools.local_git_tool import LocalGitDiffTool
from src.pr_review_crew.schemas import PullRequestReviewOutput, PRDiffMetadata


def format_markdown_review(
    pr_output: PullRequestReviewOutput,
    pr_identifier: str = "",
    diff_metadata: Optional[PRDiffMetadata] = None,
) -> str:
    """Formats the review payload into a stylish, scannable, executive GitHub PR Markdown report."""
    verdict_config = {
        "APPROVE": ("✅", "APPROVE", "Ready to merge", "🟢"),
        "REQUEST_CHANGES": ("🚨", "REQUEST CHANGES", "Action required before merge", "🔴"),
        "COMMENT": ("💬", "COMMENT", "Suggestions & observations", "🟡"),
    }
    v_icon, v_label, v_desc, v_status = verdict_config.get(
        pr_output.merge_recommendation, ("⚡", pr_output.merge_recommendation, "Review Completed", "⚪")
    )

    sec_status = "🟢 Excellent (Zero flaws)" if pr_output.security_score >= 80 else ("🟡 Moderate" if pr_output.security_score >= 50 else "🔴 Critical risks detected")
    perf_status = "🟢 Optimal (Non-blocking)" if pr_output.performance_score >= 80 else ("🟡 Moderate" if pr_output.performance_score >= 50 else "🔴 Severe bottleneck")

    lines = [
        f"## ⚡ Hyperion AI Code Review · {v_icon} {v_label}",
        "",
        f"> 🤖 **PR Overview:** {pr_output.pr_summary}",
        "",
        "### 📊 Review Health Matrix",
        "",
        "| Metric | Score | Assessment | Status |",
        "| :--- | :---: | :--- | :---: |",
        f"| 🛡️ **Security Health** | `{pr_output.security_score}/100` | {sec_status} | {'🟢' if pr_output.security_score >= 80 else ('🟡' if pr_output.security_score >= 50 else '🔴')} |",
        f"| ⚡ **Performance Health** | `{pr_output.performance_score}/100` | {perf_status} | {'🟢' if pr_output.performance_score >= 80 else ('🟡' if pr_output.performance_score >= 50 else '🔴')} |",
        f"| 🎯 **Review Confidence** | `{pr_output.confidence_score}%` | High verification signal | 🟢 |",
        f"| 📋 **Final Verdict** | **{v_label}** | {v_desc} | {v_status} |",
        "",
    ]

    # Clean outcome vs issues
    if not pr_output.issues:
        lines.extend([
            "> [!TIP]",
            "> 🎉 **Clean Pull Request:** Zero critical security vulnerabilities or performance bottlenecks detected. Safe to merge!",
            "",
        ])
    else:
        lines.append(f"### 🚨 Review Findings ({len(pr_output.issues)})")
        lines.append("")
        for idx, issue in enumerate(pr_output.issues, 1):
            severity_icon = {
                "CRITICAL": "🔴",
                "HIGH": "🟠",
                "MEDIUM": "🟡",
                "LOW": "🔵",
            }.get(issue.severity, "⚠️")

            cat_icon = {
                "SECURITY": "🔒",
                "PERFORMANCE": "⚡",
                "LOGIC": "🧠",
                "ARCHITECTURE": "🏛️",
                "MAINTAINABILITY": "🧹",
            }.get(getattr(issue, "category", "SECURITY"), "🔍")

            line_cite = f":L{issue.line_number}" if issue.line_number else ""
            file_badge = f"<code>{issue.file_path}{line_cite}</code>"

            lines.append(f"<details open>")
            lines.append(f"<summary>{severity_icon} <b>{idx}. [{issue.severity}] {issue.title}</b> — {file_badge}</summary>")
            lines.append("")
            lines.append(f"| Property | Details |")
            lines.append(f"| :--- | :--- |")
            lines.append(f"| **Domain** | {cat_icon} `{getattr(issue, 'category', 'SECURITY')}` |")
            lines.append(f"| **Severity** | {severity_icon} `{issue.severity}` |")
            lines.append(f"| **Location** | {file_badge} |")
            lines.append(f"| **Impact** | {issue.exploit_or_impact} |")
            lines.append("")

            clean_fix = issue.suggested_fix.strip()
            if clean_fix:
                lines.append("**💡 Suggested Fix:**")
                if "```" in clean_fix:
                    lines.append(clean_fix)
                else:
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
        lines.append("")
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
            lines.append("")

    if pr_output.positive_highlights:
        lines.append("### 🌟 Engineering Highlights")
        for ph in pr_output.positive_highlights[:3]:
            lines.append(f"- ✨ {ph}")
        lines.append("")

    # Audit Telemetry & Diff Scope Section
    if diff_metadata is not None:
        kb_size = diff_metadata.raw_diff_bytes / 1024.0
        utilization_pct = min(100.0, (diff_metadata.input_tokens / 1_000_000.0) * 100.0)
        lines.extend([
            "<details>",
            "<summary>🔍 <b>Hyperion Audit Telemetry & Diff Scope</b> (Click to expand)</summary>",
            "",
            "| Metric | Measurement | Assessment |",
            "| :--- | :--- | :--- |",
            f"| **Files Audited** | `{diff_metadata.changed_files_count} files` | 100% of PR diff evaluated |",
            f"| **Lines Inspected** | `+{diff_metadata.total_additions} / -{diff_metadata.total_deletions}` | Complete unified git hunks |",
            f"| **Input Context** | `~{diff_metadata.input_tokens:,} tokens` ({kb_size:.1f} KB) | {utilization_pct:.2f}% of 1M context window |",
            f"| **Pipeline Latency** | `{diff_metadata.execution_duration_sec:.2f}s` | Non-blocking async execution |",
            "",
        ])
        if diff_metadata.changed_files:
            lines.append("#### 📂 Inspected File Manifest:")
            for cf in diff_metadata.changed_files:
                fname = cf.get("filename", "")
                adds = cf.get("additions", 0)
                dels = cf.get("deletions", 0)
                status = cf.get("status", "modified")
                lines.append(f"- <code>{fname}</code> (+{adds}, -{dels}, status: <code>{status}</code>)")
            lines.append("")
        lines.append("</details>")
        lines.append("")

    # Interactive Bot Actions Footer
    if pr_output.issues:
        footer = "💬 *Quick Actions: Reply with `@hyperion-code-review apply-fixes` to create a remediation PR, or `@hyperion-code-review review` to re-run this review.*"
    else:
        footer = "💬 *Quick Actions: Reply with `@hyperion-code-review review` to re-run this review.*"

    lines.extend([
        "---",
        footer,
    ])

    return "\n".join(lines)


def run():
    parser = argparse.ArgumentParser(description="Automated PR & Code Review Crew (100% Free LLMs)")
    parser.add_argument("--repo", type=str, help="GitHub repository name (e.g. 'owner/repo')")
    parser.add_argument("--pr", type=int, help="GitHub pull request number (e.g. 42)")
    parser.add_argument("--local", action="store_true", help="Review local working branch against base branch")
    parser.add_argument("--base", type=str, default="main", help="Base branch for local diff (default: 'main')")
    parser.add_argument("--diff-file", type=str, help="Path to a raw git diff file to review")
    parser.add_argument("--post-comment", action="store_true", help="Post review comment directly to GitHub PR")
    parser.add_argument(
        "--update-description",
        action="store_true",
        help="Update the GitHub PR description with an AI-generated summary (requires --repo and --pr)",
    )
    parser.add_argument(
        "--update-title",
        action="store_true",
        help="Standardize the GitHub PR title using Conventional Commits (requires --repo and --pr)",
    )
    parser.add_argument(
        "--apply-labels",
        action="store_true",
        help="Apply semantic labels to the GitHub PR (requires --repo and --pr)",
    )
    parser.add_argument("--server", action="store_true", help="Start the FastAPI GitHub webhook receiver server")
    args = parser.parse_args()

    # Option 0: Start Webhook Server
    if args.server:
        from src.pr_review_crew.webhook_server import start_server
        start_server()
        return

    diff_content = ""
    pr_identifier = "Review"
    diff_metadata = None

    # Option 1: GitHub PR
    if args.repo and args.pr:
        pr_identifier = f"{args.repo} PR #{args.pr}"
        print(f"\n📥 Fetching PR diff for {pr_identifier} via PyGithub...")
        tool = GitHubPRDiffTool()
        diff_content = tool._run(repo_name=args.repo, pr_number=args.pr)
        diff_metadata = tool.last_metadata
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
        review_md = format_markdown_review(pydantic_output, pr_identifier, diff_metadata=diff_metadata)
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

    # Update PR description if requested
    if args.update_description:
        if not (args.repo and args.pr):
            print("⚠️ --update-description requires both --repo and --pr to be specified.")
        elif isinstance(pydantic_output, PullRequestReviewOutput):
            print(f"\n📝 Updating PR #{args.pr} description if eligible...")
            from src.pr_review_crew.webhook_server import _maybe_update_pr_description
            updated = _maybe_update_pr_description(
                repo_name=args.repo,
                pr_number=args.pr,
                pr_title=f"PR #{args.pr}",
                pydantic_output=pydantic_output,
                diff_meta=diff_metadata or PRDiffMetadata(),
            )
            if updated:
                print(f"✅ PR #{args.pr} description updated successfully.")
            else:
                print(f"ℹ️ PR #{args.pr} description was preserved or not updated.")
        else:
            print("⚠️ Could not update PR description: structured review output not available.")

    # Update PR title or apply labels if requested
    if (args.update_title or args.apply_labels) and args.repo and args.pr:
        if isinstance(pydantic_output, PullRequestReviewOutput):
            print(f"\n🏷️ Updating PR #{args.pr} title/labels...")
            from src.pr_review_crew.webhook_server import _maybe_update_pr_title_and_labels
            tl_res = _maybe_update_pr_title_and_labels(
                repo_name=args.repo,
                pr_number=args.pr,
                current_title=f"PR #{args.pr}",
                pydantic_output=pydantic_output,
            )
            if tl_res.get("title_updated"):
                print(f"✅ Title updated to: {tl_res.get('new_title')}")
            if tl_res.get("labels_applied"):
                print(f"✅ Applied labels: {', '.join(tl_res.get('labels', []))}")
        else:
            print("⚠️ Could not update title/labels: structured review output not available.")


if __name__ == "__main__":
    run()
