"""
Pydantic v2 Schemas for PR Review Crew
Defines structured data contracts between agents, tools, and the final output payload.
"""

from typing import List, Optional, Literal, Any
from pydantic import BaseModel, Field, field_validator


class CodeIssue(BaseModel):
    file_path: str = Field(description="Relative path of the affected file")
    line_number: Optional[int] = Field(None, description="Ending line number where the issue or replacement concludes")
    start_line: Optional[int] = Field(None, description="Starting line number if the issue or replacement spans a multi-line block")
    category: Literal["SECURITY", "PERFORMANCE", "LOGIC", "ARCHITECTURE", "MAINTAINABILITY"] = Field(
        description="Issue domain classification"
    )
    severity: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"] = Field(
        description="Severity level of the issue"
    )
    title: str = Field(description="Short, descriptive title of the flaw")
    cwe_or_owasp: Optional[str] = Field(None, description="Taxonomy identifier, e.g. 'CWE-89' or 'OWASP A03:2021'")
    exploit_or_impact: str = Field(
        description="Technical root cause, exploit vector, or runtime failure mode"
    )
    fix_rationale: Optional[str] = Field(None, description="1-sentence explanation of why the proposed fix works")
    suggested_fix: str = Field(
        description="Production-ready, copy-pasteable refactored code replacement"
    )
    required_imports: List[str] = Field(
        default_factory=list,
        description="List of prerequisite module imports required by suggested_fix, e.g. ['import anyio']"
    )


class AgentFixPrompt(BaseModel):
    target_files: List[str] = Field(
        default_factory=list,
        description="List of file paths and functions that need modification"
    )
    prompt_instructions: str = Field(
        description="Numbered, turnkey instructions specifically formatted for an automated AI coding agent"
    )
    verification_checklist: List[str] = Field(
        default_factory=list,
        description="Concrete, testable verification steps with pass/fail criteria"
    )


class PullRequestReviewOutput(BaseModel):
    pr_summary: str = Field(
        description="Structured, descriptive summary with an overview and bullet points detailing what the PR changes accomplish"
    )
    merge_recommendation: Literal["APPROVE", "REQUEST_CHANGES", "COMMENT"] = Field(
        description="Final merge recommendation verdict"
    )
    confidence_score: int = Field(
        ge=0, le=100,
        description="Confidence score in the evaluation from 0 to 100"
    )
    security_score: int = Field(
        ge=0, le=100,
        description="Security health score from 0 (compromised) to 100 (rock-solid)"
    )
    performance_score: int = Field(
        ge=0, le=100,
        description="Performance health score from 0 (severe bottleneck) to 100 (optimal)"
    )
    issues: List[CodeIssue] = Field(
        default_factory=list,
        description="List of detected security, performance, or logic issues"
    )
    agent_fix_prompt: AgentFixPrompt = Field(
        description="Turnkey prompt for an automated agent to patch all detected issues"
    )
    positive_highlights: List[str] = Field(
        default_factory=list,
        description="Positive engineering practices observed in the PR diff"
    )
    breaking_changes: Optional[str] = Field(
        None,
        description="Details of any backward-incompatible breaking changes (e.g. modified API contracts, newly required fields, removed or altered DB columns), or None if backward-compatible"
    )

    @field_validator("breaking_changes", mode="before")
    @classmethod
    def normalize_breaking_changes(cls, v: Any) -> Optional[str]:
        if v is None:
            return None
        if not isinstance(v, str):
            return None
        text = v.strip()
        if not text:
            return None
        lower_text = text.lower().rstrip(".").strip()
        negative_literals = {
            "none",
            "null",
            "nil",
            "n/a",
            "na",
            "no",
            "false",
            "[]",
            "not applicable",
        }
        if lower_text in negative_literals:
            return None
        negative_prefixes = (
            "no breaking",
            "none detected",
            "none observed",
            "none identified",
            "there are no breaking",
            "no backward",
            "no backwards",
        )
        if lower_text.startswith(negative_prefixes):
            return None
        # Check backward-compatible statements that lack incompatibility indicators
        has_compat_term = any(term in lower_text for term in ("backward-compatible", "backwards-compatible", "backward compatible", "backwards compatible"))
        has_incompat_term = any(term in lower_text for term in ("not backward", "not backwards", "incompatible", "non-backward", "non-backwards"))
        if has_compat_term and not has_incompat_term:
            return None
        return text
    suggested_pr_title: Optional[str] = Field(
        None,
        description="Standardized Conventional Commit title for the PR, e.g. 'feat(api): require translations in ContentAddPayloadModel'"
    )
    suggested_labels: List[str] = Field(
        default_factory=list,
        description="Categorical semantic labels to apply to the PR (e.g. ['feature', 'breaking-change', 'security'])"
    )


class PRDiffMetadata(BaseModel):
    total_additions: int = Field(0, description="Total line additions across PR")
    total_deletions: int = Field(0, description="Total line deletions across PR")
    changed_files_count: int = Field(0, description="Total number of changed files")
    changed_files: List[dict] = Field(default_factory=list, description="List of changed file items with filename, additions, deletions, status")
    raw_diff_bytes: int = Field(0, description="Byte size of the unified git diff payload")
    input_tokens: int = Field(0, description="Estimated/native token count of the diff content")
    execution_duration_sec: float = Field(0.0, description="Total pipeline execution latency in seconds")
    pr_body: str = Field("", description="Original PR description/body text")


