"""
Crew definition for the Automated PR Review Crew.
Wires agents and tasks with benchmark-validated LLMs (gemini-3.1-flash-lite and groq/openai/gpt-oss-120b).
"""

import os
from dotenv import load_dotenv
from crewai import Agent, Crew, Process, Task, LLM
from crewai.project import CrewBase, agent, crew, task
from src.pr_review_crew.schemas import PullRequestReviewOutput
from src.pr_review_crew.tools.github_diff_tool import GitHubPRDiffTool, PostGitHubCommentTool
from src.pr_review_crew.tools.local_git_tool import LocalGitDiffTool

load_dotenv()


def get_security_llm() -> LLM:
    """Returns the benchmark-approved model for Security Auditing."""
    model = os.getenv("SECURITY_AGENT_MODEL", "gemini/gemini-3.1-flash-lite")
    api_key = os.getenv("GEMINI_API_KEY")
    return LLM(
        model=model,
        api_key=api_key,
        temperature=0.1,
    )


def get_performance_llm() -> LLM:
    """Returns the benchmark-approved model for Performance Optimization."""
    model = os.getenv("PERF_AGENT_MODEL", "gemini/gemini-3.1-flash-lite")
    api_key = os.getenv("GEMINI_API_KEY")
    return LLM(
        model=model,
        api_key=api_key,
        temperature=0.1,
    )


def get_synthesis_llm() -> LLM:
    """Returns the benchmark-approved 120B reasoning model for Synthesis & Fix Prompts."""
    model = os.getenv("SYNTH_AGENT_MODEL", "groq/openai/gpt-oss-120b")
    if "groq" in model:
        api_key = os.getenv("GROQ_API_KEY")
        kwargs = {
            "model": model,
            "api_key": api_key,
            "temperature": 0.1,
            "max_tokens": 3500,
        }
        if "openai/" in model:
            kwargs["extra_body"] = {"reasoning_format": "hidden"}
        return LLM(**kwargs)
    else:
        api_key = os.getenv("GEMINI_API_KEY")
        return LLM(
            model=model,
            api_key=api_key,
            temperature=0.1,
        )


@CrewBase
class PRReviewCrew:
    """Automated PR & Code Review Crew with 100% Free Multi-Cloud LLMs."""

    agents_config = "config/agents.yaml"
    tasks_config = "config/tasks.yaml"

    @agent
    def security_auditor(self) -> Agent:
        return Agent(
            config=self.agents_config["security_auditor"],
            llm=get_security_llm(),
            verbose=True,
            memory=False,
            max_iter=3,
        )

    @agent
    def performance_optimizer(self) -> Agent:
        return Agent(
            config=self.agents_config["performance_optimizer"],
            llm=get_performance_llm(),
            verbose=True,
            memory=False,
            max_iter=3,
        )

    @agent
    def tech_lead(self) -> Agent:
        return Agent(
            config=self.agents_config["tech_lead"],
            llm=get_synthesis_llm(),
            verbose=True,
            memory=False,
            max_iter=3,
        )

    @task
    def security_audit_task(self) -> Task:
        return Task(
            config=self.tasks_config["security_audit_task"],
        )

    @task
    def performance_audit_task(self) -> Task:
        return Task(
            config=self.tasks_config["performance_audit_task"],
        )

    @task
    def synthesis_task(self) -> Task:
        return Task(
            config=self.tasks_config["synthesis_task"],
            output_pydantic=PullRequestReviewOutput,
        )

    @crew
    def crew(self) -> Crew:
        return Crew(
            agents=self.agents,
            tasks=self.tasks,
            process=Process.sequential,
            verbose=True,
        )
