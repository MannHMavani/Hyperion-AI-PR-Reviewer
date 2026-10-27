"""
Crew definition for the Automated PR Review Crew.
Wires agents and tasks with benchmark-validated LLMs (gemini-3.1-flash-lite and groq/openai/gpt-oss-120b).
"""

import os
import logging
import ipaddress
import socket
from urllib.parse import urlparse
import httpx
from dotenv import load_dotenv
from crewai import Agent, Crew, Process, Task, LLM
from crewai.project import CrewBase, agent, crew, task
from src.pr_review_crew.schemas import PullRequestReviewOutput
from src.pr_review_crew.tools.github_diff_tool import GitHubPRDiffTool, PostGitHubCommentTool
from src.pr_review_crew.tools.local_git_tool import LocalGitDiffTool

load_dotenv()

# Suppress benign token-estimation warning from BaseLLM
logging.getLogger("crewai.llms.base_llm").setLevel(logging.ERROR)

# Enable native token counting for Gemini models with system instructions
try:
    from crewai.llms.providers.gemini.completion import GeminiCompletion

    def _native_gemini_get_input_tokens(self, messages, tools=None, response_model=None) -> int:
        if not messages:
            return 0
        try:
            formatted_content, system_instruction = self._format_messages_for_gemini(messages)
            contents_to_count = list(formatted_content) if isinstance(formatted_content, list) else ([formatted_content] if formatted_content else [])
            if system_instruction:
                contents_to_count.insert(0, str(system_instruction))
            if not contents_to_count:
                return 0
            client = self._get_sync_client()
            response = client.models.count_tokens(
                model=self.model,
                contents=contents_to_count,
            )
            return int(response.total_tokens)
        except Exception:
            if isinstance(messages, str):
                char_count = len(messages)
            else:
                from crewai.utilities.message_utils import message_content_text
                char_count = sum(len(message_content_text(m)) for m in messages)
            return (char_count + 3) // 4

    GeminiCompletion.get_input_tokens_count = _native_gemini_get_input_tokens

    # Resilient 503 / 429 Exponential Backoff Retry and Model Failover
    _orig_handle = GeminiCompletion._handle_completion
    _orig_ahandle = GeminiCompletion._ahandle_completion

    def _resilient_handle_completion(self, contents, config, available_functions=None, from_task=None, from_agent=None, response_model=None):
        fallback_model = os.getenv("FALLBACK_AGENT_MODEL", "gemini-3.5-flash-lite").replace("gemini/", "")
        models_to_try = [self.model]
        if fallback_model != self.model:
            models_to_try.append(fallback_model)
        last_exception = None
        for model in models_to_try:
            self.model = model
            for attempt in range(2):
                try:
                    return _orig_handle(self, contents, config, available_functions, from_task, from_agent, response_model)
                except Exception as e:
                    last_exception = e
                    err_str = str(e).lower()
                    if any(code in err_str for code in ["503", "unavailable", "high demand", "resource_exhausted", "429"]):
                        wait_time = (attempt + 1) * 2
                        logging.warning(f"Transient error on {self.model}: {e}. Retrying in {wait_time}s...")
                        import time
                        time.sleep(wait_time)
                    else:
                        raise e
            logging.warning(f"Model {model} exhausted retries. Failing over to next candidate...")
        raise last_exception

    async def _resilient_ahandle_completion(self, contents, config, available_functions=None, from_task=None, from_agent=None, response_model=None):
        fallback_model = os.getenv("FALLBACK_AGENT_MODEL", "gemini-3.5-flash-lite").replace("gemini/", "")
        models_to_try = [self.model]
        if fallback_model != self.model:
            models_to_try.append(fallback_model)
        last_exception = None
        for model in models_to_try:
            self.model = model
            for attempt in range(2):
                try:
                    return await _orig_ahandle(self, contents, config, available_functions, from_task, from_agent, response_model)
                except Exception as e:
                    last_exception = e
                    err_str = str(e).lower()
                    if any(code in err_str for code in ["503", "unavailable", "high demand", "resource_exhausted", "429"]):
                        wait_time = (attempt + 1) * 2
                        logging.warning(f"Transient error on {self.model}: {e}. Retrying in {wait_time}s...")
                        import asyncio
                        await asyncio.sleep(wait_time)
                    else:
                        raise e
            logging.warning(f"Model {model} exhausted retries. Failing over to next candidate...")
        raise last_exception

    GeminiCompletion._handle_completion = _resilient_handle_completion
    GeminiCompletion._ahandle_completion = _resilient_ahandle_completion
except Exception:
    pass

ALLOWED_GIT_DOMAINS = {"github.com", "gitlab.com"}


def is_safe_repository_url(url: str) -> bool:
    """
    Validates repository URLs using urllib.parse.urlparse and DNS resolution
    to ensure requests only target approved domains (github.com, gitlab.com)
    and strictly block SSRF, loopback addresses, and private cloud metadata endpoints.
    """
    if not url or not isinstance(url, str):
        return False
    try:
        parsed = urlparse(url.strip())
        if parsed.scheme.lower() not in ("https", "git"):
            return False
        hostname = (parsed.hostname or "").lower()
        if not hostname:
            return False
        if not any(hostname == domain or hostname.endswith(f".{domain}") for domain in ALLOWED_GIT_DOMAINS):
            return False
        ip = socket.gethostbyname(hostname)
        ip_obj = ipaddress.ip_address(ip)
        if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local:
            return False
        return True
    except Exception:
        return False


import typing
import httpcore
from httpcore._backends.sync import SyncBackend, SyncStream
from httpcore._backends.anyio import AnyIOBackend, AnyIOStream
import anyio


class PinningSyncBackend(SyncBackend):
    """Sync network backend that forces connection to the pre-resolved, validated IP."""

    def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: typing.Iterable = None,
    ) -> httpcore.NetworkStream:
        try:
            addr_info = socket.getaddrinfo(host, port, socket.AF_UNSPEC, socket.SOCK_STREAM)
            resolved_ip = addr_info[0][4][0]
            ip_obj = ipaddress.ip_address(resolved_ip)
        except Exception as exc:
            raise httpcore.ConnectError(f"DNS resolution failed for '{host}': {exc}")

        if (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_reserved
            or ip_obj.is_multicast
        ):
            raise httpcore.ConnectError(
                f"SSRF blocked: Hostname '{host}' resolved to forbidden IP '{resolved_ip}'"
            )

        address = (resolved_ip, port)
        source_address = None if local_address is None else (local_address, 0)
        sock = socket.create_connection(address, timeout, source_address=source_address)
        if socket_options:
            for option in socket_options:
                sock.setsockopt(*option)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        return SyncStream(sock)


class AsyncPinningBackend(AnyIOBackend):
    """Async network backend that forces connection to the pre-resolved, validated IP."""

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: typing.Iterable = None,
    ) -> httpcore.AsyncNetworkStream:
        try:
            addr_info = socket.getaddrinfo(host, port, socket.AF_UNSPEC, socket.SOCK_STREAM)
            resolved_ip = addr_info[0][4][0]
            ip_obj = ipaddress.ip_address(resolved_ip)
        except Exception as exc:
            raise httpcore.ConnectError(f"DNS resolution failed for '{host}': {exc}")

        if (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_reserved
            or ip_obj.is_multicast
        ):
            raise httpcore.ConnectError(
                f"SSRF blocked: Hostname '{host}' resolved to forbidden IP '{resolved_ip}'"
            )

        stream = await anyio.connect_tcp(resolved_ip, port, local_address=local_address)
        return AnyIOStream(stream)


class PinningTransport(httpx.HTTPTransport):
    """
    SSRF-hardened HTTPTransport that enforces DNS resolution validation and forces
    TCP connection directly to the verified IP address, preventing DNS rebinding (TOCTOU) attacks.
    """

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._pool._network_backend = PinningSyncBackend()


class AsyncPinningTransport(httpx.AsyncHTTPTransport):
    """
    SSRF-hardened AsyncHTTPTransport that enforces DNS resolution validation and forces
    TCP connection directly to the verified IP address, preventing DNS rebinding (TOCTOU) attacks.
    """

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._pool._network_backend = AsyncPinningBackend()



def get_security_llm() -> LLM:
    """Returns the benchmark-approved model for Security Auditing."""
    model = os.getenv("SECURITY_AGENT_MODEL", "gemini/gemini-3.1-flash-lite")
    api_key = os.getenv("GEMINI_API_KEY")
    return LLM(
        model=model,
        api_key=api_key,
        temperature=0,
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
    """Returns the model for Synthesis & Fix Prompts."""
    model = os.getenv("SYNTH_AGENT_MODEL", "gemini/gemini-3.1-flash-lite")
    if "groq" in model:
        api_key = os.getenv("GROQ_API_KEY")
        kwargs = {
            "model": model,
            "api_key": api_key,
            "temperature": 0,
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
            temperature=0,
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
        kwargs = {"config": self.tasks_config["security_audit_task"]}
        cb = getattr(self, "security_callback", None)
        if cb is not None:
            kwargs["callback"] = cb
        return Task(**kwargs)

    @task
    def performance_audit_task(self) -> Task:
        kwargs = {"config": self.tasks_config["performance_audit_task"]}
        cb = getattr(self, "performance_callback", None)
        if cb is not None:
            kwargs["callback"] = cb
        return Task(**kwargs)

    @task
    def synthesis_task(self) -> Task:
        return Task(
            config=self.tasks_config["synthesis_task"],
            output_pydantic=PullRequestReviewOutput,
        )

    @crew
    def crew(self) -> Crew:
        crew_obj = Crew(
            agents=self.agents,
            tasks=self.tasks,
            process=Process.sequential,
            verbose=True,
        )
        # Ensure dynamically attached callbacks on self are propagated to tasks even if memoized
        sec_cb = getattr(self, "security_callback", None)
        perf_cb = getattr(self, "performance_callback", None)
        for t in crew_obj.tasks:
            task_name = getattr(t, "name", "") or ""
            desc = str(getattr(t, "description", ""))
            if sec_cb and (task_name == "security_audit_task" or "realistic, grounded" in desc):
                t.callback = sec_cb
            elif perf_cb and (task_name == "performance_audit_task" or "algorithmic" in desc):
                t.callback = perf_cb
        return crew_obj
