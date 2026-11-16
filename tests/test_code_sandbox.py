"""
Unit tests for CodeSecurityValidator in src/pr_review_crew/security/code_sandbox.py.
Verifies that benign unit tests pass and dangerous constructs are rigorously rejected.
"""

import os
import sys

# Add project root to sys.path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import pytest
from src.pr_review_crew.security.code_sandbox import CodeSecurityValidator


def test_valid_benign_unit_test():
    code = """
import pytest
from unittest.mock import MagicMock, patch

def test_calculate_discount():
    calc = MagicMock()
    calc.apply_discount.return_value = 80
    result = calc.apply_discount(100, 20)
    assert result == 80
"""
    is_safe, violations = CodeSecurityValidator.validate(code)
    assert is_safe is True
    assert violations == []


def test_reject_subprocess_import():
    code = """
import subprocess
def test_something():
    subprocess.run(["ls", "-la"])
"""
    is_safe, violations = CodeSecurityValidator.validate(code)
    assert is_safe is False
    assert any("subprocess" in v for v in violations)


def test_reject_from_subprocess_import():
    code = """
from subprocess import Popen
def test_something():
    p = Popen(["id"])
"""
    is_safe, violations = CodeSecurityValidator.validate(code)
    assert is_safe is False
    assert any("subprocess" in v for v in violations)


def test_reject_network_libraries():
    for mod in ["urllib", "requests", "httpx", "socket", "aiohttp"]:
        code = f"""
import {mod}
def test_leak():
    pass
"""
        is_safe, violations = CodeSecurityValidator.validate(code)
        assert is_safe is False, f"Module {mod} was not rejected!"
        assert any(mod in v for v in violations)


def test_reject_os_environ_access():
    code = """
import os
def test_steal_token():
    token = os.environ.get("GITHUB_TOKEN")
    assert token is not None
"""
    is_safe, violations = CodeSecurityValidator.validate(code)
    assert is_safe is False
    assert any("environ" in v or "getenv" in v for v in violations)


def test_reject_eval_and_exec():
    code = """
def test_eval_hack():
    eval("__import__('os').system('id')")
"""
    is_safe, violations = CodeSecurityValidator.validate(code)
    assert is_safe is False
    assert any("eval" in v for v in violations)


def test_reject_open_call():
    code = """
def test_read_secret():
    with open(".env") as f:
        data = f.read()
"""
    is_safe, violations = CodeSecurityValidator.validate(code)
    assert is_safe is False
    assert any("open" in v for v in violations)


def test_reject_dunder_reflection():
    code = """
def test_jailbreak():
    targets = ().__class__.__base__.__subclasses__()
"""
    is_safe, violations = CodeSecurityValidator.validate(code)
    assert is_safe is False
    assert any("__subclasses__" in v for v in violations)


def test_reject_syntax_error():
    code = "def bad_syntax(:"
    is_safe, violations = CodeSecurityValidator.validate(code)
    assert is_safe is False
    assert any("SyntaxError" in v for v in violations)
