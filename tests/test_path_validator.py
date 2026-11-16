"""
Unit tests for validate_and_sanitize_repo_path in src/pr_review_crew/security/path_validator.py.
Verifies robust rejection of directory traversal, URL parameters, encoded payloads, and invalid path structures.
"""

import os
import sys

# Add project root to sys.path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import pytest
from src.pr_review_crew.security.path_validator import validate_and_sanitize_repo_path


def test_valid_paths_normalized_and_accepted():
    valid_cases = [
        ("src/pr_review_crew/main.py", "src/pr_review_crew/main.py"),
        ("./src/auth.py", "src/auth.py"),
        ("/src/auth.py/", "src/auth.py"),
        ("tests/test_webhook_server.py", "tests/test_webhook_server.py"),
        ("config/agents.yaml", "config/agents.yaml"),
        ("README.md", "README.md"),
        ("docker-compose.yml", "docker-compose.yml"),
        ("src/sub_dir-1/file.py", "src/sub_dir-1/file.py"),
    ]
    for raw, expected in valid_cases:
        res = validate_and_sanitize_repo_path(raw)
        assert res == expected, f"Failed on valid path: {raw}"


def test_reject_directory_traversal():
    traversal_cases = [
        "../etc/passwd",
        "../../secrets.env",
        "src/../../etc/shadow",
        "dir/../..",
        "..",
        "./..",
        "foo/bar/../../../evil",
        "src/pr_review_crew/../../../root.txt",
    ]
    for case in traversal_cases:
        res = validate_and_sanitize_repo_path(case)
        assert res is None, f"Traversal path was not rejected: {case}"


def test_reject_url_parameters_and_fragments():
    url_cases = [
        "src/main.py?ref=develop",
        "src/main.py#section",
        "src/contents/..%2fcollaborators",
        "file%2e%2e.py",
        "src/main.py?param=1&param=2",
    ]
    for case in url_cases:
        res = validate_and_sanitize_repo_path(case)
        assert res is None, f"URL injection was not rejected: {case}"


def test_reject_null_bytes_and_empty():
    invalid_cases = [
        "",
        "   ",
        None,
        123,
        "src/file\0.py",
        "/",
        "///",
        "./",
    ]
    for case in invalid_cases:
        res = validate_and_sanitize_repo_path(case)
        assert res is None, f"Invalid case was not rejected: {case}"
