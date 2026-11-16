"""
Unit tests for file security and permission hardening (SEC-07).
Validates that .env and secret files are strictly restricted to 0600 permissions,
and that .dockerignore contains comprehensive exclusion rules for credentials.
"""

import os
import sys
import stat
import pytest
from pathlib import Path

# Add project root to sys.path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from src.pr_review_crew.security.file_security import (
    enforce_file_permissions_0600,
    load_secure_dotenv,
)


def test_enforce_file_permissions_0600_fixes_insecure_mode(tmp_path):
    """Verify overly permissive file modes (0644, 0666) are corrected to 0600."""
    secret_file = tmp_path / "secret.env"
    secret_file.write_text("API_SECRET=mysecretkey")

    # 1. Test fixing 0644 (world-readable)
    os.chmod(secret_file, 0o644)
    assert stat.S_IMODE(os.stat(secret_file).st_mode) == 0o644

    result = enforce_file_permissions_0600(secret_file)
    assert result is True
    assert stat.S_IMODE(os.stat(secret_file).st_mode) == 0o600

    # 2. Test fixing 0666 (world-writable)
    os.chmod(secret_file, 0o666)
    assert stat.S_IMODE(os.stat(secret_file).st_mode) == 0o666

    result = enforce_file_permissions_0600(secret_file)
    assert result is True
    assert stat.S_IMODE(os.stat(secret_file).st_mode) == 0o600


def test_enforce_file_permissions_nonexistent_file(tmp_path):
    """Verify non-existent paths return False safely."""
    missing = tmp_path / "does_not_exist.env"
    assert enforce_file_permissions_0600(missing) is False


def test_load_secure_dotenv_hardens_permissions_and_loads(tmp_path, monkeypatch):
    """Verify load_secure_dotenv secures permissions and sets environment variables."""
    env_file = tmp_path / ".env"
    env_file.write_text("HYPERION_TEST_SECRET_VAR=secure_value_9999\n")

    # Start with insecure 0644 mode
    os.chmod(env_file, 0o644)

    loaded = load_secure_dotenv(env_file, override=True)
    assert loaded is True

    # Check permission was hardened to 0600
    current_mode = stat.S_IMODE(os.stat(env_file).st_mode)
    assert current_mode == 0o600

    # Check environment variable was loaded
    assert os.getenv("HYPERION_TEST_SECRET_VAR") == "secure_value_9999"

    # Cleanup environment
    monkeypatch.delenv("HYPERION_TEST_SECRET_VAR", raising=False)


def test_dockerignore_rules_protect_all_secrets():
    """Verify .dockerignore contains comprehensive patterns preventing secret leakage."""
    dockerignore_path = Path(__file__).resolve().parent.parent / ".dockerignore"
    assert dockerignore_path.exists(), ".dockerignore must exist in the project root"

    content = dockerignore_path.read_text(encoding="utf-8")
    lines = [line.strip() for line in content.splitlines() if line.strip() and not line.startswith("#")]

    mandatory_patterns = [
        ".env",
        ".env.*",
        "*.pem",
        "*.key",
        "*.cert",
        "*.crt",
        "*.p12",
        "*.pfx",
        "*.id_rsa",
        "*.id_ed25519",
        "credentials.json",
        "service-account*.json",
    ]

    for pattern in mandatory_patterns:
        assert pattern in lines, f"Pattern '{pattern}' missing from .dockerignore"
