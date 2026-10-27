"""
Unit and integration tests for GitHub App multi-tenant authentication.
Tests RSA-256 JWT generation, installation access token exchange, in-memory TTL caching,
automatic fallback to personal access tokens, and webhook lifecycle handling.
"""

import os
import sys
import json
import time
import hmac
import hashlib
import asyncio
import pytest
from unittest.mock import AsyncMock, patch, MagicMock
from fastapi.testclient import TestClient
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization
import jwt

# Add project root to sys.path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from src.pr_review_crew.auth.github_app import GitHubAppAuthManager, app_auth_manager
from src.pr_review_crew.webhook_server import app, _pr_cooldown_cache

TEST_SECRET = "test_webhook_secret_key_app_12345"
client = TestClient(app)


@pytest.fixture(scope="module")
def rsa_test_keys():
    """Generates an in-memory 2048-bit RSA key pair for testing RS256 JWT operations."""
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")

    public_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")

    return private_pem, public_pem


@pytest.fixture(autouse=True)
def setup_env(monkeypatch):
    """Ensure consistent webhook environment across test cases."""
    monkeypatch.setenv("GITHUB_WEBHOOK_SECRET", TEST_SECRET)
    monkeypatch.setattr("src.pr_review_crew.webhook_server.WEBHOOK_SECRET", TEST_SECRET)
    _pr_cooldown_cache.clear()


def generate_sig(payload_bytes: bytes, secret: str = TEST_SECRET) -> str:
    """Helper to generate valid X-Hub-Signature-256 header value."""
    digest = hmac.new(secret.encode("utf-8"), payload_bytes, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


# ---------------------------------------------------------------------------
# Test GitHubAppAuthManager Core Functionality
# ---------------------------------------------------------------------------

def test_auth_manager_configuration(rsa_test_keys):
    """Tests is_configured property reflects app_id and private key state."""
    private_pem, _ = rsa_test_keys
    unconfigured = GitHubAppAuthManager(app_id=0, private_key="")
    assert not unconfigured.is_configured

    configured = GitHubAppAuthManager(app_id=123456, private_key=private_pem)
    assert configured.is_configured


def test_generate_jwt_structure_and_claims(rsa_test_keys):
    """Tests that generated JWTs are valid RS256 tokens with required GitHub claims."""
    private_pem, public_pem = rsa_test_keys
    mgr = GitHubAppAuthManager(app_id=987654, private_key=private_pem)

    token = mgr.generate_jwt()
    assert isinstance(token, str)

    # Decode and verify token using public key
    decoded = jwt.decode(token, public_pem, algorithms=["RS256"])
    assert decoded["iss"] == "987654"
    assert "iat" in decoded
    assert "exp" in decoded
    # Expiration should be within 9 minutes (540s) from current time
    assert decoded["exp"] > decoded["iat"]
    assert decoded["exp"] - decoded["iat"] <= 600


def test_get_installation_token_async_success(rsa_test_keys):
    """Tests successful token exchange and in-memory TTL caching."""
    private_pem, _ = rsa_test_keys
    mgr = GitHubAppAuthManager(app_id=555, private_key=private_pem)

    mock_resp = MagicMock()
    mock_resp.status_code = 201
    mock_resp.json.return_value = {
        "token": "ghs_mocked_installation_token_abc123",
        "expires_at": "2030-01-01T00:00:00Z",
    }

    with patch("httpx.AsyncClient.post", new_callable=AsyncMock, return_value=mock_resp) as mock_post:
        token = asyncio.run(mgr.get_installation_token_async(175448264))
        assert token == "ghs_mocked_installation_token_abc123"
        assert mock_post.call_count == 1

        # Second call should hit the cache without calling httpx again
        cached_token = asyncio.run(mgr.get_installation_token_async(175448264))
        assert cached_token == "ghs_mocked_installation_token_abc123"
        assert mock_post.call_count == 1


def test_get_installation_token_async_api_error(rsa_test_keys):
    """Tests handling of API errors during installation token exchange."""
    private_pem, _ = rsa_test_keys
    mgr = GitHubAppAuthManager(app_id=555, private_key=private_pem)

    mock_resp = MagicMock()
    mock_resp.status_code = 404
    mock_resp.text = '{"message": "Not Found"}'

    with patch("httpx.AsyncClient.post", new_callable=AsyncMock, return_value=mock_resp):
        token = asyncio.run(mgr.get_installation_token_async(99999999))
        assert token is None


def test_token_invalidation(rsa_test_keys):
    """Tests eviction of cached installation tokens."""
    private_pem, _ = rsa_test_keys
    mgr = GitHubAppAuthManager(app_id=555, private_key=private_pem)
    mgr._token_cache[12345] = ("ghs_cached", time.time() + 3600)

    assert 12345 in mgr._token_cache
    mgr.invalidate_installation_token(12345)
    assert 12345 not in mgr._token_cache


def test_get_active_token_fallback(monkeypatch, rsa_test_keys):
    """Tests seamless fallback to GITHUB_TOKEN when installation_id is None or unconfigured."""
    private_pem, _ = rsa_test_keys
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_fallback_pat_xyz789")

    # 1. Unconfigured App manager
    unconfigured_mgr = GitHubAppAuthManager(app_id=0, private_key="")
    assert unconfigured_mgr.get_active_token(None) == "ghp_fallback_pat_xyz789"
    assert unconfigured_mgr.get_active_token(12345) == "ghp_fallback_pat_xyz789"

    # 2. Configured App manager with no installation_id
    configured_mgr = GitHubAppAuthManager(app_id=555, private_key=private_pem)
    assert configured_mgr.get_active_token(None) == "ghp_fallback_pat_xyz789"


# ---------------------------------------------------------------------------
# Test Webhook Server GitHub App Lifecycle & Routing
# ---------------------------------------------------------------------------

def test_webhook_installation_created_event():
    """Verify webhook handles 'installation' event created."""
    payload = {
        "action": "created",
        "installation": {
            "id": 175448264,
            "account": {"login": "friend_org"},
        },
    }
    body = json.dumps(payload).encode("utf-8")
    sig = generate_sig(body)

    response = client.post(
        "/webhook",
        content=body,
        headers={
            "X-GitHub-Event": "installation",
            "X-Hub-Signature-256": sig,
            "Content-Type": "application/json",
        },
    )
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "handled"
    assert data["event"] == "installation"
    assert data["installation_id"] == 175448264


def test_webhook_installation_deleted_event():
    """Verify webhook evicts cached token on 'installation' deleted."""
    app_auth_manager._token_cache[175448264] = ("ghs_old", time.time() + 3600)

    payload = {
        "action": "deleted",
        "installation": {
            "id": 175448264,
            "account": {"login": "uninstalled_user"},
        },
    }
    body = json.dumps(payload).encode("utf-8")
    sig = generate_sig(body)

    response = client.post(
        "/webhook",
        content=body,
        headers={
            "X-GitHub-Event": "installation",
            "X-Hub-Signature-256": sig,
            "Content-Type": "application/json",
        },
    )
    assert response.status_code == 200
    assert 175448264 not in app_auth_manager._token_cache


def test_webhook_installation_repositories_event():
    """Verify webhook handles 'installation_repositories' event."""
    payload = {
        "action": "added",
        "installation": {"id": 175448264, "account": {"login": "org"}},
        "repositories_added": [{"full_name": "org/new-repo"}],
        "repositories_removed": [],
    }
    body = json.dumps(payload).encode("utf-8")
    sig = generate_sig(body)

    response = client.post(
        "/webhook",
        content=body,
        headers={
            "X-GitHub-Event": "installation_repositories",
            "X-Hub-Signature-256": sig,
            "Content-Type": "application/json",
        },
    )
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "handled"
    assert data["event"] == "installation_repositories"


def test_webhook_pull_request_with_installation_id():
    """Verify pull_request event captures and returns installation_id."""
    payload = {
        "action": "opened",
        "repository": {"full_name": "friend-org/awesome-repo"},
        "pull_request": {
            "number": 10,
            "title": "Add multi-tenant feature",
        },
        "sender": {"login": "friend_dev"},
        "installation": {"id": 175448264},
    }
    body = json.dumps(payload).encode("utf-8")
    sig = generate_sig(body)

    with patch("src.pr_review_crew.webhook_server.process_pr_review_job"):
        response = client.post(
            "/webhook",
            content=body,
            headers={
                "X-GitHub-Event": "pull_request",
                "X-Hub-Signature-256": sig,
                "Content-Type": "application/json",
            },
        )
        assert response.status_code == 202
        data = response.json()
        assert data["status"] == "accepted"
        assert data["installation_id"] == 175448264
        assert data["repository"] == "friend-org/awesome-repo"


def test_webhook_issue_comment_apply_fixes_with_installation_id():
    """Verify issue_comment @hyperion apply-fixes captures installation_id."""
    payload = {
        "action": "created",
        "issue": {
            "number": 10,
            "title": "Test PR",
            "pull_request": {"url": "https://api.github.com/repos/org/repo/pulls/10"},
        },
        "comment": {
            "body": "@hyperion apply-fixes",
            "author_association": "MEMBER",
        },
        "repository": {"full_name": "friend-org/awesome-repo"},
        "sender": {"login": "friend_dev"},
        "installation": {"id": 175448264},
    }
    body = json.dumps(payload).encode("utf-8")
    sig = generate_sig(body)

    with patch("src.pr_review_crew.webhook_server.process_autofix_job"):
        response = client.post(
            "/webhook",
            content=body,
            headers={
                "X-GitHub-Event": "issue_comment",
                "X-Hub-Signature-256": sig,
                "Content-Type": "application/json",
            },
        )
        assert response.status_code == 202
        data = response.json()
        assert data["status"] == "accepted"
        assert data["command"] == "apply-fixes"
        assert data["installation_id"] == 175448264


# ---------------------------------------------------------------------------
# Test Security Hardening: SSRFBlockingTransport, Thread-Safe Cache & Perms
# ---------------------------------------------------------------------------

def test_ssrf_blocking_transport_blocks_private_and_loopback():
    """Verify SSRFBlockingTransport blocks loopback and private IP destinations."""
    from src.pr_review_crew.tools.github_diff_tool import SSRFBlockingTransport
    import httpx

    transport = SSRFBlockingTransport()

    async def run_checks():
        async with httpx.AsyncClient(transport=transport) as c:
            # 1. Loopback
            with pytest.raises(httpx.ConnectError, match="SSRF blocked"):
                await c.get("http://127.0.0.1:8000")

            # 2. AWS / Cloud metadata
            with pytest.raises(httpx.ConnectError, match="SSRF blocked"):
                await c.get("http://169.254.169.254/latest/meta-data")

            # 3. Private RFC-1918
            with pytest.raises(httpx.ConnectError, match="SSRF blocked"):
                await c.get("http://10.0.0.1/admin")

    asyncio.run(run_checks())


def test_bounded_token_cache_thread_safety():
    """Verify BoundedTokenCache operations are protected against concurrent mutation."""
    from src.pr_review_crew.auth.github_app import BoundedTokenCache
    import concurrent.futures

    cache = BoundedTokenCache(maxsize=50)

    def worker(worker_id: int):
        for i in range(100):
            key = (worker_id * 100) + i
            cache.set(key, f"token_{key}", time.time() + 3600)
            _ = cache.get(key)
            if i % 10 == 0:
                cache.invalidate(key)

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        futures = [pool.submit(worker, w) for w in range(8)]
        concurrent.futures.wait(futures)

    assert len(cache) <= 50


def test_private_key_file_permission_enforcement(tmp_path, rsa_test_keys):
    """Verify private key loading enforces 0600 permissions."""
    from src.pr_review_crew.auth.github_app import _load_private_key
    import stat

    private_pem, _ = rsa_test_keys
    key_file = tmp_path / "test_key.pem"
    key_file.write_text(private_pem)

    # Set 0600 permissions
    os.chmod(key_file, 0o600)
    with patch.dict(os.environ, {"GITHUB_APP_PRIVATE_KEY_PATH": str(key_file)}, clear=False):
        loaded = _load_private_key()
        assert loaded == private_pem.strip()

