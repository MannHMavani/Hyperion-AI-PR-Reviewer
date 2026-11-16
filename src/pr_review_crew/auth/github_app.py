"""
GitHub App Authentication & Installation Token Manager.
Provides ephemeral, repository-scoped authentication tokens for multi-tenant installations.
Supports automatic JWT signing (RS256), thread-safe bounded O(1) in-memory TTL token caching,
per-installation lock concurrency, SSRF-blocking transport, and file permission checks (0600).
"""

import os
import stat
import time
import base64
import logging
import asyncio
import threading
import concurrent.futures
from typing import Optional, Dict, Tuple
from collections import OrderedDict, defaultdict
from datetime import datetime, timezone
import httpx
import jwt

from src.pr_review_crew.security.ssrf_transport import SSRFBlockingTransport

logger = logging.getLogger("hyperion_app_auth")

_server_event_loop: Optional[asyncio.AbstractEventLoop] = None


def set_server_event_loop(loop: asyncio.AbstractEventLoop) -> None:
    """Registers the main server event loop for threadsafe coroutine scheduling."""
    global _server_event_loop
    _server_event_loop = loop


def _load_private_key() -> Optional[str]:
    """
    Loads RSA private key from:
    1. GITHUB_APP_PRIVATE_KEY_PATH (path to .pem file on disk) with strict 0600 permissions check.
    2. GITHUB_APP_PRIVATE_KEY (raw PEM string or base64 encoded PEM).
    Enforces strict PEM structure validation to prevent injection or corruption.
    """
    key_path = os.getenv("GITHUB_APP_PRIVATE_KEY_PATH")
    if key_path and os.path.exists(key_path):
        try:
            # File permission check: Ensure private key file is restricted to 600 permissions before reading
            st = os.stat(key_path)
            mode = stat.S_IMODE(st.st_mode)
            if os.name != "nt":  # Unix / macOS permissions check
                if mode != 0o600:
                    logger.warning(
                        f"Private key file '{key_path}' has permissions {oct(mode)}, expected 0600. "
                        "Restricting permissions to 0600..."
                    )
                    try:
                        os.chmod(key_path, 0o600)
                        mode = stat.S_IMODE(os.stat(key_path).st_mode)
                    except Exception as chmod_exc:
                        logger.error(f"Failed to chmod private key {key_path}: {chmod_exc}")

                    if mode != 0o600:
                        logger.error(
                            f"Private key file '{key_path}' has insecure permissions {oct(mode)}. "
                            "Expected 0600. Refusing to load private key."
                        )
                        return None

            with open(key_path, "r", encoding="utf-8") as f:
                content = f.read().strip()
                if "-----BEGIN" in content and "PRIVATE KEY-----" in content:
                    return content
        except Exception as exc:
            logger.error(f"Failed to read private key from {key_path}: {exc}")

    raw_key = os.getenv("GITHUB_APP_PRIVATE_KEY")
    if raw_key:
        raw_key = raw_key.strip()
        # Handle literal escaped newlines from environment strings
        if "\\n" in raw_key:
            raw_key = raw_key.replace("\\n", "\n")

        # Handle base64 encoded PEM
        if not raw_key.startswith("-----BEGIN"):
            try:
                decoded = base64.b64decode(raw_key).decode("utf-8")
                if "-----BEGIN" in decoded and "PRIVATE KEY-----" in decoded:
                    return decoded
            except Exception:
                pass

        if "-----BEGIN" in raw_key and "PRIVATE KEY-----" in raw_key:
            return raw_key

    return None


class BoundedTokenCache:
    """
    Thread-safe O(1) bounded in-memory cache for installation access tokens with TTL eviction.
    Uses threading.RLock to protect OrderedDict operations across worker threads and async tasks.
    Enforces maxsize=1000 to prevent unbounded memory growth in multi-tenant environments.
    """

    def __init__(self, maxsize: int = 1000):
        self.maxsize = maxsize
        self._cache: OrderedDict[int, Tuple[str, float]] = OrderedDict()
        self._lock = threading.RLock()

    def get(self, installation_id: int) -> Optional[str]:
        now = time.time()
        with self._lock:
            if installation_id in self._cache:
                tok, exp = self._cache[installation_id]
                if now < exp - 120:  # Valid with at least 2 minutes margin
                    self._cache.move_to_end(installation_id)
                    return tok
                del self._cache[installation_id]
            return None

    def set(self, installation_id: int, token: str, expiry_ts: float) -> None:
        with self._lock:
            if installation_id in self._cache:
                del self._cache[installation_id]
            elif len(self._cache) >= self.maxsize:
                self._cache.popitem(last=False)  # Evict oldest entry O(1)
            self._cache[installation_id] = (token, expiry_ts)

    def invalidate(self, installation_id: int) -> None:
        with self._lock:
            if installation_id in self._cache:
                del self._cache[installation_id]

    def __contains__(self, installation_id: int) -> bool:
        return self.get(installation_id) is not None

    def __getitem__(self, installation_id: int) -> Tuple[str, float]:
        with self._lock:
            return self._cache[installation_id]

    def __setitem__(self, installation_id: int, val: Tuple[str, float]) -> None:
        self.set(installation_id, val[0], val[1])

    def __delitem__(self, installation_id: int) -> None:
        self.invalidate(installation_id)

    def __len__(self) -> int:
        with self._lock:
            return len(self._cache)


class GitHubAppAuthManager:
    """
    Manages GitHub App authentication:
    - Generates RS256 JWTs for GitHub App API calls.
    - Exchanges JWTs for installation access tokens with thread-safe bounded O(1) in-memory TTL caching.
    - Employs per-installation lock granularity to prevent cross-tenant concurrency bottlenecks.
    - Employs SSRFBlockingTransport to validate GitHub API host IPs.
    - Seamlessly falls back to personal GITHUB_TOKEN if App credentials are not provided.
    """

    def __init__(
        self,
        app_id: Optional[int] = None,
        private_key: Optional[str] = None,
    ):
        self._app_id = app_id if app_id is not None else int(os.getenv("GITHUB_APP_ID", "0") or "0")
        self._private_key = private_key if private_key is not None else _load_private_key()
        # Thread-safe bounded cache (protected by threading.RLock)
        self._token_cache = BoundedTokenCache(maxsize=1000)
        # Per-installation locks to prevent global lock contention across tenants
        self._locks: Dict[int, asyncio.Lock] = defaultdict(asyncio.Lock)

    @property
    def is_configured(self) -> bool:
        """Returns True if both GITHUB_APP_ID and RSA private key are configured."""
        return bool(self._app_id > 0 and self._private_key)

    def generate_jwt(self) -> str:
        """
        Generates a short-lived JSON Web Token (JWT) signed with the App's RSA private key.
        JWT expiration is capped at 9 minutes per GitHub specification.
        """
        if not self.is_configured:
            raise ValueError("GitHub App is not configured. Missing GITHUB_APP_ID or private key.")

        now = int(time.time())
        payload = {
            "iat": now - 60,         # 60s clock drift tolerance
            "exp": now + (9 * 60),   # 9 minutes expiration
            "iss": str(self._app_id),
        }
        return jwt.encode(payload, self._private_key, algorithm="RS256")

    async def get_installation_token_async(self, installation_id: int) -> Optional[str]:
        """
        Retrieves a valid installation access token for the given installation_id.
        Uses thread-safe bounded in-memory cache if token is still valid (>120s remaining).
        """
        if not self.is_configured or not installation_id:
            return None

        # Lock-free fast path
        cached = self._token_cache.get(installation_id)
        if cached:
            return cached

        # Per-installation lock eliminates cross-tenant lock contention
        async with self._locks[installation_id]:
            # Re-check after lock acquisition
            cached = self._token_cache.get(installation_id)
            if cached:
                return cached

            try:
                app_jwt = self.generate_jwt()
                headers = {
                    "Authorization": f"Bearer {app_jwt}",
                    "Accept": "application/vnd.github.v3+json",
                }
                url = f"https://api.github.com/app/installations/{installation_id}/access_tokens"
                async with httpx.AsyncClient(
                    transport=SSRFBlockingTransport(),
                    timeout=15.0,
                    follow_redirects=False,
                ) as client:
                    resp = await client.post(url, headers=headers)
                    if resp.status_code in (200, 201):
                        data = resp.json()
                        token = data.get("token")
                        # Parse ISO expires_at (e.g. 2026-10-26T13:28:31Z)
                        expires_at_str = data.get("expires_at")
                        if expires_at_str:
                            dt = datetime.fromisoformat(expires_at_str.replace("Z", "+00:00"))
                            expiry_ts = dt.timestamp()
                        else:
                            expiry_ts = time.time() + 3500  # Default ~58 minutes

                        self._token_cache.set(installation_id, token, expiry_ts)
                        logger.info(f"Acquired new GitHub App installation token for installation #{installation_id}")
                        return token
                    else:
                        logger.error(
                            f"Failed to acquire installation token for #{installation_id}: HTTP {resp.status_code} - {resp.text}"
                        )
                        return None
            except Exception as exc:
                logger.exception(f"Exception requesting installation token for #{installation_id}: {exc}")
                return None

    def get_installation_token(self, installation_id: int) -> Optional[str]:
        """
        Synchronously retrieves a valid installation access token for worker threads.
        Reuses the running server event loop via run_coroutine_threadsafe to eliminate event-loop starvation.
        """
        cached = self._token_cache.get(installation_id)
        if cached:
            return cached

        global _server_event_loop
        if _server_event_loop and _server_event_loop.is_running():
            try:
                future = asyncio.run_coroutine_threadsafe(
                    self.get_installation_token_async(installation_id),
                    _server_event_loop,
                )
                return future.result(timeout=20)
            except Exception as exc:
                logger.error(f"Error in run_coroutine_threadsafe: {exc}")

        # Fallback for standalone scripts and test runners
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            loop = None

        if loop and loop.is_running():
            with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                return pool.submit(asyncio.run, self.get_installation_token_async(installation_id)).result()
        return asyncio.run(self.get_installation_token_async(installation_id))

    def get_active_token(self, installation_id: Optional[int] = None) -> str:
        """
        Unified token resolver:
        1. If installation_id is provided and GitHub App is configured, returns the installation token.
        2. Otherwise, returns the fallback GITHUB_TOKEN environment variable.
        """
        if installation_id and self.is_configured:
            app_token = self.get_installation_token(installation_id)
            if app_token:
                return app_token

        # Fallback to Personal Access Token
        pat = os.getenv("GITHUB_TOKEN", "")
        if not pat:
            logger.warning("No GitHub App installation token or GITHUB_TOKEN available!")
        return pat

    def invalidate_installation_token(self, installation_id: int) -> None:
        """Evicts cached installation token upon app uninstallation or revocation."""
        self._token_cache.invalidate(installation_id)
        logger.info(f"Evicted installation token for installation #{installation_id}")


# Global singleton instance
app_auth_manager = GitHubAppAuthManager()
