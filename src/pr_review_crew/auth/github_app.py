"""
GitHub App Authentication & Installation Token Manager.
Provides ephemeral, repository-scoped authentication tokens for multi-tenant installations.
Supports automatic JWT signing (RS256) and in-memory TTL token caching.
"""

import os
import time
import base64
import logging
import asyncio
from typing import Optional, Dict, Tuple
from datetime import datetime, timezone
import httpx
import jwt

logger = logging.getLogger("hyperion_app_auth")


def _load_private_key() -> Optional[str]:
    """
    Loads RSA private key from:
    1. GITHUB_APP_PRIVATE_KEY (raw PEM string or base64 encoded PEM)
    2. GITHUB_APP_PRIVATE_KEY_PATH (path to .pem file on disk)
    """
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
                if "BEGIN" in decoded:
                    return decoded
            except Exception:
                pass
        return raw_key

    key_path = os.getenv("GITHUB_APP_PRIVATE_KEY_PATH")
    if key_path and os.path.exists(key_path):
        try:
            with open(key_path, "r", encoding="utf-8") as f:
                return f.read().strip()
        except Exception as exc:
            logger.error(f"Failed to read private key from {key_path}: {exc}")
            return None

    return None


class GitHubAppAuthManager:
    """
    Manages GitHub App authentication:
    - Generates RS256 JWTs for GitHub App API calls.
    - Exchanges JWTs for installation access tokens with O(1) in-memory TTL caching.
    - Seamlessly falls back to personal GITHUB_TOKEN if App credentials are not provided.
    """

    def __init__(
        self,
        app_id: Optional[int] = None,
        private_key: Optional[str] = None,
    ):
        self._app_id = app_id if app_id is not None else int(os.getenv("GITHUB_APP_ID", "0") or "0")
        self._private_key = private_key if private_key is not None else _load_private_key()
        # installation_id -> (token, expiration_timestamp)
        self._token_cache: Dict[int, Tuple[str, float]] = {}
        self._lock = asyncio.Lock()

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
        Uses in-memory cache if token is still valid (>120s remaining).
        """
        if not self.is_configured or not installation_id:
            return None

        now = time.time()
        # Fast path: cache hit with at least 2 minutes remaining before expiry
        if installation_id in self._token_cache:
            tok, exp = self._token_cache[installation_id]
            if now < exp - 120:
                return tok

        async with self._lock:
            # Re-check inside lock
            now = time.time()
            if installation_id in self._token_cache:
                tok, exp = self._token_cache[installation_id]
                if now < exp - 120:
                    return tok

            try:
                app_jwt = self.generate_jwt()
                headers = {
                    "Authorization": f"Bearer {app_jwt}",
                    "Accept": "application/vnd.github.v3+json",
                }
                url = f"https://api.github.com/app/installations/{installation_id}/access_tokens"
                async with httpx.AsyncClient(timeout=15.0, follow_redirects=True) as client:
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
                            expiry_ts = now + 3500  # Default ~58 minutes

                        self._token_cache[installation_id] = (token, expiry_ts)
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
        """Synchronously retrieves a valid installation access token for worker threads."""
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            loop = None

        if loop and loop.is_running():
            import concurrent.futures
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
        if installation_id in self._token_cache:
            del self._token_cache[installation_id]
            logger.info(f"Evicted installation token for installation #{installation_id}")


# Global singleton instance
app_auth_manager = GitHubAppAuthManager()
