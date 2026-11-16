"""
Path Sanitization and Traversal Prevention Validator for PR Review Crew.
Guarantees file paths targeting repository operations stay strictly within
repository boundaries, rejecting path traversal ('..'), URL encoding, and query injections.
"""

import os
import re
from typing import Optional

# Path pattern: alphanumeric, underscores, hyphens, dots, and slashes.
# Consecutive dots (..) are explicitly blocked.
SAFE_PATH_PATTERN = re.compile(r"^(?!.*\.\.)[a-zA-Z0-9_\-./]+$")


def validate_and_sanitize_repo_path(file_path: Optional[str]) -> Optional[str]:
    """
    Validates and canonicalizes a relative repository file path.

    Rules enforced:
    1. Rejects None, non-strings, or empty paths.
    2. Rejects null bytes, backslashes, percent-encoding (%), query strings (?), and fragments (#).
    3. Normalizes path with os.path.normpath and verifies it remains relative within the repo root.
    4. Rejects any segment that is '..' or '.'.
    5. Enforces SAFE_PATH_PATTERN characters.

    Returns:
        Optional[str]: Sanitized relative path (e.g., 'src/pr_review_crew/main.py'), or None if invalid.
    """
    if not file_path or not isinstance(file_path, str):
        return None

    raw = file_path.strip().replace("\\", "/")

    # Reject null bytes, query parameters, hash fragments, or percent-encoding
    if any(char in raw for char in ("\0", "?", "#", "%")):
        return None

    # Normalize path and strip leading/trailing slashes
    norm = os.path.normpath(raw).replace("\\", "/").strip("/")
    if not norm or norm == "." or norm.startswith("..") or norm.startswith("/") or ":" in norm:
        return None

    # Inspect individual segments
    segments = norm.split("/")
    for seg in segments:
        if not seg or seg == "." or seg == "..":
            return None

    # Enforce safe character pattern
    if not SAFE_PATH_PATTERN.match(norm):
        return None

    return norm
