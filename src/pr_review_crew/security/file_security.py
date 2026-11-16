"""
File Security and Secret Permission Enforcement Module (SEC-07).
Ensures sensitive secret files (e.g. .env, private keys) are protected with
strict 0600 (owner read/write only) file permissions on POSIX systems.
"""

import os
import stat
import logging
from pathlib import Path
from typing import Optional, Union
from dotenv import load_dotenv

logger = logging.getLogger("pr_review_crew.file_security")


def enforce_file_permissions_0600(file_path: Union[str, Path]) -> bool:
    """
    Checks if a target secret file has secure POSIX permissions (0600).
    If permissions are overly permissive (group or other can read/write),
    attempts to automatically restrict them to 0600.

    Args:
        file_path: Path to the target secret file.

    Returns:
        True if permissions are strictly 0600 (or if running on non-POSIX / Windows),
        False if file permissions are insecure and could not be corrected.
    """
    path_obj = Path(file_path).resolve()
    if not path_obj.exists() or not path_obj.is_file():
        return False

    # Windows does not use standard POSIX octal file mode bits
    if os.name == "nt":
        return True

    try:
        st = os.stat(path_obj)
        mode = stat.S_IMODE(st.st_mode)

        # Check if group or other have any read, write, or execute permissions (mask 0o077)
        if (mode & 0o077) != 0:
            logger.warning(
                f"Secret file '{path_obj}' has insecure permissions {oct(mode)} (expected 0600). "
                "Restricting file permissions to 0600..."
            )
            try:
                os.chmod(path_obj, 0o600)
                new_mode = stat.S_IMODE(os.stat(path_obj).st_mode)
                if new_mode == 0o600:
                    logger.info(f"Successfully restricted permissions on '{path_obj}' to 0600.")
                    return True
                else:
                    logger.error(
                        f"Failed to set 0600 permissions on '{path_obj}'. "
                        f"Current mode: {oct(new_mode)}."
                    )
                    return False
            except Exception as chmod_err:
                logger.error(f"Failed to chmod 0600 on '{path_obj}': {chmod_err}")
                return False

        return mode == 0o600
    except Exception as exc:
        logger.error(f"Failed to inspect permissions for '{path_obj}': {exc}")
        return False


def load_secure_dotenv(
    env_path: Optional[Union[str, Path]] = None,
    override: bool = False,
) -> bool:
    """
    Hardens file permissions to 0600 before loading environment variables via python-dotenv.

    Args:
        env_path: Optional explicit path to .env file. Defaults to .env in cwd or project root.
        override: Whether existing environment variables should be overridden.

    Returns:
        True if an existing .env was secured and loaded, False if not found.
    """
    if env_path is not None:
        target = Path(env_path).resolve()
    else:
        # Check current working directory, then project root
        target = Path(".env").resolve()
        if not target.exists():
            project_root = Path(__file__).resolve().parent.parent.parent.parent
            fallback = project_root / ".env"
            if fallback.exists():
                target = fallback

    if target.exists() and target.is_file():
        enforce_file_permissions_0600(target)
        load_dotenv(target, override=override)
        return True

    # If no .env file exists, still call load_dotenv() for ambient env behavior
    load_dotenv(override=override)
    return False
