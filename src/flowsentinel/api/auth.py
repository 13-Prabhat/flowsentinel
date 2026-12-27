"""API authentication, loopback enforcement, and constant-time token comparison.

Reference: FlowSentinel SRS v1.0 Section 5.10 (FR-API-04, FR-API-05)
and Section 8.4 (NFR-SEC-03).
"""

from __future__ import annotations

import hmac
from typing import Final

LOOPBACK_HOSTS: Final[frozenset[str]] = frozenset({"127.0.0.1", "localhost", "::1"})


class ApiSecurityConfigError(ValueError):
    """Raised when non-loopback API binding violates security requirements (FR-API-04)."""


def is_loopback_host(host: str) -> bool:
    """Return True if host refers strictly to the local loopback interface."""
    return host.strip().lower() in LOOPBACK_HOSTS


def validate_bind_policy(
    host: str = "127.0.0.1",
    allow_remote: bool = False,
    token: str | None = None,
) -> None:
    """Enforce SRS loopback-only default unless remote flag and token are set (FR-API-04).

    Raises:
        ApiSecurityConfigError: If host is non-loopback without both `allow_remote=True`
                                and a non-empty bearer `token`.
    """
    if is_loopback_host(host):
        return

    if not allow_remote:
        raise ApiSecurityConfigError(
            f"Refusing to bind API to non-loopback address '{host}' without explicit "
            f"--allow-remote flag (FR-API-04, NFR-SEC-03)."
        )
    if not token or not token.strip():
        raise ApiSecurityConfigError(
            f"Refusing to bind API to non-loopback address '{host}' without a configured "
            f"API bearer token (FR-API-04, NFR-SEC-03)."
        )


def extract_bearer_token(authorization_header: str | None) -> str | None:
    """Extract token from an HTTP Authorization: Bearer <token> header."""
    if not authorization_header:
        return None
    parts = authorization_header.strip().split(None, 1)
    if len(parts) != 2 or parts[0].lower() != "bearer":
        return None
    return parts[1].strip()


def verify_bearer_token(
    expected_token: str | None,
    authorization_header: str | None,
) -> bool:
    """Verify request Authorization header in constant time (FR-API-05).

    If `expected_token` is None/empty, authentication is disabled and returns True.
    Otherwise uses `hmac.compare_digest` to prevent timing side-channel leaks.
    """
    if not expected_token:
        return True

    provided = extract_bearer_token(authorization_header)
    if not provided:
        return False

    return hmac.compare_digest(provided.encode("utf-8"), expected_token.encode("utf-8"))
