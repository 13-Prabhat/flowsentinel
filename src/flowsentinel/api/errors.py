"""Standard JSON API error structures and sanitization helpers.

Reference: FlowSentinel SRS v1.0 Section 5.10 (FR-API-06) & Section 6.4."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(slots=True)
class ApiError(Exception):
    """Structured API exception serialized as {"error": msg, "field": name} (FR-API-06)."""

    status_code: int
    message: str
    field: str = ""

    def to_body(self) -> dict[str, Any]:
        """Serialize error payload matching SRS Section 6.4."""
        return {"error": self.message, "field": self.field}


def format_error_response(
    status_code: int,
    message: str,
    field: str = "",
) -> tuple[int, dict[str, Any]]:
    """Build sanitized JSON error response tuple `(status_code, body)` (FR-API-06).

    For HTTP 500 internal errors, ensures no exception details or stack traces are exposed.
    """
    if status_code >= 500:
        return (
            500,
            {"error": "Internal server error.", "field": ""},
        )
    return (
        int(status_code),
        {"error": str(message), "field": str(field)},
    )
