"""REST API route handlers, query parameter validation, and OpenAPI schema.

Reference: FlowSentinel SRS v1.0 Section 5.10 (FR-API-01..06),
Section 5.15 (FR-MON-01), and Section 6.4 (Communication Interfaces).
"""

from __future__ import annotations

from typing import Any, Final

from flowsentinel.alerts.store import AlertStore
from flowsentinel.api.auth import verify_bearer_token
from flowsentinel.api.errors import ApiError, format_error_response
from flowsentinel.monitoring import MetricsCollector

DEFAULT_LIMIT: Final[int] = 50
MAX_LIMIT: Final[int] = 500
API_VERSION: Final[str] = "0.0.1"
VALID_SEVERITIES: Final[frozenset[str]] = frozenset({"low", "medium", "high", "critical"})


class ApiController:
    """Framework-agnostic controller executing FlowSentinel REST endpoints (FR-API-01..06)."""

    def __init__(
        self,
        alert_store: AlertStore,
        metrics: MetricsCollector | None = None,
        flows_lookup: dict[str, Any] | None = None,
        api_token: str | None = None,
        version: str = API_VERSION,
    ) -> None:
        self.alert_store = alert_store
        self.metrics = metrics if metrics is not None else MetricsCollector()
        self.flows_lookup = flows_lookup if flows_lookup is not None else {}
        self.api_token = api_token
        self.version = version

    def check_auth(self, authorization_header: str | None) -> tuple[int, dict[str, Any]] | None:
        """Enforce bearer token when configured (FR-API-05)."""
        if not verify_bearer_token(self.api_token, authorization_header):
            return format_error_response(401, "Invalid or missing bearer token.", "authorization")
        return None

    def get_health(self) -> tuple[int, dict[str, Any]]:
        """GET /health -> {status, version}."""
        return (200, {"status": "ok", "version": self.version})

    def get_stats(self) -> tuple[int, dict[str, Any]]:
        """GET /stats -> sensor telemetry counters matching SRS Section 6.4."""
        raw = self.metrics.get_stats()
        return (
            200,
            {
                "packets_read": raw["packets_read"],
                "parse_errors": raw["parse_errors"],
                "dropped": raw["packets_dropped"],
                "active_flows": raw["active_flows"],
                "evictions": raw["evictions"],
                "alerts_by_type": raw["alerts_by_type"],
            },
        )

    def get_alerts(self, query_params: dict[str, str] | None = None) -> tuple[int, dict[str, Any]]:
        """GET /alerts with pagination (limit <= 500, offset >= 0) and filters (FR-API-02)."""
        params = query_params or {}

        # Validate limit
        limit_raw = params.get("limit", str(DEFAULT_LIMIT))
        try:
            limit = int(limit_raw)
        except ValueError as exc:
            raise ApiError(422, f"limit must be an integer, got '{limit_raw}'.", "limit") from exc
        if not (1 <= limit <= MAX_LIMIT):
            raise ApiError(
                422,
                f"limit must be between 1 and {MAX_LIMIT}, got {limit}.",
                "limit",
            )

        # Validate offset
        offset_raw = params.get("offset", "0")
        try:
            offset = int(offset_raw)
        except ValueError as exc:
            raise ApiError(
                422, f"offset must be an integer, got '{offset_raw}'.", "offset"
            ) from exc
        if offset < 0:
            raise ApiError(422, f"offset must be >= 0, got {offset}.", "offset")

        severity = params.get("severity") or None
        if severity and severity not in VALID_SEVERITIES:
            raise ApiError(
                400,
                f"Invalid severity '{severity}'. Allowed: {sorted(VALID_SEVERITIES)}.",
                "severity",
            )

        alert_type = params.get("type") or None
        since = params.get("since") or None
        until = params.get("until") or None
        src_ip = params.get("src_ip") or None

        items = self.alert_store.query_alerts(
            since=since,
            until=until,
            alert_type=alert_type,
            severity=severity,
            src_ip=src_ip,
            limit=limit,
            offset=offset,
        )
        # Count total matching rows for accurate pagination metadata
        all_matching = self.alert_store.query_alerts(
            since=since,
            until=until,
            alert_type=alert_type,
            severity=severity,
            src_ip=src_ip,
            limit=1_000_000,
            offset=0,
        )

        return (
            200,
            {
                "items": [a.to_dict() for a in items],
                "total": len(all_matching),
                "limit": limit,
                "offset": offset,
            },
        )

    def get_alert_by_id(self, alert_id_str: str) -> tuple[int, dict[str, Any]]:
        """GET /alerts/{id} -> 200 alert or 404 if absent."""
        try:
            alert_id = int(alert_id_str)
        except ValueError as exc:
            raise ApiError(400, f"Invalid alert ID '{alert_id_str}'.", "id") from exc

        alert = self.alert_store.get_alert(alert_id)
        if alert is None:
            return format_error_response(404, f"Alert '{alert_id}' not found.", "id")
        return (200, alert.to_dict())

    def get_flow_by_id(self, flow_id: str) -> tuple[int, dict[str, Any]]:
        """GET /flows/{id} -> 200 flow summary + features or 404 if absent."""
        flow = self.flows_lookup.get(flow_id)
        if flow is None:
            return format_error_response(404, f"Flow '{flow_id}' not found.", "id")

        if hasattr(flow, "to_dict"):
            return (200, flow.to_dict())
        return (200, dict(flow))

    def get_openapi_spec(self) -> dict[str, Any]:
        """Generate OpenAPI 3.0 description published at /openapi.json and /docs (FR-API-03)."""
        return {
            "openapi": "3.0.3",
            "info": {
                "title": "FlowSentinel REST API",
                "version": self.version,
                "description": "Explainable flow-based intrusion detection service.",
            },
            "paths": {
                "/health": {"get": {"summary": "Liveness check"}},
                "/alerts": {"get": {"summary": "List paginated alerts, newest first"}},
                "/alerts/{id}": {"get": {"summary": "Get alert details with reasons"}},
                "/flows/{id}": {"get": {"summary": "Get flow summary and features"}},
                "/stats": {"get": {"summary": "Get sensor packet, flow, and alert counters"}},
            },
        }

    def dispatch(
        self,
        method: str,
        path: str,
        query_params: dict[str, str] | None = None,
        authorization_header: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        """Route HTTP request cleanly and enforce consistent error formatting (FR-API-06)."""
        try:
            clean_path = path.split("?", 1)[0].rstrip("/") or "/"
            if method.upper() != "GET":
                return format_error_response(405, f"Method '{method}' not allowed.", "method")

            # /health and /openapi.json are accessible for liveness / schema discovery
            if clean_path == "/health":
                return self.get_health()
            if clean_path == "/openapi.json":
                return (200, self.get_openapi_spec())

            auth_err = self.check_auth(authorization_header)
            if auth_err is not None:
                return auth_err

            if clean_path == "/alerts":
                return self.get_alerts(query_params)
            if clean_path == "/stats":
                return self.get_stats()
            if clean_path.startswith("/alerts/"):
                alert_id_part = clean_path[len("/alerts/") :]
                return self.get_alert_by_id(alert_id_part)
            if clean_path.startswith("/flows/"):
                flow_id_part = clean_path[len("/flows/") :]
                return self.get_flow_by_id(flow_id_part)

            return format_error_response(404, f"Endpoint '{clean_path}' not found.", "path")
        except ApiError as api_err:
            return format_error_response(api_err.status_code, api_err.message, api_err.field)
        except Exception:
            # Never expose internal stack traces on 500 (FR-API-06)
            return format_error_response(500, "Internal server error.")
