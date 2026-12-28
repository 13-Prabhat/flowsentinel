"""HTTP server and optional FastAPI application for FlowSentinel REST API & Dashboard.

Reference: FlowSentinel SRS v1.0 Section 5.10 (FR-API-01..06), Section 5.11 (FR-UI-05),
Section 6.4 (Communication Interfaces), and Section 8.2 (NFR-REL-05).
"""

from __future__ import annotations

import json
import threading
from functools import partial
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from flowsentinel.alerts.store import AlertStore
from flowsentinel.api.auth import validate_bind_policy
from flowsentinel.api.routes import ApiController
from flowsentinel.monitoring import MetricsCollector

DASHBOARD_DIR = Path(__file__).resolve().parent.parent / "dashboard"


def _swagger_docs_html() -> str:
    """Self-contained minimal OpenAPI explorer HTML without external CDN requests."""
    return (
        "<!doctype html><html><head><meta charset='utf-8'>"
        "<title>FlowSentinel API Docs</title></head><body>"
        "<h1>FlowSentinel REST API Documentation</h1>"
        "<p>OpenAPI 3.0 specification available at <a href='/openapi.json'>/openapi.json</a>.</p>"
        "<ul>"
        "<li><code>GET /health</code></li>"
        "<li><code>GET /alerts?limit=50&amp;offset=0&amp;severity=&amp;type=</code></li>"
        "<li><code>GET /alerts/{id}</code></li>"
        "<li><code>GET /flows/{id}</code></li>"
        "<li><code>GET /stats</code></li>"
        "</ul></body></html>"
    )


class _FlowSentinelHTTPHandler(BaseHTTPRequestHandler):
    """Thread-safe HTTP request handler serving REST JSON endpoints and static dashboard."""

    def __init__(self, *args: Any, controller: ApiController, **kwargs: Any) -> None:
        self.controller = controller
        super().__init__(*args, **kwargs)

    def log_message(self, format: str, *args: Any) -> None:
        # Suppress default stderr HTTP request logs to honor NFR-SEC-06 structured logging
        return

    def _send_bytes(self, status: int, content_type: str, data: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        clean_path = parsed.path.rstrip("/") or "/"

        # Serve static dashboard (FR-UI-01..05, zero external CDN requests)
        if clean_path in ("/", "/index.html"):
            index_file = DASHBOARD_DIR / "index.html"
            if index_file.is_file():
                self._send_bytes(
                    HTTPStatus.OK,
                    "text/html; charset=utf-8",
                    index_file.read_bytes(),
                )
                return

        if clean_path == "/app.js":
            js_file = DASHBOARD_DIR / "app.js"
            if js_file.is_file():
                self._send_bytes(
                    HTTPStatus.OK,
                    "application/javascript; charset=utf-8",
                    js_file.read_bytes(),
                )
                return

        if clean_path == "/docs":
            self._send_bytes(
                HTTPStatus.OK,
                "text/html; charset=utf-8",
                _swagger_docs_html().encode("utf-8"),
            )
            return

        # Flatten single-value query parameters
        raw_qs = parse_qs(parsed.query, keep_blank_values=False)
        flat_params = {k: v[0] for k, v in raw_qs.items() if v}
        auth_header = self.headers.get("Authorization")

        status, body = self.controller.dispatch(
            method="GET",
            path=clean_path,
            query_params=flat_params,
            authorization_header=auth_header,
        )
        self._send_bytes(
            status,
            "application/json; charset=utf-8",
            json.dumps(body).encode("utf-8"),
        )


def create_fastapi_app(controller: ApiController) -> Any:
    """Create a FastAPI ASGI application if `fastapi` extra is installed (FR-API-01, FR-API-03)."""
    try:
        from fastapi import FastAPI, Header, Request
        from fastapi.responses import FileResponse, JSONResponse
    except ImportError as exc:
        raise ImportError(
            "FastAPI is required for create_fastapi_app; install flowsentinel[api] "
            "or use FlowSentinelAPIServer."
        ) from exc

    app = FastAPI(title="FlowSentinel REST API", version=controller.version, docs_url="/docs")

    @app.get("/health")
    def health() -> JSONResponse:
        status, body = controller.get_health()
        return JSONResponse(status_code=status, content=body)

    @app.get("/alerts")
    def alerts(request: Request, authorization: str | None = Header(default=None)) -> JSONResponse:
        status, body = controller.dispatch(
            "GET", "/alerts", dict(request.query_params), authorization
        )
        return JSONResponse(status_code=status, content=body)

    @app.get("/alerts/{alert_id}")
    def alert_detail(
        alert_id: str, authorization: str | None = Header(default=None)
    ) -> JSONResponse:
        status, body = controller.dispatch("GET", f"/alerts/{alert_id}", None, authorization)
        return JSONResponse(status_code=status, content=body)

    @app.get("/flows/{flow_id}")
    def flow_detail(flow_id: str, authorization: str | None = Header(default=None)) -> JSONResponse:
        status, body = controller.dispatch("GET", f"/flows/{flow_id}", None, authorization)
        return JSONResponse(status_code=status, content=body)

    @app.get("/stats")
    def stats(authorization: str | None = Header(default=None)) -> JSONResponse:
        status, body = controller.dispatch("GET", "/stats", None, authorization)
        return JSONResponse(status_code=status, content=body)

    @app.get("/")
    def dashboard_index() -> Any:
        return FileResponse(DASHBOARD_DIR / "index.html")

    @app.get("/app.js")
    def dashboard_js() -> Any:
        return FileResponse(DASHBOARD_DIR / "app.js")

    return app


class FlowSentinelAPIServer:
    """Zero-dependency HTTP server serving REST API & offline Dashboard (FR-API-01..06)."""

    def __init__(
        self,
        alert_store: AlertStore,
        host: str = "127.0.0.1",
        port: int = 8000,
        allow_remote: bool = False,
        token: str | None = None,
        metrics: MetricsCollector | None = None,
        flows_lookup: dict[str, Any] | None = None,
    ) -> None:
        validate_bind_policy(host=host, allow_remote=allow_remote, token=token)
        self.host = host
        self.port = int(port)
        self.controller = ApiController(
            alert_store=alert_store,
            metrics=metrics,
            flows_lookup=flows_lookup,
            api_token=token,
        )
        handler = partial(_FlowSentinelHTTPHandler, controller=self.controller)
        self._httpd = ThreadingHTTPServer((self.host, self.port), handler)
        self.bound_port: int = int(self._httpd.server_address[1])
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        """Start HTTP server in a daemon background thread (isolated from capture/pipeline)."""
        if self._thread is not None and self._thread.is_alive():
            return
        self._thread = threading.Thread(
            target=self._httpd.serve_forever,
            name="flowsentinel-api",
            daemon=True,
        )
        self._thread.start()

    def stop(self) -> None:
        """Shut down the HTTP server and release listening socket."""
        self._httpd.shutdown()
        self._httpd.server_close()
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=2.0)
