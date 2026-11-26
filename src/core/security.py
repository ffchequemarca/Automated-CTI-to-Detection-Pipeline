"""HTTP security headers and Host/Origin allowlist (Doc C §4.3 / ADR-005)."""

from __future__ import annotations

from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.requests import Request
from starlette.responses import JSONResponse, Response

from src.core.config import Settings

# Doc C §4.3 — mandatory minimum CSP (no inline scripts/styles).
CSP_POLICY = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "img-src 'self' data:; "
    "font-src 'self'; "
    "connect-src 'self'; "
    "object-src 'none'; "
    "frame-ancestors 'none'; "
    "base-uri 'self'"
)

SECURITY_HEADERS: dict[str, str] = {
    "Content-Security-Policy": CSP_POLICY,
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "geolocation=(), microphone=(), camera=(), usb=()",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
}


def allowed_hosts(settings: Settings) -> set[str]:
    """Return Host allowlist for loopback binding (RNF-007)."""
    port = settings.app_port
    return {
        f"127.0.0.1:{port}",
        f"localhost:{port}",
        "127.0.0.1",
        "localhost",
        "testserver",  # Starlette TestClient default host
    }


def allowed_origins(settings: Settings) -> set[str]:
    """Return Origin allowlist for CSRF / DNS-rebinding defense."""
    port = settings.app_port
    return {
        f"http://127.0.0.1:{port}",
        f"http://localhost:{port}",
        f"https://127.0.0.1:{port}",
        f"https://localhost:{port}",
    }


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Enforce Host/Origin allowlist and attach Doc C §4.3 security headers."""

    def __init__(self, app, settings: Settings) -> None:  # type: ignore[no-untyped-def]
        super().__init__(app)
        self._settings = settings
        self._hosts = allowed_hosts(settings)
        self._origins = allowed_origins(settings)

    async def dispatch(
        self, request: Request, call_next: RequestResponseEndpoint
    ) -> Response:
        host = request.headers.get("host", "").strip().lower()
        if host and host not in self._hosts:
            return JSONResponse(
                status_code=400,
                content={
                    "type": "urn:cti-pipeline:error:invalid-host",
                    "title": "Host header no permitido",
                    "status": 400,
                    "detail": f"Host '{host}' no está en la allowlist de loopback.",
                },
                media_type="application/problem+json",
            )

        origin = request.headers.get("origin")
        if origin is not None and origin.strip() and origin.strip() not in self._origins:
            return JSONResponse(
                status_code=403,
                content={
                    "type": "urn:cti-pipeline:error:invalid-origin",
                    "title": "Origin no permitido",
                    "status": 403,
                    "detail": "Origin externo rechazado (defensa DNS Rebinding / CSRF).",
                },
                media_type="application/problem+json",
            )

        response = await call_next(request)
        for header, value in SECURITY_HEADERS.items():
            response.headers[header] = value
        return response
