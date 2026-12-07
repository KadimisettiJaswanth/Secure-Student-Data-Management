import hashlib
import logging
import time
from datetime import datetime, timezone

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import Response

logger = logging.getLogger("app.request")


class RequestLoggerMiddleware(BaseHTTPMiddleware):
    """Captures request context (IP, user agent, device, time) on request.state for the
    auth and risk services, and logs method, path, status and response time."""

    async def dispatch(self, request: Request, call_next) -> Response:
        start_time = time.perf_counter()

        client_ip = request.client.host if request.client else "unknown"
        user_agent = request.headers.get("user-agent", "unknown")
        # The frontend sends a random per-browser ID; fall back to a hash of the user agent
        device_fingerprint = request.headers.get("x-device-id") or hashlib.sha256(
            user_agent.encode()
        ).hexdigest()

        request.state.client_ip = client_ip
        request.state.user_agent = user_agent
        request.state.device_fingerprint = device_fingerprint[:512]
        request.state.received_at = datetime.now(timezone.utc)

        response: Response = await call_next(request)

        elapsed_ms = (time.perf_counter() - start_time) * 1000.0

        logger.info(
            "%s %s | %d | %.1fms | ip=%s | ua=%s",
            request.method,
            request.url.path,
            response.status_code,
            elapsed_ms,
            client_ip,
            user_agent,
        )

        response.headers["X-Request-Time-Ms"] = f"{elapsed_ms:.1f}"

        return response
