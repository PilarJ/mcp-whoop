"""GET /health/auth: is the WHOOP login still alive, not just the process.

Guarded by HEALTH_TOKEN. The body never carries tokens, account details or
upstream error text, only one of auth_ok / auth_expired / auth_error.
"""

from __future__ import annotations

import asyncio
import hmac
import logging
import time

from fastmcp import FastMCP
from starlette.requests import Request
from starlette.responses import JSONResponse, Response

from .client import WhoopAuthError, WhoopClient
from .settings import Settings
from .tokens import NotAuthorisedError

logger = logging.getLogger(__name__)

CACHE_SECONDS = 60.0


async def check_upstream(client: WhoopClient) -> str:
    """Cheap authenticated call; refreshes the token if needed."""
    try:
        await client.get("/v2/user/profile/basic")
    except (WhoopAuthError, NotAuthorisedError):
        return "auth_expired"
    except Exception:  # noqa: BLE001 - any other failure is just "error"
        logger.exception("Upstream auth check failed")
        return "auth_error"
    return "auth_ok"


def register(mcp: FastMCP, client: WhoopClient, settings: Settings) -> None:
    lock = asyncio.Lock()
    cache: dict[str, float | str] = {}

    async def cached_status() -> str:
        # The lock also collapses concurrent requests into one upstream call.
        async with lock:
            if cache and time.monotonic() - float(cache["at"]) < CACHE_SECONDS:
                return str(cache["status"])
            status = await check_upstream(client)
            cache.update(status=status, at=time.monotonic())
            return status

    @mcp.custom_route("/health/auth", methods=["GET"])
    async def health_auth(request: Request) -> Response:
        expected = settings.health_token
        if not expected:
            return JSONResponse({"status": "auth_error"}, status_code=503)
        supplied = request.headers.get("x-health-token", "")
        if not hmac.compare_digest(supplied.encode(), expected.encode()):
            return Response(status_code=401)
        status = await cached_status()
        return JSONResponse(
            {"status": status}, status_code=200 if status == "auth_ok" else 503
        )
