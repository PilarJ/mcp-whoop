"""/health/auth with a faked upstream; never touches the real WHOOP API."""

import httpx
import pytest
from fastmcp import FastMCP
from starlette.testclient import TestClient

from whoop_mcp import health
from whoop_mcp.client import WhoopAuthError, WhoopClient, WhoopError
from whoop_mcp.settings import Settings
from whoop_mcp.tokens import NotAuthorisedError, TokenStore, Tokens

TOKEN = "s3cret-health"


class FakeClient:
    def __init__(self, outcome=None):
        self.outcome = outcome
        self.calls = 0

    async def get(self, path, params=None):
        self.calls += 1
        if self.outcome is not None:
            raise self.outcome
        return {"user_id": 1}


def make_settings(health_token=TOKEN, tmp_path=None):
    return Settings(
        _env_file=None,
        BASE_URL="https://example.test",
        GITHUB_CLIENT_ID="x",
        GITHUB_CLIENT_SECRET="x",
        WHOOP_CLIENT_ID="x",
        WHOOP_CLIENT_SECRET="x",
        SETUP_TOKEN="x",
        **({"HEALTH_TOKEN": health_token} if health_token else {}),
    )


def make_app(client, health_token=TOKEN):
    mcp = FastMCP("t")
    health.register(mcp, client, make_settings(health_token))
    return TestClient(mcp.http_app())


HDR = {"X-Health-Token": TOKEN}


def test_ok():
    r = make_app(FakeClient()).get("/health/auth", headers=HDR)
    assert r.status_code == 200 and "auth_ok" in r.text


@pytest.mark.parametrize(
    "error", [WhoopAuthError("refresh rejected tok_abc"), NotAuthorisedError("none")]
)
def test_expired(error):
    r = make_app(FakeClient(error)).get("/health/auth", headers=HDR)
    assert r.status_code == 503 and "auth_expired" in r.text
    assert "tok_abc" not in r.text


@pytest.mark.parametrize(
    "error", [WhoopError("WHOOP API error (500): boom"), httpx.ConnectError("down")]
)
def test_error(error):
    r = make_app(FakeClient(error)).get("/health/auth", headers=HDR)
    assert r.status_code == 503 and "auth_error" in r.text
    assert "boom" not in r.text


@pytest.mark.parametrize("headers", [{}, {"X-Health-Token": "wrong"}, {"X-Health-Token": ""}])
def test_unauthorised_never_reaches_upstream(headers):
    fake = FakeClient()
    r = make_app(fake).get("/health/auth", headers=headers)
    assert r.status_code == 401 and r.text == ""
    assert fake.calls == 0


@pytest.mark.parametrize("headers", [{}, HDR, {"X-Health-Token": ""}])
def test_unset_token_fails_closed(headers):
    fake = FakeClient()
    r = make_app(fake, health_token=None).get("/health/auth", headers=headers)
    assert r.status_code == 503 and "auth_error" in r.text
    assert fake.calls == 0


def test_result_cached_for_60s(monkeypatch):
    now = [1000.0]
    monkeypatch.setattr(health.time, "monotonic", lambda: now[0])
    fake = FakeClient()
    app = make_app(fake)
    for _ in range(3):
        assert app.get("/health/auth", headers=HDR).status_code == 200
    assert fake.calls == 1
    now[0] += 61
    app.get("/health/auth", headers=HDR)
    assert fake.calls == 2


async def test_real_client_maps_rejections(tmp_path):
    """Rejected refresh and a 401 from the API both become WhoopAuthError."""
    store = TokenStore(tmp_path / "t.json")
    store.save(Tokens("a", "r", 0.0))  # expired -> forces a refresh
    client = WhoopClient(make_settings(), store)
    client._http = httpx.AsyncClient(
        transport=httpx.MockTransport(lambda req: httpx.Response(400, text="invalid_grant"))
    )
    with pytest.raises(WhoopAuthError):
        await client.get("/v2/user/profile/basic")

    store.save(Tokens("a", "r", 9e12))  # valid locally, API says 401

    def handler(req):
        if "token" in req.url.path:
            return httpx.Response(200, json={"access_token": "n", "refresh_token": "r2", "expires_in": 3600})
        return httpx.Response(401, text="nope")

    client._http = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    with pytest.raises(WhoopAuthError):
        await client.get("/v2/user/profile/basic")
