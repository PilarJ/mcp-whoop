"""The public /oauth/* pages that attach a WHOOP account."""

import pytest
from starlette.testclient import TestClient

from whoop_mcp.client import WhoopClient
from whoop_mcp.server import build_server
from whoop_mcp.settings import Settings

SCRIPT = "<script>alert(1)</script>"


@pytest.fixture
def open_pages(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)  # no .env

    def build(setup_token):
        settings = Settings(
            BASE_URL="https://whoop.test", GITHUB_CLIENT_ID="x", GITHUB_CLIENT_SECRET="x",
            WHOOP_CLIENT_ID="x", WHOOP_CLIENT_SECRET="x", SETUP_TOKEN=setup_token,
            DATA_DIR=str(tmp_path),
        )
        return TestClient(build_server(settings).http_app(), base_url="https://whoop.test",
                          follow_redirects=False)

    return build


@pytest.mark.parametrize("query", ["", "?token=", "?token=x"])
def test_empty_setup_token_disables_the_page(open_pages, query):
    assert open_pages("").get(f"/oauth/start{query}").status_code == 403


def test_setup_token_is_required(open_pages):
    pages = open_pages("secret")
    assert pages.get("/oauth/start").status_code == 403
    assert pages.get("/oauth/start?token=wrong").status_code == 403
    assert pages.get("/oauth/start?token=secret").status_code == 302


def test_error_from_the_address_is_shown_as_text(open_pages):
    response = open_pages("secret").get("/oauth/callback", params={"error": SCRIPT})
    assert response.status_code == 400
    assert SCRIPT not in response.text and "&lt;script&gt;" in response.text


def test_failed_exchange_is_shown_as_text(open_pages, monkeypatch):
    async def fail(self, code):
        raise RuntimeError(SCRIPT)

    monkeypatch.setattr(WhoopClient, "exchange_code", fail)
    pages = open_pages("secret")
    state = pages.get("/oauth/start?token=secret").headers["location"].split("state=")[1].split("&")[0]
    response = pages.get("/oauth/callback", params={"state": state, "code": "c"})
    assert response.status_code == 500
    assert SCRIPT not in response.text and "&lt;script&gt;" in response.text
