import asyncio

import pytest

from _pii_sanitizer.gateway import create_app, create_mcp
from pii_sanitizer import SanitizationError


def test_http_local_contract():
    pytest.importorskip("starlette")
    from starlette.testclient import TestClient

    url = "/v1/sanitize"
    token = "a" * 40
    headers = {"Authorization": "Bearer " + token, "Content-Type": "text/plain"}
    with pytest.raises(ValueError):
        create_app("", mode="rules")
    with TestClient(create_app(token, mode="rules")) as client:
        assert client.post(url, content="test").status_code == 401
        assert (
            client.post(url, headers={**headers, "Origin": "http://example.com"}).status_code
            == 401
        )
        assert (
            client.post(url, headers={**headers, "Content-Type": "application/json"}).status_code
            == 415
        )
        assert client.post(url, headers=headers, content=b"x" * 262145).status_code == 413
        for body in [b"password='canary", b"\xffcanary"]:
            response = client.post(url, headers=headers, content=body)
            assert response.status_code == 422 and b"canary" not in response.content
        response = client.post(url, headers=headers, content="host=canary")
        assert response.json()["redacted_text"] == "host=[HOST_001]"
        assert "canary" not in response.text
        assert response.headers["cache-control"] == "no-store"
        repeated = b"retry DemoCanary42\n" + b"heartbeat\n" * 7000 + b"password=DemoCanary42\n"
        blocked = client.post(url, headers=headers, content=repeated)
        assert blocked.status_code == 422 and blocked.json() == {"status": "blocked"}


def test_mcp_scoped_snapshot(tmp_path):
    pytest.importorskip("mcp")
    src = tmp_path / "private-name"
    src.write_text("user=canary")
    server = create_mcp([src], mode="rules")
    src.write_text("unrelated text")

    async def query():
        assert [t.name for t in await server.list_tools()] == ["read_sanitized"]
        response = await server.call_tool("read_sanitized", {"case": "case1"})
        assert "[USER_001]" in str(response)
        assert "canary" not in str(response) and "private-name" not in str(response)
        unknown = await server.call_tool("read_sanitized", {"case": str(src)})
        assert "unknown case" in str(unknown)

    asyncio.run(query())


def test_mcp_checks_all_snapshots_before_serving(tmp_path):
    pytest.importorskip("mcp")
    first, second = tmp_path / "first", tmp_path / "second"
    first.write_text("approved by Ada Example")
    second.write_text('full_name="Ada Example"')
    with pytest.raises(SanitizationError, match="known value"):
        create_mcp([first, second], mode="rules")
