from __future__ import annotations

import asyncio
from unittest.mock import AsyncMock

import easm_mcp.client.website_security_client as client_mod


class DummyTool:
    def __init__(self, name: str, description: str = ""):
        self.name = name
        self.description = description


class DummyClient:
    def __init__(self, transport):
        self.transport = transport
        self.list_tools = AsyncMock(
            return_value=[DummyTool("get_server_info"), DummyTool("assess_website_security")]
        )
        self.call_tool = AsyncMock(
            side_effect=[
                {"server_name": "EASM Website Security Server"},
                {"ok": True, "result": {"target_url": "https://example.com"}},
            ]
        )

    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc, tb):
        return False


class FailingClient(DummyClient):
    async def __aenter__(self):
        raise RuntimeError("connection failed")


def test_run_client_lists_tools_and_calls_server_info(monkeypatch, capsys):
    monkeypatch.setattr(client_mod, "Client", DummyClient)
    monkeypatch.setattr(client_mod.PYTHON_COMMAND.__class__, "exists", lambda self: True)
    monkeypatch.setattr(client_mod.SERVER_SCRIPT.__class__, "exists", lambda self: True)

    exit_code = asyncio.run(client_mod.run_client())

    captured = capsys.readouterr()
    assert exit_code == 0
    assert "Available MCP tools:" in captured.out
    assert "get_server_info" in captured.out
    assert "Server info:" in captured.out
    assert "EASM Website Security Server" in captured.out


def test_run_client_calls_assessment_when_url_is_provided(monkeypatch, capsys):
    dummy_client = DummyClient(None)
    monkeypatch.setattr(client_mod, "Client", lambda transport: dummy_client)
    monkeypatch.setattr(client_mod.PYTHON_COMMAND.__class__, "exists", lambda self: True)
    monkeypatch.setattr(client_mod.SERVER_SCRIPT.__class__, "exists", lambda self: True)

    exit_code = asyncio.run(client_mod.run_client("https://example.com"))

    captured = capsys.readouterr()
    assert exit_code == 0
    assert "Assessment result:" in captured.out
    assert "https://example.com" in captured.out
    dummy_client.call_tool.assert_any_call(
        "assess_website_security", {"target_url": "https://example.com"}
    )


def test_run_client_handles_connection_error(monkeypatch, capsys):
    monkeypatch.setattr(client_mod, "Client", FailingClient)
    monkeypatch.setattr(client_mod.PYTHON_COMMAND.__class__, "exists", lambda self: True)
    monkeypatch.setattr(client_mod.SERVER_SCRIPT.__class__, "exists", lambda self: True)

    exit_code = asyncio.run(client_mod.run_client())

    captured = capsys.readouterr()
    assert exit_code == 1
    assert "connection failed" in captured.err


def test_main_parses_argument_and_runs(monkeypatch):
    monkeypatch.setattr(client_mod, "run_client", AsyncMock(return_value=0))

    exit_code = client_mod.main(["https://example.com"])

    assert exit_code == 0
    client_mod.run_client.assert_awaited_once_with("https://example.com")
