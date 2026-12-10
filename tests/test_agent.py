from __future__ import annotations

from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import agent.easm_website_security_agent as agent_mod


class DummyFastAgent:
    def __init__(self, name: str, config_path=None):
        self.name = name
        self.config_path = config_path
        self.agent_calls = []
        self.run = AsyncMock(return_value={"ok": True, "result": {"status": "done"}})

    def agent(self, **kwargs):
        self.agent_calls.append(kwargs)
        return kwargs


def test_build_agent_configures_skill_and_mcp_server(monkeypatch):
    monkeypatch.setattr(agent_mod, "FastAgent", DummyFastAgent)

    agent = agent_mod.build_agent()

    assert agent.name == "easm-website-security"
    assert agent.agent_calls
    config = agent.agent_calls[0]

    assert config["name"] == "default"
    assert config["model"] == "default"
    assert config["skills"] == [str(agent_mod.SKILL_PATH)]
    assert "assess_website_security" in config["instruction"]
    assert config["servers"][0].name == "website-security-server"
    assert config["servers"][0].description == "Passive website security assessment MCP server"
    assert config["servers"][0].target == [
        str(agent_mod.PYTHON_COMMAND),
        "-m",
        agent_mod.SERVER_MODULE,
    ]


def test_run_agent_passes_target_url_prompt(monkeypatch):
    dummy_agent = DummyFastAgent("easm-website-security")
    monkeypatch.setattr(agent_mod, "build_agent", lambda: dummy_agent)

    exit_code = agent_mod.main(["https://example.com"])

    assert exit_code == 0
    dummy_agent.run.assert_awaited_once()
    kwargs = dummy_agent.run.await_args.kwargs
    assert kwargs["environment"]["target_url"] == "https://example.com"
    assert "assess_website_security" in kwargs["environment"]["prompt"]


def test_run_agent_without_target_url(monkeypatch):
    dummy_agent = DummyFastAgent("easm-website-security")
    monkeypatch.setattr(agent_mod, "build_agent", lambda: dummy_agent)

    exit_code = agent_mod.main([])

    assert exit_code == 0
    dummy_agent.run.assert_awaited_once_with(environment=None)
