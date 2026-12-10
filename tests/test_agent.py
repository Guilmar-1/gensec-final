from __future__ import annotations

from unittest.mock import AsyncMock

import agent.easm_website_security_agent as agent_mod


class DummyRegisteredAgent:
    def __init__(self, fn=None):
        self.fn = fn


class DummyFastAgent:
    def __init__(self, name: str, config_path=None):
        self.name = name
        self.config_path = config_path
        self.agent_calls = []
        self.registered = []
        self.run_context = DummyRunContext()
        self.run = self.run_context

    def agent(self, **kwargs):
        self.agent_calls.append(kwargs)

        def decorator(fn):
            self.registered.append(fn)
            return DummyRegisteredAgent(fn)

        return decorator


class DummyApp:
    def __init__(self):
        self.send = AsyncMock(return_value="agent response")


class DummyRunContext:
    def __init__(self):
        self.called_with = None
        self.app = DummyApp()

    def __call__(self, *args, **kwargs):
        self.called_with = {"args": args, "kwargs": kwargs}
        return self

    async def __aenter__(self):
        return self.app

    async def __aexit__(self, exc_type, exc, tb):
        return False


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
    assert config["servers"][0].target == f"{agent_mod.PYTHON_COMMAND} -m {agent_mod.SERVER_MODULE}"
    assert len(agent.registered) == 1


def test_run_agent_passes_target_url_prompt(monkeypatch, capsys):
    dummy_agent = DummyFastAgent("easm-website-security")
    monkeypatch.setattr(agent_mod, "build_agent", lambda: dummy_agent)

    exit_code = agent_mod.main(["https://example.com"])

    captured = capsys.readouterr()
    assert exit_code == 0
    assert "agent response" in captured.out
    assert dummy_agent.run_context.called_with["kwargs"] == {"environment": None}
    dummy_agent.run_context.app.send.assert_awaited_once()
    prompt, = dummy_agent.run_context.app.send.await_args.args
    assert "assess_website_security" in prompt
    assert "https://example.com" in prompt
    assert dummy_agent.run_context.app.send.await_args.kwargs == {"agent_name": "default"}


def test_run_agent_without_target_url(monkeypatch, capsys):
    dummy_agent = DummyFastAgent("easm-website-security")
    monkeypatch.setattr(agent_mod, "build_agent", lambda: dummy_agent)

    exit_code = agent_mod.main([])

    captured = capsys.readouterr()
    assert exit_code == 0
    assert "Interactive agent session started" in captured.out
    assert dummy_agent.run_context.called_with["kwargs"] == {"environment": None}
    dummy_agent.run_context.app.send.assert_not_called()
