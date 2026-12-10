from __future__ import annotations

import argparse
import asyncio
from pathlib import Path

from fast_agent import FastAgent
from fast_agent.agents import AgentConfig
from fast_agent.mcp.server_declaration import MCPServerDeclaration

PROJECT_ROOT = Path(__file__).resolve().parents[1]
PYTHON_COMMAND = PROJECT_ROOT / ".venv" / "bin" / "python"
SERVER_MODULE = "easm_mcp.servers.website_security_server"
SKILL_PATH = PROJECT_ROOT / "skills" / "website-security-assessment" / "SKILL.md"


def build_agent() -> FastAgent:
    agent = FastAgent("easm-website-security")
    agent.agent(
        name="default",
        instruction=SKILL_PATH.read_text(encoding="utf-8"),
        description="Minimal EASM agent for authorized passive website security assessments.",
        servers=[
            MCPServerDeclaration(
                target=[
                    str(PYTHON_COMMAND),
                    "-m",
                    SERVER_MODULE,
                ],
                name="website-security-server",
                description="Passive website security assessment MCP server",
            )
        ],
        skills=[str(SKILL_PATH)],
        model="default",
    )
    return agent


async def run_agent(target_url: str | None = None) -> int:
    agent = build_agent()
    if target_url:
        result = await agent.run(
            environment={
                "target_url": target_url,
                "prompt": (
                    "Using the assess_website_security tool, perform an authorized passive "
                    f"website security assessment for {target_url}. Provide a report with an "
                    "executive summary, prioritized findings, recommendations, and limitations."
                ),
            }
        )
    else:
        result = await agent.run(environment=None)

    if result is not None:
        print(result)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Run the minimal EASM website security agent."
    )
    parser.add_argument(
        "target_url",
        nargs="?",
        help="Authorized website URL to assess passively.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return asyncio.run(run_agent(args.target_url))


if __name__ == "__main__":
    raise SystemExit(main())
