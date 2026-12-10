from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path
from typing import Any

from fastmcp.client import Client, StdioTransport

PROJECT_ROOT = Path(__file__).resolve().parents[2]
SERVER_SCRIPT = PROJECT_ROOT / "easm_mcp" / "servers" / "website_security_server.py"
PYTHON_COMMAND = PROJECT_ROOT / ".venv" / "bin" / "python"


def _safe_json_text(value: Any) -> str:
    """Render a value as nicely formatted JSON when possible."""
    try:
        return json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False, default=str)
    except TypeError:
        return json.dumps(str(value), indent=2, ensure_ascii=False)


async def run_client(target_url: str | None = None) -> int:
    """
    Connect to the website security MCP server over stdio, list tools,
    display server info, and optionally assess a target URL.
    """
    if not PYTHON_COMMAND.exists():
        print(f"Error: Python interpreter not found at {PYTHON_COMMAND}", file=sys.stderr)
        return 1

    if not SERVER_SCRIPT.exists():
        print(f"Error: server script not found at {SERVER_SCRIPT}", file=sys.stderr)
        return 1

    transport = StdioTransport(
        command=str(PYTHON_COMMAND),
        args=[str(SERVER_SCRIPT)],
        cwd=str(PROJECT_ROOT),
    )

    try:
        async with Client(transport) as client:
            tools = await client.list_tools()
            print("Available MCP tools:")
            for tool in tools:
                name = getattr(tool, "name", None) or (
                    tool.get("name") if isinstance(tool, dict) else str(tool)
                )
                description = getattr(tool, "description", None) or (
                    tool.get("description", "") if isinstance(tool, dict) else ""
                )
                if description:
                    print(f"- {name}: {description}")
                else:
                    print(f"- {name}")

            print("\nServer info:")
            server_info = await client.call_tool("get_server_info", {})
            print(_safe_json_text(server_info))

            if target_url:
                print("\nAssessment result:")
                result = await client.call_tool("assess_website_security", {"target_url": target_url})
                print(_safe_json_text(result))

        return 0

    except (OSError, RuntimeError, TimeoutError, ValueError) as exc:
        print(f"Connection or client error: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:
        print(f"Unexpected error: {exc}", file=sys.stderr)
        return 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="EASM MCP client for the website security server."
    )
    parser.add_argument(
        "target_url",
        nargs="?",
        help="Optional target URL to assess with the passive website security server.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.target_url is not None and not isinstance(args.target_url, str):
        print("Error: target_url must be a string.", file=sys.stderr)
        return 1

    return asyncio.run(run_client(args.target_url))


if __name__ == "__main__":
    raise SystemExit(main())
