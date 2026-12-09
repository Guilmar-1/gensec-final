# Defensive Security Intelligence & Asset Assessment Foundation

This project is a **safe Phase 1 foundation** for a defensive Flask application that can manage internal asset records and reporting data.

## What is included

- Flask application factory
- SQLite database bootstrap
- Pydantic configuration and data validation
- dotenv-based environment loading
- Modular package structure
- Placeholder MCP client/server directories
- Placeholder custom skills directory
- Pytest test scaffold

## What is not included yet

- Threat intelligence integrations
- Network scanning
- Agent workflows
- Offensive or recon-style automation

## Project layout

- `app.py` - Application entry point
- `app/` - Flask application package
- `mcp/` - MCP client/server placeholders
- `skills/` - Custom skill placeholders
- `tests/` - Pytest test suite
- `instance/` - Local runtime data
- `data/` - Optional storage area

## Setup

1. Create a virtual environment.
2. Install dependencies.
3. Copy `.env.example` to `.env`.
4. Run the application.

Example:

