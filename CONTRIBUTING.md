# Contributing to Real Estate MCP Server

Thank you for contributing!

## Workflow

1. Check open [Issues](https://github.com/kelly26ici/real-estate-mcp/issues) or start an RFC in [Discussions](https://github.com/kelly26ici/real-estate-mcp/discussions) for larger architectural changes.
2. Branch off `main` using descriptive branch names (e.g., `feat/...`, `fix/...`, `chore/...`).
3. Keep changes small, well-typed, and tested offline (mock external HTTP/database calls).
4. Run all local checks before opening a Pull Request:

```bash
python -m pytest
python -m black --check .
python -m flake8 .
python -m mypy .
```

## Conventions

- Tools and resources return `json.dumps(..., indent=2)` strings and record provenance via `utils.audit(...)`.
- Never echo secrets or database credentials in tool output or logs.
- Keep live integrations opt-in (`disabled` by default) and tests 100% network-free.
- Preserve existing v1/v2 tool names and resource URIs under default configuration (`tests/integration/test_server.py`).
- Respect the repository's `AGPL-3.0` license ([LICENSE](LICENSE)).
