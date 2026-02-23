# GPO MCP Server — Developer Guide

## Project Overview

`gpo-mcp-server` is a **read-only** MCP (Model Context Protocol) server that exposes
Active Directory Group Policy Object (GPO) management as tools. It runs on a
domain-joined Windows machine, executes PowerShell cmdlets via subprocess, and
parses the output for structured tool responses.

All 15 MCP tools are strictly read-only — no GPO configuration is ever modified.

## Architecture

```
gpo-mcp-server/
├── src/gpo_mcp/
│   ├── server.py          FastMCP entry point; registers all tools
│   ├── config.py          GpoConfig dataclass (env var driven)
│   ├── powershell/
│   │   └── runner.py      PowerShellRunner — subprocess wrapper
│   ├── parsers/
│   │   └── gpo_xml.py     GpoXmlParser — XML report parser
│   └── tools/
│       ├── gpo_read.py    9 read tools (list, details, settings, scope...)
│       ├── gpo_search.py  2 search tools (by setting, by permission)
│       └── gpo_audit.py   4 audit tools (compare, unlinked, disabled, backup)
└── tests/
    ├── conftest.py        Fixtures + sample data (no domain needed)
    ├── test_parsers.py
    ├── test_runner.py
    ├── test_gpo_read.py
    ├── test_gpo_search.py
    └── test_gpo_audit.py
```

## Tech Stack

| Component | Technology |
|-----------|-----------|
| MCP Framework | FastMCP ≥ 2.0 |
| Transport | stdio (default) |
| Language | Python 3.10+ |
| PS Execution | subprocess.run |
| XML Parsing | xml.etree.ElementTree (stdlib) |
| Config | Environment variables |
| Testing | pytest + unittest.mock |

## How to Run

```bash
# Install for development
pip install -e ".[dev]"

# Start the server (on Windows with RSAT installed)
python -m gpo_mcp.server
# or
gpo-mcp-server

# Run tests (works on any OS — all PS calls are mocked)
pytest tests/ -v
```

## Tool Registration Pattern

Each tool module exposes `register_tools(mcp, runner, ...)`. The server calls
these in `server.py` to attach tools to the FastMCP instance.

```python
# server.py
gpo_read.register_tools(mcp, _runner)
gpo_audit.register_tools(mcp, _runner, _parser)
gpo_search.register_tools(mcp, _runner, _parser)
```

## PowerShell Command Pattern

Every command is wrapped with:

```python
f"Import-Module GroupPolicy -ErrorAction Stop; {user_command}"
```

And executed with:

```bash
powershell.exe -NoProfile -NonInteractive -Command "<full_command>"
```

JSON output uses: `ConvertTo-Json -Depth 5 -Compress`

## PowerShell Cmdlets Used

| Cmdlet | Purpose |
|--------|---------|
| `Get-GPO -All` | List all GPOs |
| `Get-GPO -Name / -Guid` | Get single GPO metadata |
| `Get-GPOReport -ReportType XML` | Full settings report |
| `Get-GPOReport -ReportType HTML` | Human-readable report |
| `Get-GPPermission -All` | Security permissions on a GPO |
| `Get-GPInheritance -Target` | GPO inheritance for an OU |
| `Get-GPResultantSetOfPolicy` | Resultant Set of Policy (RSoP) |
| `Backup-GPO` | Export GPO to backup folder |

## XML Namespace

GPO XML reports use the namespace:
```
http://www.microsoft.com/GroupPolicy/Settings
```

All `findall`/`find` calls use the `NS = {"gp": "..."}` mapping.

## Coding Standards

### Type Annotations
- All function signatures use type annotations
- Use `from __future__ import annotations` in every file
- Return `dict[str, Any]` or `list[dict[str, Any]]` from tool functions

### Docstrings
- Tool function docstrings become the MCP tool description — keep them clear and user-facing
- Internal helper docstrings follow Google style

### Error Handling
- `PowerShellError`: PS returned non-zero exit code
- `PowerShellTimeoutError`: PS timed out
- `GpoNotFoundError`: PS reported GPO does not exist
- All tool functions propagate these — do not swallow them
- Search/audit tools that iterate GPOs log and skip individual failures

### Logging
- Use `logger = logging.getLogger(__name__)` per module
- Log `INFO` for operation starts, `ERROR` for failures, `DEBUG` for PS output
- All PS commands are logged at `INFO` level (audit trail)

### Testing
- Never call real PowerShell in tests — use `mock_runner` fixture
- Use realistic sample XML/JSON from `conftest.py`
- Test the happy path AND error paths for every tool

## Environment Variables

| Variable | Default | Description |
|----------|---------|-------------|
| `GPO_POWERSHELL_PATH` | auto-detect | Path to pwsh.exe or powershell.exe |
| `GPO_COMMAND_TIMEOUT` | 30 | PS command timeout in seconds |
| `GPO_TARGET_DOMAIN` | (current) | Target AD domain |
| `GPO_LOG_LEVEL` | INFO | Python logging level |
| `GPO_BACKUP_PATH` | C:\GPOBackups | Default GPO backup destination |

## Key Design Decisions

1. **No LDAP/AD module dependency**: All queries go through PowerShell cmdlets only.
   This avoids installing `ldap3` or `pyad` and works with standard RSAT.

2. **Read-only by design**: There are no write tools. The server description
   explicitly states it is read-only. This is the safest default for a domain
   management tool.

3. **JSON + XML dual parsing**: PS naturally outputs JSON via `ConvertTo-Json`.
   GPO reports require XML because `Get-GPOReport` only outputs XML/HTML.
   Both are handled natively with no external dependencies.

4. **Auto-detect PowerShell version**: The runner tries `pwsh.exe` (PS7) first,
   then falls back to `powershell.exe` (PS5.1). Configurable via env var.

5. **`get_gpo_scope` combines 3 data sources**: Links (from XML), security
   filtering (from `Get-GPPermission`), and WMI filter (from XML) are combined
   in a single tool call to answer "who is affected by this GPO?" completely.
