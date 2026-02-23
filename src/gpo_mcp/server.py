"""GPO MCP Server — entry point.

This module creates the FastMCP server instance, initialises shared
infrastructure (PowerShell runner, XML parser, configuration), registers
all tools, and starts the server.

Start the server::

    python -m gpo_mcp.server

Or via the installed script::

    gpo-mcp-server
"""

from __future__ import annotations

import logging
import sys

from fastmcp import FastMCP

from gpo_mcp.config import GpoConfig
from gpo_mcp.parsers.gpo_xml import GpoXmlParser
from gpo_mcp.powershell.runner import PowerShellRunner
from gpo_mcp.tools import gpo_audit, gpo_read, gpo_search

logger = logging.getLogger(__name__)

_SERVER_DESCRIPTION = """\
Read-only MCP server for managing Active Directory Group Policy Objects (GPOs).

This server runs on a domain-joined Windows machine with the RSAT Group Policy
Management Tools installed. It exposes 15 tools across four categories:

**Read Tools** — Inspect GPO metadata, settings, links, scope, and inheritance.
**Scope Tool** — Show which users/computers are affected by a GPO (linked OUs +
                 security filtering + WMI filter conditions).
**Search Tools** — Find GPOs by setting content or security permission.
**Audit Tools** — Compare GPOs, identify unlinked/disabled GPOs, and create backups.

All operations are strictly read-only. No GPO configuration is modified.

Prerequisites:
  - Windows, domain-joined machine
  - RSAT: Group Policy Management Tools installed
  - PowerShell 5.1+ (pwsh.exe or powershell.exe)
"""

# Module-level server instance — created once at import time
_config = GpoConfig.from_env()
_config.configure_logging()

mcp = FastMCP(
    name="gpo-mcp-server",
    instructions=_SERVER_DESCRIPTION,
)

_runner = PowerShellRunner(_config)
_parser = GpoXmlParser()

# Register tools from each module — pass shared infrastructure to all
gpo_read.register_tools(mcp, _runner, _parser, _config)
gpo_audit.register_tools(mcp, _runner, _parser, _config)
gpo_search.register_tools(mcp, _runner, _parser, _config)


def main() -> None:
    """Start the GPO MCP Server using stdio transport.

    This is the entry point registered in pyproject.toml.
    """
    logger.info("Starting gpo-mcp-server (stdio transport)")
    logger.info("PowerShell path: %s", _runner.ps_path)
    logger.info("Target domain: %s", _config.target_domain or "(current domain)")
    logger.info("Command timeout: %ds", _config.command_timeout)

    try:
        mcp.run(transport="stdio")
    except KeyboardInterrupt:
        logger.info("gpo-mcp-server stopped by user")
        sys.exit(0)


if __name__ == "__main__":
    main()
