"""Configuration management for gpo-mcp-server.

Reads all settings from environment variables with sensible defaults.
"""

from __future__ import annotations

import logging
import os
from dataclasses import dataclass, field


@dataclass
class GpoConfig:
    """Central configuration object for the GPO MCP server.

    All values are read from environment variables at instantiation time.
    """

    # Path to PowerShell executable. Auto-detected if not set.
    powershell_path: str = field(default="")

    # Whether write operations are enabled. Always False for this read-only server.
    write_enabled: bool = field(default=False)

    # Maximum time (seconds) to wait for a PowerShell command to complete.
    command_timeout: int = field(default=30)

    # Target Active Directory domain. Empty string = current domain.
    target_domain: str = field(default="")

    # Python logging level string, e.g. "INFO", "DEBUG", "WARNING".
    log_level: str = field(default="INFO")

    # Default path for GPO backup files.
    backup_path: str = field(default=r"C:\GPOBackups")

    @classmethod
    def from_env(cls) -> "GpoConfig":
        """Create a GpoConfig instance populated from environment variables.

        Environment variables:
            GPO_POWERSHELL_PATH: Path to powershell.exe or pwsh.exe.
                                 Auto-detected if not set.
            GPO_WRITE_ENABLED:   "true"/"false" — always overridden to False
                                 (server is read-only). Kept for documentation.
            GPO_COMMAND_TIMEOUT: Timeout in seconds (default: 30).
            GPO_TARGET_DOMAIN:   Target AD domain (default: current domain).
            GPO_LOG_LEVEL:       Logging level (default: INFO).
            GPO_BACKUP_PATH:     Default backup path (default: C:\\GPOBackups).
        """
        timeout_str = os.environ.get("GPO_COMMAND_TIMEOUT", "30")
        try:
            timeout = int(timeout_str)
        except ValueError:
            timeout = 30

        return cls(
            powershell_path=os.environ.get("GPO_POWERSHELL_PATH", ""),
            write_enabled=False,  # Server is always read-only
            command_timeout=timeout,
            target_domain=os.environ.get("GPO_TARGET_DOMAIN", ""),
            log_level=os.environ.get("GPO_LOG_LEVEL", "INFO").upper(),
            backup_path=os.environ.get("GPO_BACKUP_PATH", r"C:\GPOBackups"),
        )

    def configure_logging(self) -> None:
        """Apply the configured log level to the root logger."""
        numeric_level = getattr(logging, self.log_level, logging.INFO)
        logging.basicConfig(
            level=numeric_level,
            format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
            datefmt="%Y-%m-%dT%H:%M:%S",
        )
