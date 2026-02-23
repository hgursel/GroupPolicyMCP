"""PowerShell subprocess wrapper for GPO management commands.

This module provides a robust interface for executing PowerShell commands
on a domain-joined Windows machine with the RSAT GroupPolicy module installed.
"""

from __future__ import annotations

import json
import logging
import os
import shutil
import subprocess
import xml.etree.ElementTree as ET
from typing import Any

from gpo_mcp.config import GpoConfig

logger = logging.getLogger(__name__)


class PowerShellError(Exception):
    """Raised when a PowerShell command exits with a non-zero return code."""

    def __init__(self, message: str, returncode: int = 0, stderr: str = "") -> None:
        super().__init__(message)
        self.returncode = returncode
        self.stderr = stderr

    def __str__(self) -> str:
        base = super().__str__()
        if self.stderr:
            return f"{base} | stderr: {self.stderr.strip()}"
        return base


class PowerShellTimeoutError(Exception):
    """Raised when a PowerShell command exceeds the configured timeout."""

    def __init__(self, command: str, timeout: int) -> None:
        super().__init__(
            f"PowerShell command timed out after {timeout}s. "
            f"Command prefix: {command[:120]!r}..."
        )
        self.command = command
        self.timeout = timeout


class GpoNotFoundError(Exception):
    """Raised when a requested GPO cannot be found."""

    def __init__(self, identifier: str) -> None:
        super().__init__(f"GPO not found: {identifier!r}")
        self.identifier = identifier


# GroupPolicy module import prefix prepended to every command
_GP_MODULE_IMPORT = "Import-Module GroupPolicy -ErrorAction Stop;"

# Candidate PowerShell executable names/paths (in preference order)
_PS_CANDIDATES = [
    "pwsh.exe",          # PowerShell 7+
    "powershell.exe",    # Windows PowerShell 5.1
    "pwsh",              # Linux/macOS PS7 (for development/testing stubs)
]


def _detect_powershell(preferred: str = "") -> str:
    """Auto-detect the best available PowerShell executable.

    Args:
        preferred: Explicit path from config. Used as-is if provided.

    Returns:
        Absolute path (or name) of the PowerShell executable.

    Raises:
        FileNotFoundError: If no PowerShell executable is found.
    """
    if preferred:
        return preferred

    for candidate in _PS_CANDIDATES:
        found = shutil.which(candidate)
        if found:
            logger.debug("Detected PowerShell executable: %s", found)
            return found

    raise FileNotFoundError(
        "No PowerShell executable found. Install PowerShell 7+ or Windows PowerShell 5.1, "
        "or set GPO_POWERSHELL_PATH environment variable."
    )


class PowerShellRunner:
    """Execute PowerShell commands for GPO management.

    All commands automatically:
    - Use ``-NoProfile -NonInteractive`` flags
    - Import the GroupPolicy module before execution
    - Are logged for audit trail purposes

    Args:
        config: GpoConfig instance with runtime settings.
    """

    def __init__(self, config: GpoConfig) -> None:
        self._config = config
        try:
            self._ps_path = _detect_powershell(config.powershell_path)
        except FileNotFoundError:
            # On non-Windows dev machines, store a placeholder so tests can mock
            self._ps_path = config.powershell_path or "powershell.exe"
            logger.warning(
                "PowerShell not found locally. Running in stub mode. "
                "Set GPO_POWERSHELL_PATH to override."
            )

    @property
    def ps_path(self) -> str:
        """Path to the PowerShell executable in use."""
        return self._ps_path

    def run(
        self,
        command: str,
        timeout: int | None = None,
        *,
        wrap_import: bool = True,
    ) -> str:
        """Execute an inline PowerShell command and return stdout.

        Args:
            command: PowerShell code to execute.
            timeout: Override the default command timeout (seconds).
            wrap_import: If True, prepend the GroupPolicy module import.

        Returns:
            Raw stdout string from the PowerShell process.

        Raises:
            PowerShellError: If the process exits with a non-zero code.
            PowerShellTimeoutError: If the command exceeds the timeout.
        """
        effective_timeout = timeout if timeout is not None else self._config.command_timeout
        full_command = f"{_GP_MODULE_IMPORT} {command}" if wrap_import else command

        logger.info("Running PS command: %s", full_command[:200])

        try:
            result = subprocess.run(
                [
                    self._ps_path,
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    full_command,
                ],
                capture_output=True,
                text=True,
                timeout=effective_timeout,
            )
        except subprocess.TimeoutExpired:
            raise PowerShellTimeoutError(full_command, effective_timeout)
        except FileNotFoundError as exc:
            raise PowerShellError(
                f"PowerShell executable not found: {self._ps_path!r}. "
                "Ensure PowerShell is installed and accessible.",
                returncode=-1,
            ) from exc

        if result.returncode != 0:
            logger.error(
                "PS command failed (rc=%d): %s", result.returncode, result.stderr.strip()
            )
            # Surface GPO-not-found errors with a specific exception type
            stderr_lower = result.stderr.lower()
            if any(
                phrase in stderr_lower
                for phrase in (
                    "gpo was not found",
                    "the group policy object was not found",
                    "could not find a group policy object",
                    "object not found",
                )
            ):
                raise GpoNotFoundError(command[:100])
            raise PowerShellError(
                f"PowerShell command failed with exit code {result.returncode}",
                returncode=result.returncode,
                stderr=result.stderr,
            )

        logger.debug("PS output (%d chars): %s", len(result.stdout), result.stdout[:300])
        return result.stdout

    def run_script(
        self,
        script_path: str,
        params: dict[str, Any] | None = None,
        timeout: int | None = None,
    ) -> str:
        """Execute a .ps1 script file with optional named parameters.

        Args:
            script_path: Absolute path to the PowerShell script file.
            params: Dictionary of parameter name → value to pass to the script.
            timeout: Override the default command timeout (seconds).

        Returns:
            Raw stdout string from the PowerShell process.

        Raises:
            PowerShellError: If the process exits with a non-zero code.
            PowerShellTimeoutError: If the command exceeds the timeout.
            FileNotFoundError: If the script file does not exist.
        """
        if not os.path.isfile(script_path):
            raise FileNotFoundError(f"Script not found: {script_path!r}")

        param_str = ""
        if params:
            parts = []
            for key, value in params.items():
                if isinstance(value, bool):
                    parts.append(f"-{key}:${str(value).lower()}")
                elif isinstance(value, (int, float)):
                    parts.append(f"-{key} {value}")
                else:
                    # Escape single quotes in string values
                    escaped = str(value).replace("'", "''")
                    parts.append(f"-{key} '{escaped}'")
            param_str = " " + " ".join(parts)

        command = f"& '{script_path}'{param_str}"
        return self.run(command, timeout=timeout)

    def parse_json(self, raw_output: str) -> Any:
        """Parse JSON output from a PowerShell ConvertTo-Json command.

        Args:
            raw_output: Raw stdout from a PowerShell command.

        Returns:
            Parsed Python object (dict, list, etc.).

        Raises:
            ValueError: If the output cannot be parsed as JSON.
        """
        stripped = raw_output.strip()
        if not stripped:
            raise ValueError("PowerShell returned empty output; expected JSON.")
        try:
            return json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise ValueError(
                f"Failed to parse PowerShell JSON output: {exc}. "
                f"Output preview: {stripped[:200]!r}"
            ) from exc

    def parse_xml(self, raw_output: str) -> ET.Element:
        """Parse XML output from a PowerShell Get-GPOReport command.

        Args:
            raw_output: Raw stdout from a PowerShell command producing XML.

        Returns:
            Parsed xml.etree.ElementTree.Element (document root).

        Raises:
            ValueError: If the output cannot be parsed as XML.
        """
        stripped = raw_output.strip()
        if not stripped:
            raise ValueError("PowerShell returned empty output; expected XML.")
        try:
            return ET.fromstring(stripped)
        except ET.ParseError as exc:
            raise ValueError(
                f"Failed to parse PowerShell XML output: {exc}. "
                f"Output preview: {stripped[:200]!r}"
            ) from exc

    def run_json(self, command: str, timeout: int | None = None) -> Any:
        """Execute a command and parse its output as JSON.

        Convenience method combining :meth:`run` and :meth:`parse_json`.

        Args:
            command: PowerShell code whose output will be JSON.
            timeout: Override the default command timeout.

        Returns:
            Parsed Python object.
        """
        output = self.run(command, timeout=timeout)
        return self.parse_json(output)

    def run_xml(self, command: str, timeout: int | None = None) -> ET.Element:
        """Execute a command and parse its output as XML.

        Convenience method combining :meth:`run` and :meth:`parse_xml`.

        Args:
            command: PowerShell code whose output will be XML.
            timeout: Override the default command timeout.

        Returns:
            Parsed XML root element.
        """
        output = self.run(command, timeout=timeout)
        return self.parse_xml(output)

    def test_connection(self) -> dict[str, Any]:
        """Verify PowerShell and GroupPolicy module availability.

        Runs a lightweight command to confirm:
        - PowerShell is reachable
        - The GroupPolicy module is installed
        - Domain connectivity is working

        Returns:
            Dictionary with keys:
                - ``powershell_version``: Version string of the PS host.
                - ``module_available``: True if GroupPolicy module was found.
                - ``module_version``: Version string of the GroupPolicy module.
                - ``domain``: Current AD domain name, or empty string.
                - ``ps_path``: Path to the PowerShell executable.
        """
        check_command = (
            "$psv = $PSVersionTable.PSVersion.ToString(); "
            "$mod = Get-Module -ListAvailable GroupPolicy | Select-Object -First 1; "
            "$domain = try { (Get-ADDomain -ErrorAction Stop).DNSRoot } "
            "  catch { '' }; "
            "@{ "
            "  PowerShellVersion = $psv; "
            "  ModuleAvailable = ($null -ne $mod); "
            "  ModuleVersion = if ($mod) { $mod.Version.ToString() } else { '' }; "
            "  Domain = $domain "
            "} | ConvertTo-Json -Depth 2 -Compress"
        )

        try:
            data = self.run_json(check_command)
            return {
                "powershell_version": data.get("PowerShellVersion", ""),
                "module_available": bool(data.get("ModuleAvailable", False)),
                "module_version": data.get("ModuleVersion", ""),
                "domain": data.get("Domain", ""),
                "ps_path": self._ps_path,
            }
        except (PowerShellError, PowerShellTimeoutError, ValueError) as exc:
            return {
                "powershell_version": "",
                "module_available": False,
                "module_version": "",
                "domain": "",
                "ps_path": self._ps_path,
                "error": str(exc),
            }
