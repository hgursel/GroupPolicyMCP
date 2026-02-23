"""Audit and compliance tools for Group Policy Objects.

These tools help identify configuration drift, stale objects, and
provide backup capabilities for disaster recovery.
"""

from __future__ import annotations

import logging
from typing import Any

from fastmcp import FastMCP

from gpo_mcp.config import GpoConfig
from gpo_mcp.parsers.gpo_xml import GpoXmlParser
from gpo_mcp.powershell.runner import (
    GpoNotFoundError,
    PowerShellError,
    PowerShellRunner,
    PowerShellTimeoutError,
)
from gpo_mcp.tools._utils import _gpo_identifier_ps

logger = logging.getLogger(__name__)


def register_tools(
    mcp: FastMCP,
    runner: PowerShellRunner,
    parser: GpoXmlParser,
    config: GpoConfig,
) -> None:
    """Register all audit GPO tools with the FastMCP server.

    Args:
        mcp: The FastMCP server instance.
        runner: Configured PowerShellRunner for executing PS commands.
        parser: GpoXmlParser for parsing GPO XML reports.
        config: GpoConfig with runtime settings (timeout, backup_path, etc.).
    """
    # Capture the default backup path from config at registration time.
    # This avoids re-reading the environment on every tool call.
    _default_backup_path = config.backup_path

    # Per-GPO enumeration timeout: allow 2× the standard command timeout so
    # slow networks don't fail the full-domain scans.
    _enum_timeout = config.command_timeout * 2

    @mcp.tool
    def compare_gpos(gpo1_name: str, gpo2_name: str) -> dict[str, Any]:
        """Compare the settings between two Group Policy Objects.

        Fetches XML reports for both GPOs, parses them into structured
        settings, then computes a detailed diff. Useful for identifying
        configuration drift between a baseline GPO and a deployed GPO,
        or between two environment-specific GPOs.

        Args:
            gpo1_name: Display name of the first GPO (the reference/baseline).
            gpo2_name: Display name of the second GPO (the comparison target).

        Returns:
            Dictionary with keys:
                - ``summary``: High-level stats including total settings in
                  each GPO, count of settings unique to each, and count of
                  settings with differing values.
                - ``only_in_gpo1``: Dict of settings found only in GPO 1
                  (key = setting path, value = configured state).
                - ``only_in_gpo2``: Dict of settings found only in GPO 2.
                - ``different``: Dict of settings present in both but with
                  different values (key = path, value = {"a": val1, "b": val2}).
                - ``gpo1_details``: Name and ID of the first GPO.
                - ``gpo2_details``: Name and ID of the second GPO.
        """
        if not gpo1_name or not gpo2_name:
            raise ValueError("Both gpo1_name and gpo2_name must be provided.")

        # Fetch XML reports for both GPOs
        def _fetch_report(gpo_name: str) -> dict[str, Any]:
            escaped = gpo_name.replace("'", "''")
            command = f"Get-GPOReport -Name '{escaped}' -ReportType XML"
            try:
                raw_xml = runner.run(command)
                return parser.parse_gpo_report(raw_xml)
            except GpoNotFoundError:
                raise GpoNotFoundError(gpo_name)
            except (PowerShellError, PowerShellTimeoutError) as exc:
                logger.error("compare_gpos: failed to fetch %r: %s", gpo_name, exc)
                raise

        parsed_a = _fetch_report(gpo1_name)
        parsed_b = _fetch_report(gpo2_name)

        diff = parser.diff_reports(parsed_a, parsed_b)

        return {
            "summary": diff["summary"],
            "only_in_gpo1": diff["only_in_a"],
            "only_in_gpo2": diff["only_in_b"],
            "different": diff["different"],
            "gpo1_details": {
                "name": parsed_a.get("name", gpo1_name),
                "id": parsed_a.get("identifier", ""),
            },
            "gpo2_details": {
                "name": parsed_b.get("name", gpo2_name),
                "id": parsed_b.get("identifier", ""),
            },
        }

    @mcp.tool
    def find_unlinked_gpos() -> list[dict[str, Any]]:
        """Find all GPOs that are not linked to any OU, site, or domain.

        Unlinked GPOs consume storage and processing resources but have
        no effect on any users or computers. They are often the result of
        deleted OUs, reorganized AD structure, or incomplete cleanup after
        GPO migration.

        Note: This tool issues one PowerShell call per GPO to fetch XML
        reports. It may be slow on domains with many GPOs.

        Returns:
            List of unlinked GPO dictionaries, each containing:
                - ``name``: GPO display name.
                - ``id``: GPO GUID.
                - ``created``: Creation timestamp.
                - ``modified``: Last modification timestamp.
                - ``owner``: GPO owner account.
                - ``status``: GPO enabled status.
        """
        # Fetch all GPOs with their details
        list_command = (
            "Get-GPO -All | "
            "Select-Object DisplayName, Id, CreationTime, ModificationTime, Owner, GpoStatus | "
            "ConvertTo-Json -Depth 3 -Compress"
        )
        try:
            gpo_list = runner.run_json(list_command)
        except (PowerShellError, PowerShellTimeoutError, ValueError) as exc:
            logger.error("find_unlinked_gpos: failed to list GPOs: %s", exc)
            raise

        if isinstance(gpo_list, dict):
            gpo_list = [gpo_list]

        unlinked: list[dict[str, Any]] = []

        for gpo_info in gpo_list or []:
            gpo_name = gpo_info.get("DisplayName", "")
            if not gpo_name:
                continue

            # Fetch XML report to check for links
            escaped = gpo_name.replace("'", "''")
            report_command = f"Get-GPOReport -Name '{escaped}' -ReportType XML"

            try:
                raw_xml = runner.run(report_command, timeout=_enum_timeout)
                parsed = parser.parse_gpo_report(raw_xml)
                links = parsed.get("links", [])
            except (PowerShellError, PowerShellTimeoutError, ValueError) as exc:
                logger.warning("find_unlinked_gpos: skipping %r: %s", gpo_name, exc)
                continue

            if not links:
                unlinked.append(
                    {
                        "name": gpo_name,
                        "id": str(gpo_info.get("Id", "")),
                        "created": str(gpo_info.get("CreationTime", "")),
                        "modified": str(gpo_info.get("ModificationTime", "")),
                        "owner": str(gpo_info.get("Owner", "")),
                        "status": str(gpo_info.get("GpoStatus", "")),
                    }
                )

        logger.info("find_unlinked_gpos: found %d unlinked GPOs", len(unlinked))
        return unlinked

    @mcp.tool
    def find_disabled_gpos(status_filter: str = "") -> list[dict[str, Any]]:
        """Find GPOs that are fully or partially disabled.

        Identifies GPOs where all settings, computer settings only, or
        user settings only are disabled. Partially disabled GPOs can indicate
        intentional configuration (e.g., a Computer-only GPO with User settings
        disabled) or abandoned/forgotten GPOs.

        Args:
            status_filter: Optional filter by disabled status:
                - "AllSettingsDisabled" — GPOs where all settings are disabled.
                - "UserSettingsDisabled" — GPOs where user configuration is off.
                - "ComputerSettingsDisabled" — GPOs where computer config is off.
                Leave empty to return all non-fully-enabled GPOs.

        Returns:
            List of disabled/partially-disabled GPO dictionaries, each with:
                - ``name``: GPO display name.
                - ``id``: GPO GUID.
                - ``status``: GpoStatus value.
                - ``created``: Creation timestamp.
                - ``modified``: Last modification timestamp.
                - ``owner``: GPO owner account.
        """
        list_command = (
            "Get-GPO -All | "
            "Where-Object { $_.GpoStatus -ne 'AllSettingsEnabled' } | "
            "Select-Object DisplayName, Id, GpoStatus, CreationTime, ModificationTime, Owner | "
            "ConvertTo-Json -Depth 3 -Compress"
        )
        try:
            data = runner.run_json(list_command)
        except (PowerShellError, PowerShellTimeoutError, ValueError) as exc:
            logger.error("find_disabled_gpos failed: %s", exc)
            raise

        if data is None:
            return []
        if isinstance(data, dict):
            data = [data]

        # Apply status filter if specified
        status_filter_lower = status_filter.lower().strip()
        results: list[dict[str, Any]] = []
        for gpo in data:
            gpo_status = str(gpo.get("GpoStatus", ""))
            if status_filter_lower and status_filter_lower not in gpo_status.lower():
                continue
            results.append(
                {
                    "name": gpo.get("DisplayName", ""),
                    "id": str(gpo.get("Id", "")),
                    "status": gpo_status,
                    "created": str(gpo.get("CreationTime", "")),
                    "modified": str(gpo.get("ModificationTime", "")),
                    "owner": str(gpo.get("Owner", "")),
                }
            )

        logger.info("find_disabled_gpos: found %d result(s)", len(results))
        return results

    @mcp.tool
    def get_gpo_backup(
        name: str = "",
        gpo_id: str = "",
        backup_path: str = "",
    ) -> dict[str, Any]:
        """Create a backup of a Group Policy Object to a specified path.

        Exports the GPO settings to a backup folder using Backup-GPO.
        The backup includes all policy settings, security settings, and
        WMI filters. It does NOT modify any GPO configuration — this is
        a read-only export operation.

        The backup can later be used to restore the GPO with Restore-GPO
        (outside the scope of this read-only server).

        Args:
            name: GPO display name. Provide either this or gpo_id.
            gpo_id: GPO GUID string. Provide either this or name.
            backup_path: Filesystem path for the backup directory.
                         Defaults to the value of the GPO_BACKUP_PATH
                         environment variable (default: C:\\GPOBackups).

        Returns:
            Dictionary with keys:
                - ``gpo_name``: Name of the backed-up GPO.
                - ``gpo_id``: GUID of the backed-up GPO.
                - ``backup_id``: Unique backup identifier (GUID).
                - ``backup_path``: Path where the backup was saved.
                - ``timestamp``: Backup creation timestamp.
        """
        ident = _gpo_identifier_ps(name or None, gpo_id or None)

        # Use explicitly provided path, or fall back to the config default
        # captured at server startup (avoids re-reading env on every call).
        effective_path = backup_path.strip() or _default_backup_path
        escaped_path = effective_path.replace("'", "''")

        command = (
            f"Backup-GPO {ident} -Path '{escaped_path}' | "
            "Select-Object DisplayName, Id, BackupId, BackupDirectory, Timestamp | "
            "ConvertTo-Json -Depth 3 -Compress"
        )

        try:
            data = runner.run_json(command)
        except GpoNotFoundError:
            raise
        except (PowerShellError, PowerShellTimeoutError, ValueError) as exc:
            logger.error("get_gpo_backup failed: %s", exc)
            raise

        return {
            "gpo_name": data.get("DisplayName", ""),
            "gpo_id": str(data.get("Id", "")),
            "backup_id": str(data.get("BackupId", "")),
            "backup_path": str(data.get("BackupDirectory", effective_path)),
            "timestamp": str(data.get("Timestamp", "")),
        }
