"""Search and discovery tools for Group Policy Objects.

These tools help locate GPOs based on their settings content, permissions,
or other attributes across the entire domain GPO inventory.
"""

from __future__ import annotations

import logging
from typing import Any

from fastmcp import FastMCP

from gpo_mcp.config import GpoConfig
from gpo_mcp.parsers.gpo_xml import GpoXmlParser
from gpo_mcp.powershell.runner import (
    PowerShellError,
    PowerShellRunner,
    PowerShellTimeoutError,
)

logger = logging.getLogger(__name__)


def register_tools(
    mcp: FastMCP,
    runner: PowerShellRunner,
    parser: GpoXmlParser,
    config: GpoConfig,
) -> None:
    """Register all search and discovery GPO tools with the FastMCP server.

    Args:
        mcp: The FastMCP server instance.
        runner: Configured PowerShellRunner for executing PS commands.
        parser: GpoXmlParser for parsing GPO XML reports.
        config: GpoConfig with runtime settings (timeout, etc.).
    """
    # Per-GPO enumeration timeout: allow 2× the standard command timeout so
    # slow networks don't fail the full-domain scans.
    _enum_timeout = config.command_timeout * 2

    @mcp.tool
    def find_gpo_by_setting(
        setting_keyword: str,
        section: str = "",
    ) -> list[dict[str, Any]]:
        """Search all GPOs for a specific policy setting by keyword.

        Iterates through every GPO in the domain, fetches its XML report,
        and searches for the given keyword in setting names, categories,
        and registry key paths. This operation can be slow on domains with
        many GPOs because it must fetch and parse each GPO report.

        Args:
            setting_keyword: Text to search for (case-insensitive). Matched
                against setting names, categories, registry key paths,
                and value names.
            section: Optional filter to search only within "Computer" or "User"
                     configuration. Leave empty to search both sections.

        Returns:
            List of match dictionaries, each containing:
                - ``gpo_name``: Name of the GPO containing the match.
                - ``gpo_id``: GUID of the matching GPO.
                - ``section``: "Computer" or "User" configuration.
                - ``setting_type``: "admin_template", "registry", or "security".
                - ``setting_name``: Name of the matching setting.
                - ``setting_state``: Configured state/value.
                - ``category``: Policy category path (for admin templates).
        """
        if not setting_keyword:
            raise ValueError("setting_keyword cannot be empty.")

        keyword_lower = setting_keyword.lower()
        section_lower = section.lower()

        # Retrieve all GPO names first
        list_command = (
            "Get-GPO -All | "
            "Select-Object DisplayName, Id | "
            "ConvertTo-Json -Depth 2 -Compress"
        )
        try:
            gpo_list = runner.run_json(list_command)
        except (PowerShellError, PowerShellTimeoutError, ValueError) as exc:
            logger.error("find_gpo_by_setting: failed to list GPOs: %s", exc)
            raise

        if isinstance(gpo_list, dict):
            gpo_list = [gpo_list]

        matches: list[dict[str, Any]] = []

        for gpo_info in gpo_list or []:
            gpo_name = gpo_info.get("DisplayName", "")
            gpo_id = str(gpo_info.get("Id", ""))

            if not gpo_name:
                continue

            # Fetch XML report for this GPO
            escaped_name = gpo_name.replace("'", "''")
            report_command = f"Get-GPOReport -Name '{escaped_name}' -ReportType XML"

            try:
                raw_xml = runner.run(report_command, timeout=_enum_timeout)
                parsed = parser.parse_gpo_report(raw_xml)
            except Exception as exc:
                logger.warning("find_gpo_by_setting: skipping GPO %r: %s", gpo_name, exc)
                continue

            # Search through sections
            sections_to_check = []
            if not section_lower or section_lower == "computer":
                sections_to_check.append(("Computer", parsed.get("computer_config", {})))
            if not section_lower or section_lower == "user":
                sections_to_check.append(("User", parsed.get("user_config", {})))

            for section_name, section_cfg in sections_to_check:
                # Check Administrative Templates
                for at in section_cfg.get("admin_templates", []):
                    at_name = at.get("name", "").lower()
                    at_cat = at.get("category", "").lower()
                    if keyword_lower in at_name or keyword_lower in at_cat:
                        matches.append(
                            {
                                "gpo_name": gpo_name,
                                "gpo_id": gpo_id,
                                "section": section_name,
                                "setting_type": "admin_template",
                                "setting_name": at.get("name", ""),
                                "setting_state": at.get("state", ""),
                                "category": at.get("category", ""),
                            }
                        )

                # Check Registry Settings
                for reg in section_cfg.get("registry_settings", []):
                    key_path = reg.get("key_path", "").lower()
                    value_name = reg.get("value_name", "").lower()
                    if keyword_lower in key_path or keyword_lower in value_name:
                        matches.append(
                            {
                                "gpo_name": gpo_name,
                                "gpo_id": gpo_id,
                                "section": section_name,
                                "setting_type": "registry",
                                "setting_name": f"{reg.get('key_path', '')}\\{reg.get('value_name', '')}",
                                "setting_state": reg.get("value_data", ""),
                                "category": reg.get("value_type", ""),
                            }
                        )

                # Check Security Settings
                for sec in section_cfg.get("security_settings", []):
                    sec_type = sec.get("type", "").lower()
                    if keyword_lower in sec_type:
                        matches.append(
                            {
                                "gpo_name": gpo_name,
                                "gpo_id": gpo_id,
                                "section": section_name,
                                "setting_type": "security",
                                "setting_name": sec.get("type", ""),
                                "setting_state": str(sec.get("value", "")),
                                "category": "Security Settings",
                            }
                        )

        logger.info(
            "find_gpo_by_setting: found %d matches for keyword %r",
            len(matches),
            setting_keyword,
        )
        return matches

    @mcp.tool
    def find_gpo_by_permission(
        trustee: str,
        permission_level: str = "",
    ) -> list[dict[str, Any]]:
        """Find GPOs where a specific user or group has a defined permission.

        Queries the security permissions on every GPO in the domain to find
        which GPOs a given user, group, or security principal has access to.
        Useful for auditing who can manage, apply, or read specific GPOs.

        Args:
            trustee: Name of the user or group to search for. Can be a
                     samAccountName (e.g. "Domain Admins"), UPN, or DOMAIN\\user.
            permission_level: Optional filter for a specific permission level:
                - "GpoApply"   — principals that receive the GPO settings.
                - "GpoRead"    — principals that can read (but not apply) the GPO.
                - "GpoEdit"    — principals that can edit GPO settings.
                - "GpoEditDeleteModifySecurity" — full control.
                Leave empty to return all permission levels for the trustee.

        Returns:
            List of dictionaries, each containing:
                - ``gpo_name``: Name of the GPO.
                - ``gpo_id``: GUID of the GPO.
                - ``trustee_name``: Full name of the matching trustee.
                - ``trustee_type``: Account type ("User", "Group", "WellKnownGroup").
                - ``permission``: Permission level granted.
        """
        if not trustee:
            raise ValueError("trustee cannot be empty.")

        trustee_lower = trustee.lower()
        perm_lower = permission_level.lower()

        # Get all GPOs
        list_command = (
            "Get-GPO -All | "
            "Select-Object DisplayName, Id | "
            "ConvertTo-Json -Depth 2 -Compress"
        )
        try:
            gpo_list = runner.run_json(list_command)
        except (PowerShellError, PowerShellTimeoutError, ValueError) as exc:
            logger.error("find_gpo_by_permission: failed to list GPOs: %s", exc)
            raise

        if isinstance(gpo_list, dict):
            gpo_list = [gpo_list]

        results: list[dict[str, Any]] = []

        for gpo_info in gpo_list or []:
            gpo_name = gpo_info.get("DisplayName", "")
            gpo_id = str(gpo_info.get("Id", ""))

            if not gpo_name:
                continue

            escaped_name = gpo_name.replace("'", "''")
            perm_command = (
                f"Get-GPPermission -Name '{escaped_name}' -All | "
                "Select-Object Trustee, Permission | "
                "ConvertTo-Json -Depth 4 -Compress"
            )

            try:
                perm_data = runner.run_json(perm_command)
            except Exception as exc:
                logger.warning(
                    "find_gpo_by_permission: skipping GPO %r: %s", gpo_name, exc
                )
                continue

            if isinstance(perm_data, dict):
                perm_data = [perm_data]

            for entry in perm_data or []:
                permission = str(entry.get("Permission", ""))
                raw_trustee = entry.get("Trustee", {}) or {}
                trustee_name = (
                    raw_trustee.get("Name", "") if isinstance(raw_trustee, dict) else str(raw_trustee)
                )
                trustee_type = (
                    raw_trustee.get("SidType", "") if isinstance(raw_trustee, dict) else ""
                )

                # Check if this entry matches the requested trustee
                if trustee_lower not in trustee_name.lower():
                    continue

                # Apply permission level filter if specified
                if perm_lower and perm_lower not in permission.lower():
                    continue

                results.append(
                    {
                        "gpo_name": gpo_name,
                        "gpo_id": gpo_id,
                        "trustee_name": trustee_name,
                        "trustee_type": trustee_type,
                        "permission": permission,
                    }
                )

        logger.info(
            "find_gpo_by_permission: found %d GPOs for trustee %r (perm=%r)",
            len(results),
            trustee,
            permission_level,
        )
        return results
