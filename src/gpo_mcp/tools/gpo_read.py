"""Read-only GPO tools: list, inspect, and query Group Policy Objects.

All tools in this module are strictly read-only — they do not modify
any GPO configuration on the domain.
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
    """Register all read-only GPO tools with the FastMCP server.

    Args:
        mcp: The FastMCP server instance.
        runner: Configured PowerShellRunner for executing PS commands.
        parser: GpoXmlParser for parsing GPO XML reports.
        config: GpoConfig with runtime settings (timeout, domain, etc.).
    """

    @mcp.tool
    def list_gpos(domain: str = "") -> list[dict[str, Any]]:
        """List all Group Policy Objects in the domain.

        Returns a summary of every GPO found, including name, GUID, status,
        creation/modification timestamps, owner, and description.

        Args:
            domain: Optional AD domain name to query. If empty, uses the
                    domain of the machine running the server.

        Returns:
            List of GPO summary dictionaries, each containing:
                - ``name``: GPO display name.
                - ``id``: GPO GUID.
                - ``status``: GPO enabled status (AllSettingsEnabled, etc.).
                - ``created``: Creation timestamp.
                - ``modified``: Last modification timestamp.
                - ``owner``: GPO owner (user or group).
                - ``description``: GPO description text.
        """
        domain_param = f"-Domain '{domain}'" if domain else ""
        command = (
            f"Get-GPO -All {domain_param} | "
            "Select-Object DisplayName, Id, GpoStatus, CreationTime, ModificationTime, Owner, Description | "
            "ConvertTo-Json -Depth 3 -Compress"
        )
        try:
            data = runner.run_json(command)
        except (PowerShellError, PowerShellTimeoutError, ValueError) as exc:
            logger.error("list_gpos failed: %s", exc)
            raise

        # Normalise: PS returns a single dict when only 1 GPO exists
        if isinstance(data, dict):
            data = [data]

        results = []
        for gpo in data or []:
            results.append(
                {
                    "name": gpo.get("DisplayName", ""),
                    "id": str(gpo.get("Id", "")),
                    "status": str(gpo.get("GpoStatus", "")),
                    "created": str(gpo.get("CreationTime", "")),
                    "modified": str(gpo.get("ModificationTime", "")),
                    "owner": str(gpo.get("Owner", "")),
                    "description": str(gpo.get("Description", "") or ""),
                }
            )
        return results

    @mcp.tool
    def get_gpo_details(name: str = "", gpo_id: str = "") -> dict[str, Any]:
        """Get detailed metadata for a specific Group Policy Object.

        Retrieves the full GPO object including version information,
        enabled status, WMI filter, owner, and timestamps.

        Args:
            name: GPO display name (e.g. "Default Domain Policy").
                  Provide either this or gpo_id.
            gpo_id: GPO unique identifier as a GUID string
                    (e.g. "{31B2F340-016D-11D2-945F-00C04FB984F9}").
                    Provide either this or name.

        Returns:
            Dictionary containing full GPO metadata:
                - ``name``: Display name.
                - ``id``: GUID.
                - ``status``: GpoStatus string.
                - ``created``: Creation time.
                - ``modified``: Modification time.
                - ``owner``: Owner account.
                - ``description``: Description text.
                - ``computer_version``: AD and SYSVOL version for Computer config.
                - ``user_version``: AD and SYSVOL version for User config.
                - ``wmi_filter``: WMI filter name if set, else empty string.
                - ``domain``: Domain name.
        """
        ident = _gpo_identifier_ps(name or None, gpo_id or None)
        command = (
            f"Get-GPO {ident} | "
            "Select-Object DisplayName, Id, GpoStatus, CreationTime, ModificationTime, "
            "Owner, Description, Computer, User, WmiFilter, DomainName | "
            "ConvertTo-Json -Depth 5 -Compress"
        )
        try:
            data = runner.run_json(command)
        except GpoNotFoundError:
            raise
        except (PowerShellError, PowerShellTimeoutError, ValueError) as exc:
            logger.error("get_gpo_details failed: %s", exc)
            raise

        comp = data.get("Computer", {}) or {}
        user = data.get("User", {}) or {}
        wmi = data.get("WmiFilter", {}) or {}

        return {
            "name": data.get("DisplayName", ""),
            "id": str(data.get("Id", "")),
            "status": str(data.get("GpoStatus", "")),
            "created": str(data.get("CreationTime", "")),
            "modified": str(data.get("ModificationTime", "")),
            "owner": str(data.get("Owner", "")),
            "description": str(data.get("Description", "") or ""),
            "computer_version": {
                "ad": comp.get("DSVersionNumber", 0),
                "sysvol": comp.get("SysvolVersionNumber", 0),
            },
            "user_version": {
                "ad": user.get("DSVersionNumber", 0),
                "sysvol": user.get("SysvolVersionNumber", 0),
            },
            "wmi_filter": str(wmi.get("Name", "") if wmi else ""),
            "domain": str(data.get("DomainName", "")),
        }

    @mcp.tool
    def get_gpo_report(
        name: str = "",
        gpo_id: str = "",
        report_type: str = "xml",
    ) -> dict[str, Any]:
        """Get the full settings report for a GPO in XML or HTML format.

        For XML reports, returns both the raw XML string and the parsed
        settings structure. For HTML reports, returns the raw HTML string
        suitable for display in a browser.

        Args:
            name: GPO display name. Provide either this or gpo_id.
            gpo_id: GPO GUID string. Provide either this or name.
            report_type: Report format — "xml" (default) or "html".
                         XML provides structured data; HTML is human-readable.

        Returns:
            For XML: dict with keys ``raw_xml``, ``parsed``, ``report_type``.
            For HTML: dict with keys ``raw_html``, ``report_type``.
        """
        ident = _gpo_identifier_ps(name or None, gpo_id or None)
        rtype = "XML" if report_type.lower() == "xml" else "HTML"
        command = f"Get-GPOReport {ident} -ReportType {rtype}"

        try:
            raw_output = runner.run(command)
        except GpoNotFoundError:
            raise
        except (PowerShellError, PowerShellTimeoutError) as exc:
            logger.error("get_gpo_report failed: %s", exc)
            raise

        if rtype == "HTML":
            return {"report_type": "html", "raw_html": raw_output.strip()}

        parsed = parser.parse_gpo_report(raw_output)
        return {
            "report_type": "xml",
            "raw_xml": raw_output.strip(),
            "parsed": parsed,
        }

    @mcp.tool
    def get_gpo_settings(
        name: str = "",
        gpo_id: str = "",
        section: str = "",
    ) -> dict[str, Any]:
        """Extract structured policy settings from a GPO.

        Fetches the XML report for the GPO and returns parsed settings in
        a clean, nested dictionary format without the raw XML overhead.

        Args:
            name: GPO display name. Provide either this or gpo_id.
            gpo_id: GPO GUID string. Provide either this or name.
            section: Optional filter — "Computer", "User", or empty for both.

        Returns:
            Dictionary with keys:
                - ``name``: GPO display name.
                - ``identifier``: GPO GUID.
                - ``computer_config``: Computer configuration settings
                  (admin_templates, security_settings, registry_settings, scripts).
                  Omitted if section="User".
                - ``user_config``: User configuration settings.
                  Omitted if section="Computer".
                - ``links``: List of linked OUs.
                - ``wmi_filter``: WMI filter info or None.
        """
        ident = _gpo_identifier_ps(name or None, gpo_id or None)
        command = f"Get-GPOReport {ident} -ReportType XML"

        try:
            raw_output = runner.run(command)
        except GpoNotFoundError:
            raise
        except (PowerShellError, PowerShellTimeoutError) as exc:
            logger.error("get_gpo_settings failed: %s", exc)
            raise

        parsed = parser.parse_gpo_report(raw_output)
        result: dict[str, Any] = {
            "name": parsed.get("name", ""),
            "identifier": parsed.get("identifier", ""),
            "links": parsed.get("links", []),
            "wmi_filter": parsed.get("wmi_filter"),
        }

        section_lower = section.lower()
        if not section_lower or section_lower == "computer":
            result["computer_config"] = parsed.get("computer_config", {})
        if not section_lower or section_lower == "user":
            result["user_config"] = parsed.get("user_config", {})

        return result

    @mcp.tool
    def get_gpo_links(name: str = "", gpo_id: str = "") -> dict[str, Any]:
        """Show all Organizational Units, domains, and sites linked to a GPO.

        Parses the LinksTo section of the GPO XML report to show exactly
        where this GPO is applied, including whether each link is enabled
        and whether it is enforced (NoOverride).

        Args:
            name: GPO display name. Provide either this or gpo_id.
            gpo_id: GPO GUID string. Provide either this or name.

        Returns:
            Dictionary with keys:
                - ``gpo_name``: Display name of the GPO.
                - ``gpo_id``: GUID of the GPO.
                - ``links``: List of link dictionaries, each with:
                    - ``som_path``: Distinguished name of the target
                      (e.g. "DC=contoso,DC=com" or "OU=Sales,DC=contoso,DC=com").
                    - ``enabled``: True if this link is active.
                    - ``no_override``: True if the link is enforced.
                    - ``blocked_inheritance``: True if block inheritance is set.
                - ``total_links``: Number of links found.
                - ``active_links``: Number of enabled links.
        """
        ident = _gpo_identifier_ps(name or None, gpo_id or None)
        command = f"Get-GPOReport {ident} -ReportType XML"

        try:
            raw_output = runner.run(command)
        except GpoNotFoundError:
            raise
        except (PowerShellError, PowerShellTimeoutError) as exc:
            logger.error("get_gpo_links failed: %s", exc)
            raise

        parsed = parser.parse_gpo_report(raw_output)
        links = parsed.get("links", [])
        active = sum(1 for lnk in links if lnk.get("enabled", True))

        return {
            "gpo_name": parsed.get("name", ""),
            "gpo_id": parsed.get("identifier", ""),
            "links": links,
            "total_links": len(links),
            "active_links": active,
        }

    @mcp.tool
    def get_gpo_scope(name: str = "", gpo_id: str = "") -> dict[str, Any]:
        """Show which users and computers are affected by a GPO.

        Determines the effective applicability scope of a GPO by combining:
        - **Linked OUs**: Which Organizational Units/Sites/Domains this GPO is
          applied to (with link-enabled and enforcement status).
        - **Security Filtering**: Which users and groups have the "Apply Group
          Policy" permission (GpoApply) — only principals with this permission
          actually receive the GPO.
        - **WMI Filter**: If a WMI filter is attached, the filter name and WQL
          query condition that computers must satisfy.

        Args:
            name: GPO display name. Provide either this or gpo_id.
            gpo_id: GPO GUID string. Provide either this or name.

        Returns:
            Dictionary with keys:
                - ``gpo_name``: GPO display name.
                - ``gpo_id``: GPO GUID.
                - ``links``: List of linked OUs/sites/domains (each has
                  ``som_path``, ``enabled``, ``no_override``).
                - ``security_filters``: List of principals that will receive this
                  GPO (those with GpoApply permission). Each entry has:
                    - ``trustee_name``: Account or group name.
                    - ``trustee_type``: "User", "Group", "WellKnownGroup", etc.
                    - ``permission``: Permission level ("GpoApply", etc.).
                - ``wmi_filter``: WMI filter info dict with ``name`` and ``query``,
                  or null if no WMI filter is set.
                - ``summary``: Human-readable applicability summary.
        """
        ident_ps = _gpo_identifier_ps(name or None, gpo_id or None)

        # Run both commands: XML report (for links + WMI filter) and permissions
        report_command = f"Get-GPOReport {ident_ps} -ReportType XML"
        # Use the name if available, fall back to guid for Get-GPPermission
        if name:
            perm_ident = f"-Name '{name.replace(chr(39), chr(39)+chr(39))}'"
        else:
            clean_id = (gpo_id or "").strip("{}")
            perm_ident = f"-Guid '{clean_id}'"

        perm_command = (
            f"Get-GPPermission {perm_ident} -All | "
            "Select-Object Trustee, Permission | "
            "ConvertTo-Json -Depth 4 -Compress"
        )

        # Fetch XML report for links and WMI filter
        try:
            raw_xml = runner.run(report_command)
        except GpoNotFoundError:
            raise
        except (PowerShellError, PowerShellTimeoutError) as exc:
            logger.error("get_gpo_scope (report) failed: %s", exc)
            raise

        parsed = parser.parse_gpo_report(raw_xml)
        links = parsed.get("links", [])
        wmi_filter = parsed.get("wmi_filter")

        # Fetch security permissions
        security_filters: list[dict[str, str]] = []
        try:
            perm_data = runner.run_json(perm_command)
            if isinstance(perm_data, dict):
                perm_data = [perm_data]
            for entry in perm_data or []:
                permission = str(entry.get("Permission", ""))
                trustee = entry.get("Trustee", {}) or {}
                trustee_name = trustee.get("Name", "") if isinstance(trustee, dict) else str(trustee)
                trustee_type = trustee.get("SidType", "") if isinstance(trustee, dict) else ""
                security_filters.append(
                    {
                        "trustee_name": trustee_name,
                        "trustee_type": trustee_type,
                        "permission": permission,
                    }
                )
        except (PowerShellError, PowerShellTimeoutError, ValueError) as exc:
            logger.warning("get_gpo_scope could not retrieve permissions: %s", exc)
            security_filters = []

        # Keep only GpoApply entries (those that will actually receive the GPO)
        apply_filters = [f for f in security_filters if f["permission"] == "GpoApply"]

        # Build human-readable summary
        active_links = [lnk for lnk in links if lnk.get("enabled", True)]
        apply_names = [f["trustee_name"] for f in apply_filters]
        summary_parts = []
        if active_links:
            ou_list = ", ".join(lnk["som_path"] for lnk in active_links[:5])
            if len(active_links) > 5:
                ou_list += f" (and {len(active_links) - 5} more)"
            summary_parts.append(f"Applied to {len(active_links)} OU(s): {ou_list}")
        else:
            summary_parts.append("GPO is not linked to any active targets")

        if apply_names:
            names_str = ", ".join(apply_names[:5])
            if len(apply_names) > 5:
                names_str += f" (and {len(apply_names) - 5} more)"
            summary_parts.append(f"Applies to: {names_str}")
        else:
            summary_parts.append("No GpoApply security filters found (may apply to all Authenticated Users)")

        if wmi_filter:
            summary_parts.append(f"WMI filter: {wmi_filter.get('name', '')} — {wmi_filter.get('query', '')}")

        return {
            "gpo_name": parsed.get("name", ""),
            "gpo_id": parsed.get("identifier", ""),
            "links": links,
            "security_filters": security_filters,
            "wmi_filter": wmi_filter,
            "summary": ". ".join(summary_parts),
        }

    @mcp.tool
    def get_gpo_inheritance(target_ou: str) -> dict[str, Any]:
        """Show the GPO inheritance chain for an Organizational Unit.

        Retrieves the ordered list of GPOs that apply to the specified OU,
        taking into account inheritance from parent OUs, block inheritance
        settings, and enforced (NoOverride) links.

        Args:
            target_ou: Distinguished name of the OU to query, e.g.
                       "OU=Sales,DC=contoso,DC=com" or "DC=contoso,DC=com".

        Returns:
            Dictionary with keys:
                - ``target_ou``: The queried OU distinguished name.
                - ``block_inheritance``: True if this OU blocks GPO inheritance.
                - ``gpo_links``: Ordered list of GPO links directly on this OU.
                - ``inherited_gpos``: Ordered list of GPOs inherited from parents,
                  each with precedence order, name, GUID, and enabled status.
        """
        escaped_ou = target_ou.replace("'", "''")
        command = (
            f"Get-GPInheritance -Target '{escaped_ou}' | "
            "Select-Object Path, GpoLinks, InheritedGpoLinks, IsBlocked | "
            "ConvertTo-Json -Depth 6 -Compress"
        )

        try:
            data = runner.run_json(command)
        except (PowerShellError, PowerShellTimeoutError, ValueError) as exc:
            logger.error("get_gpo_inheritance failed: %s", exc)
            raise

        def _parse_gpo_link_list(raw: Any) -> list[dict[str, Any]]:
            if not raw:
                return []
            if isinstance(raw, dict):
                raw = [raw]
            result = []
            for item in raw:
                result.append(
                    {
                        "display_name": item.get("DisplayName", ""),
                        "gpo_id": str(item.get("GpoId", "")),
                        "enabled": bool(item.get("Enabled", True)),
                        "enforced": bool(item.get("Enforced", False)),
                        "order": int(item.get("Order", 0)),
                        "precedence": int(item.get("Precedence", 0)),
                    }
                )
            return result

        return {
            "target_ou": data.get("Path", target_ou),
            "block_inheritance": bool(data.get("IsBlocked", False)),
            "gpo_links": _parse_gpo_link_list(data.get("GpoLinks")),
            "inherited_gpos": _parse_gpo_link_list(data.get("InheritedGpoLinks")),
        }

    @mcp.tool
    def get_rsop(user: str = "", computer: str = "") -> dict[str, Any]:
        """Get the Resultant Set of Policy (RSoP) for a user and/or computer.

        Calculates which policies actually apply to a specific user, computer,
        or user+computer combination after inheritance, security filtering, and
        WMI filter evaluation are taken into account.

        At least one of ``user`` or ``computer`` must be provided.

        Args:
            user: Domain user in "DOMAIN\\username" format
                  (e.g. "CONTOSO\\jsmith"). Optional if computer is provided.
            computer: Computer name without domain prefix
                      (e.g. "DESKTOP-ABC123"). Optional if user is provided.

        Returns:
            Dictionary with keys:
                - ``user``: User the RSoP was computed for (or empty string).
                - ``computer``: Computer the RSoP was computed for (or empty string).
                - ``computer_config``: Effective Computer configuration policies.
                - ``user_config``: Effective User configuration policies.
                - ``gpos_applied``: Always an empty list in the current implementation.
                  RSoP XML uses a different schema from standard GPO reports;
                  use ``links`` as an approximation of contributing GPOs.
                - ``links``: Linked OU list from the RSoP report.
        """
        if not user and not computer:
            raise ValueError("At least one of 'user' or 'computer' must be provided.")

        user_param = f"-User '{user.replace(chr(39), chr(39)+chr(39))}'" if user else ""
        comp_param = f"-Computer '{computer.replace(chr(39), chr(39)+chr(39))}'" if computer else ""
        command = f"Get-GPResultantSetOfPolicy {user_param} {comp_param} -ReportType XML"

        # RSoP computation can be slow; allow 4× the standard timeout
        rsop_timeout = config.command_timeout * 4
        try:
            raw_output = runner.run(command, timeout=rsop_timeout)
        except (PowerShellError, PowerShellTimeoutError) as exc:
            logger.error("get_rsop failed: %s", exc)
            raise

        parsed = parser.parse_gpo_report(raw_output)

        return {
            "user": user,
            "computer": computer,
            "computer_config": parsed.get("computer_config", {}),
            "user_config": parsed.get("user_config", {}),
            "gpos_applied": [],
            "links": parsed.get("links", []),
        }

    @mcp.tool
    def test_connection() -> dict[str, Any]:
        """Verify that PowerShell and the GroupPolicy module are available.

        Tests the connection to PowerShell and confirms the GroupPolicy
        RSAT module is installed. Use this tool to diagnose configuration
        issues before running other GPO operations.

        Returns:
            Dictionary with keys:
                - ``powershell_version``: Version of the PowerShell host.
                - ``module_available``: True if GroupPolicy module is present.
                - ``module_version``: Version string of the GroupPolicy module.
                - ``domain``: Current AD domain (empty if not domain-joined).
                - ``ps_path``: Filesystem path to the PowerShell executable.
                - ``status``: "ok" if everything is working, "error" otherwise.
                - ``error``: Error message if status is "error".
        """
        info = runner.test_connection()
        if "error" in info:
            info["status"] = "error"
        elif not info.get("module_available"):
            info["status"] = "error"
            info["error"] = (
                "GroupPolicy module not found. "
                "Install RSAT Group Policy Management Tools on this machine."
            )
        else:
            info["status"] = "ok"
        return info
