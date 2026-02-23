"""Parser for GPO XML reports produced by Get-GPOReport -ReportType XML.

The XML namespace used by Windows Group Policy is:
    http://www.microsoft.com/GroupPolicy/Settings

This parser converts the raw XML into clean Python dictionaries suitable
for MCP tool responses.
"""

from __future__ import annotations

import logging
import xml.etree.ElementTree as ET
from typing import Any

logger = logging.getLogger(__name__)

# Primary GPO Settings namespace
NS_GP = "http://www.microsoft.com/GroupPolicy/Settings"
# Extension namespaces encountered in GPO reports
NS_REGISTRY = "http://www.microsoft.com/GroupPolicy/Settings/Registry"
NS_SECURITY = "http://www.microsoft.com/GroupPolicy/Settings/Security"
NS_SCRIPTS = "http://www.microsoft.com/GroupPolicy/Settings/Scripts"

# Namespace mapping for findall/find calls
NS = {
    "gp": NS_GP,
    "reg": NS_REGISTRY,
    "sec": NS_SECURITY,
    "scr": NS_SCRIPTS,
}

def _find_text(element: ET.Element, path: str, ns_map: dict | None = None) -> str:
    """Return element text at *path* or empty string if not found."""
    ns_map = ns_map or NS
    el = element.find(path, ns_map)
    if el is not None and el.text:
        return el.text.strip()
    return ""


class GpoXmlParser:
    """Parse GPO XML reports into structured Python dictionaries.

    Usage::

        parser = GpoXmlParser()
        result = parser.parse_gpo_report(xml_string)
        # result["computer_config"]["admin_templates"] -> list of policy settings
        # result["links"] -> list of linked OUs
    """

    def parse_gpo_report(self, xml_string: str) -> dict[str, Any]:
        """Parse a complete GPO XML report into a structured dictionary.

        Args:
            xml_string: Raw XML string from ``Get-GPOReport -ReportType XML``.

        Returns:
            Dictionary with keys:
                - ``name``: GPO display name.
                - ``identifier``: GPO unique identifier (GUID).
                - ``domain``: Domain the GPO belongs to.
                - ``created``: Creation timestamp string.
                - ``modified``: Last modification timestamp string.
                - ``status``: GPO enabled status.
                - ``wmi_filter``: WMI filter info dict or None.
                - ``links``: List of linked OUs/sites/domains.
                - ``computer_config``: Parsed computer configuration.
                - ``user_config``: Parsed user configuration.
        """
        try:
            root = ET.fromstring(xml_string.strip())
        except ET.ParseError as exc:
            raise ValueError(f"Invalid GPO XML: {exc}") from exc

        result: dict[str, Any] = {
            "name": _find_text(root, "gp:Name"),
            "identifier": _find_text(root, "gp:Identifier/gp:Identifier"),
            "domain": _find_text(root, "gp:Identifier/gp:Domain"),
            "created": _find_text(root, "gp:CreatedTime"),
            "modified": _find_text(root, "gp:ModifiedTime"),
            "status": self._parse_status(root),
            "wmi_filter": self._parse_wmi_filter(root),
            "links": self._parse_links(root),
            "computer_config": self._parse_configuration(root, "Computer"),
            "user_config": self._parse_configuration(root, "User"),
        }
        return result

    def _parse_links(self, root: ET.Element) -> list[dict[str, Any]]:
        links = []
        for link_el in root.findall("gp:LinksTo", NS):
            som_path = _find_text(link_el, "gp:SOMPath")
            enabled_text = _find_text(link_el, "gp:Enabled")
            no_override_text = _find_text(link_el, "gp:NoOverride")
            blocked_text = _find_text(link_el, "gp:BlockInheritance")

            links.append(
                {
                    "som_path": som_path,
                    "enabled": enabled_text.lower() == "true",
                    "no_override": no_override_text.lower() == "true",
                    "blocked_inheritance": blocked_text.lower() == "true",
                }
            )
        return links

    def _parse_status(self, root: ET.Element) -> dict[str, bool]:
        """Parse GPO enabled status flags."""
        comp_enabled = _find_text(root, "gp:Computer/gp:Enabled")
        user_enabled = _find_text(root, "gp:User/gp:Enabled")
        return {
            "computer_config_enabled": comp_enabled.lower() == "true" if comp_enabled else True,
            "user_config_enabled": user_enabled.lower() == "true" if user_enabled else True,
        }

    def _parse_wmi_filter(self, root: ET.Element) -> dict[str, str] | None:
        """Parse WMI filter information from the GPO XML root."""
        wmi_el = root.find("gp:FilterName", NS)
        if wmi_el is None or not wmi_el.text:
            return None
        query_el = root.find("gp:FilterQuery", NS)
        return {
            "name": wmi_el.text.strip(),
            "query": query_el.text.strip() if query_el is not None and query_el.text else "",
        }

    def _parse_configuration(
        self, root: ET.Element, section: str
    ) -> dict[str, Any]:
        """Parse Computer or User configuration from the GPO XML.

        Args:
            root: Document root element.
            section: Either "Computer" or "User".

        Returns:
            Dictionary with:
                - ``enabled``: Whether this configuration section is enabled.
                - ``admin_templates``: List of Administrative Template settings.
                - ``security_settings``: List of Security Settings.
                - ``registry_settings``: List of Registry-based policy settings.
                - ``scripts``: List of script assignments (startup/shutdown/logon/logoff).
                - ``extensions``: Raw extension data for unknown extension types.
        """
        section_el = root.find(f"gp:{section}", NS)
        if section_el is None:
            return {
                "enabled": False,
                "admin_templates": [],
                "security_settings": [],
                "registry_settings": [],
                "scripts": [],
                "extensions": [],
            }

        enabled_text = _find_text(section_el, "gp:Enabled")
        enabled = enabled_text.lower() == "true" if enabled_text else True

        return {
            "enabled": enabled,
            "admin_templates": self._parse_admin_templates(section_el),
            "security_settings": self._parse_security_settings(section_el),
            "registry_settings": self._parse_registry_settings(section_el),
            "scripts": self._parse_scripts(section_el),
            "extensions": self._parse_unknown_extensions(section_el),
        }

    def _parse_admin_templates(self, section_el: ET.Element) -> list[dict[str, Any]]:
        """Parse Administrative Template policy settings.

        Handles the ExtensionData blocks whose type is AdmTemplate.
        """
        settings = []
        for ext_el in section_el.findall("gp:ExtensionData", NS):
            ext_name = _find_text(ext_el, "gp:Name")
            if "admtemplate" not in ext_name.lower() and "administrativetemplates" not in ext_name.lower():
                continue
            for policy_el in ext_el.iter():
                local_tag = policy_el.tag.split("}")[-1] if "}" in policy_el.tag else policy_el.tag
                if local_tag == "Policy":
                    setting = self._parse_policy_element(policy_el)
                    if setting:
                        settings.append(setting)
        return settings

    def _parse_policy_element(self, policy_el: ET.Element) -> dict[str, Any] | None:
        """Extract a single Administrative Template policy entry."""
        name = policy_el.get("Name") or _find_text(policy_el, "gp:Name")
        state = policy_el.get("State") or _find_text(policy_el, "gp:State")
        category = policy_el.get("Category") or ""
        explain = policy_el.get("Explain") or ""

        if not name:
            return None

        # Collect policy properties / drop-down values
        properties: list[dict[str, str]] = []
        for el in policy_el:
            local = el.tag.split("}")[-1] if "}" in el.tag else el.tag
            if local in ("Name", "State", "Category", "Explain"):
                continue
            if el.text and el.text.strip():
                properties.append({"key": local, "value": el.text.strip()})
            elif el.attrib:
                for attr_key, attr_val in el.attrib.items():
                    properties.append({"key": f"{local}.{attr_key}", "value": attr_val})

        return {
            "name": name,
            "state": state,
            "category": category,
            "explain": explain,
            "properties": properties,
        }

    def _parse_security_settings(self, section_el: ET.Element) -> list[dict[str, Any]]:
        """Parse Security Settings from the configuration section."""
        settings = []
        for ext_el in section_el.findall("gp:ExtensionData", NS):
            ext_name = _find_text(ext_el, "gp:Name")
            if "security" not in ext_name.lower():
                continue
            for el in ext_el.iter():
                local = el.tag.split("}")[-1] if "}" in el.tag else el.tag
                if local in ("ExtensionData", "Name", "Extension"):
                    continue
                entry: dict[str, Any] = {"type": local}
                if el.attrib:
                    entry.update(el.attrib)
                if el.text and el.text.strip():
                    entry["value"] = el.text.strip()
                # Collect child elements
                children = {}
                for child in el:
                    child_local = child.tag.split("}")[-1] if "}" in child.tag else child.tag
                    children[child_local] = child.text.strip() if child.text else ""
                if children:
                    entry["settings"] = children
                if len(entry) > 1:  # Has more than just "type"
                    settings.append(entry)
        return settings

    def _parse_registry_settings(self, section_el: ET.Element) -> list[dict[str, Any]]:
        """Parse Registry-based policy settings."""
        settings = []
        for ext_el in section_el.findall("gp:ExtensionData", NS):
            ext_name = _find_text(ext_el, "gp:Name")
            if "registry" not in ext_name.lower():
                continue
            for el in ext_el.iter():
                local = el.tag.split("}")[-1] if "}" in el.tag else el.tag
                if local == "RegistrySetting":
                    key_path = ""
                    value_name = ""
                    value_data = ""
                    value_type = ""
                    for child in el:
                        child_local = child.tag.split("}")[-1] if "}" in child.tag else child.tag
                        if child_local == "KeyPath":
                            key_path = child.text.strip() if child.text else ""
                        elif child_local == "Value":
                            for sub in child:
                                sub_local = sub.tag.split("}")[-1] if "}" in sub.tag else sub.tag
                                if sub_local == "Name":
                                    value_name = sub.text.strip() if sub.text else ""
                                elif sub_local == "Type":
                                    value_type = sub.get("value", "")
                                elif sub_local == "Data":
                                    parts = []
                                    for data_el in sub:
                                        if data_el.text:
                                            parts.append(data_el.text.strip())
                                    value_data = ", ".join(parts) if parts else (sub.text.strip() if sub.text else "")
                    settings.append(
                        {
                            "key_path": key_path,
                            "value_name": value_name,
                            "value_type": value_type,
                            "value_data": value_data,
                        }
                    )
        return settings

    def _parse_scripts(self, section_el: ET.Element) -> list[dict[str, Any]]:
        """Parse script assignments (startup/shutdown/logon/logoff)."""
        scripts = []
        for ext_el in section_el.findall("gp:ExtensionData", NS):
            ext_name = _find_text(ext_el, "gp:Name")
            if "scripts" not in ext_name.lower():
                continue
            for el in ext_el.iter():
                local = el.tag.split("}")[-1] if "}" in el.tag else el.tag
                if local == "Script":
                    script_type = ""
                    command = ""
                    parameters = ""
                    order = ""
                    for child in el:
                        child_local = child.tag.split("}")[-1] if "}" in child.tag else child.tag
                        if child_local == "Type":
                            script_type = child.text.strip() if child.text else ""
                        elif child_local == "Command":
                            command = child.text.strip() if child.text else ""
                        elif child_local == "Parameters":
                            parameters = child.text.strip() if child.text else ""
                        elif child_local == "Order":
                            order = child.text.strip() if child.text else ""
                    if command:
                        scripts.append(
                            {
                                "type": script_type,
                                "command": command,
                                "parameters": parameters,
                                "order": order,
                            }
                        )
        return scripts

    def _parse_unknown_extensions(self, section_el: ET.Element) -> list[dict[str, str]]:
        """Collect extension names for extensions not explicitly parsed.

        This ensures we don't silently discard extension data the caller
        might want to know about, without crashing on unknown schemas.
        """
        known_keywords = {"admtemplate", "administrativetemplates", "security", "registry", "scripts"}
        unknown = []
        for ext_el in section_el.findall("gp:ExtensionData", NS):
            ext_name = _find_text(ext_el, "gp:Name")
            if ext_name and not any(kw in ext_name.lower() for kw in known_keywords):
                unknown.append({"extension_name": ext_name})
        return unknown

    def diff_reports(
        self, parsed_a: dict[str, Any], parsed_b: dict[str, Any]
    ) -> dict[str, Any]:
        """Compute the difference between two parsed GPO reports.

        Args:
            parsed_a: Result of :meth:`parse_gpo_report` for the first GPO.
            parsed_b: Result of :meth:`parse_gpo_report` for the second GPO.

        Returns:
            Dictionary with keys:
                - ``only_in_a``: Settings present only in GPO A.
                - ``only_in_b``: Settings present only in GPO B.
                - ``different``: Settings present in both but with different values.
                - ``summary``: High-level comparison of metadata fields.
        """

        def _flatten_settings(parsed: dict[str, Any]) -> dict[str, Any]:
            flat: dict[str, Any] = {}
            for section_key in ("computer_config", "user_config"):
                section = parsed.get(section_key, {})
                prefix = "Computer" if section_key == "computer_config" else "User"
                for at_entry in section.get("admin_templates", []):
                    key = f"{prefix}/AdminTemplates/{at_entry.get('name', '')}"
                    flat[key] = at_entry.get("state", "")
                for reg_entry in section.get("registry_settings", []):
                    key = f"{prefix}/Registry/{reg_entry.get('key_path', '')}/{reg_entry.get('value_name', '')}"
                    flat[key] = reg_entry.get("value_data", "")
                for sec_entry in section.get("security_settings", []):
                    key = f"{prefix}/Security/{sec_entry.get('type', '')}"
                    flat[key] = str(sec_entry.get("value", sec_entry.get("settings", "")))
            return flat

        flat_a = _flatten_settings(parsed_a)
        flat_b = _flatten_settings(parsed_b)

        keys_a = set(flat_a.keys())
        keys_b = set(flat_b.keys())

        only_in_a = {k: flat_a[k] for k in keys_a - keys_b}
        only_in_b = {k: flat_b[k] for k in keys_b - keys_a}
        different = {
            k: {"a": flat_a[k], "b": flat_b[k]}
            for k in keys_a & keys_b
            if flat_a[k] != flat_b[k]
        }

        summary = {
            "name_a": parsed_a.get("name", ""),
            "name_b": parsed_b.get("name", ""),
            "total_settings_a": len(flat_a),
            "total_settings_b": len(flat_b),
            "settings_only_in_a": len(only_in_a),
            "settings_only_in_b": len(only_in_b),
            "settings_different": len(different),
            "settings_identical": len(keys_a & keys_b) - len(different),
        }

        return {
            "summary": summary,
            "only_in_a": only_in_a,
            "only_in_b": only_in_b,
            "different": different,
        }
