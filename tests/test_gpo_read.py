"""Tests for read-only GPO tools (tools/gpo_read.py)."""

from __future__ import annotations

import json
from unittest.mock import MagicMock

import pytest
from fastmcp import FastMCP

from gpo_mcp.config import GpoConfig
from gpo_mcp.parsers.gpo_xml import GpoXmlParser
from gpo_mcp.powershell.runner import GpoNotFoundError, PowerShellError
from gpo_mcp.tools import gpo_read
from tests.conftest import (
    SAMPLE_GPO_JSON_SINGLE,
    SAMPLE_GPO_LIST_JSON,
    SAMPLE_GPO_XML,
    SAMPLE_GPO_XML_NO_LINKS,
    SAMPLE_INHERITANCE_JSON,
    SAMPLE_PERMISSIONS_JSON,
    get_tool_fn,
)


@pytest.fixture
def mcp() -> FastMCP:
    return FastMCP("test-server")


@pytest.fixture
def parser() -> GpoXmlParser:
    return GpoXmlParser()


@pytest.fixture(autouse=True)
def register(mcp: FastMCP, mock_runner: MagicMock, parser: GpoXmlParser, gpo_config: GpoConfig) -> None:
    gpo_read.register_tools(mcp, mock_runner, parser, gpo_config)


class TestListGpos:
    def test_returns_list_of_gpos(self, mcp: FastMCP, mock_runner: MagicMock) -> None:
        mock_runner.run_json.return_value = json.loads(SAMPLE_GPO_LIST_JSON)
        result = get_tool_fn(mcp, "list_gpos")()
        assert isinstance(result, list)
        assert len(result) == 3

    def test_gpo_has_required_keys(self, mcp: FastMCP, mock_runner: MagicMock) -> None:
        mock_runner.run_json.return_value = json.loads(SAMPLE_GPO_LIST_JSON)
        result = get_tool_fn(mcp, "list_gpos")()
        required = {"name", "id", "status", "created", "modified", "owner", "description"}
        assert required.issubset(result[0].keys())

    def test_single_gpo_normalised_to_list(self, mcp: FastMCP, mock_runner: MagicMock) -> None:
        mock_runner.run_json.return_value = json.loads(SAMPLE_GPO_JSON_SINGLE)
        result = get_tool_fn(mcp, "list_gpos")()
        assert isinstance(result, list)
        assert len(result) == 1

    def test_domain_param_passed_to_command(self, mcp: FastMCP, mock_runner: MagicMock) -> None:
        mock_runner.run_json.return_value = []
        get_tool_fn(mcp, "list_gpos")(domain="contoso.com")
        assert "contoso.com" in mock_runner.run_json.call_args[0][0]

    def test_propagates_powershell_error(self, mcp: FastMCP, mock_runner: MagicMock) -> None:
        mock_runner.run_json.side_effect = PowerShellError("PS failure", returncode=1)
        with pytest.raises(PowerShellError):
            get_tool_fn(mcp, "list_gpos")()


class TestGetGpoDetails:
    def test_returns_full_details(self, mcp: FastMCP, mock_runner: MagicMock) -> None:
        mock_runner.run_json.return_value = json.loads(SAMPLE_GPO_JSON_SINGLE)
        result = get_tool_fn(mcp, "get_gpo_details")(name="Default Domain Policy")
        assert result["name"] == "Default Domain Policy"
        assert "computer_version" in result
        assert "user_version" in result

    def test_raises_on_no_identifier(self, mcp: FastMCP, mock_runner: MagicMock) -> None:
        with pytest.raises(ValueError):
            get_tool_fn(mcp, "get_gpo_details")()

    def test_uses_guid_when_name_not_provided(self, mcp: FastMCP, mock_runner: MagicMock) -> None:
        mock_runner.run_json.return_value = json.loads(SAMPLE_GPO_JSON_SINGLE)
        get_tool_fn(mcp, "get_gpo_details")(gpo_id="{31B2F340-016D-11D2-945F-00C04FB984F9}")
        assert "Guid" in mock_runner.run_json.call_args[0][0]

    def test_raises_gpo_not_found(self, mcp: FastMCP, mock_runner: MagicMock) -> None:
        mock_runner.run_json.side_effect = GpoNotFoundError("Missing GPO")
        with pytest.raises(GpoNotFoundError):
            get_tool_fn(mcp, "get_gpo_details")(name="Missing GPO")


class TestGetGpoReport:
    def test_xml_report_returns_parsed_and_raw(self, mcp: FastMCP, mock_runner: MagicMock) -> None:
        mock_runner.run.return_value = SAMPLE_GPO_XML
        result = get_tool_fn(mcp, "get_gpo_report")(name="Default Domain Policy", report_type="xml")
        assert result["report_type"] == "xml"
        assert "raw_xml" in result
        assert "parsed" in result
        assert result["parsed"]["name"] == "Default Domain Policy"

    def test_html_report_returns_raw_html(self, mcp: FastMCP, mock_runner: MagicMock) -> None:
        mock_runner.run.return_value = "<html><body>Report</body></html>"
        result = get_tool_fn(mcp, "get_gpo_report")(name="Default Domain Policy", report_type="html")
        assert result["report_type"] == "html"
        assert "<html>" in result["raw_html"]

    def test_default_report_type_is_xml(self, mcp: FastMCP, mock_runner: MagicMock) -> None:
        mock_runner.run.return_value = SAMPLE_GPO_XML
        result = get_tool_fn(mcp, "get_gpo_report")(name="Default Domain Policy")
        assert result["report_type"] == "xml"


class TestGetGpoSettings:
    def test_returns_both_sections_by_default(self, mcp: FastMCP, mock_runner: MagicMock) -> None:
        mock_runner.run.return_value = SAMPLE_GPO_XML
        result = get_tool_fn(mcp, "get_gpo_settings")(name="Default Domain Policy")
        assert "computer_config" in result
        assert "user_config" in result

    def test_computer_section_filter(self, mcp: FastMCP, mock_runner: MagicMock) -> None:
        mock_runner.run.return_value = SAMPLE_GPO_XML
        result = get_tool_fn(mcp, "get_gpo_settings")(name="Default Domain Policy", section="Computer")
        assert "computer_config" in result
        assert "user_config" not in result

    def test_user_section_filter(self, mcp: FastMCP, mock_runner: MagicMock) -> None:
        mock_runner.run.return_value = SAMPLE_GPO_XML
        result = get_tool_fn(mcp, "get_gpo_settings")(name="Default Domain Policy", section="User")
        assert "user_config" in result
        assert "computer_config" not in result


class TestGetGpoLinks:
    def test_returns_links_list(self, mcp: FastMCP, mock_runner: MagicMock) -> None:
        mock_runner.run.return_value = SAMPLE_GPO_XML
        result = get_tool_fn(mcp, "get_gpo_links")(name="Default Domain Policy")
        assert result["total_links"] == 2
        assert result["active_links"] == 2

    def test_unlinked_gpo_returns_zero_links(self, mcp: FastMCP, mock_runner: MagicMock) -> None:
        mock_runner.run.return_value = SAMPLE_GPO_XML_NO_LINKS
        result = get_tool_fn(mcp, "get_gpo_links")(name="Orphaned Policy")
        assert result["total_links"] == 0
        assert result["active_links"] == 0

    def test_links_have_required_keys(self, mcp: FastMCP, mock_runner: MagicMock) -> None:
        mock_runner.run.return_value = SAMPLE_GPO_XML
        result = get_tool_fn(mcp, "get_gpo_links")(name="Default Domain Policy")
        link = result["links"][0]
        assert "som_path" in link
        assert "enabled" in link
        assert "no_override" in link


class TestGetGpoScope:
    def test_returns_scope_dict(self, mcp: FastMCP, mock_runner: MagicMock) -> None:
        mock_runner.run.return_value = SAMPLE_GPO_XML
        mock_runner.run_json.return_value = json.loads(SAMPLE_PERMISSIONS_JSON)
        result = get_tool_fn(mcp, "get_gpo_scope")(name="Default Domain Policy")
        assert "gpo_name" in result
        assert "links" in result
        assert "security_filters" in result
        assert "wmi_filter" in result
        assert "summary" in result

    def test_security_filters_include_gpo_apply(self, mcp: FastMCP, mock_runner: MagicMock) -> None:
        mock_runner.run.return_value = SAMPLE_GPO_XML
        mock_runner.run_json.return_value = json.loads(SAMPLE_PERMISSIONS_JSON)
        result = get_tool_fn(mcp, "get_gpo_scope")(name="Default Domain Policy")
        apply_perms = [f for f in result["security_filters"] if f["permission"] == "GpoApply"]
        assert len(apply_perms) >= 1

    def test_wmi_filter_present(self, mcp: FastMCP, mock_runner: MagicMock) -> None:
        mock_runner.run.return_value = SAMPLE_GPO_XML
        mock_runner.run_json.return_value = json.loads(SAMPLE_PERMISSIONS_JSON)
        result = get_tool_fn(mcp, "get_gpo_scope")(name="Default Domain Policy")
        assert result["wmi_filter"] is not None
        assert result["wmi_filter"]["name"] == "Windows 10 Only"

    def test_summary_is_non_empty_string(self, mcp: FastMCP, mock_runner: MagicMock) -> None:
        mock_runner.run.return_value = SAMPLE_GPO_XML
        mock_runner.run_json.return_value = json.loads(SAMPLE_PERMISSIONS_JSON)
        result = get_tool_fn(mcp, "get_gpo_scope")(name="Default Domain Policy")
        assert isinstance(result["summary"], str)
        assert len(result["summary"]) > 0

    def test_permission_error_returns_empty_filters(self, mcp: FastMCP, mock_runner: MagicMock) -> None:
        mock_runner.run.return_value = SAMPLE_GPO_XML
        mock_runner.run_json.side_effect = PowerShellError("Access denied", returncode=1)
        result = get_tool_fn(mcp, "get_gpo_scope")(name="Default Domain Policy")
        assert result["security_filters"] == []


class TestGetGpoInheritance:
    def test_returns_inheritance_info(self, mcp: FastMCP, mock_runner: MagicMock) -> None:
        mock_runner.run_json.return_value = json.loads(SAMPLE_INHERITANCE_JSON)
        result = get_tool_fn(mcp, "get_gpo_inheritance")(target_ou="OU=Sales,DC=contoso,DC=com")
        assert result["target_ou"] == "OU=Sales,DC=contoso,DC=com"
        assert result["block_inheritance"] is False
        assert len(result["gpo_links"]) == 1
        assert len(result["inherited_gpos"]) == 1

    def test_gpo_link_has_required_keys(self, mcp: FastMCP, mock_runner: MagicMock) -> None:
        mock_runner.run_json.return_value = json.loads(SAMPLE_INHERITANCE_JSON)
        result = get_tool_fn(mcp, "get_gpo_inheritance")(target_ou="OU=Sales,DC=contoso,DC=com")
        link = result["gpo_links"][0]
        assert "display_name" in link
        assert "gpo_id" in link
        assert "enabled" in link
        assert "precedence" in link


class TestGetRsop:
    def test_requires_user_or_computer(self, mcp: FastMCP, mock_runner: MagicMock) -> None:
        with pytest.raises(ValueError, match="At least one"):
            get_tool_fn(mcp, "get_rsop")()

    def test_returns_rsop_structure(self, mcp: FastMCP, mock_runner: MagicMock) -> None:
        mock_runner.run.return_value = SAMPLE_GPO_XML
        result = get_tool_fn(mcp, "get_rsop")(user="CONTOSO\\jsmith", computer="DESKTOP-001")
        assert "computer_config" in result
        assert "user_config" in result
        assert result["user"] == "CONTOSO\\jsmith"
        assert result["computer"] == "DESKTOP-001"

    def test_user_only_rsop(self, mcp: FastMCP, mock_runner: MagicMock) -> None:
        mock_runner.run.return_value = SAMPLE_GPO_XML
        result = get_tool_fn(mcp, "get_rsop")(user="CONTOSO\\jsmith")
        assert result["user"] == "CONTOSO\\jsmith"
        assert result["computer"] == ""


class TestTestConnection:
    def test_ok_when_module_available(self, mcp: FastMCP, mock_runner: MagicMock) -> None:
        mock_runner.test_connection.return_value = {
            "powershell_version": "5.1.0",
            "module_available": True,
            "module_version": "1.0",
            "domain": "contoso.com",
            "ps_path": "powershell.exe",
        }
        result = get_tool_fn(mcp, "test_connection")()
        assert result["status"] == "ok"

    def test_error_when_module_unavailable(self, mcp: FastMCP, mock_runner: MagicMock) -> None:
        mock_runner.test_connection.return_value = {
            "powershell_version": "5.1.0",
            "module_available": False,
            "module_version": "",
            "domain": "",
            "ps_path": "powershell.exe",
        }
        result = get_tool_fn(mcp, "test_connection")()
        assert result["status"] == "error"
        assert "GroupPolicy module" in result["error"]

    def test_error_when_ps_unavailable(self, mcp: FastMCP, mock_runner: MagicMock) -> None:
        mock_runner.test_connection.return_value = {
            "powershell_version": "",
            "module_available": False,
            "module_version": "",
            "domain": "",
            "ps_path": "powershell.exe",
            "error": "PowerShell not found",
        }
        result = get_tool_fn(mcp, "test_connection")()
        assert result["status"] == "error"
