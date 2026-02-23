"""Tests for GPO search and discovery tools (tools/gpo_search.py)."""

from __future__ import annotations

import json
from unittest.mock import MagicMock

import pytest
from fastmcp import FastMCP

from gpo_mcp.config import GpoConfig
from gpo_mcp.parsers.gpo_xml import GpoXmlParser
from gpo_mcp.powershell.runner import PowerShellError
from gpo_mcp.tools import gpo_search
from tests.conftest import (
    SAMPLE_GPO_XML,
    SAMPLE_GPO_XML_NO_LINKS,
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
    gpo_search.register_tools(mcp, mock_runner, parser, gpo_config)


class TestFindGpoBySetting:
    def _setup_list_and_xml(self, mock_runner, gpo_list, xml_by_name):
        mock_runner.run_json.return_value = gpo_list
        def run_side(command, **kwargs):
            for name, xml in xml_by_name.items():
                if name.replace("'", "''") in command:
                    return xml
            return SAMPLE_GPO_XML_NO_LINKS
        mock_runner.run.side_effect = run_side

    def test_raises_on_empty_keyword(self, mcp: FastMCP, mock_runner: MagicMock) -> None:
        with pytest.raises(ValueError, match="setting_keyword cannot be empty"):
            get_tool_fn(mcp, "find_gpo_by_setting")(setting_keyword="")

    def test_finds_matching_setting_by_name(self, mcp: FastMCP, mock_runner: MagicMock) -> None:
        gpo_list = [{"DisplayName": "Default Domain Policy", "Id": "ID"}]
        self._setup_list_and_xml(mock_runner, gpo_list, {"Default Domain Policy": SAMPLE_GPO_XML})
        results = get_tool_fn(mcp, "find_gpo_by_setting")(setting_keyword="password")
        assert len(results) >= 1
        assert all("gpo_name" in r for r in results)
        assert all("setting_name" in r for r in results)

    def test_returns_empty_when_no_match(self, mcp: FastMCP, mock_runner: MagicMock) -> None:
        gpo_list = [{"DisplayName": "Default Domain Policy", "Id": "ID"}]
        self._setup_list_and_xml(mock_runner, gpo_list, {"Default Domain Policy": SAMPLE_GPO_XML})
        results = get_tool_fn(mcp, "find_gpo_by_setting")(setting_keyword="zzznomatch_xyz")
        assert results == []

    def test_section_filter_computer_only(self, mcp: FastMCP, mock_runner: MagicMock) -> None:
        gpo_list = [{"DisplayName": "Default Domain Policy", "Id": "ID"}]
        self._setup_list_and_xml(mock_runner, gpo_list, {"Default Domain Policy": SAMPLE_GPO_XML})
        results = get_tool_fn(mcp, "find_gpo_by_setting")(setting_keyword="WindowsUpdate", section="Computer")
        assert all(r["section"] == "Computer" for r in results)

    def test_skips_gpos_with_xml_errors(self, mcp: FastMCP, mock_runner: MagicMock) -> None:
        gpo_list = [
            {"DisplayName": "Good GPO", "Id": "ID1"},
            {"DisplayName": "Bad GPO", "Id": "ID2"},
        ]
        mock_runner.run_json.return_value = gpo_list
        def run_side(command, **kwargs):
            if "Bad GPO" in command:
                raise PowerShellError("Access denied", returncode=1)
            return SAMPLE_GPO_XML
        mock_runner.run.side_effect = run_side
        results = get_tool_fn(mcp, "find_gpo_by_setting")(setting_keyword="password")
        assert isinstance(results, list)

    def test_finds_registry_setting(self, mcp: FastMCP, mock_runner: MagicMock) -> None:
        gpo_list = [{"DisplayName": "Default Domain Policy", "Id": "ID"}]
        self._setup_list_and_xml(mock_runner, gpo_list, {"Default Domain Policy": SAMPLE_GPO_XML})
        results = get_tool_fn(mcp, "find_gpo_by_setting")(setting_keyword="WindowsUpdate")
        registry_matches = [r for r in results if r["setting_type"] == "registry"]
        assert len(registry_matches) >= 1


class TestFindGpoByPermission:
    def test_raises_on_empty_trustee(self, mcp: FastMCP, mock_runner: MagicMock) -> None:
        with pytest.raises(ValueError, match="trustee cannot be empty"):
            get_tool_fn(mcp, "find_gpo_by_permission")(trustee="")

    def test_finds_gpos_for_trustee(self, mcp: FastMCP, mock_runner: MagicMock) -> None:
        gpo_list = [{"DisplayName": "Default Domain Policy", "Id": "ID"}]
        perm_data = json.loads(SAMPLE_PERMISSIONS_JSON)
        mock_runner.run_json.side_effect = [gpo_list, perm_data]
        results = get_tool_fn(mcp, "find_gpo_by_permission")(trustee="Authenticated Users")
        assert len(results) >= 1
        assert results[0]["gpo_name"] == "Default Domain Policy"

    def test_permission_level_filter(self, mcp: FastMCP, mock_runner: MagicMock) -> None:
        gpo_list = [{"DisplayName": "Default Domain Policy", "Id": "ID"}]
        perm_data = json.loads(SAMPLE_PERMISSIONS_JSON)
        mock_runner.run_json.side_effect = [gpo_list, perm_data]
        results = get_tool_fn(mcp, "find_gpo_by_permission")(
            trustee="Domain Admins", permission_level="GpoEditDeleteModifySecurity"
        )
        assert len(results) == 1
        assert results[0]["permission"] == "GpoEditDeleteModifySecurity"

    def test_no_match_returns_empty_list(self, mcp: FastMCP, mock_runner: MagicMock) -> None:
        gpo_list = [{"DisplayName": "Default Domain Policy", "Id": "ID"}]
        perm_data = json.loads(SAMPLE_PERMISSIONS_JSON)
        mock_runner.run_json.side_effect = [gpo_list, perm_data]
        results = get_tool_fn(mcp, "find_gpo_by_permission")(trustee="NoSuchUser")
        assert results == []

    def test_result_has_required_keys(self, mcp: FastMCP, mock_runner: MagicMock) -> None:
        gpo_list = [{"DisplayName": "Default Domain Policy", "Id": "ID"}]
        perm_data = json.loads(SAMPLE_PERMISSIONS_JSON)
        mock_runner.run_json.side_effect = [gpo_list, perm_data]
        results = get_tool_fn(mcp, "find_gpo_by_permission")(trustee="Authenticated Users")
        required = {"gpo_name", "gpo_id", "trustee_name", "trustee_type", "permission"}
        assert required.issubset(results[0].keys())
