"""Tests for GPO audit tools (tools/gpo_audit.py)."""

from __future__ import annotations

import json
from unittest.mock import MagicMock

import pytest
from fastmcp import FastMCP

from gpo_mcp.config import GpoConfig
from gpo_mcp.parsers.gpo_xml import GpoXmlParser
from gpo_mcp.powershell.runner import GpoNotFoundError, PowerShellError
from gpo_mcp.tools import gpo_audit
from tests.conftest import (
    SAMPLE_BACKUP_JSON,
    SAMPLE_GPO_LIST_JSON,
    SAMPLE_GPO_XML,
    SAMPLE_GPO_XML_NO_LINKS,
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
    gpo_audit.register_tools(mcp, mock_runner, parser, gpo_config)


class TestCompareGpos:
    def test_identical_gpos_shows_no_differences(self, mcp: FastMCP, mock_runner: MagicMock) -> None:
        mock_runner.run.return_value = SAMPLE_GPO_XML
        result = get_tool_fn(mcp, "compare_gpos")(gpo1_name="A", gpo2_name="A")
        assert result["summary"]["settings_different"] == 0
        assert result["only_in_gpo1"] == {}
        assert result["only_in_gpo2"] == {}

    def test_different_gpos_show_differences(self, mcp: FastMCP, mock_runner: MagicMock) -> None:
        mock_runner.run.side_effect = [SAMPLE_GPO_XML, SAMPLE_GPO_XML_NO_LINKS]
        result = get_tool_fn(mcp, "compare_gpos")(gpo1_name="Policy A", gpo2_name="Policy B")
        assert result["summary"]["settings_only_in_a"] > 0

    def test_returns_gpo_details(self, mcp: FastMCP, mock_runner: MagicMock) -> None:
        mock_runner.run.return_value = SAMPLE_GPO_XML
        result = get_tool_fn(mcp, "compare_gpos")(gpo1_name="A", gpo2_name="A")
        assert "gpo1_details" in result
        assert "gpo2_details" in result

    def test_raises_on_empty_names(self, mcp: FastMCP, mock_runner: MagicMock) -> None:
        with pytest.raises(ValueError):
            get_tool_fn(mcp, "compare_gpos")(gpo1_name="", gpo2_name="")

    def test_raises_on_gpo_not_found(self, mcp: FastMCP, mock_runner: MagicMock) -> None:
        mock_runner.run.side_effect = GpoNotFoundError("Missing GPO")
        with pytest.raises(GpoNotFoundError):
            get_tool_fn(mcp, "compare_gpos")(gpo1_name="Missing GPO", gpo2_name="Other")

    def test_result_has_required_keys(self, mcp: FastMCP, mock_runner: MagicMock) -> None:
        mock_runner.run.return_value = SAMPLE_GPO_XML
        result = get_tool_fn(mcp, "compare_gpos")(gpo1_name="A", gpo2_name="B")
        required = {"summary", "only_in_gpo1", "only_in_gpo2", "different", "gpo1_details", "gpo2_details"}
        assert required.issubset(result.keys())


class TestFindUnlinkedGpos:
    def test_finds_unlinked_gpo(self, mcp: FastMCP, mock_runner: MagicMock) -> None:
        gpo_list = [{
            "DisplayName": "Orphaned Policy", "Id": "AAAA",
            "CreationTime": "2022-01-01", "ModificationTime": "2022-01-01",
            "Owner": "Admin", "GpoStatus": "AllSettingsDisabled",
        }]
        mock_runner.run_json.return_value = gpo_list
        mock_runner.run.return_value = SAMPLE_GPO_XML_NO_LINKS
        result = get_tool_fn(mcp, "find_unlinked_gpos")()
        assert len(result) == 1
        assert result[0]["name"] == "Orphaned Policy"

    def test_excludes_linked_gpo(self, mcp: FastMCP, mock_runner: MagicMock) -> None:
        gpo_list = [{
            "DisplayName": "Default Domain Policy", "Id": "BBB",
            "CreationTime": "2023-01-01", "ModificationTime": "2023-01-01",
            "Owner": "Admin", "GpoStatus": "AllSettingsEnabled",
        }]
        mock_runner.run_json.return_value = gpo_list
        mock_runner.run.return_value = SAMPLE_GPO_XML  # has 2 links
        result = get_tool_fn(mcp, "find_unlinked_gpos")()
        assert len(result) == 0

    def test_skips_failed_gpos(self, mcp: FastMCP, mock_runner: MagicMock) -> None:
        gpo_list = [{"DisplayName": "Bad GPO", "Id": "CCC", "CreationTime": "", "ModificationTime": "", "Owner": "", "GpoStatus": ""}]
        mock_runner.run_json.return_value = gpo_list
        mock_runner.run.side_effect = PowerShellError("Access denied", returncode=1)
        result = get_tool_fn(mcp, "find_unlinked_gpos")()
        assert isinstance(result, list)

    def test_result_has_required_keys(self, mcp: FastMCP, mock_runner: MagicMock) -> None:
        gpo_list = [{
            "DisplayName": "Orphaned", "Id": "DDD",
            "CreationTime": "2022", "ModificationTime": "2022",
            "Owner": "Admin", "GpoStatus": "AllSettingsDisabled",
        }]
        mock_runner.run_json.return_value = gpo_list
        mock_runner.run.return_value = SAMPLE_GPO_XML_NO_LINKS
        result = get_tool_fn(mcp, "find_unlinked_gpos")()
        assert len(result) == 1
        assert {"name", "id", "created", "modified", "owner", "status"}.issubset(result[0].keys())


class TestFindDisabledGpos:
    def test_finds_disabled_gpos(self, mcp: FastMCP, mock_runner: MagicMock) -> None:
        all_gpos = json.loads(SAMPLE_GPO_LIST_JSON)
        disabled_only = [g for g in all_gpos if g.get("GpoStatus") != "AllSettingsEnabled"]
        mock_runner.run_json.return_value = disabled_only
        result = get_tool_fn(mcp, "find_disabled_gpos")()
        assert len(result) >= 1

    def test_status_filter_all_disabled(self, mcp: FastMCP, mock_runner: MagicMock) -> None:
        data = [{"DisplayName": "All Disabled GPO", "Id": "EEE", "GpoStatus": "AllSettingsDisabled", "CreationTime": "", "ModificationTime": "", "Owner": ""}]
        mock_runner.run_json.return_value = data
        result = get_tool_fn(mcp, "find_disabled_gpos")(status_filter="AllSettingsDisabled")
        assert len(result) == 1
        assert result[0]["status"] == "AllSettingsDisabled"

    def test_status_filter_excludes_non_matching(self, mcp: FastMCP, mock_runner: MagicMock) -> None:
        data = [{"DisplayName": "User Disabled GPO", "Id": "FFF", "GpoStatus": "UserSettingsDisabled", "CreationTime": "", "ModificationTime": "", "Owner": ""}]
        mock_runner.run_json.return_value = data
        result = get_tool_fn(mcp, "find_disabled_gpos")(status_filter="AllSettingsDisabled")
        assert len(result) == 0

    def test_returns_empty_when_no_disabled(self, mcp: FastMCP, mock_runner: MagicMock) -> None:
        mock_runner.run_json.return_value = None
        result = get_tool_fn(mcp, "find_disabled_gpos")()
        assert result == []

    def test_result_has_required_keys(self, mcp: FastMCP, mock_runner: MagicMock) -> None:
        data = [{"DisplayName": "Disabled GPO", "Id": "GGG", "GpoStatus": "AllSettingsDisabled", "CreationTime": "2022", "ModificationTime": "2022", "Owner": "Admin"}]
        mock_runner.run_json.return_value = data
        result = get_tool_fn(mcp, "find_disabled_gpos")()
        assert len(result) == 1
        assert {"name", "id", "status", "created", "modified", "owner"}.issubset(result[0].keys())


class TestGetGpoBackup:
    def test_returns_backup_info(self, mcp: FastMCP, mock_runner: MagicMock) -> None:
        mock_runner.run_json.return_value = json.loads(SAMPLE_BACKUP_JSON)
        result = get_tool_fn(mcp, "get_gpo_backup")(name="Default Domain Policy", backup_path="C:\\GPOBackups")
        assert result["gpo_name"] == "Default Domain Policy"
        assert result["backup_id"] == "FEDCBA98-7654-3210-FEDC-BA9876543210"
        assert result["backup_path"] == "C:\\GPOBackups"

    def test_raises_on_no_identifier(self, mcp: FastMCP, mock_runner: MagicMock) -> None:
        with pytest.raises(ValueError):
            get_tool_fn(mcp, "get_gpo_backup")()

    def test_raises_on_gpo_not_found(self, mcp: FastMCP, mock_runner: MagicMock) -> None:
        mock_runner.run_json.side_effect = GpoNotFoundError("Missing GPO")
        with pytest.raises(GpoNotFoundError):
            get_tool_fn(mcp, "get_gpo_backup")(name="Missing GPO")

    def test_uses_configured_backup_path(self, mock_runner: MagicMock, parser: GpoXmlParser) -> None:
        """Backup path is captured from config at registration time, not re-read from env."""
        from fastmcp import FastMCP as _FastMCP
        custom_mcp = _FastMCP("test-custom-backup")
        custom_config = GpoConfig(backup_path="C:\\CustomBackups")
        gpo_audit.register_tools(custom_mcp, mock_runner, parser, custom_config)
        mock_runner.run_json.return_value = json.loads(SAMPLE_BACKUP_JSON)
        get_tool_fn(custom_mcp, "get_gpo_backup")(name="Default Domain Policy")
        assert "CustomBackups" in mock_runner.run_json.call_args[0][0]

    def test_result_has_required_keys(self, mcp: FastMCP, mock_runner: MagicMock) -> None:
        mock_runner.run_json.return_value = json.loads(SAMPLE_BACKUP_JSON)
        result = get_tool_fn(mcp, "get_gpo_backup")(name="Default Domain Policy", backup_path="C:\\GPOBackups")
        assert {"gpo_name", "gpo_id", "backup_id", "backup_path", "timestamp"}.issubset(result.keys())
