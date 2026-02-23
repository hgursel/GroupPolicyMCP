"""Tests for the GPO XML parser (parsers/gpo_xml.py)."""

from __future__ import annotations

import pytest

from gpo_mcp.parsers.gpo_xml import GpoXmlParser
from tests.conftest import SAMPLE_GPO_XML, SAMPLE_GPO_XML_NO_LINKS


@pytest.fixture
def parser() -> GpoXmlParser:
    return GpoXmlParser()


class TestParseGpoReport:
    def test_parses_name(self, parser: GpoXmlParser, sample_gpo_xml: str) -> None:
        result = parser.parse_gpo_report(sample_gpo_xml)
        assert result["name"] == "Default Domain Policy"

    def test_parses_identifier(self, parser: GpoXmlParser, sample_gpo_xml: str) -> None:
        result = parser.parse_gpo_report(sample_gpo_xml)
        assert result["identifier"] == "31B2F340-016D-11D2-945F-00C04FB984F9"

    def test_parses_domain(self, parser: GpoXmlParser, sample_gpo_xml: str) -> None:
        result = parser.parse_gpo_report(sample_gpo_xml)
        assert result["domain"] == "contoso.com"

    def test_parses_timestamps(self, parser: GpoXmlParser, sample_gpo_xml: str) -> None:
        result = parser.parse_gpo_report(sample_gpo_xml)
        assert "2023-01-15" in result["created"]
        assert "2024-06-20" in result["modified"]

    def test_parses_wmi_filter(self, parser: GpoXmlParser, sample_gpo_xml: str) -> None:
        result = parser.parse_gpo_report(sample_gpo_xml)
        wmi = result["wmi_filter"]
        assert wmi is not None
        assert wmi["name"] == "Windows 10 Only"
        assert "Win32_OperatingSystem" in wmi["query"]

    def test_no_wmi_filter_returns_none(
        self, parser: GpoXmlParser, sample_gpo_xml_no_links: str
    ) -> None:
        result = parser.parse_gpo_report(sample_gpo_xml_no_links)
        assert result["wmi_filter"] is None

    def test_raises_on_invalid_xml(self, parser: GpoXmlParser) -> None:
        with pytest.raises(ValueError, match="Invalid GPO XML"):
            parser.parse_gpo_report("<not valid xml")

    def test_raises_on_empty_string(self, parser: GpoXmlParser) -> None:
        with pytest.raises(ValueError):
            parser.parse_gpo_report("")


class TestParseLinks:
    def test_parses_two_links(self, parser: GpoXmlParser, sample_gpo_xml: str) -> None:
        result = parser.parse_gpo_report(sample_gpo_xml)
        links = result["links"]
        assert len(links) == 2

    def test_first_link_domain_root(self, parser: GpoXmlParser, sample_gpo_xml: str) -> None:
        result = parser.parse_gpo_report(sample_gpo_xml)
        link = result["links"][0]
        assert link["som_path"] == "DC=contoso,DC=com"
        assert link["enabled"] is True
        assert link["no_override"] is False

    def test_second_link_enforced(self, parser: GpoXmlParser, sample_gpo_xml: str) -> None:
        result = parser.parse_gpo_report(sample_gpo_xml)
        link = result["links"][1]
        assert link["som_path"] == "OU=Sales,DC=contoso,DC=com"
        assert link["no_override"] is True

    def test_no_links_returns_empty_list(
        self, parser: GpoXmlParser, sample_gpo_xml_no_links: str
    ) -> None:
        result = parser.parse_gpo_report(sample_gpo_xml_no_links)
        assert result["links"] == []


class TestParseComputerConfig:
    def test_computer_config_enabled(
        self, parser: GpoXmlParser, sample_gpo_xml: str
    ) -> None:
        result = parser.parse_gpo_report(sample_gpo_xml)
        assert result["computer_config"]["enabled"] is True

    def test_computer_config_disabled_in_no_links_xml(
        self, parser: GpoXmlParser, sample_gpo_xml_no_links: str
    ) -> None:
        result = parser.parse_gpo_report(sample_gpo_xml_no_links)
        assert result["computer_config"]["enabled"] is False

    def test_admin_templates_parsed(
        self, parser: GpoXmlParser, sample_gpo_xml: str
    ) -> None:
        result = parser.parse_gpo_report(sample_gpo_xml)
        ats = result["computer_config"]["admin_templates"]
        assert len(ats) >= 1
        names = [at["name"] for at in ats]
        assert any("password" in n.lower() or "firewall" in n.lower() for n in names)

    def test_registry_settings_parsed(
        self, parser: GpoXmlParser, sample_gpo_xml: str
    ) -> None:
        result = parser.parse_gpo_report(sample_gpo_xml)
        regs = result["computer_config"]["registry_settings"]
        assert len(regs) >= 1
        assert any("WindowsUpdate" in r.get("key_path", "") for r in regs)

    def test_scripts_parsed(self, parser: GpoXmlParser, sample_gpo_xml: str) -> None:
        result = parser.parse_gpo_report(sample_gpo_xml)
        scripts = result["computer_config"]["scripts"]
        assert len(scripts) >= 1
        assert scripts[0]["type"] == "Startup"
        assert "startup.bat" in scripts[0]["command"]

    def test_security_settings_parsed(
        self, parser: GpoXmlParser, sample_gpo_xml: str
    ) -> None:
        result = parser.parse_gpo_report(sample_gpo_xml)
        sec = result["computer_config"]["security_settings"]
        assert len(sec) >= 1


class TestParseUserConfig:
    def test_user_config_enabled(self, parser: GpoXmlParser, sample_gpo_xml: str) -> None:
        result = parser.parse_gpo_report(sample_gpo_xml)
        assert result["user_config"]["enabled"] is True

    def test_user_admin_templates_parsed(
        self, parser: GpoXmlParser, sample_gpo_xml: str
    ) -> None:
        result = parser.parse_gpo_report(sample_gpo_xml)
        ats = result["user_config"]["admin_templates"]
        assert len(ats) >= 1
        states = [at["state"] for at in ats]
        assert "Enabled" in states or "Disabled" in states

    def test_missing_section_returns_defaults(
        self, parser: GpoXmlParser, sample_gpo_xml_no_links: str
    ) -> None:
        result = parser.parse_gpo_report(sample_gpo_xml_no_links)
        user_cfg = result["user_config"]
        assert isinstance(user_cfg["admin_templates"], list)
        assert isinstance(user_cfg["registry_settings"], list)


class TestDiffReports:
    def test_identical_reports_no_differences(
        self, parser: GpoXmlParser, sample_gpo_xml: str
    ) -> None:
        parsed = parser.parse_gpo_report(sample_gpo_xml)
        diff = parser.diff_reports(parsed, parsed)
        assert diff["summary"]["settings_different"] == 0
        assert diff["only_in_a"] == {}
        assert diff["only_in_b"] == {}

    def test_different_reports_shows_diff(
        self,
        parser: GpoXmlParser,
        sample_gpo_xml: str,
        sample_gpo_xml_no_links: str,
    ) -> None:
        parsed_a = parser.parse_gpo_report(sample_gpo_xml)
        parsed_b = parser.parse_gpo_report(sample_gpo_xml_no_links)
        diff = parser.diff_reports(parsed_a, parsed_b)
        # GPO A has settings; GPO B has none
        assert diff["summary"]["settings_only_in_a"] > 0
        assert len(diff["only_in_a"]) > 0

    def test_summary_contains_required_keys(
        self, parser: GpoXmlParser, sample_gpo_xml: str
    ) -> None:
        parsed = parser.parse_gpo_report(sample_gpo_xml)
        diff = parser.diff_reports(parsed, parsed)
        required = {
            "name_a", "name_b", "total_settings_a", "total_settings_b",
            "settings_only_in_a", "settings_only_in_b",
            "settings_different", "settings_identical",
        }
        assert required.issubset(diff["summary"].keys())
