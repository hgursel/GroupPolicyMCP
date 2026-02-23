"""Shared pytest fixtures for gpo-mcp-server tests.

All fixtures mock the PowerShell runner so tests run without domain access.
Realistic sample data reflects actual PowerShell output structure.
"""

from __future__ import annotations

import json
from unittest.mock import MagicMock

import pytest
from fastmcp import FastMCP

from gpo_mcp.config import GpoConfig
from gpo_mcp.parsers.gpo_xml import GpoXmlParser
from gpo_mcp.powershell.runner import PowerShellRunner


# ---------------------------------------------------------------------------
# Sample data constants
# ---------------------------------------------------------------------------

SAMPLE_GPO_JSON_SINGLE = json.dumps(
    {
        "DisplayName": "Default Domain Policy",
        "Id": "31B2F340-016D-11D2-945F-00C04FB984F9",
        "GpoStatus": "AllSettingsEnabled",
        "CreationTime": "2023-01-15T10:00:00",
        "ModificationTime": "2024-06-20T14:30:00",
        "Owner": "CONTOSO\\Domain Admins",
        "Description": "Default policy for the domain",
        "DomainName": "contoso.com",
        "Computer": {"DSVersionNumber": 4, "SysvolVersionNumber": 4},
        "User": {"DSVersionNumber": 2, "SysvolVersionNumber": 2},
        "WmiFilter": None,
    }
)

SAMPLE_GPO_LIST_JSON = json.dumps(
    [
        {
            "DisplayName": "Default Domain Policy",
            "Id": "31B2F340-016D-11D2-945F-00C04FB984F9",
            "GpoStatus": "AllSettingsEnabled",
            "CreationTime": "2023-01-15T10:00:00",
            "ModificationTime": "2024-06-20T14:30:00",
            "Owner": "CONTOSO\\Domain Admins",
            "Description": "Default policy for the domain",
        },
        {
            "DisplayName": "Windows Firewall Policy",
            "Id": "6AC1786C-016F-11D2-945F-00C04FB984F9",
            "GpoStatus": "UserSettingsDisabled",
            "CreationTime": "2023-03-10T09:00:00",
            "ModificationTime": "2024-05-15T11:00:00",
            "Owner": "CONTOSO\\Domain Admins",
            "Description": "Firewall settings for all workstations",
        },
        {
            "DisplayName": "Orphaned Policy",
            "Id": "AAAABBBB-CCCC-DDDD-EEEE-FFFFFFFFFFFF",
            "GpoStatus": "AllSettingsDisabled",
            "CreationTime": "2022-06-01T08:00:00",
            "ModificationTime": "2022-06-01T08:00:00",
            "Owner": "CONTOSO\\Admin",
            "Description": "",
        },
    ]
)

SAMPLE_GPO_XML = """\
<?xml version="1.0" encoding="utf-8"?>
<GPO xmlns="http://www.microsoft.com/GroupPolicy/Settings"
     xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
     xmlns:xsd="http://www.w3.org/2001/XMLSchema">
  <Name>Default Domain Policy</Name>
  <Identifier>
    <Identifier>31B2F340-016D-11D2-945F-00C04FB984F9</Identifier>
    <Domain>contoso.com</Domain>
  </Identifier>
  <CreatedTime>2023-01-15T10:00:00</CreatedTime>
  <ModifiedTime>2024-06-20T14:30:00</ModifiedTime>
  <FilterName>Windows 10 Only</FilterName>
  <FilterQuery>SELECT * FROM Win32_OperatingSystem WHERE Caption LIKE '%Windows 10%'</FilterQuery>
  <LinksTo>
    <SOMPath>DC=contoso,DC=com</SOMPath>
    <Enabled>true</Enabled>
    <NoOverride>false</NoOverride>
    <BlockInheritance>false</BlockInheritance>
  </LinksTo>
  <LinksTo>
    <SOMPath>OU=Sales,DC=contoso,DC=com</SOMPath>
    <Enabled>true</Enabled>
    <NoOverride>true</NoOverride>
    <BlockInheritance>false</BlockInheritance>
  </LinksTo>
  <Computer>
    <Enabled>true</Enabled>
    <ExtensionData>
      <Name>AdmTemplate</Name>
      <Extension>
        <Policy Name="Minimum password length" State="Enabled" Category="Computer Configuration/Windows Settings/Security Settings/Account Policies/Password Policy">
          <DropDownList Name="Minimum Password Length">
            <Value>12</Value>
          </DropDownList>
        </Policy>
        <Policy Name="Password must meet complexity requirements" State="Enabled" Category="Computer Configuration/Windows Settings/Security Settings/Account Policies/Password Policy">
        </Policy>
        <Policy Name="Windows Firewall: Protect all network connections" State="Enabled" Category="Computer Configuration/Administrative Templates/Network/Network Connections/Windows Firewall">
        </Policy>
      </Extension>
    </ExtensionData>
    <ExtensionData>
      <Name>Security</Name>
      <Extension>
        <Account>
          <Name>MinimumPasswordAge</Name>
          <SettingNumber>1</SettingNumber>
        </Account>
        <Account>
          <Name>MaximumPasswordAge</Name>
          <SettingNumber>42</SettingNumber>
        </Account>
      </Extension>
    </ExtensionData>
    <ExtensionData>
      <Name>Registry</Name>
      <Extension>
        <RegistrySetting>
          <KeyPath>SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate\\AU</KeyPath>
          <Value>
            <Name>AUOptions</Name>
            <Type value="REG_DWORD"/>
            <Data>
              <Element>4</Element>
            </Data>
          </Value>
        </RegistrySetting>
      </Extension>
    </ExtensionData>
    <ExtensionData>
      <Name>Scripts</Name>
      <Extension>
        <Script>
          <Type>Startup</Type>
          <Command>\\\\contoso.com\\sysvol\\scripts\\startup.bat</Command>
          <Parameters></Parameters>
          <Order>1</Order>
        </Script>
      </Extension>
    </ExtensionData>
  </Computer>
  <User>
    <Enabled>true</Enabled>
    <ExtensionData>
      <Name>AdmTemplate</Name>
      <Extension>
        <Policy Name="Remove Run menu from Start Menu" State="Disabled" Category="User Configuration/Administrative Templates/Start Menu and Taskbar">
        </Policy>
        <Policy Name="Prevent access to registry editing tools" State="Enabled" Category="User Configuration/Administrative Templates/System">
        </Policy>
      </Extension>
    </ExtensionData>
  </User>
</GPO>
"""

SAMPLE_GPO_XML_NO_LINKS = """\
<?xml version="1.0" encoding="utf-8"?>
<GPO xmlns="http://www.microsoft.com/GroupPolicy/Settings">
  <Name>Orphaned Policy</Name>
  <Identifier>
    <Identifier>AAAABBBB-CCCC-DDDD-EEEE-FFFFFFFFFFFF</Identifier>
    <Domain>contoso.com</Domain>
  </Identifier>
  <CreatedTime>2022-06-01T08:00:00</CreatedTime>
  <ModifiedTime>2022-06-01T08:00:00</ModifiedTime>
  <Computer>
    <Enabled>false</Enabled>
  </Computer>
  <User>
    <Enabled>false</Enabled>
  </User>
</GPO>
"""

SAMPLE_PERMISSIONS_JSON = json.dumps(
    [
        {
            "Trustee": {
                "Name": "Authenticated Users",
                "SidType": "WellKnownGroup",
                "Sid": "S-1-5-11",
            },
            "Permission": "GpoApply",
        },
        {
            "Trustee": {
                "Name": "Domain Admins",
                "SidType": "Group",
                "Sid": "S-1-5-21-XXXX-512",
            },
            "Permission": "GpoEditDeleteModifySecurity",
        },
        {
            "Trustee": {
                "Name": "SYSTEM",
                "SidType": "WellKnownGroup",
                "Sid": "S-1-5-18",
            },
            "Permission": "GpoApply",
        },
    ]
)

SAMPLE_INHERITANCE_JSON = json.dumps(
    {
        "Path": "OU=Sales,DC=contoso,DC=com",
        "IsBlocked": False,
        "GpoLinks": [
            {
                "DisplayName": "Sales Policy",
                "GpoId": "BBBBCCCC-DDDD-EEEE-FFFF-000000000001",
                "Enabled": True,
                "Enforced": False,
                "Order": 1,
                "Precedence": 1,
            }
        ],
        "InheritedGpoLinks": [
            {
                "DisplayName": "Default Domain Policy",
                "GpoId": "31B2F340-016D-11D2-945F-00C04FB984F9",
                "Enabled": True,
                "Enforced": False,
                "Order": 1,
                "Precedence": 2,
            }
        ],
    }
)

SAMPLE_CONNECTION_JSON = json.dumps(
    {
        "PowerShellVersion": "5.1.19041.3570",
        "ModuleAvailable": True,
        "ModuleVersion": "1.0.0.0",
        "Domain": "contoso.com",
    }
)

SAMPLE_BACKUP_JSON = json.dumps(
    {
        "DisplayName": "Default Domain Policy",
        "Id": "31B2F340-016D-11D2-945F-00C04FB984F9",
        "BackupId": "FEDCBA98-7654-3210-FEDC-BA9876543210",
        "BackupDirectory": "C:\\GPOBackups",
        "Timestamp": "2024-06-20T15:00:00",
    }
)


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


def get_tool_fn(mcp: FastMCP, name: str):
    """Retrieve the underlying Python function of a registered MCP tool.

    FastMCP 2.x stores tools in ``mcp._local_provider._components`` under
    the key ``'tool:<name>@'``.  This helper provides a stable, test-friendly
    way to call tool functions directly without going through the full MCP
    async machinery.
    """
    key = f"tool:{name}@"
    components = mcp._local_provider._components
    if key not in components:
        raise KeyError(
            f"Tool {name!r} not registered. Available: {list(components.keys())}"
        )
    return components[key].fn


@pytest.fixture
def gpo_config() -> GpoConfig:
    """GpoConfig with safe test defaults."""
    return GpoConfig(
        powershell_path="powershell.exe",
        write_enabled=False,
        command_timeout=10,
        target_domain="contoso.com",
        log_level="DEBUG",
        backup_path="C:\\GPOBackups",
    )


@pytest.fixture
def mock_runner(gpo_config: GpoConfig) -> MagicMock:
    """Mocked PowerShellRunner.

    Provides a MagicMock that replaces PowerShellRunner. Tests should set
    ``mock_runner.run_json.return_value`` or ``mock_runner.run.return_value``
    as needed.
    """
    mock = MagicMock(spec=PowerShellRunner)
    mock.ps_path = "powershell.exe"
    mock._config = gpo_config
    return mock


@pytest.fixture
def xml_parser() -> GpoXmlParser:
    """A real GpoXmlParser for testing XML parsing logic."""
    return GpoXmlParser()


@pytest.fixture
def sample_gpo_xml() -> str:
    """Full realistic GPO XML report with Computer + User config."""
    return SAMPLE_GPO_XML


@pytest.fixture
def sample_gpo_xml_no_links() -> str:
    """GPO XML report with no links (unlinked/disabled GPO)."""
    return SAMPLE_GPO_XML_NO_LINKS
