"""Tests for the PowerShell runner (powershell/runner.py)."""

from __future__ import annotations

import json
import subprocess
from unittest.mock import MagicMock, patch

import pytest

from gpo_mcp.config import GpoConfig
from gpo_mcp.powershell.runner import (
    GpoNotFoundError,
    PowerShellError,
    PowerShellRunner,
    PowerShellTimeoutError,
    _detect_powershell,
)
from tests.conftest import SAMPLE_CONNECTION_JSON, SAMPLE_GPO_XML


@pytest.fixture
def config() -> GpoConfig:
    return GpoConfig(
        powershell_path="powershell.exe",
        command_timeout=10,
    )


@pytest.fixture
def runner(config: GpoConfig) -> PowerShellRunner:
    """Runner with a fixed ps_path to avoid filesystem detection."""
    with patch("gpo_mcp.powershell.runner._detect_powershell", return_value="powershell.exe"):
        return PowerShellRunner(config)


class TestDetectPowerShell:
    def test_uses_preferred_path_when_set(self) -> None:
        result = _detect_powershell(preferred="C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe")
        assert result == "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"

    def test_raises_when_nothing_found(self) -> None:
        with patch("shutil.which", return_value=None):
            with pytest.raises(FileNotFoundError, match="No PowerShell executable"):
                _detect_powershell()

    def test_finds_pwsh_first(self) -> None:
        def which_side_effect(name: str) -> str | None:
            if name == "pwsh.exe":
                return "/usr/bin/pwsh"
            return None

        with patch("shutil.which", side_effect=which_side_effect):
            result = _detect_powershell()
            assert result == "/usr/bin/pwsh"


class TestRunnerRun:
    def _make_completed_process(
        self,
        stdout: str = "",
        stderr: str = "",
        returncode: int = 0,
    ) -> subprocess.CompletedProcess:
        proc = MagicMock(spec=subprocess.CompletedProcess)
        proc.stdout = stdout
        proc.stderr = stderr
        proc.returncode = returncode
        return proc

    def test_run_wraps_import_module(self, runner: PowerShellRunner) -> None:
        with patch("subprocess.run") as mock_sub:
            mock_sub.return_value = self._make_completed_process(stdout='{"key":"val"}')
            runner.run("Get-GPO -All")
            call_args = mock_sub.call_args
            command_arg = call_args[0][0][-1]
            assert "Import-Module GroupPolicy" in command_arg
            assert "Get-GPO -All" in command_arg

    def test_run_includes_noprofile_flags(self, runner: PowerShellRunner) -> None:
        with patch("subprocess.run") as mock_sub:
            mock_sub.return_value = self._make_completed_process(stdout="ok")
            runner.run("Write-Output ok")
            call_args = mock_sub.call_args
            cmd_list = call_args[0][0]
            assert "-NoProfile" in cmd_list
            assert "-NonInteractive" in cmd_list

    def test_run_returns_stdout(self, runner: PowerShellRunner) -> None:
        with patch("subprocess.run") as mock_sub:
            mock_sub.return_value = self._make_completed_process(stdout="hello world")
            result = runner.run("Write-Output 'hello world'")
            assert result == "hello world"

    def test_run_raises_powershell_error_on_nonzero(self, runner: PowerShellRunner) -> None:
        with patch("subprocess.run") as mock_sub:
            mock_sub.return_value = self._make_completed_process(
                returncode=1, stderr="Some error"
            )
            with pytest.raises(PowerShellError) as exc_info:
                runner.run("Bad-Command")
            assert exc_info.value.returncode == 1

    def test_run_raises_gpo_not_found_on_known_error(self, runner: PowerShellRunner) -> None:
        with patch("subprocess.run") as mock_sub:
            mock_sub.return_value = self._make_completed_process(
                returncode=1,
                stderr="The GPO was not found.",
            )
            with pytest.raises(GpoNotFoundError):
                runner.run("Get-GPO -Name 'Missing GPO'")

    def test_run_raises_timeout_error(self, runner: PowerShellRunner) -> None:
        with patch("subprocess.run", side_effect=subprocess.TimeoutExpired("cmd", 10)):
            with pytest.raises(PowerShellTimeoutError) as exc_info:
                runner.run("Get-GPO -All")
            assert "timed out" in str(exc_info.value).lower()

    def test_run_raises_powershell_error_on_file_not_found(
        self, runner: PowerShellRunner
    ) -> None:
        with patch("subprocess.run", side_effect=FileNotFoundError("not found")):
            with pytest.raises(PowerShellError, match="not found"):
                runner.run("Get-GPO -All")

    def test_run_without_import_wrap(self, runner: PowerShellRunner) -> None:
        with patch("subprocess.run") as mock_sub:
            mock_sub.return_value = self._make_completed_process(stdout="raw")
            runner.run("echo raw", wrap_import=False)
            call_args = mock_sub.call_args
            command_arg = call_args[0][0][-1]
            assert "Import-Module GroupPolicy" not in command_arg


class TestRunnerParseJson:
    def test_parses_valid_json_dict(self, runner: PowerShellRunner) -> None:
        raw = '{"Name":"Test","Value":42}'
        result = runner.parse_json(raw)
        assert result == {"Name": "Test", "Value": 42}

    def test_parses_valid_json_list(self, runner: PowerShellRunner) -> None:
        raw = '[{"A":1},{"A":2}]'
        result = runner.parse_json(raw)
        assert len(result) == 2

    def test_raises_on_empty_output(self, runner: PowerShellRunner) -> None:
        with pytest.raises(ValueError, match="empty output"):
            runner.parse_json("")

    def test_raises_on_invalid_json(self, runner: PowerShellRunner) -> None:
        with pytest.raises(ValueError, match="Failed to parse"):
            runner.parse_json("not json {")


class TestRunnerParseXml:
    def test_parses_valid_xml(self, runner: PowerShellRunner) -> None:
        root = runner.parse_xml(SAMPLE_GPO_XML)
        assert root is not None

    def test_raises_on_empty_output(self, runner: PowerShellRunner) -> None:
        with pytest.raises(ValueError, match="empty output"):
            runner.parse_xml("")

    def test_raises_on_invalid_xml(self, runner: PowerShellRunner) -> None:
        with pytest.raises(ValueError, match="Failed to parse"):
            runner.parse_xml("<unclosed>")


class TestRunnerConvenienceMethods:
    def _make_proc(self, stdout: str) -> MagicMock:
        proc = MagicMock(spec=subprocess.CompletedProcess)
        proc.stdout = stdout
        proc.stderr = ""
        proc.returncode = 0
        return proc

    def test_run_json_parses_output(self, runner: PowerShellRunner) -> None:
        with patch("subprocess.run") as mock_sub:
            mock_sub.return_value = self._make_proc('{"Name":"Test"}')
            result = runner.run_json("Get-GPO | ConvertTo-Json")
            assert result == {"Name": "Test"}

    def test_run_xml_parses_output(self, runner: PowerShellRunner) -> None:
        with patch("subprocess.run") as mock_sub:
            mock_sub.return_value = self._make_proc(SAMPLE_GPO_XML)
            root = runner.run_xml("Get-GPOReport -ReportType XML")
            assert root is not None


class TestRunnerRunScript:
    def _make_proc(self, stdout: str = "ok", returncode: int = 0) -> MagicMock:
        proc = MagicMock(spec=subprocess.CompletedProcess)
        proc.stdout = stdout
        proc.stderr = ""
        proc.returncode = returncode
        return proc

    def test_raises_when_script_not_found(self, runner: PowerShellRunner) -> None:
        with pytest.raises(FileNotFoundError, match="Script not found"):
            runner.run_script("/nonexistent/path/script.ps1")

    def test_builds_command_without_params(self, runner: PowerShellRunner, tmp_path) -> None:
        script = tmp_path / "test.ps1"
        script.write_text("Write-Output 'hello'")
        with patch("subprocess.run") as mock_sub:
            mock_sub.return_value = self._make_proc()
            runner.run_script(str(script))
            command_arg = mock_sub.call_args[0][0][-1]
            assert str(script) in command_arg

    def test_escapes_string_params(self, runner: PowerShellRunner, tmp_path) -> None:
        script = tmp_path / "test.ps1"
        script.write_text("param($Name) Write-Output $Name")
        with patch("subprocess.run") as mock_sub:
            mock_sub.return_value = self._make_proc()
            runner.run_script(str(script), params={"Name": "O'Brien"})
            command_arg = mock_sub.call_args[0][0][-1]
            # Single quote should be doubled for PS escaping
            assert "O''Brien" in command_arg

    def test_passes_bool_params_with_dollar_syntax(self, runner: PowerShellRunner, tmp_path) -> None:
        script = tmp_path / "test.ps1"
        script.write_text("param([bool]$Force)")
        with patch("subprocess.run") as mock_sub:
            mock_sub.return_value = self._make_proc()
            runner.run_script(str(script), params={"Force": True})
            command_arg = mock_sub.call_args[0][0][-1]
            assert "-Force:$true" in command_arg

    def test_passes_numeric_params_unquoted(self, runner: PowerShellRunner, tmp_path) -> None:
        script = tmp_path / "test.ps1"
        script.write_text("param([int]$Count)")
        with patch("subprocess.run") as mock_sub:
            mock_sub.return_value = self._make_proc()
            runner.run_script(str(script), params={"Count": 42})
            command_arg = mock_sub.call_args[0][0][-1]
            assert "-Count 42" in command_arg

    def test_returns_stdout(self, runner: PowerShellRunner, tmp_path) -> None:
        script = tmp_path / "test.ps1"
        script.write_text("Write-Output 'result'")
        with patch("subprocess.run") as mock_sub:
            mock_sub.return_value = self._make_proc(stdout="result")
            output = runner.run_script(str(script))
            assert output == "result"


class TestRunnerTestConnection:
    def _make_proc(self, stdout: str, returncode: int = 0) -> MagicMock:
        proc = MagicMock(spec=subprocess.CompletedProcess)
        proc.stdout = stdout
        proc.stderr = ""
        proc.returncode = returncode
        return proc

    def test_successful_connection(self, runner: PowerShellRunner) -> None:
        with patch("subprocess.run") as mock_sub:
            mock_sub.return_value = self._make_proc(SAMPLE_CONNECTION_JSON)
            result = runner.test_connection()
            assert result["module_available"] is True
            assert result["domain"] == "contoso.com"
            assert result["powershell_version"] == "5.1.19041.3570"

    def test_failed_connection_returns_error_key(self, runner: PowerShellRunner) -> None:
        with patch("subprocess.run") as mock_sub:
            mock_sub.return_value = self._make_proc("", returncode=1)
            result = runner.test_connection()
            assert "error" in result
