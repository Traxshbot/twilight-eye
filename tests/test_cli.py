from __future__ import annotations

import typer
from typer.testing import CliRunner

from twilight import __version__
from twilight.cli import app

runner = CliRunner()


def test_cli_version_flag_without_command():
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert __version__ in result.output


def test_cli_scan_booleans_are_real_flags():
    command = typer.main.get_command(app)
    scan_command = command.commands["scan"]
    parameters = {parameter.name: parameter for parameter in scan_command.params}
    for name in ("ai", "deep", "brute"):
        assert parameters[name].is_flag


def test_cli_help_lists_required_commands():
    result = runner.invoke(app, ["--help"])
    assert result.exit_code == 0
    for command in (
        "scan",
        "scans",
        "search",
        "sbom",
        "sync-feeds",
        "report",
        "export-graph",
        "diff",
        "ai",
        "serve",
    ):
        assert command in result.output
