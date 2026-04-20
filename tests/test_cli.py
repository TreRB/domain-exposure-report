import json
from pathlib import Path

from click.testing import CliRunner

from valtik_domain_exposure.cli import main


def test_help_output():
    runner = CliRunner()
    result = runner.invoke(main, ["--help"])
    assert result.exit_code == 0
    assert "--domain" in result.output
    assert "--hibp-key" in result.output
    assert "--brand-name" in result.output
    assert "--fixture" in result.output
    assert "--format" in result.output


def test_version_flag():
    runner = CliRunner()
    result = runner.invoke(main, ["--version"])
    assert result.exit_code == 0
    assert "exposure-report" in result.output


def test_missing_domain_errors():
    runner = CliRunner()
    result = runner.invoke(main, [])
    assert result.exit_code != 0
    assert "--domain" in result.output


def test_missing_data_source_errors():
    # No HIBP key and no fixture -> should exit 2
    runner = CliRunner()
    result = runner.invoke(main, ["--domain", "example.com"])
    assert result.exit_code == 2
    assert "--hibp-key" in result.output or "--fixture" in result.output


def test_dry_run_with_fixture(fixture_path):
    runner = CliRunner()
    result = runner.invoke(
        main,
        [
            "--domain", "valtikstudios.com",
            "--fixture", fixture_path,
            "--dry-run",
        ],
    )
    assert result.exit_code == 0, result.output
    assert "Dry run complete" in result.output
    assert "Breaches:" in result.output


def test_html_output_with_fixture(tmp_path, fixture_path):
    out = tmp_path / "report.html"
    runner = CliRunner()
    result = runner.invoke(
        main,
        [
            "--domain", "valtikstudios.com",
            "--fixture", fixture_path,
            "--format", "html",
            "--output", str(out),
            "--client-name", "Acme Dental",
        ],
    )
    assert result.exit_code == 0, result.output
    assert out.exists()
    body = out.read_text()
    assert "Exposure Report" in body
    assert "Acme Dental" in body


def test_json_dump_with_fixture(tmp_path, fixture_path):
    out_json = tmp_path / "raw.json"
    runner = CliRunner()
    result = runner.invoke(
        main,
        [
            "--domain", "valtikstudios.com",
            "--fixture", fixture_path,
            "--dry-run",
            "--json", str(out_json),
        ],
    )
    assert result.exit_code == 0, result.output
    assert out_json.exists()
    data = json.loads(out_json.read_text())
    assert data["domain"] == "valtikstudios.com"
    assert "summary" in data
    assert "breaches" in data
    assert "recommendations" in data


def test_days_back_filter(fixture_path, tmp_path):
    out_json = tmp_path / "raw.json"
    runner = CliRunner()
    # Only fresh breaches (Collection1, 2026-02-14)
    result = runner.invoke(
        main,
        [
            "--domain", "valtikstudios.com",
            "--fixture", fixture_path,
            "--dry-run",
            "--days-back", "90",
            "--json", str(out_json),
        ],
    )
    assert result.exit_code == 0
    data = json.loads(out_json.read_text())
    for b in data["breaches"]:
        assert b["age_days"] is not None
        assert b["age_days"] <= 90
