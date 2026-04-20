"""Command-line entry point for ``exposure-report``."""
from __future__ import annotations

import json
import os
import sys
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

import click

from . import __version__
from . import classify, combo, hibp, render, stealer


def _log(msg: str, *, verbose: bool) -> None:
    if verbose:
        click.echo(f"[exposure-report] {msg}", err=True)


def _default_output(domain: str) -> str:
    today = datetime.now(timezone.utc).date().isoformat()
    safe = domain.replace("/", "_").replace("\\", "_")
    return f"./exposure-report-{safe}-{today}.pdf"


def _load_fixture(path: str) -> Dict[str, Any]:
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def _ensure_breach_meta(
    names: List[str],
    fixture: Optional[Dict[str, Any]],
    client: Optional[hibp.HIBPClient],
    *,
    verbose: bool,
) -> Dict[str, Dict[str, Any]]:
    """Build ``{BreachName: metadata}`` either from a fixture or via HIBP."""
    meta: Dict[str, Dict[str, Any]] = {}
    if fixture and "breaches" in fixture:
        for entry in fixture["breaches"]:
            meta[entry["Name"]] = entry
    missing = [n for n in names if n not in meta]
    if missing and client:
        _log(f"Fetching metadata for {len(missing)} breach(es)...", verbose=verbose)
        for n in missing:
            try:
                entry = client.breach(n)
            except hibp.HIBPError as exc:
                _log(f"  {n}: {exc}", verbose=verbose)
                entry = None
            if entry:
                meta[n] = entry
    return meta


@click.command(name="exposure-report")
@click.option("--domain", required=True, help="Target domain (e.g. example.com).")
@click.option("--hibp-key", envvar="HIBP_KEY", help="HIBP v3 API key.")
@click.option(
    "--output",
    default=None,
    type=click.Path(dir_okay=False, writable=True),
    help="Output PDF path.",
)
@click.option("--brand-name", default="Valtik Studios", help="Brand label on the cover page.")
@click.option(
    "--brand-logo",
    default=None,
    type=click.Path(exists=True, dir_okay=False),
    help="Optional PNG logo for the cover page.",
)
@click.option("--client-name", default=None, help='Client name for the "Prepared for" line.')
@click.option(
    "--json",
    "json_out",
    default=None,
    type=click.Path(dir_okay=False, writable=True),
    help="Also dump the raw data as JSON at this path.",
)
@click.option(
    "--days-back",
    default=0,
    type=int,
    help="Only include breaches newer than N days (0 = all).",
)
@click.option(
    "--fresh-window",
    default=90,
    type=int,
    help='Window (days) considered "fresh" for the executive summary.',
)
@click.option(
    "--stealer-api",
    default=None,
    help="Optional stealer-log provider URL (GET {url}?domain=...).",
)
@click.option("--stealer-key", default=None, envvar="STEALER_KEY", help="Stealer-log bearer key.")
@click.option(
    "--combo-api",
    default=None,
    help="Optional combo-list provider URL (GET {url}?domain=...).",
)
@click.option("--combo-key", default=None, envvar="COMBO_KEY", help="Combo-list bearer key.")
@click.option(
    "--fixture",
    default=None,
    type=click.Path(exists=True, dir_okay=False),
    help="Load HIBP data from a JSON fixture instead of hitting the API.",
)
@click.option(
    "--format",
    "fmt",
    type=click.Choice(["pdf", "html"], case_sensitive=False),
    default="pdf",
    help="Output format (pdf or html).",
)
@click.option("--dry-run", is_flag=True, help="Fetch data but do not render output.")
@click.option("--verbose", is_flag=True, help="Verbose progress on stderr.")
@click.version_option(__version__, prog_name="exposure-report")
def main(
    domain: str,
    hibp_key: Optional[str],
    output: Optional[str],
    brand_name: str,
    brand_logo: Optional[str],
    client_name: Optional[str],
    json_out: Optional[str],
    days_back: int,
    fresh_window: int,
    stealer_api: Optional[str],
    stealer_key: Optional[str],
    combo_api: Optional[str],
    combo_key: Optional[str],
    fixture: Optional[str],
    fmt: str,
    dry_run: bool,
    verbose: bool,
) -> None:
    """Generate a client-ready exposure report for a single domain.

    This tool does not find new breaches. It aggregates existing disclosed data
    from Have I Been Pwned plus optional stealer-log / combo-list plugins.
    """
    domain = domain.lower().strip()
    _log(f"Target domain: {domain}", verbose=verbose)

    # ---------- Data acquisition ------------------------------------------------
    fixture_data: Optional[Dict[str, Any]] = None
    if fixture:
        _log(f"Loading fixture: {fixture}", verbose=verbose)
        fixture_data = _load_fixture(fixture)

    client: Optional[hibp.HIBPClient] = None
    if hibp_key and not fixture_data:
        client = hibp.HIBPClient(api_key=hibp_key)

    if fixture_data and "accounts" in fixture_data:
        accounts = fixture_data["accounts"]
    elif client:
        _log("Calling HIBP /breacheddomain...", verbose=verbose)
        try:
            accounts = client.breached_domain(domain)
        except hibp.HIBPError as exc:
            click.echo(f"Error: {exc}", err=True)
            sys.exit(2)
    else:
        click.echo(
            "Error: must supply --hibp-key or --fixture. Run --help for usage.",
            err=True,
        )
        sys.exit(2)

    _log(f"Aliases with at least one breach: {len(accounts)}", verbose=verbose)

    # Build breach metadata map
    unique_breach_names = sorted({n for names in accounts.values() for n in names})
    meta = _ensure_breach_meta(unique_breach_names, fixture_data, client, verbose=verbose)

    # Pivot + classify
    per_breach = hibp.pivot_to_per_breach(accounts, meta)
    classified = classify.classify_all(per_breach)

    # Optional filter
    if days_back > 0:
        today = datetime.now(timezone.utc).date()
        classified = [
            b for b in classified
            if b.get("age_days") is not None and b["age_days"] <= days_back
        ]
        _log(f"After --days-back={days_back}: {len(classified)} breaches", verbose=verbose)

    summary = classify.summarize(classified, days_fresh=fresh_window)

    # Pastes
    pastes: List[Dict[str, Any]] = []
    if fixture_data and "pastes" in fixture_data:
        pastes = fixture_data["pastes"]
    # NOTE: live paste fetching is per-account and expensive; we intentionally
    # skip it in the CLI unless the operator supplies fixture data. This is
    # documented in the README.

    # Stealer logs
    stealer_data = None
    if stealer_api:
        _log(f"Calling stealer-log provider: {stealer_api}", verbose=verbose)
        try:
            stealer_data = stealer.fetch_stealer_logs(
                domain, stealer_api, api_key=stealer_key
            )
        except stealer.StealerLogError as exc:
            click.echo(f"Warning: stealer provider failed: {exc}", err=True)
            stealer_data = None
    elif fixture_data and "stealer" in fixture_data:
        stealer_data = stealer._normalize(fixture_data["stealer"])

    # Combo lists
    combo_data = None
    if combo_api:
        _log(f"Calling combo-list provider: {combo_api}", verbose=verbose)
        try:
            combo_data = combo.fetch_combo_lists(domain, combo_api, api_key=combo_key)
        except combo.ComboListError as exc:
            click.echo(f"Warning: combo-list provider failed: {exc}", err=True)
            combo_data = None
    elif fixture_data and "combo" in fixture_data:
        combo_data = combo._normalize(fixture_data["combo"])

    # Recommendations
    recs = classify.recommendations(classified, summary, stealer=stealer_data, combo=combo_data)

    # ---------- Render ----------------------------------------------------------
    ctx = render.build_context(
        domain=domain,
        breaches=classified,
        summary=summary,
        recommendations=recs,
        pastes=pastes,
        stealer=stealer_data,
        combo=combo_data,
        brand_name=brand_name,
        brand_logo=brand_logo,
        client_name=client_name,
        stealer_provider=stealer_api or "",
        combo_provider=combo_api or "",
    )

    if json_out:
        raw = {
            "domain": domain,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "summary": summary,
            "breaches": classified,
            "pastes": pastes,
            "stealer": stealer_data,
            "combo": combo_data,
            "recommendations": recs,
        }
        Path(json_out).parent.mkdir(parents=True, exist_ok=True)
        with open(json_out, "w", encoding="utf-8") as f:
            json.dump(raw, f, indent=2, default=str)
        _log(f"Wrote JSON: {json_out}", verbose=verbose)

    if dry_run:
        click.echo(
            f"Dry run complete. Breaches: {summary['total_breaches']}, "
            f"accounts: {summary['total_exposed_accounts']}."
        )
        return

    out_path = output or _default_output(domain)
    if fmt.lower() == "html":
        if not out_path.endswith(".html"):
            out_path = str(Path(out_path).with_suffix(".html"))
        html = render.render_html(ctx)
        Path(out_path).parent.mkdir(parents=True, exist_ok=True)
        with open(out_path, "w", encoding="utf-8") as f:
            f.write(html)
        click.echo(f"HTML report: {out_path}")
    else:
        rendered = render.render_pdf(ctx, out_path)
        click.echo(f"PDF report: {rendered}")


if __name__ == "__main__":
    main()
