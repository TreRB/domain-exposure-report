"""PDF + HTML rendering via Jinja2 + WeasyPrint."""
from __future__ import annotations

import base64
import mimetypes
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from jinja2 import Environment, FileSystemLoader, select_autoescape

from . import __version__
from .classify import (
    bucket_recommendations_by_priority,
    sample_accounts,
)

TEMPLATES_DIR = Path(__file__).parent / "templates"


def _env() -> Environment:
    env = Environment(
        loader=FileSystemLoader(str(TEMPLATES_DIR)),
        autoescape=select_autoescape(["html", "xml"]),
        trim_blocks=True,
        lstrip_blocks=True,
    )
    return env


def _logo_data_uri(logo_path: Optional[str]) -> Optional[str]:
    if not logo_path:
        return None
    p = Path(logo_path)
    if not p.exists() or not p.is_file():
        return None
    mime, _ = mimetypes.guess_type(str(p))
    if not mime:
        mime = "image/png"
    data = base64.b64encode(p.read_bytes()).decode("ascii")
    return f"data:{mime};base64,{data}"


def build_context(
    *,
    domain: str,
    breaches: List[Dict[str, Any]],
    summary: Dict[str, Any],
    recommendations: List[Dict[str, str]],
    pastes: Optional[List[Dict[str, Any]]] = None,
    stealer: Optional[Dict[str, Any]] = None,
    combo: Optional[Dict[str, Any]] = None,
    brand_name: str = "Valtik Studios",
    brand_logo: Optional[str] = None,
    client_name: Optional[str] = None,
    stealer_provider: str = "",
    combo_provider: str = "",
) -> Dict[str, Any]:
    """Assemble the Jinja context dict."""
    # Sample accounts per breach (masked)
    for b in breaches:
        b.setdefault("sample_accounts", sample_accounts(b.get("accounts", [])))

    # Attach masked usernames on stealer records if present
    if stealer and stealer.get("records"):
        for rec in stealer["records"]:
            user = rec.get("username", "")
            if user and "username_masked" not in rec:
                rec["username_masked"] = _mask_username(user)

    return {
        "domain": domain,
        "brand_name": brand_name,
        "brand_logo_uri": _logo_data_uri(brand_logo),
        "client_name": client_name,
        "generated_date": datetime.now(timezone.utc).strftime("%B %d, %Y"),
        "breaches": breaches,
        "summary": summary,
        "pastes": pastes or [],
        "stealer": stealer,
        "stealer_enabled": bool(stealer and stealer.get("credentials", 0) + stealer.get("session_cookies", 0) + stealer.get("unique_endpoints", 0) > 0) or bool(stealer and stealer.get("records")),
        "stealer_provider": stealer_provider,
        "combo": combo,
        "combo_enabled": bool(combo and (combo.get("lists", 0) > 0 or combo.get("records"))),
        "combo_provider": combo_provider,
        "grouped_recs": bucket_recommendations_by_priority(recommendations),
        "version": __version__,
    }


def _mask_username(user: str) -> str:
    if "@" in user:
        local, dom = user.split("@", 1)
        if len(local) <= 2:
            return local[:1] + "*@" + dom
        return local[:2] + "****@" + dom
    return user[:2] + "****"


def render_html(context: Dict[str, Any]) -> str:
    env = _env()
    tmpl = env.get_template("report.html")
    return tmpl.render(**context)


def render_pdf(context: Dict[str, Any], output_path: str | Path) -> Path:
    """Render ``context`` to a PDF at ``output_path``. Returns the path."""
    # Import weasyprint lazily so the package can be imported for tests
    # that only exercise classify/hibp/render_html without native libs.
    from weasyprint import HTML  # type: ignore

    html = render_html(context)
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    HTML(string=html, base_url=str(TEMPLATES_DIR)).write_pdf(str(out))
    return out
