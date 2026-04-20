"""Optional combo-list search plugin.

Similar contract to ``stealer.py`` — bring your own provider.

Expected response JSON:

    {
        "lists": 4,
        "freshest": "2026-02-12",
        "records": [
            {"list": "Collection#1-2026", "seen": "2026-02-12", "accounts": 42},
            ...
        ]
    }
"""
from __future__ import annotations

from typing import Any, Dict, Optional

import requests

USER_AGENT = "valtik-domain-exposure-report/0.1"


class ComboListError(Exception):
    """Raised when a combo-list provider returns an unexpected response."""


def fetch_combo_lists(
    domain: str,
    api_url: str,
    api_key: Optional[str] = None,
    session: Optional[requests.Session] = None,
    timeout: float = 45.0,
) -> Dict[str, Any]:
    sess = session or requests.Session()
    headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    resp = sess.get(
        api_url,
        headers=headers,
        params={"domain": domain},
        timeout=timeout,
    )
    if resp.status_code >= 400:
        raise ComboListError(
            f"Combo-list provider returned {resp.status_code}: {resp.text[:200]}"
        )
    try:
        data = resp.json()
    except ValueError as exc:
        raise ComboListError(f"Combo-list provider returned invalid JSON: {exc}") from exc
    return _normalize(data)


def _normalize(data: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "lists": int(data.get("lists", 0)),
        "freshest": data.get("freshest", ""),
        "records": list(data.get("records", [])),
    }


def empty() -> Dict[str, Any]:
    return {"lists": 0, "freshest": "", "records": []}
