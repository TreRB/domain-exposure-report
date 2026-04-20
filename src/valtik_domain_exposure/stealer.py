"""Optional stealer-log search plugin.

This module deliberately does NOT ship with a provider-specific implementation;
supplying stealer-log data usually requires a paid third-party API key
(SpyCloud, Hudson Rock, IntelX, etc.). Bring your own endpoint.

Expected provider response (JSON):

    {
        "credentials": 12,
        "session_cookies": 3,
        "unique_endpoints": 5,
        "records": [
            {
                "endpoint": "https://login.example.com",
                "username": "alice@example.com",
                "infection_date": "2026-03-01",
                "malware_family": "RedLine",
                "has_session": true
            },
            ...
        ]
    }

If you run without ``--stealer-api`` the section is simply omitted from the report.
"""
from __future__ import annotations

from typing import Any, Dict, Optional

import requests

USER_AGENT = "valtik-domain-exposure-report/0.1"


class StealerLogError(Exception):
    """Raised when a stealer-log provider returns an unexpected response."""


def fetch_stealer_logs(
    domain: str,
    api_url: str,
    api_key: Optional[str] = None,
    session: Optional[requests.Session] = None,
    timeout: float = 45.0,
) -> Dict[str, Any]:
    """Fetch stealer-log counts for ``domain`` from a user-supplied API.

    The provider URL is called as ``GET {api_url}?domain={domain}`` and the
    response is expected to match the shape documented at the top of this file.
    """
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
        raise StealerLogError(
            f"Stealer provider returned {resp.status_code}: {resp.text[:200]}"
        )
    try:
        data = resp.json()
    except ValueError as exc:
        raise StealerLogError(f"Stealer provider returned invalid JSON: {exc}") from exc
    return _normalize(data)


def _normalize(data: Dict[str, Any]) -> Dict[str, Any]:
    """Coerce a provider response into the internal shape used by the renderer."""
    return {
        "credentials": int(data.get("credentials", 0)),
        "session_cookies": int(data.get("session_cookies", 0)),
        "unique_endpoints": int(data.get("unique_endpoints", 0)),
        "records": list(data.get("records", [])),
    }


def empty() -> Dict[str, Any]:
    return {
        "credentials": 0,
        "session_cookies": 0,
        "unique_endpoints": 0,
        "records": [],
    }
