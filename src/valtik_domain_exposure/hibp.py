"""HIBP API wrappers.

Reference: https://haveibeenpwned.com/API/v3

The domain search endpoint requires a paid API key + domain verification.
This module wraps the two endpoints we need:

    GET /api/v3/breeches                 -> metadata for all known breaches
    GET /api/v3/breacheddomain/{domain}  -> accounts on your domain by breach
    GET /api/v3/breach/{name}            -> single-breach metadata
    GET /api/v3/pasteaccount/{email}     -> per-email paste data
"""
from __future__ import annotations

import time
from typing import Any, Dict, List, Optional

import requests

HIBP_BASE = "https://haveibeenpwned.com/api/v3"
USER_AGENT = "valtik-domain-exposure-report/0.1 (+https://github.com/TreRB/domain-exposure-report)"


class HIBPError(Exception):
    """Raised on HIBP API errors."""


class HIBPClient:
    """Thin HIBP v3 client.

    Parameters
    ----------
    api_key:
        hibp-api-key header value. Required for any endpoint except /breaches.
    session:
        Optional ``requests.Session`` — injected for tests.
    timeout:
        Per-request timeout (seconds).
    rate_limit_sleep:
        Seconds to sleep between requests to respect rate limits.
    """

    def __init__(
        self,
        api_key: Optional[str] = None,
        session: Optional[requests.Session] = None,
        timeout: float = 30.0,
        rate_limit_sleep: float = 1.6,
    ) -> None:
        self.api_key = api_key
        self.timeout = timeout
        self.rate_limit_sleep = rate_limit_sleep
        self.session = session or requests.Session()

    # ------------------------------------------------------------------ helpers
    def _headers(self) -> Dict[str, str]:
        headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
        if self.api_key:
            headers["hibp-api-key"] = self.api_key
        return headers

    def _get(self, path: str, params: Optional[Dict[str, Any]] = None) -> Any:
        url = f"{HIBP_BASE}{path}"
        resp = self.session.get(
            url,
            headers=self._headers(),
            params=params,
            timeout=self.timeout,
        )
        # HIBP returns 404 for "no content" on many endpoints — that's fine.
        if resp.status_code == 404:
            return None
        if resp.status_code == 401:
            raise HIBPError("401 Unauthorized — check your HIBP API key.")
        if resp.status_code == 403:
            raise HIBPError(
                "403 Forbidden — your key is not authorized for this domain. "
                "HIBP requires domain ownership verification for /breacheddomain."
            )
        if resp.status_code == 429:
            raise HIBPError("429 Too Many Requests — back off and retry.")
        if resp.status_code >= 400:
            raise HIBPError(f"HIBP error {resp.status_code}: {resp.text[:200]}")
        # Rate limit courtesy sleep
        if self.rate_limit_sleep:
            time.sleep(self.rate_limit_sleep)
        try:
            return resp.json()
        except ValueError as exc:
            raise HIBPError(f"Invalid JSON from HIBP: {exc}") from exc

    # -------------------------------------------------------------- public API
    def all_breaches(self) -> List[Dict[str, Any]]:
        """Return metadata for every known breach (no auth required)."""
        data = self._get("/breaches")
        return data or []

    def breached_domain(self, domain: str) -> Dict[str, List[str]]:
        """Return ``{alias: [BreachName, ...]}`` for a verified domain.

        Requires a paid HIBP subscription and the domain ownership check.
        """
        if not self.api_key:
            raise HIBPError("HIBP API key required for domain search.")
        data = self._get(f"/breacheddomain/{domain.lower().strip()}")
        return data or {}

    def breach(self, name: str) -> Optional[Dict[str, Any]]:
        """Return a single breach record (public, no auth required)."""
        return self._get(f"/breach/{name}")

    def paste_account(self, email: str) -> List[Dict[str, Any]]:
        """Return paste records containing ``email``. Requires API key."""
        if not self.api_key:
            raise HIBPError("HIBP API key required for paste account search.")
        data = self._get(f"/pasteaccount/{email}")
        return data or []


# --------------------------------------------------------------------- helpers
def pivot_to_per_breach(
    accounts: Dict[str, List[str]],
    breach_metadata: Dict[str, Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """Pivot HIBP's ``{alias: [breach, ...]}`` into per-breach rollups.

    Parameters
    ----------
    accounts:
        Output of :meth:`HIBPClient.breached_domain`.
    breach_metadata:
        Map of breach name -> breach metadata dict (from /breach/{name} or
        the all_breaches list).

    Returns
    -------
    list of dicts with keys:
        name, title, domain, breach_date, added_date, pwn_count,
        data_classes, accounts (list of aliases), account_count,
        description, is_verified, is_sensitive, is_fabricated,
        is_retired, is_spam_list
    """
    per_breach: Dict[str, Dict[str, Any]] = {}
    for alias, breach_names in accounts.items():
        for name in breach_names:
            meta = breach_metadata.get(name, {})
            if name not in per_breach:
                per_breach[name] = {
                    "name": name,
                    "title": meta.get("Title", name),
                    "domain": meta.get("Domain", ""),
                    "breach_date": meta.get("BreachDate", ""),
                    "added_date": meta.get("AddedDate", ""),
                    "pwn_count": meta.get("PwnCount", 0),
                    "data_classes": meta.get("DataClasses", []),
                    "description": meta.get("Description", ""),
                    "is_verified": meta.get("IsVerified", False),
                    "is_sensitive": meta.get("IsSensitive", False),
                    "is_fabricated": meta.get("IsFabricated", False),
                    "is_retired": meta.get("IsRetired", False),
                    "is_spam_list": meta.get("IsSpamList", False),
                    "accounts": [],
                }
            per_breach[name]["accounts"].append(alias)
    for entry in per_breach.values():
        entry["accounts"].sort()
        entry["account_count"] = len(entry["accounts"])
    # Sort newest first
    return sorted(
        per_breach.values(),
        key=lambda b: b.get("breach_date", ""),
        reverse=True,
    )
