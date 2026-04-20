"""Risk classification for breaches.

Drives the risk column in the report and the recommendation engine.
"""
from __future__ import annotations

from datetime import date, datetime, timezone
from typing import Any, Dict, Iterable, List, Tuple

# Data classes that warrant a "High" risk rating on their own.
HIGH_RISK_DATA_CLASSES = {
    "Passwords",
    "Password hints",
    "Social security numbers",
    "Credit cards",
    "Credit card CVV",
    "Bank account numbers",
    "Partial credit card data",
    "Dates of birth",
    "Government issued IDs",
    "Drivers licenses",
    "Passport numbers",
    "Security questions and answers",
    "Auth tokens",
    "Session tokens",
    "MFA seeds",
}

MEDIUM_RISK_DATA_CLASSES = {
    "Phone numbers",
    "Physical addresses",
    "Employers",
    "Job titles",
    "IP addresses",
    "Usernames",
    "Device information",
    "Geographic locations",
    "Genders",
    "Names",
}


def _parse_breach_date(value: str) -> date | None:
    if not value:
        return None
    try:
        # HIBP uses YYYY-MM-DD for BreachDate
        return datetime.strptime(value[:10], "%Y-%m-%d").date()
    except ValueError:
        return None


def days_since(value: str, *, today: date | None = None) -> int | None:
    """Return integer days since ``value`` (YYYY-MM-DD)."""
    parsed = _parse_breach_date(value)
    if parsed is None:
        return None
    ref = today or datetime.now(timezone.utc).date()
    return (ref - parsed).days


def age_bucket(days: int | None) -> str:
    """Return one of: 'fresh' (<180d), 'recent' (<720d), 'old'."""
    if days is None:
        return "old"
    if days < 180:
        return "fresh"
    if days < 720:
        return "recent"
    return "old"


def classify_breach(
    breach: Dict[str, Any],
    *,
    today: date | None = None,
) -> Dict[str, Any]:
    """Score a single breach.

    Adds the following keys to a copy of ``breach`` and returns it:
        risk          -> "High" | "Medium" | "Low"
        age_days      -> int or None
        age_bucket    -> "fresh" | "recent" | "old"
        risk_reasons  -> list[str]
        severe_classes-> list[str]
    """
    data_classes = list(breach.get("data_classes") or [])
    severe = [c for c in data_classes if c in HIGH_RISK_DATA_CLASSES]
    medium = [c for c in data_classes if c in MEDIUM_RISK_DATA_CLASSES]

    age_days = days_since(breach.get("breach_date", ""), today=today)
    bucket = age_bucket(age_days)

    reasons: List[str] = []
    if severe:
        reasons.append(
            "High-impact data exposed: " + ", ".join(sorted(severe))
        )
    if breach.get("is_sensitive"):
        reasons.append("Breach flagged as sensitive by HIBP.")
    if breach.get("is_spam_list"):
        reasons.append("Data appeared on a spam list (lower sensitivity).")
    if bucket == "fresh":
        reasons.append("Breach is less than 6 months old — credentials likely still valid.")
    elif bucket == "recent":
        reasons.append("Breach is within 24 months — password reuse risk.")
    if not reasons:
        reasons.append("Email addresses only — credential-stuffing risk.")

    # Decide final risk
    if severe:
        risk = "High"
    elif bucket == "fresh":
        risk = "High"
    elif bucket == "recent" or medium:
        risk = "Medium"
    else:
        risk = "Low"

    # Spam-list-only breaches with nothing severe drop a tier.
    if breach.get("is_spam_list") and not severe and bucket == "old":
        risk = "Low"

    out = dict(breach)
    out["risk"] = risk
    out["age_days"] = age_days
    out["age_bucket"] = bucket
    out["risk_reasons"] = reasons
    out["severe_classes"] = severe
    return out


def classify_all(
    breaches: Iterable[Dict[str, Any]],
    *,
    today: date | None = None,
) -> List[Dict[str, Any]]:
    return [classify_breach(b, today=today) for b in breaches]


def summarize(
    classified: List[Dict[str, Any]],
    *,
    days_fresh: int = 90,
    today: date | None = None,
) -> Dict[str, Any]:
    """Roll classified breaches into executive-summary counts."""
    ref = today or datetime.now(timezone.utc).date()
    exposed_accounts: set[str] = set()
    fresh_breaches = 0
    high_risk = 0
    password_exposed = 0
    session_tokens_exposed = 0
    pii_exposed = 0

    for b in classified:
        for alias in b.get("accounts", []):
            exposed_accounts.add(alias.lower())
        days = b.get("age_days")
        if days is not None and days <= days_fresh:
            fresh_breaches += 1
        if b.get("risk") == "High":
            high_risk += 1
        data_classes = set(b.get("data_classes") or [])
        if "Passwords" in data_classes:
            password_exposed += 1
        if "Session tokens" in data_classes or "Auth tokens" in data_classes:
            session_tokens_exposed += 1
        if data_classes & {"Dates of birth", "Social security numbers", "Phone numbers"}:
            pii_exposed += 1

    # Inaction cost signal
    if fresh_breaches >= 3 or session_tokens_exposed > 0 or high_risk >= 3:
        inaction_cost = "High"
    elif fresh_breaches > 0 or high_risk > 0 or password_exposed > 0:
        inaction_cost = "Medium"
    else:
        inaction_cost = "Low"

    # Most severe finding (first High-risk breach sorted newest-first)
    most_severe = next(
        (b for b in classified if b.get("risk") == "High"),
        classified[0] if classified else None,
    )

    return {
        "total_exposed_accounts": len(exposed_accounts),
        "total_breaches": len(classified),
        "fresh_breaches": fresh_breaches,
        "fresh_window_days": days_fresh,
        "high_risk_breaches": high_risk,
        "password_breaches": password_exposed,
        "session_token_breaches": session_tokens_exposed,
        "pii_breaches": pii_exposed,
        "inaction_cost": inaction_cost,
        "most_severe": most_severe,
        "generated_on": ref.isoformat(),
    }


def recommendations(
    classified: List[Dict[str, Any]],
    summary: Dict[str, Any],
    *,
    stealer: Dict[str, Any] | None = None,
    combo: Dict[str, Any] | None = None,
) -> List[Dict[str, str]]:
    """Return a list of ``{priority, title, detail}`` recommendations."""
    recs: List[Dict[str, str]] = []
    pw_accounts = sorted({
        a
        for b in classified
        if "Passwords" in (b.get("data_classes") or [])
        for a in b.get("accounts", [])
    })
    email_only = sorted({
        a
        for b in classified
        if "Passwords" not in (b.get("data_classes") or [])
        for a in b.get("accounts", [])
    })

    if pw_accounts:
        recs.append({
            "priority": "Critical",
            "title": f"Force password reset for {len(pw_accounts)} exposed accounts within 72 hours.",
            "detail": (
                "Passwords for these addresses appear in one or more disclosed breaches. "
                "Assume credential reuse across SaaS, email, and VPN. Invalidate existing "
                "sessions and require MFA re-enrollment."
            ),
        })
    if email_only:
        recs.append({
            "priority": "High",
            "title": f"Flag {len(email_only)} email-only accounts for credential-stuffing monitoring.",
            "detail": (
                "Email addresses were disclosed without passwords. Enable anomalous-login "
                "alerts in your identity provider and monitor for impossible-travel events."
            ),
        })
    if stealer and stealer.get("session_cookies", 0) > 0:
        recs.append({
            "priority": "Critical",
            "title": "Invalidate all active sessions and rotate MFA enrollments.",
            "detail": (
                f"Stealer-log data contains {stealer['session_cookies']} session cookies "
                "for your domain. Session hijack bypasses password + MFA until the session "
                "is revoked. Revoke refresh tokens in your IdP (Okta, Azure AD, Google Workspace)."
            ),
        })
    if stealer and stealer.get("credentials", 0) > 0:
        recs.append({
            "priority": "High",
            "title": f"Review {stealer['credentials']} stealer-log credential records.",
            "detail": (
                "Infostealer malware harvested these credentials from infected endpoints. "
                "Rotate the passwords AND image the source device — the malware likely "
                "collected more than just credentials."
            ),
        })
    if combo and combo.get("lists", 0) > 0:
        recs.append({
            "priority": "Medium",
            "title": f"Address {combo['lists']} combo-list appearances.",
            "detail": (
                "Your domain appears in credential combo-lists circulated in criminal forums. "
                "Credential-stuffing attacks are imminent; enable CAPTCHA + rate limiting on "
                "external-facing login portals."
            ),
        })
    recs.append({
        "priority": "Medium",
        "title": "Enable MFA on every internet-facing SaaS account that supports it.",
        "detail": (
            "Preferred: FIDO2/WebAuthn security keys or platform authenticators. "
            "Acceptable: TOTP. Avoid SMS where possible."
        ),
    })
    recs.append({
        "priority": "Medium",
        "title": "Move shared / reused passwords into an organization-wide password manager.",
        "detail": (
            "1Password, Bitwarden, or Keeper. Disable browser-stored passwords via MDM to "
            "deny infostealers a juicy target."
        ),
    })
    if summary.get("fresh_breaches", 0) > 0:
        recs.append({
            "priority": "High",
            "title": "Schedule recurring dark-web monitoring.",
            "detail": (
                f"{summary['fresh_breaches']} breach(es) in the last {summary['fresh_window_days']} "
                "days indicate ongoing exposure. Recommend monthly re-runs of this report."
            ),
        })
    return recs


def mask_email(email: str) -> str:
    """Return a client-friendly masked form of an email."""
    if "@" not in email:
        return email[:2] + "****"
    local, domain = email.split("@", 1)
    if len(local) <= 2:
        masked_local = local[:1] + "*"
    else:
        masked_local = local[:2] + "****"
    return f"{masked_local}@{domain}"


def sample_accounts(accounts: List[str], limit: int = 5) -> List[str]:
    """Return up to ``limit`` masked accounts for inline display."""
    return [mask_email(a) for a in accounts[:limit]]


def bucket_recommendations_by_priority(
    recs: List[Dict[str, str]],
) -> List[Tuple[str, List[Dict[str, str]]]]:
    order = ["Critical", "High", "Medium", "Low"]
    grouped: Dict[str, List[Dict[str, str]]] = {p: [] for p in order}
    for r in recs:
        grouped.setdefault(r["priority"], []).append(r)
    return [(p, grouped[p]) for p in order if grouped.get(p)]
