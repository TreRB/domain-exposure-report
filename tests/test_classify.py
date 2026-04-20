from datetime import date

from valtik_domain_exposure import classify


def _mk_breach(**kw):
    base = {
        "name": "Test",
        "title": "Test",
        "domain": "example.com",
        "breach_date": "2020-01-01",
        "data_classes": ["Email addresses"],
        "pwn_count": 100,
        "is_sensitive": False,
        "is_spam_list": False,
        "is_retired": False,
        "is_fabricated": False,
        "accounts": ["alice", "bob"],
        "account_count": 2,
    }
    base.update(kw)
    return base


def test_days_since_returns_none_for_empty():
    assert classify.days_since("") is None
    assert classify.days_since("not-a-date") is None


def test_days_since_uses_today():
    assert classify.days_since("2026-04-01", today=date(2026, 4, 11)) == 10


def test_age_bucket_boundaries():
    assert classify.age_bucket(10) == "fresh"
    assert classify.age_bucket(180) == "recent"
    assert classify.age_bucket(719) == "recent"
    assert classify.age_bucket(720) == "old"
    assert classify.age_bucket(None) == "old"


def test_passwords_force_high_risk():
    b = _mk_breach(data_classes=["Email addresses", "Passwords"], breach_date="2010-01-01")
    out = classify.classify_breach(b, today=date(2026, 4, 18))
    assert out["risk"] == "High"
    assert "Passwords" in out["severe_classes"]


def test_fresh_breach_without_passwords_is_high():
    b = _mk_breach(data_classes=["Email addresses"], breach_date="2026-03-20")
    out = classify.classify_breach(b, today=date(2026, 4, 18))
    assert out["risk"] == "High"
    assert out["age_bucket"] == "fresh"


def test_old_email_only_is_low():
    b = _mk_breach(data_classes=["Email addresses"], breach_date="2010-01-01")
    out = classify.classify_breach(b, today=date(2026, 4, 18))
    assert out["risk"] == "Low"


def test_spam_list_with_no_severe_drops_to_low():
    b = _mk_breach(
        data_classes=["Email addresses", "Names"],
        breach_date="2014-01-01",
        is_spam_list=True,
    )
    out = classify.classify_breach(b, today=date(2026, 4, 18))
    assert out["risk"] == "Low"


def test_medium_when_recent_no_passwords():
    b = _mk_breach(data_classes=["Email addresses"], breach_date="2025-01-01")
    out = classify.classify_breach(b, today=date(2026, 4, 18))
    # < 720 days but not < 180 -> recent -> Medium
    assert out["risk"] == "Medium"


def test_summarize_counts(fixture_data):
    names = {n for names in fixture_data["accounts"].values() for n in names}
    meta_map = {e["Name"]: e for e in fixture_data["breaches"]}
    # Inline pivot for test simplicity
    from valtik_domain_exposure.hibp import pivot_to_per_breach
    per_breach = pivot_to_per_breach(fixture_data["accounts"], meta_map)
    classified = classify.classify_all(per_breach, today=date(2026, 4, 18))
    summary = classify.summarize(classified, days_fresh=90, today=date(2026, 4, 18))
    assert summary["total_breaches"] == len(names)
    assert summary["total_exposed_accounts"] == len(fixture_data["accounts"])
    # Collection1 is fresh (2026-02-14)
    assert summary["fresh_breaches"] >= 1
    assert summary["password_breaches"] >= 1
    assert summary["inaction_cost"] in {"Low", "Medium", "High"}


def test_mask_email():
    assert classify.mask_email("abcdefg@example.com") == "ab****@example.com"
    assert classify.mask_email("ab@example.com") == "a*@example.com"
    assert classify.mask_email("plainstring") == "pl****"


def test_sample_accounts_masks_and_limits():
    accts = [f"user{i}@example.com" for i in range(10)]
    out = classify.sample_accounts(accts, limit=3)
    assert len(out) == 3
    assert all("@" in s for s in out)
    assert all(s.startswith("us") for s in out)


def test_recommendations_contain_password_reset_when_passwords_present(fixture_data):
    from valtik_domain_exposure.hibp import pivot_to_per_breach
    meta_map = {e["Name"]: e for e in fixture_data["breaches"]}
    per_breach = pivot_to_per_breach(fixture_data["accounts"], meta_map)
    classified = classify.classify_all(per_breach, today=date(2026, 4, 18))
    summary = classify.summarize(classified, days_fresh=90, today=date(2026, 4, 18))
    recs = classify.recommendations(classified, summary)
    titles = " ".join(r["title"] for r in recs)
    assert "password reset" in titles.lower()
    assert any(r["priority"] == "Critical" for r in recs)


def test_bucket_recommendations_by_priority_ordering():
    recs = [
        {"priority": "Low", "title": "a", "detail": ""},
        {"priority": "Critical", "title": "b", "detail": ""},
        {"priority": "High", "title": "c", "detail": ""},
    ]
    buckets = classify.bucket_recommendations_by_priority(recs)
    assert [p for p, _ in buckets] == ["Critical", "High", "Low"]
