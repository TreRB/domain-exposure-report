from datetime import date

from valtik_domain_exposure import classify, render
from valtik_domain_exposure.hibp import pivot_to_per_breach


def _build(fixture_data):
    meta = {e["Name"]: e for e in fixture_data["breaches"]}
    per_breach = pivot_to_per_breach(fixture_data["accounts"], meta)
    classified = classify.classify_all(per_breach, today=date(2026, 4, 18))
    summary = classify.summarize(classified, days_fresh=90, today=date(2026, 4, 18))
    recs = classify.recommendations(classified, summary)
    ctx = render.build_context(
        domain="valtikstudios.com",
        breaches=classified,
        summary=summary,
        recommendations=recs,
        pastes=fixture_data.get("pastes", []),
        stealer=fixture_data.get("stealer"),
        combo=fixture_data.get("combo"),
        brand_name="Valtik Studios",
        client_name="Acme Dental",
    )
    return ctx


def test_render_html_contains_key_sections(fixture_data):
    ctx = _build(fixture_data)
    html = render.render_html(ctx)
    assert "Exposure Report" in html
    assert "Executive Summary" in html
    assert "Detailed Findings" in html
    assert "Recommendations" in html
    assert "Appendix" in html
    # Masked sample
    assert "****" in html
    # Recommendation content
    assert "password reset" in html.lower() or "password" in html.lower()
    # Branding
    assert "Valtik Studios" in html
    assert "Acme Dental" in html


def test_render_html_handles_empty_breaches():
    ctx = render.build_context(
        domain="none.example",
        breaches=[],
        summary={
            "total_exposed_accounts": 0,
            "total_breaches": 0,
            "fresh_breaches": 0,
            "fresh_window_days": 90,
            "high_risk_breaches": 0,
            "password_breaches": 0,
            "session_token_breaches": 0,
            "pii_breaches": 0,
            "inaction_cost": "Low",
            "most_severe": None,
            "generated_on": "2026-04-18",
        },
        recommendations=[
            {"priority": "Medium", "title": "Enable MFA.", "detail": "Use FIDO2."}
        ],
    )
    html = render.render_html(ctx)
    assert "No breach data found" in html


def test_masked_username_helper():
    assert render._mask_username("alice@example.com") == "al****@example.com"
    assert render._mask_username("ab@example.com") == "a*@example.com"
    assert render._mask_username("nodomain") == "no****"
