import json

import pytest
import requests

from valtik_domain_exposure import hibp


class _FakeResp:
    def __init__(self, status_code=200, payload=None, text=""):
        self.status_code = status_code
        self._payload = payload
        self.text = text or (json.dumps(payload) if payload is not None else "")

    def json(self):
        if self._payload is None:
            raise ValueError("no json")
        return self._payload


class _FakeSession:
    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []

    def get(self, url, **kwargs):
        self.calls.append((url, kwargs))
        return self.responses.pop(0)


def test_breached_domain_requires_key():
    client = hibp.HIBPClient(api_key=None)
    with pytest.raises(hibp.HIBPError):
        client.breached_domain("example.com")


def test_breached_domain_happy_path():
    sess = _FakeSession([_FakeResp(200, {"alice": ["LinkedIn"], "bob": ["Dropbox"]})])
    client = hibp.HIBPClient(api_key="key", session=sess, rate_limit_sleep=0)
    accounts = client.breached_domain("example.com")
    assert accounts == {"alice": ["LinkedIn"], "bob": ["Dropbox"]}
    url, kwargs = sess.calls[0]
    assert url.endswith("/breacheddomain/example.com")
    assert kwargs["headers"]["hibp-api-key"] == "key"


def test_breached_domain_forbidden():
    sess = _FakeSession([_FakeResp(403, text="nope")])
    client = hibp.HIBPClient(api_key="k", session=sess, rate_limit_sleep=0)
    with pytest.raises(hibp.HIBPError, match="Forbidden"):
        client.breached_domain("example.com")


def test_breach_404_returns_none():
    sess = _FakeSession([_FakeResp(404)])
    client = hibp.HIBPClient(api_key="k", session=sess, rate_limit_sleep=0)
    assert client.breach("Nope") is None


def test_pivot_to_per_breach_shapes_correctly():
    accounts = {
        "alice": ["LinkedIn", "Dropbox"],
        "bob": ["LinkedIn"],
    }
    meta = {
        "LinkedIn": {
            "Title": "LinkedIn",
            "Domain": "linkedin.com",
            "BreachDate": "2012-05-05",
            "AddedDate": "2016-05-21T00:00:00Z",
            "PwnCount": 164611595,
            "DataClasses": ["Email addresses", "Passwords"],
            "Description": "",
            "IsVerified": True,
            "IsSensitive": False,
            "IsFabricated": False,
            "IsRetired": False,
            "IsSpamList": False,
        },
        "Dropbox": {
            "Title": "Dropbox",
            "Domain": "dropbox.com",
            "BreachDate": "2012-07-01",
            "AddedDate": "",
            "PwnCount": 68648009,
            "DataClasses": ["Email addresses", "Passwords"],
            "Description": "",
        },
    }
    result = hibp.pivot_to_per_breach(accounts, meta)
    assert len(result) == 2
    linkedin = next(r for r in result if r["name"] == "LinkedIn")
    assert linkedin["account_count"] == 2
    assert linkedin["accounts"] == ["alice", "bob"]
    # Sorted newest first
    assert result[0]["breach_date"] >= result[1]["breach_date"]
