import json
from pathlib import Path

import pytest

FIXTURE_PATH = Path(__file__).parent / "fixtures" / "mock-hibp-response.json"


@pytest.fixture
def fixture_data():
    with open(FIXTURE_PATH, "r", encoding="utf-8") as f:
        return json.load(f)


@pytest.fixture
def fixture_path():
    return str(FIXTURE_PATH)
