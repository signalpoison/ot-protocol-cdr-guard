import pytest

from guard.policy import load_policy


@pytest.fixture
def policy(tmp_path, monkeypatch):
    monkeypatch.setenv("GUARD_DATA", str(tmp_path))
    return load_policy()
