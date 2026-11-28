import os
from pathlib import Path

import yaml

DEFAULT = Path(__file__).resolve().parent.parent / "config" / "policy.yaml"


def load_policy(path: str | None = None) -> dict:
    with open(path or os.environ.get("GUARD_POLICY") or DEFAULT, encoding="utf-8") as fh:
        return yaml.safe_load(fh)


def data_dir() -> Path:
    path = Path(os.environ.get("GUARD_DATA", "data")).resolve()
    path.mkdir(parents=True, exist_ok=True)
    return path
