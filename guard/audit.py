"""One JSON object per line, to stdout and to a file a SIEM agent can tail.

Each side keeps its own log. "ot" events are written under the OT folder and "idmz"
events under the IT side guard folder. Nothing in this module carries one to the other.
"""
import json
from datetime import datetime, timezone
from functools import partial

from .policy import data_dir

ZONES = ("ot", "idmz")


def emit(zone: str, event_type: str, action: str, severity: str = "INFO", /, **details) -> dict:
    if zone not in ZONES:
        raise ValueError(f"unknown audit zone: {zone}")
    event = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "zone": zone,
        "event_type": event_type,
        "action": action,
        "severity": severity,
        "details": details,
    }
    line = json.dumps(event, default=str)
    print(line, flush=True)
    path = data_dir() / zone / "audit" / "events.jsonl"
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a", encoding="utf-8") as fh:
        fh.write(line + "\n")
    return event


def writer(zone: str):
    """Return an emit function bound to one zone."""
    return partial(emit, zone)
