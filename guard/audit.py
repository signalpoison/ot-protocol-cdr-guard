"""One JSON object per line, to stdout and to a file a SIEM agent can tail."""
import json
from datetime import datetime, timezone

from .policy import data_dir


def emit(event_type: str, action: str, severity: str = "INFO", **details) -> dict:
    event = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "event_type": event_type,
        "action": action,
        "severity": severity,
        "details": details,
    }
    line = json.dumps(event, default=str)
    print(line, flush=True)
    path = data_dir() / "audit" / "events.jsonl"
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a", encoding="utf-8") as fh:
        fh.write(line + "\n")
    return event
