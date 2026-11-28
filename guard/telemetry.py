"""IT side schema rebuild plus a disk backed buffer with replay."""
import json
import math
import sqlite3
from datetime import datetime

FIELDS = {"source", "tag", "value", "timestamp"}


class Rejected(Exception):
    pass


def rebuild(raw: bytes, policy: dict) -> dict:
    """Return a NEW record containing only validated fields, or raise Rejected."""
    try:
        message = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise Rejected("not valid JSON") from exc
    if not isinstance(message, dict) or set(message) != FIELDS:
        raise Rejected("unexpected or missing fields")
    source, tag, value, stamp = (message[k] for k in ("source", "tag", "value", "timestamp"))
    specs = {"modbus": policy["modbus"]["registers"], "opcua": policy["opcua"]["nodes"]}
    if source not in ("modbus", "opcua"):
        raise Rejected("unknown source")
    spec = next((s for s in specs[source] if s["tag"] == tag), None)
    if spec is None:
        raise Rejected("unknown tag")
    if (isinstance(value, bool) or not isinstance(value, (int, float))
            or (isinstance(value, float) and not math.isfinite(value))):
        raise Rejected(f"{tag}: value is not a finite number")
    if spec.get("type") == "uint16" and not isinstance(value, int):
        raise Rejected(f"{tag}: expected an integer")
    if not spec["min"] <= value <= spec["max"]:
        raise Rejected(f"{tag}: {value} outside {spec['min']} to {spec['max']}")
    try:
        parsed = datetime.fromisoformat(stamp)
    except (TypeError, ValueError) as exc:
        raise Rejected("bad timestamp") from exc
    return {"source": source, "tag": tag, "value": value, "timestamp": parsed.isoformat()}


class Buffer:
    def __init__(self, path, max_rows: int):
        self.max_rows = max_rows
        self.db = sqlite3.connect(path, timeout=10)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("CREATE TABLE IF NOT EXISTS outbox (id INTEGER PRIMARY KEY AUTOINCREMENT, body TEXT)")
        self.db.commit()

    def add(self, record: dict) -> int:
        """Store a record. Returns how many old rows were discarded to respect the cap."""
        with self.db:
            self.db.execute("INSERT INTO outbox (body) VALUES (?)", (json.dumps(record),))
            excess = self.count() - self.max_rows
            if excess > 0:
                self.db.execute("DELETE FROM outbox WHERE id IN (SELECT id FROM outbox ORDER BY id LIMIT ?)", (excess,))
        return max(excess, 0)

    def oldest(self, limit: int = 50):
        return self.db.execute("SELECT id, body FROM outbox ORDER BY id LIMIT ?", (limit,)).fetchall()

    def delete(self, row_id: int):
        with self.db:
            self.db.execute("DELETE FROM outbox WHERE id = ?", (row_id,))

    def count(self) -> int:
        return self.db.execute("SELECT COUNT(*) FROM outbox").fetchone()[0]
