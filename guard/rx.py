"""IT side connector: reassembly, telemetry rebuild and delivery, hot folder CDR."""
import json
import os
import re
import socket
import threading
import time
import urllib.request
from pathlib import Path

from . import audit, diode
from .cdr.engine import sha256
from .cdr.worker import run_isolated
from .policy import data_dir, load_policy
from .telemetry import Buffer, Rejected, rebuild

audit_event = audit.writer("idmz")


def folders() -> dict[str, Path]:
    base = data_dir() / "idmz"
    paths = {n: base / n for n in ("inbox", "outbox", "quarantine", "receipts", "originals")}
    for path in paths.values():
        path.mkdir(parents=True, exist_ok=True)
    return paths


def safe_name(name: str) -> str:
    base = name.replace("\\", "/").rsplit("/", 1)[-1]
    base = re.sub(r"[^A-Za-z0-9._ \-]", "_", base).strip(". ")[-120:].strip(". ")
    return base or "unnamed"


def write_atomic(path: Path, data: bytes):
    temp = path.with_name("." + path.name + ".part")
    temp.write_bytes(data)
    os.replace(temp, path)


def handle_file(path: Path, policy: dict) -> dict:
    """Process one inbox file into outbox and/or quarantine and write a receipt."""
    dirs = folders()
    name = path.name.split("__", 1)[-1]
    data = path.read_bytes()
    result = run_isolated(name, data, policy["files"])
    released = result.data is not None
    verdict = "BLOCKED" if not released else ("RELEASED_WITH_REMOVALS" if result.dropped else "RELEASED")
    receipt = {"file": name, "verdict": verdict, "original_sha256": sha256(data),
               "released_sha256": sha256(result.data) if released else None, "items": result.entries}
    # Keep every original on the guard so the demo can compare before and after.
    write_atomic(dirs["originals"] / path.name, data)
    if released:
        write_atomic(dirs["outbox"] / path.name, result.data)
    if verdict != "RELEASED":
        write_atomic(dirs["quarantine"] / path.name, data)
    write_atomic(dirs["receipts"] / (path.name + ".json"), json.dumps(receipt, indent=2).encode())
    severity = {"RELEASED": "INFO", "RELEASED_WITH_REMOVALS": "WARNING", "BLOCKED": "HIGH"}[verdict]
    audit_event("FILE_CDR", verdict, severity, stored_as=path.name, **receipt)
    path.unlink()
    return receipt


def file_loop(policy: dict):
    inbox = folders()["inbox"]
    while True:
        for path in sorted(inbox.iterdir()):
            if path.is_file() and not path.name.startswith("."):
                try:
                    handle_file(path, policy)
                except Exception as exc:  # keep the pipeline alive; the file stays in the inbox
                    audit_event("FILE_PIPELINE_ERROR", "RETRY", "HIGH", file=path.name, reason=repr(exc))
        time.sleep(0.5)


def deliver(buffer: Buffer, url: str) -> int:
    """Send buffered records in order. Stop at the first failure and replay later."""
    sent = 0
    for row_id, body in buffer.oldest():
        request = urllib.request.Request(url, body.encode(), {"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(request, timeout=2):
                pass
        except OSError:
            break
        buffer.delete(row_id)
        sent += 1
    return sent


def delivery_loop(db_path: Path, max_rows: int, url: str):
    """Runs in its own thread so a slow receiver never stalls the link reader."""
    buffer = Buffer(db_path, max_rows)
    link_up = True
    while True:
        waiting = buffer.count()
        if waiting:
            sent = deliver(buffer, url)
            if not sent and link_up:
                audit_event("IT_RECEIVER_DOWN", "BUFFERING", "WARNING", waiting=waiting)
                link_up = False
            elif sent and not link_up:
                audit_event("IT_RECEIVER_BACK", "REPLAYING", waiting=waiting)
                link_up = True
        time.sleep(0.2 if link_up else 2)


def accept(kind: int, name: str, payload: bytes, dirs: dict, buffer: Buffer, policy: dict):
    """Route one reassembled object: files to the inbox, telemetry to the buffer."""
    if kind == diode.FILE:
        write_atomic(dirs["inbox"] / f"{time.time_ns()}__{safe_name(name)}", payload)
        return
    try:
        record = rebuild(payload, policy)
    except Rejected as exc:
        audit_event("TELEMETRY_REJECTED", "DROPPED", "HIGH", reason=str(exc)[:200])
        return
    dropped = buffer.add(record)
    audit_event("TELEMETRY_REBUILT", "BUFFERED", **record)
    if dropped:
        audit_event("BUFFER_FULL", "OLDEST_DISCARDED", "HIGH", rows=dropped)


def main():
    policy = load_policy()
    dirs = folders()
    url = os.environ.get("IT_URL", "http://127.0.0.1:8088/telemetry")
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 * 1024 * 1024)
    sock.bind((os.environ.get("RX_BIND", "127.0.0.1"), int(os.environ.get("RX_PORT", "9999"))))
    sock.settimeout(0.5)
    db_path = data_dir() / "idmz" / "buffer.db"
    max_rows = policy["delivery"]["max_buffer_rows"]
    buffer = Buffer(db_path, max_rows)
    assembler = diode.Reassembler(policy["files"]["max_input_bytes"])
    threading.Thread(target=file_loop, args=(policy,), daemon=True).start()
    threading.Thread(target=delivery_loop, args=(db_path, max_rows, url), daemon=True).start()
    audit_event("RX_STARTED", "LISTENING")

    while True:
        try:
            done = assembler.feed(sock.recv(65535))
        except TimeoutError:
            done = None
        if done:
            try:
                accept(*done, dirs, buffer, policy)
            except Exception as exc:  # one bad object must never stop the link reader
                audit_event("LINK_OBJECT_ERROR", "DROPPED", "HIGH", reason=repr(exc))
        for name, got, total in assembler.expire():
            audit_event("TRANSFER_INCOMPLETE", "DISCARDED", "HIGH", file=name, received=got, expected=total)


if __name__ == "__main__":
    main()
