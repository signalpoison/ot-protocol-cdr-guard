"""Interactive demo console: attack buttons, live flow, file upload and before/after views.

DEMO ONLY. This one process can act on the OT side and read both sides so an audience
can see what happened. A real deployment would never have such a screen. It listens on
this computer only.

    python run_local.py --portal      then open http://localhost:8502
"""
import asyncio
import base64
import io
import json
import os
import struct
import threading
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlsplit

from guard.modbus import ProtocolError, frame, read_frame
from guard.policy import data_dir, load_policy
from guard.rx import safe_name
from sim.samples import all_samples

STATIC = Path(__file__).resolve().parent / "static"
PAGES = {"/": ("index.html", "text/html"), "/app.js": ("app.js", "text/javascript"),
         "/style.css": ("style.css", "text/css")}
SAMPLES = {
    "csv": "01_historian_export.csv", "pdf": "02_maintenance_report.pdf", "bundle": "03_shift_bundle.zip",
    "locked": "04_password_protected.zip", "bomb": "05_zip_bomb.zip", "traversal": "06_path_traversal.zip",
    "plc": "07_unapproved_plc_project.acd",
}
# (label, PDU). All go to the read only gate on the OT side.
MODBUS = {
    "read": ("Read holding registers", struct.pack(">BHH", 3, 0, 3)),
    "write": ("Write turbine rpm = 9999", struct.pack(">BHH", 6, 0, 9999)),
    "probe": ("Ask for device identification", bytes([43, 14, 1, 0])),
    "range": ("Read outside the allowed range", struct.pack(">BHH", 3, 100, 10)),
    "smuggle": ("Read with extra hidden bytes", struct.pack(">BHH", 3, 0, 1) + b"EXTRA"),
}
EXCEPTIONS = {1: "illegal function", 2: "address not allowed", 3: "illegal value", 11: "PLC unreachable"}
PDF_LOCK = threading.Lock()  # pdfium is not thread safe


class BadRequest(Exception):
    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.status = status


def records(path: Path) -> list[dict]:
    if not path.exists():
        return []
    out = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        try:
            out.append(json.loads(line))
        except ValueError:
            pass  # a line still being written
    return out


def reasons(receipt: dict) -> list[str]:
    out = []
    for item in receipt.get("items", []):
        why = item.get("reason") or ", ".join(item.get("notes", []))
        out.append(f"{item['file']}: {item['verdict']}" + (f" ({why})" if why else ""))
    return out


def receipts() -> list[dict]:
    found = []
    for path in sorted((data_dir() / "idmz" / "receipts").glob("*.json"), reverse=True):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        found.append({"id": path.name[:-5], "file": data["file"], "verdict": data["verdict"],
                      "reasons": reasons(data), "original_sha256": data["original_sha256"],
                      "released_sha256": data["released_sha256"]})
    return found


def state() -> dict:
    base = data_dir()
    logs = {zone: records(base / zone / "audit" / "events.jsonl") for zone in ("ot", "idmz")}
    delivered = records(base / "it" / "telemetry.jsonl")
    latest = {r["tag"]: r["value"] for r in delivered}
    files = receipts()

    def count(zone, kind):
        return sum(e["event_type"] == kind for e in logs[zone])

    return {
        "counts": {
            "delivered": len(delivered),
            "modbus_blocked": count("ot", "MODBUS_REQUEST_BLOCKED"),
            "values_rejected": count("idmz", "TELEMETRY_REJECTED"),
            "files_blocked": sum(f["verdict"] == "BLOCKED" for f in files),
            "files_released": sum(f["verdict"] != "BLOCKED" for f in files),
        },
        "latest": latest,
        "files": files[:200],
        "logs": {zone: events[-60:][::-1] for zone, events in logs.items()},
        "alerts": {zone: [e for e in events if e["severity"] != "INFO"][-40:][::-1]
                   for zone, events in logs.items()},
    }


def rules() -> dict:
    policy = load_policy()
    return {"modbus": policy["modbus"], "opcua": policy["opcua"], "files": policy["files"],
            "delivery": policy["delivery"]}


def preview(name: str, data: bytes) -> list[dict]:
    """Describe content as inert text. Original PDFs are never parsed or rendered here."""
    lower = name.lower()
    if lower.endswith(".zip"):
        parts = []
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as archive:
                for info in archive.infolist()[:20]:
                    locked = bool(info.flag_bits & 1)
                    title = f"{info.filename[:120]}   {info.file_size:,} bytes" + (" (encrypted)" if locked else "")
                    text = None
                    if not locked and info.filename.lower().endswith((".csv", ".txt", ".json")):
                        with archive.open(info) as handle:
                            text = handle.read(600).decode("utf-8", "replace")
                    parts.append({"title": title, "text": text})
        except Exception as exc:
            parts.append({"title": f"Archive cannot be listed: {type(exc).__name__}", "text": None})
        return parts
    if lower.endswith(".pdf"):
        markers = [m.decode() for m in (b"/OpenAction", b"/JavaScript", b"/Launch", b"/EmbeddedFile", b"/URI")
                   if m in data]
        return [{"title": f"{len(data):,} bytes",
                 "text": "Plain text markers found: " + (", ".join(markers) or "none")}]
    return [{"title": f"{len(data):,} bytes", "text": data[:1500].decode("utf-8", "replace")}]


def compare(file_id: str) -> dict:
    receipt = next((r for r in receipts() if r["id"] == file_id), None)  # only ids that already exist
    if receipt is None:
        raise BadRequest("unknown file", 404)
    base = data_dir() / "idmz"
    original = (base / "originals" / receipt["id"]).read_bytes()
    result = {**receipt, "before": preview(receipt["file"], original), "after": None, "image": None}
    released = base / "outbox" / receipt["id"]
    if receipt["verdict"] != "BLOCKED" and released.exists():
        data = released.read_bytes()
        result["after"] = preview(receipt["file"], data)
        if receipt["file"].lower().endswith(".pdf"):  # only the rebuilt, image only PDF is rendered
            import pypdfium2 as pdfium

            with PDF_LOCK:
                image = pdfium.PdfDocument(data)[0].render(scale=0.8).to_pil()
            buffer = io.BytesIO()
            image.save(buffer, "PNG")
            result["image"] = "data:image/png;base64," + base64.b64encode(buffer.getvalue()).decode()
    return result


async def ask(host: str, port: int, pdu: bytes) -> bytes:
    reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), 3)
    try:
        writer.write(frame(1, 1, pdu))
        await writer.drain()
        return (await asyncio.wait_for(read_frame(reader), 5))[2]
    finally:
        writer.close()


def modbus(name: str) -> dict:
    label, pdu = MODBUS[name]
    gate = (os.environ.get("GATE_HOST", "127.0.0.1"), int(os.environ.get("GATE_PORT", "5020")))

    async def run():
        reply = await ask(*gate, pdu)
        check = await ask(*gate, struct.pack(">BHH", 3, 0, 1))
        return reply, check

    reply, check = asyncio.run(run())
    blocked = bool(reply[0] & 0x80)
    rpm = struct.unpack(">H", check[2:])[0] if not check[0] & 0x80 else None
    return {"label": label, "blocked": blocked,
            "reason": EXCEPTIONS.get(reply[1], str(reply[1])) if blocked else None, "rpm": rpm}


def abnormal() -> dict:
    """Something already inside OT writes 9999 straight to the simulated PLC, bypassing the gate."""
    plc = (os.environ.get("PLC_HOST", "127.0.0.1"), int(os.environ.get("PLC_PORT", "5021")))
    asyncio.run(ask(*plc, struct.pack(">BHH", 6, 0, 9999)))
    return {"label": "Direct write of 9999 to the PLC, inside OT"}


def drop(name: str, data: bytes) -> dict:
    folder = data_dir() / "ot" / "drop"
    folder.mkdir(parents=True, exist_ok=True)
    temp = folder / f".{name}.part"
    temp.write_bytes(data)
    temp.replace(folder / name)
    return {"file": name}


class Handler(BaseHTTPRequestHandler):
    timeout = 20

    def reply(self, status: int, body: bytes, kind: str):
        self.send_response(status)
        self.send_header("Content-Type", kind + "; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Content-Security-Policy",
                         "default-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'")
        self.end_headers()
        self.wfile.write(body)

    def json(self, value, status: int = 200):
        self.reply(status, json.dumps(value, default=str).encode(), "application/json")

    def check_host(self):
        """Refuse requests addressed to any other name (stops DNS rebinding from a web page)."""
        port = self.server.server_address[1]
        if self.headers.get("Host") not in (f"127.0.0.1:{port}", f"localhost:{port}"):
            raise BadRequest("open this page as http://localhost or http://127.0.0.1", 403)

    def guarded(self, action):
        try:
            self.check_host()
            action()
        except BadRequest as exc:
            self.json({"error": str(exc)}, exc.status)
        except (OSError, TimeoutError, asyncio.IncompleteReadError, ProtocolError) as exc:
            self.json({"error": f"demo service not reachable ({type(exc).__name__})"}, 502)

    def do_GET(self):
        def action():
            url = urlsplit(self.path)
            if url.path in PAGES:
                name, kind = PAGES[url.path]
                self.reply(200, (STATIC / name).read_bytes(), kind)
            elif url.path == "/api/state":
                self.json(state())
            elif url.path == "/api/rules":
                self.json(rules())
            elif url.path == "/api/file":
                self.json(compare(parse_qs(url.query).get("id", [""])[0]))
            else:
                raise BadRequest("not found", 404)

        self.guarded(action)

    def body(self, limit: int) -> bytes:
        try:
            length = int(self.headers.get("Content-Length", ""))
        except ValueError as exc:
            raise BadRequest("length required", 411) from exc
        if not 0 <= length <= limit:
            raise BadRequest(f"too large. The limit is {limit:,} bytes", 413)
        data = self.rfile.read(length)
        if len(data) != length:
            raise BadRequest("incomplete upload")
        return data

    def do_POST(self):
        def action():
            # A web page from another site cannot add this header without permission we never give.
            if self.headers.get("X-Demo-Portal") != "1":
                raise BadRequest("request not from the demo page", 403)
            origin = self.headers.get("Origin")
            if origin and origin != f"http://{self.headers.get('Host')}":
                raise BadRequest("wrong origin", 403)
            path = urlsplit(self.path).path
            kind, _, name = path.removeprefix("/api/").partition("/")
            if kind == "modbus" and name in MODBUS:
                self.json(modbus(name))
            elif kind == "abnormal" and not name:
                self.json(abnormal())
            elif kind == "sample" and name in SAMPLES:
                self.json(drop(SAMPLES[name], all_samples()[SAMPLES[name]]))
            elif path == "/api/upload":
                limit = load_policy()["files"]["max_input_bytes"]
                filename = safe_name(unquote(self.headers.get("X-Filename", "")))
                self.json(drop(filename, self.body(limit)))
            else:
                raise BadRequest("unknown action", 404)

        self.guarded(action)

    def log_message(self, *args):
        pass


def make_server(port: int | None = None) -> ThreadingHTTPServer:
    port = int(os.environ.get("PORTAL_PORT", "8502")) if port is None else port
    return ThreadingHTTPServer(("127.0.0.1", port), Handler)


if __name__ == "__main__":
    make_server().serve_forever()
