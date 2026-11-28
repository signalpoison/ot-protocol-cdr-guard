"""Read only demo dashboard. Run through run_local.py --ui or Docker."""
import io
import json
import os
import zipfile
from pathlib import Path

import pandas as pd
import streamlit as st

DATA = Path(os.environ.get("GUARD_DATA", "data"))
ZONE_NAMES = {"ot": "OT", "idmz": "IT guard"}
st.set_page_config(page_title="OT to IT CDR Guard", layout="wide")


def lines(path: Path, limit: int = 5000) -> list[dict]:
    if not path.exists():
        return []
    out = []
    for line in path.read_text(encoding="utf-8").splitlines()[-limit:]:
        try:
            out.append(json.loads(line))
        except ValueError:
            pass  # a line still being written
    return out


def preview(name: str, data: bytes):
    """Show content as inert text. Original PDFs are never rendered here."""
    lower = name.lower()
    if lower.endswith(".zip"):
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as archive:
                for info in archive.infolist()[:20]:
                    locked = " (encrypted)" if info.flag_bits & 1 else ""
                    st.text(f"{info.filename}   {info.file_size:,} bytes{locked}")
                    if info.filename.lower().endswith((".csv", ".txt")) and not locked:
                        with archive.open(info) as handle:
                            st.code(handle.read(600).decode("utf-8", "replace"), language=None)
        except Exception as exc:
            st.text(f"Archive cannot be listed: {type(exc).__name__}")
    elif lower.endswith(".pdf"):
        markers = [m for m in (b"/OpenAction", b"/JavaScript", b"/Launch", b"/EmbeddedFile", b"/URI") if m in data]
        st.text(f"{len(data):,} bytes")
        st.text("Plain text markers found: " + (", ".join(m.decode() for m in markers) or "none"))
    else:
        st.code(data[:1500].decode("utf-8", "replace"), language=None)


@st.fragment(run_every=3)
def live():
    # Demo viewer only: it reads each side's own log and merges them on screen.
    events = sorted((e for zone in ("ot", "idmz") for e in lines(DATA / zone / "audit" / "events.jsonl")),
                    key=lambda e: e["timestamp"])
    delivered = lines(DATA / "it" / "telemetry.jsonl")
    receipts = sorted((DATA / "idmz" / "receipts").glob("*.json"))
    files = [json.loads(p.read_text(encoding="utf-8")) | {"stored": p.name[:-5]} for p in receipts]

    def count(kind):
        return sum(e["event_type"] == kind for e in events)

    boxes = st.columns(5)
    boxes[0].metric("Values delivered to IT", len(delivered))
    boxes[1].metric("Modbus requests blocked", count("MODBUS_REQUEST_BLOCKED"))
    boxes[2].metric("Values rejected", count("TELEMETRY_REJECTED"))
    boxes[3].metric("Files blocked", sum(f["verdict"] == "BLOCKED" for f in files))
    boxes[4].metric("Files released", sum(f["verdict"] != "BLOCKED" for f in files))

    file_tab, telemetry_tab, event_tab = st.tabs(["Files: before and after", "Telemetry", "Security events"])
    with file_tab:
        if not files:
            st.info("No files processed yet.")
        else:
            st.dataframe(pd.DataFrame([{"file": f["file"], "verdict": f["verdict"], "why": "; ".join(
                i.get("reason") or ", ".join(i.get("notes", [])) for i in f["items"]
                if i.get("reason") or i.get("notes"))} for f in files]), hide_index=True, width="stretch")
            index = st.selectbox("Compare a file", range(len(files)), format_func=lambda i: files[i]["file"])
            chosen = files[index]
            before, after = st.columns(2)
            with before:
                st.subheader("Original (stays on guard)")
                preview(chosen["file"], (DATA / "idmz" / "originals" / chosen["stored"]).read_bytes())
            with after:
                st.subheader("Released to IT")
                released = DATA / "idmz" / "outbox" / chosen["stored"]
                if not released.exists():
                    st.error("Nothing released")
                elif chosen["file"].lower().endswith(".pdf"):
                    import pypdfium2 as pdfium

                    st.image(pdfium.PdfDocument(released.read_bytes())[0].render(scale=1).to_pil())
                else:
                    preview(chosen["file"], released.read_bytes())
            with st.expander("Receipt"):
                st.json(chosen)
    with telemetry_tab:
        if delivered:
            frame = pd.DataFrame(delivered[-300:])
            frame["timestamp"] = pd.to_datetime(frame["timestamp"])
            for tag, group in frame.groupby("tag"):
                st.caption(tag)
                st.line_chart(group, x="timestamp", y="value", height=180)
    with event_tab:
        alerts = [e for e in events if e["severity"] != "INFO" and e["event_type"] != "FILE_CDR"]
        st.dataframe(pd.DataFrame([{"time": e["timestamp"][11:19] + " UTC", "zone": ZONE_NAMES.get(e["zone"], e["zone"]),
                                    "severity": e["severity"], "event": e["event_type"], "details": json.dumps(e["details"])}
                                   for e in reversed(alerts[-100:])]), hide_index=True, width="stretch")


st.title("OT to IT Protocol Break and CDR Guard")
st.caption("Proof of concept. The one way link is simulated in software. It is not a hardware data diode.")
st.caption("Demo viewer: it reads the OT, guard and IT folders so you can compare them. "
           "A real deployment would not have one screen with access to both sides.")
live()
