"""Builds harmless test files that imitate risky content. Nothing here executes."""
import io
import zipfile

CSV_DIRTY = (b"timestamp,tag,value\n"
             b"2026-11-27T06:00:00Z,bearing_temp_c,-15.2\n"
             b"2026-11-27T06:00:05Z,note,=HYPERLINK(\"http://example.invalid\")\n"
             b"2026-11-27T06:00:10Z,note,@SUM(1+1)\n")
FAKE_EXE = b"MZ\x90\x00\x03\x00\x00\x00" + b"\x00" * 64 + b"HARMLESS DEMO BYTES"


def make_zip(members: dict[str, bytes]) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in members.items():
            zf.writestr(name, data)
    return out.getvalue()


def mark_encrypted(data: bytes) -> bytes:
    """Set the 'encrypted' flag bit in each zip header, as a password protected zip does."""
    raw = bytearray(data)
    for signature, offset in ((b"PK\x03\x04", 6), (b"PK\x01\x02", 8)):
        position = raw.find(signature)
        while position != -1:
            raw[position + offset] |= 1
            position = raw.find(signature, position + 4)
    return bytes(raw)


def make_pdf(javascript: bool = True) -> bytes:
    """A one page PDF with visible text and, optionally, an open action script."""
    stream = b"BT /F1 18 Tf 60 730 Td (Pump P-101 maintenance report, demo file) Tj ET"
    catalog = b"<< /Type /Catalog /Pages 2 0 R%s >>" % (b" /OpenAction 6 0 R" if javascript else b"")
    objects = [
        catalog,
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Contents 4 0 R "
        b"/Resources << /Font << /F1 5 0 R >> >> >>",
        b"<< /Length %d >>\nstream\n%s\nendstream" % (len(stream), stream),
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
        b"<< /Type /Action /S /JavaScript /JS (app.alert\\('demo'\\);) >>",
    ]
    out = bytearray(b"%PDF-1.7\n")
    offsets = []
    for number, body in enumerate(objects, 1):
        offsets.append(len(out))
        out += b"%d 0 obj\n%s\nendobj\n" % (number, body)
    xref = len(out)
    out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objects) + 1)
    out += b"".join(b"%010d 00000 n \n" % o for o in offsets)
    out += b"trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (len(objects) + 1, xref)
    return bytes(out)


def all_samples() -> dict[str, bytes]:
    return {
        "01_historian_export.csv": CSV_DIRTY,
        "02_maintenance_report.pdf": make_pdf(),
        "03_shift_bundle.zip": make_zip({
            "logs/batch.csv": CSV_DIRTY, "patch.csv": FAKE_EXE,
            "macro_sheet.xlsm": b"PK demo macro workbook", "notes.txt": b"Shift handover\x1b[31m notes\n"}),
        "04_password_protected.zip": mark_encrypted(make_zip({"secret.csv": b"a,b\n1,2\n"})),
        "05_zip_bomb.zip": make_zip({"big.csv": b"0" * (8 * 1024 * 1024)}),
        "06_path_traversal.zip": make_zip({"../../etc/demo.txt": b"demo"}),
        "07_unapproved_plc_project.acd": b"DEMO PLC PROJECT BINARY " * 20,
    }
