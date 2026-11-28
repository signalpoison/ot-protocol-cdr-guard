"""Type specific rebuilders. Each returns new bytes or raises Blocked."""
import csv
import io
import json
import re

TRIGGERS = ("=", "+", "-", "@", "＝", "＋", "－", "＠")
NUMBER = re.compile(r"[+-]?(\d+(\.\d*)?|\.\d+)([eE][+-]?\d+)?", re.ASCII)
CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f‪-‮⁦-⁩]")


class Blocked(Exception):
    pass


def decode(data: bytes) -> str:
    if b"\x00" in data:
        raise Blocked("binary content in a text file")
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise Blocked("not valid UTF-8") from exc


def clean_cell(cell: str) -> tuple[str, bool, bool]:
    """Return (cell, formula_neutralised, control_characters_removed)."""
    cleaned = CONTROL.sub("", cell)
    removed = cleaned != cell
    stripped = cleaned.strip()
    if NUMBER.fullmatch(stripped):  # a plain number such as -15.2 is data, not a formula
        return cleaned, False, removed
    if stripped.startswith(TRIGGERS) or cleaned.startswith(("\t", "\r", "\n")):
        return "'" + cleaned, True, removed
    return cleaned, False, removed


def sanitize_csv(data: bytes, policy: dict) -> tuple[bytes, list[str]]:
    text = decode(data)
    out = io.StringIO()
    # Quote every field so a spreadsheet using another delimiter cannot split a new cell out.
    writer = csv.writer(out, lineterminator="\n", quoting=csv.QUOTE_ALL)
    formulas = controls = 0
    try:
        for index, row in enumerate(csv.reader(io.StringIO(text, newline=""), strict=True)):
            if index >= policy["max_csv_rows"]:
                raise Blocked("too many CSV rows")
            cells = [clean_cell(c) for c in row]
            formulas += sum(c[1] for c in cells)
            controls += sum(c[2] for c in cells)
            writer.writerow([c[0] for c in cells])
    except csv.Error as exc:
        raise Blocked(f"malformed CSV: {exc}") from exc
    notes = []
    if formulas:
        notes.append(f"{formulas} formula cell(s) neutralised")
    if controls:
        notes.append(f"control characters removed from {controls} cell(s)")
    return out.getvalue().encode("utf-8"), notes


def sanitize_json(data: bytes, policy: dict) -> tuple[bytes, list[str]]:
    def unique(pairs):
        keys = [k for k, _ in pairs]
        if len(keys) != len(set(keys)):
            raise Blocked("duplicate JSON keys")
        return dict(pairs)

    def reject_constant(value):
        raise Blocked(f"non standard JSON value {value}")

    try:
        parsed = json.loads(decode(data), object_pairs_hook=unique, parse_constant=reject_constant)
        out = json.dumps(parsed, indent=2, allow_nan=False).encode("ascii")
    except (ValueError, RecursionError) as exc:
        raise Blocked(f"invalid JSON: {exc}") from exc
    return out, ["parsed and rewritten (no schema check on file content)"]


def sanitize_text(data: bytes, policy: dict) -> tuple[bytes, list[str]]:
    text = decode(data).replace("\r\n", "\n")
    cleaned, count = CONTROL.subn("", text)
    return cleaned.encode("utf-8"), [f"{count} control character(s) removed"] if count else []


def sanitize_pdf(data: bytes, policy: dict) -> tuple[bytes, list[str]]:
    """Render every page to pixels and write a new image only PDF."""
    import pypdfium2 as pdfium

    if not data.startswith(b"%PDF-"):
        raise Blocked("extension is .pdf but content is not a PDF")
    try:
        document = pdfium.PdfDocument(data)
        pages = len(document)
        if not 1 <= pages <= policy["max_pdf_pages"]:
            raise Blocked(f"page count {pages} not allowed")
        images = []
        scale = policy["pdf_render_scale"]
        for index in range(pages):
            page = document[index]
            width, height = page.get_size()
            if width * height * scale * scale > policy["max_pdf_page_pixels"]:
                raise Blocked("page too large to render")
            images.append(page.render(scale=scale).to_pil().convert("RGB"))
        out = io.BytesIO()
        images[0].save(out, "PDF", save_all=True, append_images=images[1:], resolution=72 * scale)
    except pdfium.PdfiumError as exc:
        raise Blocked(f"PDF could not be opened (encrypted or malformed): {exc}") from exc
    return out.getvalue(), [f"{pages} page(s) rebuilt from rendered pixels (text is no longer selectable)"]


SANITIZERS = {".csv": sanitize_csv, ".json": sanitize_json, ".txt": sanitize_text, ".pdf": sanitize_pdf}
