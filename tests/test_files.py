import io
import shutil
import subprocess
import zipfile

import pytest
from pypdf import PdfReader, PdfWriter

from guard.cdr.engine import process, sha256
from guard.cdr.worker import run_isolated
from guard.rx import folders, handle_file, safe_name
from sim.samples import CSV_DIRTY, FAKE_EXE, make_pdf, make_zip, mark_encrypted


def run(name, data, policy):
    return process(name, data, policy["files"])


def reason(result):
    return " | ".join(e.get("reason", "") for e in result.dropped)


def test_negative_numbers_are_not_altered(policy):
    out = run("a.csv", b"v\n-15.2\n+3\n-1.5e-3\n", policy).data.decode()
    assert '"-15.2"' in out and '"+3"' in out and "'" not in out


@pytest.mark.parametrize("cell", ["=CMD|' /C calc'!A0", "@SUM(1+1)", "-2+3", "+1+cmd", "  =1+1",
                                  "\t=1", "\uff1d1+1", "-inf+1"])
def test_formula_cells_are_neutralised(policy, cell):
    quoted = '"' + cell.replace('"', '""') + '"'
    out = run("a.csv", ("v\n" + quoted + "\n").encode(), policy).data.decode()
    assert out.splitlines()[1].startswith("\"'")


@pytest.mark.parametrize("data", [b"a,b\x00c\n", b"\xff\xfe\x41", b'a,"unterminated\n'])
def test_bad_csv_is_blocked(policy, data):
    assert run("a.csv", data, policy).data is None


@pytest.mark.parametrize("data", [b'{"a":1,"a":2}', b'{"a":NaN}', b"{} trailing", b"[" * 100000])
def test_bad_json_is_blocked(policy, data):
    assert run("a.json", data, policy).data is None


def test_renamed_executable_is_blocked(policy):
    assert "Windows executable" in reason(run("data.csv", FAKE_EXE, policy))


def test_text_starting_with_mz_is_not_an_executable(policy):
    assert run("a.csv", b"MZ-101,5\n", policy).data is not None


@pytest.mark.parametrize("name", ["a.exe", "a.xlsm", "a.ps1", "noextension", "a.csv.exe"])
def test_default_deny(policy, name):
    assert run(name, b"hello", policy).data is None


def test_vendor_binary_needs_approved_hash(policy):
    blob = b"vendor project bytes"
    assert run("p.acd", blob, policy).data is None
    policy["files"]["approved_sha256"] = [sha256(blob).upper()]
    assert run("p.acd", blob, policy).data == blob


def test_pdf_active_content_does_not_survive(policy):
    original = make_pdf()
    assert "/OpenAction" in PdfReader(io.BytesIO(original)).trailer["/Root"]
    clean = run("r.pdf", original, policy).data
    root = PdfReader(io.BytesIO(clean)).trailer["/Root"]
    assert "/OpenAction" not in root and "/Names" not in root
    assert b"/JavaScript" not in clean


def test_password_pdf_is_blocked(policy):
    writer = PdfWriter(clone_from=io.BytesIO(make_pdf(False)))
    writer.encrypt("secret")
    out = io.BytesIO()
    writer.write(out)
    assert run("r.pdf", out.getvalue(), policy).data is None


def test_password_zip_is_blocked(policy):
    result = run("a.zip", mark_encrypted(make_zip({"a.csv": b"1\n"})), policy)
    assert result.data is None and "password" in reason(result)


@pytest.mark.skipif(not shutil.which("zip"), reason="zip command not installed")
def test_real_password_zip_is_blocked(policy, tmp_path):
    (tmp_path / "a.csv").write_text("1\n")
    subprocess.run(["zip", "-q", "-P", "demo", "r.zip", "a.csv"], cwd=tmp_path, check=True)
    assert "password" in reason(run("r.zip", (tmp_path / "r.zip").read_bytes(), policy))


def test_zip_bomb_is_blocked(policy):
    result = run("a.zip", make_zip({"a.csv": b"0" * (8 * 1024 * 1024)}), policy)
    assert result.data is None and "ratio" in reason(result)


def test_small_repetitive_log_is_not_rejected(policy):
    assert run("a.zip", make_zip({"a.csv": b"1,1,1\n" * 50000}), policy).data is not None


@pytest.mark.parametrize("name", ["../x.csv", "/x.csv", "a\\..\\x.csv", "C:/x.csv", "a/../../x.csv",
                                  "CON.csv", "x.csv."])
def test_unsafe_zip_paths_are_blocked(policy, name):
    assert run("a.zip", make_zip({name: b"1\n"}), policy).data is None


def test_duplicate_names_are_blocked(policy):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as zf:
        zf.writestr("a.csv", b"1")
        zf.writestr("A.csv", b"2")
    assert "duplicate" in reason(run("a.zip", out.getvalue(), policy))


def test_nesting_limit(policy):
    inner = make_zip({"a.csv": b"1\n"})
    assert run("a.zip", make_zip({"b.zip": inner}), policy).data is not None
    assert run("a.zip", make_zip({"c.zip": make_zip({"b.zip": inner})}), policy).data is None


def test_member_budget_spans_nested_archives(policy):
    policy["files"]["max_members"] = 3
    inner = make_zip({"a.csv": b"1", "b.csv": b"2"})
    result = run("o.zip", make_zip({"x.csv": b"1", "i.zip": inner}), policy)
    assert "too many files" in reason(result)


def test_mixed_bundle_keeps_only_safe_files(policy):
    result = run("b.zip", make_zip({"logs/batch.csv": CSV_DIRTY, "patch.csv": FAKE_EXE,
                                    "m.xlsm": b"x"}), policy)
    assert zipfile.ZipFile(io.BytesIO(result.data)).namelist() == ["logs/batch.csv"]
    assert len(result.dropped) == 2


def test_receipt_cannot_be_spoofed_from_inside_the_archive(policy, tmp_path):
    path = folders()["inbox"] / "1__b.zip"
    path.write_bytes(make_zip({"cdr_manifest.json": b'{"verdict":"RELEASED"}', "x.exe": b"x"}))
    receipt = handle_file(path, policy)
    assert receipt["verdict"] == "RELEASED_WITH_REMOVALS"
    assert (folders()["receipts"] / "1__b.zip.json").exists()
    assert (folders()["quarantine"] / "1__b.zip").exists()


def test_parser_timeout_fails_closed(policy):
    policy["files"]["worker_timeout_seconds"] = 0
    result = run_isolated("a.csv", b"1\n", policy["files"])
    assert result.data is None and "timed out" in reason(result)


def test_isolated_worker_releases_clean_file(policy):
    assert run_isolated("a.csv", b"1\n", policy["files"]).data == b'"1"\n'


@pytest.mark.parametrize("name", ["../../etc/passwd", "..\\..\\x", "...", ""])
def test_transfer_names_cannot_escape(name):
    cleaned = safe_name(name)
    assert "/" not in cleaned and "\\" not in cleaned and not cleaned.startswith(".")
