"""Default deny file dispatcher with recursive archive rebuild."""
import hashlib
import io
import posixpath
import re
import stat
import zipfile
import zlib
from dataclasses import dataclass, field

from .sanitizers import SANITIZERS, Blocked

EXECUTABLE = {
    b"\x7fELF": "Linux executable", b"#!": "script", b"\xcf\xfa\xed\xfe": "macOS executable",
    b"\xce\xfa\xed\xfe": "macOS executable", b"\xca\xfe\xba\xbe": "executable or class file",
    b"\xd0\xcf\x11\xe0": "legacy Office or MSI container",
}
RESERVED = re.compile(r"(?i)(con|prn|aux|nul|com\d|lpt\d)(\..*)?")


@dataclass
class Budget:
    members: int = 0
    bytes: int = 0


@dataclass
class Result:
    name: str
    data: bytes | None  # None means nothing is released
    entries: list = field(default_factory=list)

    @property
    def dropped(self) -> list:
        return [e for e in self.entries if e["verdict"] == "DROPPED"]


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def executable_type(data: bytes) -> str | None:
    if data[:2] == b"MZ" and b"\x00" in data[:1024]:
        return "Windows executable"
    return next((label for magic, label in EXECUTABLE.items() if data.startswith(magic)), None)


def safe_member_path(name: str) -> str:
    parts = name.split("/")
    bad = (not name or name.startswith("/") or "\\" in name or ":" in name or len(name) > 200
           or any(p in ("", ".", "..") or p.endswith((".", " ")) or RESERVED.fullmatch(p) for p in parts)
           or any(ord(c) < 32 or c in '<>"|?*' for c in name))
    if bad:
        raise Blocked(f"unsafe path in archive: {name[:80]!r}")
    return name


def entry(path: str, verdict: str, data: bytes, **extra) -> dict:
    return {"file": path, "verdict": verdict, "original_sha256": sha256(data), **extra}


def process(name: str, data: bytes, policy: dict, budget: Budget | None = None, depth: int = 1,
            prefix: str = "") -> Result:
    budget = budget or Budget()
    label = prefix + name
    ext = posixpath.splitext(name)[1].lower()
    try:
        kind = executable_type(data)
        if kind:
            raise Blocked(f"{kind} detected from file content")
        if ext in policy["hash_allow_extensions"]:
            if sha256(data) not in {h.lower() for h in policy["approved_sha256"]}:
                raise Blocked("vendor binary is not on the approved SHA-256 list")
            return Result(name, data, [entry(label, "PASSED_UNCHANGED", data, reason="approved SHA-256")])
        if ext not in policy["full_cdr_extensions"]:
            raise Blocked(f"file type {ext or '(none)'} is not allowed")
        if ext == ".zip":
            return rebuild_zip(name, data, policy, budget, depth, prefix)
        clean, notes = SANITIZERS[ext](data, policy)
        return Result(name, clean, [entry(label, "REBUILT", data, clean_sha256=sha256(clean), notes=notes)])
    except Blocked as exc:
        return Result(name, None, [entry(label, "DROPPED", data, reason=str(exc))])
    except Exception as exc:  # fail closed on any parser error
        reason = f"processing failed: {type(exc).__name__}"
        return Result(name, None, [entry(label, "DROPPED", data, reason=reason)])


def rebuild_zip(name, data, policy, budget, depth, prefix) -> Result:
    if depth > policy["max_archive_depth"]:
        raise Blocked("archive nesting too deep")
    try:
        source = zipfile.ZipFile(io.BytesIO(data))
        infos = source.infolist()
    except (zipfile.BadZipFile, NotImplementedError, ValueError, OSError) as exc:
        raise Blocked("not a readable zip archive") from exc

    # Whole archive checks, done before anything is extracted.
    if any(i.flag_bits & 0x1 for i in infos):
        raise Blocked("password protected or encrypted archive (cannot be inspected)")
    budget.members += len(infos)
    if budget.members > policy["max_members"]:
        raise Blocked("too many files in archive")
    names = [i.filename.rstrip("/").casefold() for i in infos]
    if len(names) != len(set(names)):
        raise Blocked("duplicate file names in archive")

    output = io.BytesIO()
    entries, kept = [], 0
    with source, zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED) as target:
        for info in infos:
            if info.is_dir():
                continue
            member = safe_member_path(info.filename)
            label = f"{prefix}{name}/{member}"
            if stat.S_ISLNK(info.external_attr >> 16):
                entries.append({"file": label, "verdict": "DROPPED", "reason": "symbolic link"})
                continue
            if (info.file_size >= policy["ratio_check_min_bytes"]
                    and info.file_size > policy["max_ratio"] * max(info.compress_size, 1)):
                raise Blocked("compression ratio too high (possible zip bomb)")
            remaining = policy["max_total_uncompressed"] - budget.bytes
            if info.file_size > remaining:
                raise Blocked("archive expands beyond the size limit")
            try:
                with source.open(info) as handle:
                    content = handle.read(remaining + 1)  # never trust the declared size
            except (zipfile.BadZipFile, zlib.error, NotImplementedError, EOFError, RuntimeError, OSError) as exc:
                raise Blocked("corrupt or unsupported archive member") from exc
            budget.bytes += len(content)
            if len(content) > remaining:
                raise Blocked("archive expands beyond the size limit")
            result = process(member, content, policy, budget, depth + 1, f"{prefix}{name}/")
            entries.extend(result.entries)
            if result.data is not None:
                target.writestr(member, result.data)
                kept += 1
    if not kept:
        entries.append(entry(prefix + name, "DROPPED", data, reason="no file in the archive passed policy"))
        return Result(name, None, entries)
    clean = output.getvalue()
    entries.append(entry(prefix + name, "REBUILT", data, clean_sha256=sha256(clean), notes=[f"{kept} file(s) kept"]))
    return Result(name, clean, entries)
