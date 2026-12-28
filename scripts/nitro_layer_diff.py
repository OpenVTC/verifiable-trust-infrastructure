#!/usr/bin/env python3
"""Name the files that differ between two builds of one image layer (#2653).

    python3 scripts/nitro_layer_diff.py LAYER_BLOB_1 LAYER_BLOB_2

Used by scripts/check-nitro-reproducible.sh when a layer of the Nitro image
differs between two builds of the same commit. A layer digest says which
Dockerfile step is non-deterministic; this says what in it is: paths present in
one build only, paths whose content differs, and paths whose tar header differs
(type, mode, uid/gid, owner names, size, link target, mtime, pax headers, which
carry xattrs), plus whether the entry order differs. For a differing file that
is itself an archive (apk's `scripts.tar`, say) it compares the inner entries;
for small text it prints a short diff. Output is capped so a wholesale
difference cannot flood the log.

Each blob may be a gzip, zstd or uncompressed tar. Reads only; never extracts
to disk, so a hostile path in a layer cannot escape.
"""

import difflib
import gzip
import hashlib
import io
import shutil
import subprocess
import sys
import tarfile

MAX_LINES = 60  # per category
MAX_DIFF_LINES = 40  # per differing file's content diff
MAX_TEXT_BYTES = 256 * 1024
MAX_LINE_CHARS = 400


def _open_stream(path):
    """A readable binary stream of the uncompressed tar in `path`."""
    with open(path, "rb") as f:
        magic = f.read(4)
    if magic[:2] == b"\x1f\x8b":
        return gzip.open(path, "rb")
    if magic == b"\x28\xb5\x2f\xfd":
        try:
            from compression import zstd  # Python 3.14+

            return zstd.open(path, "rb")
        except ImportError:
            pass
        if not shutil.which("zstd"):
            raise SystemExit(f"{path}: zstd-compressed and no zstd available")
        out = subprocess.run(["zstd", "-dc", path], check=True, capture_output=True).stdout
        return io.BytesIO(out)
    return open(path, "rb")


def _decompress_bytes(data):
    if data[:2] == b"\x1f\x8b":
        return gzip.decompress(data)
    if data[:4] == b"\x28\xb5\x2f\xfd" and shutil.which("zstd"):
        return subprocess.run(["zstd", "-dc"], input=data, check=True, capture_output=True).stdout
    return data


def _header(m):
    return {
        "type": m.type.decode() if isinstance(m.type, bytes) else str(m.type),
        "mode": oct(m.mode),
        "uid": m.uid,
        "gid": m.gid,
        "uname": m.uname,
        "gname": m.gname,
        "size": m.size,
        "linkname": m.linkname,
        "mtime": m.mtime,
        "dev": (m.devmajor, m.devminor),
        "pax": dict(sorted(m.pax_headers.items())),
    }


def read_tar(stream, keep_content=True):
    """{path: (header, sha256, content-or-None)} and the entry order."""
    entries, order = {}, []
    with tarfile.open(fileobj=stream, mode="r|*") as t:
        for m in t:
            data = b""
            if m.isreg():
                f = t.extractfile(m)
                data = f.read() if f else b""
            sha = hashlib.sha256(data).hexdigest() if m.isreg() else ""
            small = data if keep_content and len(data) <= MAX_TEXT_BYTES else None
            name = m.name[2:] if m.name.startswith("./") else m.name
            name = name.lstrip("/") or "."
            entries[name] = (_header(m), sha, small)
            order.append(name)
    return entries, order


def _capped(title, lines, indent="  "):
    if not lines:
        return
    print(f"{indent}{title} ({len(lines)}):")
    for line in lines[:MAX_LINES]:
        line = line if len(line) <= MAX_LINE_CHARS else line[:MAX_LINE_CHARS] + " ..."
        print(f"{indent}  {line}")
    if len(lines) > MAX_LINES:
        print(f"{indent}  ... {len(lines) - MAX_LINES} more")


def _looks_like_tar(data):
    try:
        raw = _decompress_bytes(data)
    except Exception:
        return None
    if len(raw) > 262 and raw[257:262] == b"ustar":
        return raw
    return None


def _content_detail(path, ca, cb, indent="      "):
    """What differs inside one differing file, when that can be shown briefly."""
    if ca is None or cb is None:
        return
    ta, tb = _looks_like_tar(ca), _looks_like_tar(cb)
    if ta is not None and tb is not None:
        print(f"{indent}{path} is an archive; its entries:")
        _compare(read_tar(io.BytesIO(ta)), read_tar(io.BytesIO(tb)), indent + "  ")
        return
    if ca[:2] == b"\x1f\x8b" and cb[:2] == b"\x1f\x8b":
        # gzip header bytes 4-7 are an mtime; name the case before diffing.
        if ca[4:8] != cb[4:8]:
            print(f"{indent}{path}: gzip header mtime differs")
        try:
            ca, cb = gzip.decompress(ca), gzip.decompress(cb)
        except Exception:
            return
        if ca == cb:
            print(f"{indent}{path}: decompressed content is identical (gzip header only)")
            return
    try:
        la = ca.decode("utf-8").splitlines()
        lb = cb.decode("utf-8").splitlines()
    except UnicodeDecodeError:
        # Binary: say where the first difference is.
        first = next((i for i, (x, y) in enumerate(zip(ca, cb)) if x != y), min(len(ca), len(cb)))
        print(f"{indent}{path}: binary, first difference at byte {first}, sizes {len(ca)} / {len(cb)}")
        return
    diff = list(difflib.unified_diff(la, lb, "build-1", "build-2", lineterm="", n=1))
    for line in diff[:MAX_DIFF_LINES]:
        print(f"{indent}{line}")
    if len(diff) > MAX_DIFF_LINES:
        print(f"{indent}... {len(diff) - MAX_DIFF_LINES} more diff lines")


def _compare(a, b, indent="  "):
    (ea, oa), (eb, ob) = a, b
    only_a = sorted(set(ea) - set(eb))
    only_b = sorted(set(eb) - set(ea))
    content, header = [], []
    for p in sorted(set(ea) & set(eb)):
        ha, sa, ca = ea[p]
        hb, sb, cb = eb[p]
        if sa != sb:
            content.append((p, ca, cb))
        diffs = [f"{k}: {ha[k]!r} != {hb[k]!r}" for k in ha if k != "size" and ha[k] != hb[k]]
        if ha["size"] != hb["size"] and sa == sb:
            diffs.append(f"size: {ha['size']} != {hb['size']}")
        if diffs:
            header.append(f"{p}: " + "; ".join(diffs))
    out = lambda title, lines: _capped(title, lines, indent)
    out("only in build 1", only_a)
    out("only in build 2", only_b)
    out("content differs (sha256)", [f"{p}  {ea[p][1][:16]} != {eb[p][1][:16]}" for p, _, _ in content])
    out("tar header differs", header)
    common_a = [p for p in oa if p in eb]
    common_b = [p for p in ob if p in ea]
    if common_a != common_b:
        print(f"{indent}entry order differs")
    if not (only_a or only_b or content or header) and common_a == common_b:
        print(f"{indent}no per-entry difference: the tar stream or its compression differs")
    for p, ca, cb in content[:10]:
        _content_detail(p, ca, cb, indent + "    ")


def compare_layers(path_a, path_b):
    print(f"  build 1 layer: {path_a}")
    print(f"  build 2 layer: {path_b}")
    _compare(read_tar(_open_stream(path_a)), read_tar(_open_stream(path_b)))


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit(__doc__)
    compare_layers(sys.argv[1], sys.argv[2])
