#!/usr/bin/env python3
"""Whole-file build hashes for the version database: SHA-256 of every release build we already
downloaded → (package, version). A file whose hash matches is that build, byte for byte.

Usage:
  build_hashes.py CACHE_DIR [CACHE_DIR ...] OUT.bin [--summary OUT.json]

CACHE_DIR is the release cache of `popular.py` / `versions_db.py fetch` (<package slug>/<version>/
{default,esm,dist}.js.gz: the jsDelivr default file, the +esm bundle and the package's own largest
bundle, as served). Two hashes per build are recorded: of the bytes as served, and of the
normalised text (`normalise` below; the engine computes the same in `vdb::build_hashes`), so a copy
re-saved without its source-map comment or with Windows line ends still matches.

The hashes are facts computed from public npm/jsDelivr files; no code is stored.

Blob format (stored in the version database container under the reserved name `\\0hashes`):
  b"JSVH" u8 format=1
  varint n_packages, then each package name (varint length + UTF-8)
  varint n_versions, then each version string (varint length + UTF-8)
  varint n, then n × u64 LE: the first 8 bytes of each SHA-256 read big-endian, ascending
  then n × (varint package index, varint version index), in the same order
"""
import argparse
import gzip
import hashlib
import json
import os
import struct
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

FORMS = ("default", "esm", "dist")
WS = " \t\r\n"


def strip_jsd(t):
    """Without the comment jsDelivr puts first (same rule as popular.strip_jsd)."""
    if t.startswith("/**"):
        end = t.find("*/")
        if end > 0 and ("jsDelivr" in t[:end] or "Original file: /npm/" in t[:end]):
            return t[end + 2:].lstrip("\n")
    return t


def is_map_comment(line):
    s = line.strip(WS)
    return s.startswith(("//# sourceMappingURL=", "//@ sourceMappingURL=")) or (
        s.startswith(("/*# sourceMappingURL=", "/*@ sourceMappingURL=")) and s.endswith("*/"))


def normalise(text):
    """BOM and CR removed, jsDelivr's header comment removed, source-map comment lines removed,
    outer whitespace (space, tab, CR, LF) trimmed."""
    if text.startswith("﻿"):
        text = text[1:]
    text = strip_jsd(text.replace("\r\n", "\n"))
    return "\n".join(l for l in text.split("\n") if not is_map_comment(l)).strip(WS)


def prefix(data: bytes) -> int:
    return int.from_bytes(hashlib.sha256(data).digest()[:8], "big")


def one(job):
    path, pkg, ver = job
    try:
        raw = gzip.open(path).read()
    except (OSError, EOFError):
        return []
    out = {prefix(raw)}
    out.add(prefix(normalise(raw.decode("utf-8", "replace")).encode("utf-8")))
    return [(h, pkg, ver) for h in out]


def varint(n):
    b = bytearray()
    while True:
        x = n & 0x7F
        n >>= 7
        b.append(x | (0x80 if n else 0))
        if not n:
            return bytes(b)


def vstr(s):
    e = s.encode()
    return varint(len(e)) + e


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cache", nargs="+", help="cache directories, then the output file")
    ap.add_argument("--summary")
    a = ap.parse_args()
    *caches, a.out = a.cache
    jobs = []
    for cache in map(Path, caches):
        for pdir in sorted(cache.iterdir()):
            if not pdir.is_dir() or pdir.name.startswith("_"):
                continue
            pkg = pdir.name.replace("__", "/")
            for vdir in sorted(pdir.iterdir()):
                for form in FORMS:
                    f = vdir / f"{form}.js.gz"
                    if f.exists():
                        jobs.append((str(f), pkg, vdir.name))
    rows = set()
    with ProcessPoolExecutor(os.cpu_count() or 4) as ex:
        for part in ex.map(one, jobs, chunksize=64):
            rows.update(part)
    rows = sorted(rows)
    pkgs = sorted({p for _, p, _ in rows})
    vers = sorted({v for _, _, v in rows})
    pi, vi = {p: i for i, p in enumerate(pkgs)}, {v: i for i, v in enumerate(vers)}
    blob = bytearray(b"JSVH" + bytes([1]))
    blob += varint(len(pkgs)) + b"".join(vstr(p) for p in pkgs)
    blob += varint(len(vers)) + b"".join(vstr(v) for v in vers)
    blob += varint(len(rows)) + struct.pack(f"<{len(rows)}Q", *(h for h, _, _ in rows))
    for _, p, v in rows:
        blob += varint(pi[p]) + varint(vi[v])
    Path(a.out).write_bytes(bytes(blob))
    by_hash = {}
    for h, p, v in rows:
        by_hash.setdefault(h, set()).add((p, v))
    summary = {
        "files": len(jobs), "entries": len(rows), "distinct_hashes": len(by_hash), "packages": len(pkgs),
        "releases": len({(p, v) for _, p, v in rows}),
        "hashes_naming_several_releases": sum(len(s) > 1 for s in by_hash.values()),
        "hashes_naming_several_packages": sum(len({p for p, _ in s}) > 1 for s in by_hash.values()),
        "bytes": len(blob),
    }
    print(json.dumps(summary))
    if a.summary:
        Path(a.summary).write_text(json.dumps(summary, indent=1))


if __name__ == "__main__":
    main()
