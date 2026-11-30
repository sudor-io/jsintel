#!/usr/bin/env python3
"""Build JSIntel's offline release database (`--lib-db`).

Usage: releases.py LIBRARIES.json OUT.json [WORKERS]

LIBRARIES.json: any split file ({"libraries": {name: ...}}); only the names are used.
For every stable (x.y.z) npm release of every listed library:
  1. download the tarball to a temporary file, pick its browser build exactly as build.py does,
     extract its string literals (build.py's `literals`), delete the tarball;
  2. per library, keep a table of literals and, for each literal, the releases containing it as
     index ranges over the library's releases sorted by version ("0-12,15").
Literals that occur in more than one library's releases are dropped: they cannot tell
releases of one library apart without also matching another library.

Output: {"built": UTC time, "libraries": {name: {"releases": [versions], "sizes": [literal
counts], "literals": {feature: "ranges"}}}}. Features are string literals and "#"-prefixed
hashes of code segments (see `segments`); no code is stored.
"""

import datetime
import importlib.util
import time
import urllib.error
import json
import re
import sys
import tempfile
import urllib.parse
import urllib.request
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

spec = importlib.util.spec_from_file_location("libfp_build", Path(__file__).parent / "build.py")
build = importlib.util.module_from_spec(spec)
spec.loader.exec_module(build)
UA = {"User-Agent": "jsintel-libfp"}
ATTEMPTS = 6


class NetworkError(Exception):
    """A download that failed for network reasons after every retry. The build stops: a
    database with silently missing releases reports wrong versions (benchmark-report-v6.md, P2)."""


def download(url, f):
    """Write url's body to the open file f. Retries network failures with backoff (2-64 s).
    HTTP 404 is permanent: the registry has no such tarball, which is recorded, not retried."""
    for attempt in range(ATTEMPTS):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=600) as r:
                f.write(r.read())
            f.flush()
            return
        except urllib.error.HTTPError as e:
            if e.code == 404:
                raise
            err = e
        except Exception as e:  # noqa: BLE001  URLError, timeouts, connection resets
            err = e
        f.seek(0)
        f.truncate()
        if attempt < ATTEMPTS - 1:
            time.sleep(2 ** (attempt + 1))
    raise NetworkError(f"{url}: {err}")
SEGMENT_SPLIT = re.compile(r"[;{}\n]")


def segments(text):
    """Code features: SHA-256 (first 12 hex digits) of each code segment between `;`, `{`, `}`
    and newlines, 30-2000 characters after trimming. Every segment is kept: neighbouring releases
    often differ in one segment only. Identical in jsintel-analyze/src/libs.rs `db_features`."""
    import hashlib
    out = set()
    for seg in SEGMENT_SPLIT.split(text):
        seg = seg.strip()
        if 30 <= len(seg) <= 2000:
            out.add("#" + hashlib.sha256(seg.encode()).hexdigest()[:12])
    return out


def key(v):
    return tuple(int(x) for x in v.split("."))


def stable_versions(lib):
    url = "https://registry.npmjs.org/" + urllib.parse.quote(lib, safe="@")
    with tempfile.TemporaryFile() as f:
        download(url, f)
        f.seek(0)
        meta = json.load(f)
    out = {}
    for v, m in meta["versions"].items():
        if re.fullmatch(r"\d+\.\d+\.\d+", v) and m.get("dist", {}).get("tarball"):
            out[v] = m["dist"]["tarball"]
    return dict(sorted(out.items(), key=lambda kv: key(kv[0])))


def release_literals(job):
    lib, ver, url = job
    with tempfile.NamedTemporaryFile(suffix=".tgz") as f:
        try:
            download(url, f)
        except urllib.error.HTTPError as e:
            return lib, ver, None, f"unavailable: {e}"
        except NetworkError as e:
            return lib, ver, None, f"NETWORK: {e}"
        try:
            _, text = build.browser_build(Path(f.name), lib)
        except Exception as e:  # noqa: BLE001
            return lib, ver, None, f"archive: {e}"
    if not text:
        return lib, ver, None, "no browser build"
    # the same literal recurs in most releases of a library: store it once
    feats = build.literals(text) | segments(text)
    return lib, ver, frozenset(sys.intern(s) for s in feats), None


def ranges(idx):
    out, start, prev = [], None, None
    for i in idx:
        if start is None:
            start = prev = i
        elif i == prev + 1:
            prev = i
        else:
            out.append(f"{start}-{prev}" if prev > start else f"{start}")
            start = prev = i
    if start is not None:
        out.append(f"{start}-{prev}" if prev > start else f"{start}")
    return ",".join(out)


def expand(r):
    for part in r.split(","):
        a, _, b = part.partition("-")
        yield from range(int(a), int(b or a) + 1)


def main():
    libs = sorted(json.load(open(sys.argv[1]))["libraries"])
    out, workers = Path(sys.argv[2]), int(sys.argv[3]) if len(sys.argv) > 3 else 8
    errors, tables = [], {}
    # One library at a time: its releases in parallel, then only the compact table is kept.
    with ThreadPoolExecutor(workers) as ex:
        for lib in libs:
            vs = stable_versions(lib)
            per = {}
            for _, ver, feats, err in ex.map(release_literals, [(lib, v, u) for v, u in vs.items()]):
                if feats is None:
                    errors.append(f"{lib}@{ver}: {err}")
                else:
                    per[ver] = feats
            rels = [v for v in vs if v in per]
            where = defaultdict(list)
            for i, v in enumerate(rels):
                for f in per[v]:
                    where[f].append(i)
            tables[lib] = (rels, {f: ranges(ix) for f, ix in where.items()})
            print(f"{lib:18} {len(rels)}/{len(vs)} releases, {len(where)} features", flush=True)
            del per, where
    failed = [e for e in errors if e.split(": ", 1)[1].startswith("NETWORK")]
    if failed:
        sys.exit(f"{len(failed)} releases failed for network reasons; nothing written:\n" + "\n".join(failed[:50]))
    owners = defaultdict(int)
    for _, (_, feats) in tables.items():
        for f in feats:
            owners[f] += 1
    db = {}
    for lib, (rels, feats) in tables.items():
        if not rels:
            continue
        mine = {f: r for f, r in feats.items() if owners[f] == 1}
        sizes = [0] * len(rels)
        for r in mine.values():
            for i in expand(r):
                sizes[i] += 1
        db[lib] = {"releases": rels, "sizes": sizes, "literals": dict(sorted(mine.items()))}
        print(f"== {lib:18} releases={len(rels)} features={len(mine)}", flush=True)
    out.write_text(json.dumps({"built": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
                               "source": "npm registry, every stable release", "errors": errors, "libraries": db}))
    print("written", out, round(out.stat().st_size / 1e6, 1), "MB;", len(errors), "releases without a browser build or tarball")


if __name__ == "__main__":
    main()
