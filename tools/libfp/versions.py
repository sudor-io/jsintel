#!/usr/bin/env python3
"""Add version features and build hashes to JSIntel's release database
(`--lib-db`).

Usage: versions.py RELEASES.json OUT.json [WORKERS]

RELEASES.json is the output of releases.py. Releases of one library whose stored features are
identical always tie when a file is matched. For each such tie group this step downloads the
members' npm tarballs again (temporary files, deleted at once), picks the browser build exactly as
build.py does and:
  V1  hashes every block comment, every quoted string literal of 1-160 characters and every code
      segment (between `;`, `{`, `}` and newlines) of any length; keeps the hashes present in some
      but not all members, with the members that have them ("version features");
  V2  records the SHA-256 (first 6 bytes) of each member's build.
A release outside every tie group has features no other release has, so its build has no
byte-identical twin; only group members need a build hash.

Adds per library: "vfeatures": {hash: release ranges}, "vsizes": [version features per release],
"builds": {release index: hash}. No text is stored. Feature extraction is identical in
crates/jsintel-analyze/src/libs.rs `version_features`.
"""

import datetime
import hashlib
import importlib.util
import json
import re
import sys
import tempfile
import urllib.parse
import urllib.request
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

here = Path(__file__).parent
spec = importlib.util.spec_from_file_location("libfp_build", here / "build.py")
build = importlib.util.module_from_spec(spec)
spec.loader.exec_module(build)
spec = importlib.util.spec_from_file_location("libfp_releases", here / "releases.py")
releases = importlib.util.module_from_spec(spec)
spec.loader.exec_module(releases)
UA = {"User-Agent": "jsintel-libfp"}

COMMENT = re.compile(r"/\*[\s\S]*?\*/")
VSTRING = re.compile(r"""'((?:[^'\\\n]|\\.){1,160})'|"((?:[^"\\\n]|\\.){1,160})"|`((?:[^`\\$]|\\.){1,160})`""")


def h6(tag, s):
    return int.from_bytes(hashlib.sha256((tag + "\0" + s).encode()).digest()[:6], "big")


def version_features(text):
    out = set()
    for m in COMMENT.finditer(text):
        out.add(h6("c", m.group()))
    for m in VSTRING.finditer(text):
        out.add(h6("s", next(g for g in m.groups() if g is not None)))
    for seg in releases.SEGMENT_SPLIT.split(text):
        seg = seg.strip()
        if seg:
            out.add(h6("g", seg))
    return out


def groups_of(lib):
    """Tie groups: releases whose stored features are identical (index lists, size >= 2)."""
    n = len(lib["releases"])
    sig = [hashlib.sha256() for _ in range(n)]
    for f, r in sorted(lib["literals"].items()):
        for i in releases.expand(r):
            sig[i].update(f.encode() + b"\0")
    g = defaultdict(list)
    for i in range(n):
        g[sig[i].digest()].append(i)
    return [ix for ix in g.values() if len(ix) > 1]


def fetch_build(url, name):
    # releases.download retries network failures and raises when they persist: the step stops
    with tempfile.NamedTemporaryFile(suffix=".tgz") as f:
        releases.download(url, f)
        return build.browser_build(Path(f.name), name)[1]


def group_features(job):
    """(library, group indices, {feature: members having it}, {index: build hash})"""
    name, ix, urls = job
    feats, builds = {}, {}
    for i, url in zip(ix, urls):
        text = fetch_build(url, name)
        builds[i] = hashlib.sha256(text.encode()).hexdigest()[:12]
        feats[i] = version_features(text)
    common = set.intersection(*feats.values())
    where = defaultdict(list)
    for i in ix:
        for f in feats[i] - common:
            where[f].append(i)
    return name, ix, dict(where), builds


def main():
    src, out = Path(sys.argv[1]), Path(sys.argv[2])
    workers = int(sys.argv[3]) if len(sys.argv) > 3 else 8
    db = json.loads(src.read_text())
    jobs = []
    for name, lib in sorted(db["libraries"].items()):
        groups = groups_of(lib)
        if not groups:
            continue
        tarballs = releases.stable_versions(name)
        for ix in groups:
            jobs.append((name, ix, [tarballs[lib["releases"][i]] for i in ix]))
        print(f"{name:18} {len(groups)} tie groups, {sum(map(len, groups))} releases", flush=True)
    per = defaultdict(lambda: (defaultdict(list), {}))
    with ThreadPoolExecutor(workers) as ex:
        for name, ix, where, builds in ex.map(group_features, jobs):
            vf, b = per[name]
            for f, members in where.items():
                vf[f].extend(members)
            b.update(builds)
    for name, lib in db["libraries"].items():
        vf, builds = per.get(name, ({}, {}))
        sizes = [0] * len(lib["releases"])
        for members in vf.values():
            for i in members:
                sizes[i] += 1
        lib["vfeatures"] = {f"{f:012x}": releases.ranges(sorted(set(m))) for f, m in sorted(vf.items())}
        lib["vsizes"] = sizes
        lib["builds"] = {str(i): h for i, h in sorted(builds.items())}
        twins = defaultdict(list)
        for i, h in builds.items():
            twins[h].append(i)
        dup = sum(len(v) for v in twins.values() if len(v) > 1)
        print(f"== {name:18} version features={len(vf)} releases with an identical twin={dup}", flush=True)
    db["versions_built"] = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")
    out.write_text(json.dumps(db))
    print("written", out, round(out.stat().st_size / 1e6, 1), "MB")


if __name__ == "__main__":
    main()
