#!/usr/bin/env python3
"""Add or refresh single packages in the fingerprint index, the same way `popular.py build` builds every entry, without
rebuilding the whole index (which re-learns all ~3 300 packages).

Usage:
  add_package.py LIBFP.json OUT.json CACHE_DIR [EXTRA_CACHE_DIR ...] --packages a,b [--exclude PAIRS.json] [--workers W]
                 [--with-dist]

For each named package: its releases in all caches (minus --exclude pairs) → pass 1 (string literals as the engine
sees them, support across releases, version names, header flag), owners of its top candidates across every other
package in CACHE_DIR's plan and the current index (a string any other package's files contain is not an anchor),
pass 2 (nearest-literal check, version distance). A string other packages hold is still an anchor when every such
package bundles this one (its files hold at least BUNDLER_SHARE of this package's top candidates: echarts-for-react
bundles ECharts), as `popular.py build` keeps strings "its own or its bundlers'". --with-dist also reads the
releases' largest bundles (`fetch_extra.py --dist`), for packages whose default file is not their browser build. An existing entry keeps its rank and function anchors; a new one
gets the rank after the last. Version phrases are left empty (their uniqueness check needs the full build).
Writes the whole index to OUT.json with `"added": {package: rule}`.
"""
import argparse
import importlib.util
import json
import os
import sys
import tempfile
from collections import defaultdict
from multiprocessing import Pool
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("libfp_popular", HERE / "popular.py")
popular = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = popular  # worker processes look functions up by module name
spec.loader.exec_module(popular)


BUNDLER_SHARE = 0.3


def union_cache(caches, name, exclude):
    """A temporary cache with the package's releases from every cache (symlinks), excluded pairs left out."""
    d = Path(tempfile.mkdtemp(prefix="libfp-add-")) / popular.slug(name)
    d.mkdir(parents=True)
    releases = []
    for c in caches:
        src = c.resolve() / popular.slug(name)
        if not src.is_dir():
            continue
        for v in sorted(src.iterdir()):
            if (name, v.name) in exclude or v.name in releases or not (v / "done").exists():
                continue
            os.symlink(v, d / v.name)
            releases.append(v.name)
    releases.sort(key=lambda v: tuple(int(x) for x in v.split("-")[0].split(".")) if v.split("-")[0].replace(".", "").isdigit() else (0,))
    return d.parent, releases


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("libfp")
    ap.add_argument("out")
    ap.add_argument("caches", nargs="+")
    ap.add_argument("--packages", required=True)
    ap.add_argument("--exclude")
    ap.add_argument("--workers", type=int, default=6)
    ap.add_argument("--with-dist", action="store_true")
    a = ap.parse_args()
    caches = [Path(c) for c in a.caches]
    exclude = {tuple(x) for x in json.load(open(a.exclude))} if a.exclude else set()
    db = json.load(open(a.libfp))
    libs = db["libraries"]
    targets = [p.strip() for p in a.packages.split(",") if p.strip()]
    if a.with_dist:
        import gzip

        def read_forms(cache, name, ver):
            d = cache / popular.slug(name) / ver
            return [(f, gzip.decompress((d / f"{f}.js.gz").read_bytes()).decode("utf-8", "replace"))
                    for f in ("default", "esm", "dist") if (d / f"{f}.js.gz").exists()]
        popular.read_forms = read_forms

    data, views = {}, {}
    for name in targets:
        view, releases = union_cache(caches, name, exclude)
        _, d = popular.pass1((view, name, releases))
        if not d:
            print(f"{name}: no builds", flush=True)
            continue
        data[name], views[name] = d, view
        print(f"{name}: {len(d['releases'])} releases {d['releases']}, {len(d['support'])} candidate strings", flush=True)

    cands = {n: sorted(d["support"], key=lambda x: (-d["support"][x], -len(x), x))[:120] for n, d in data.items()}
    patterns = sorted({x for top in cands.values() for x in top})
    patfile = Path(tempfile.mkdtemp(prefix="libfp-pat-")) / "patterns.json"
    patfile.write_text(json.dumps(patterns))
    plan = json.load(open(caches[0] / "plan.json"))
    others = [(caches[0], n, p["releases"], str(patfile)) for n, p in plan.items() if n not in data]
    owners = defaultdict(set)
    with Pool(a.workers) as pool:
        for i, (name, found) in enumerate(pool.imap_unordered(popular.pass_owners, others, chunksize=4)):
            for j in found:
                owners[patterns[j]].add(name)
            if i % 500 == 0:
                print(f"owners: {i + 1}/{len(others)} packages scanned", flush=True)

    # packages that bundle a target: their files hold a large share of its top candidates
    held = defaultdict(lambda: defaultdict(int))  # target -> other -> candidates held
    for x, ows in owners.items():
        for t, top in cands.items():
            if x in top:
                for o in ows:
                    held[t][o] += 1
    next_rank = max((fp.get("rank") or 0) for fp in libs.values()) + 1
    added = {}
    for name, d in data.items():
        bundlers = {o for o, n in held[name].items() if n >= BUNDLER_SHARE * len(cands[name])}
        anchors = [x for x in cands[name] if owners.get(x, set()) <= bundlers][:40]
        if bundlers:
            print(f"{name}: bundled by {sorted(bundlers)[:8]}", flush=True)
        if len(anchors) < 2:
            print(f"{name}: fewer than 2 unique strings, not added", flush=True)
            continue
        _, _, near, dist = popular.pass2((views[name], name, d["releases"], anchors, None))
        header = d["version_header"]
        if a.with_dist:
            # the browser build (largest bundle) is what a site ships: its header decides
            dists = [(v, t) for v in d["releases"] for f, t in popular.read_forms(views[name], name, v) if f == "dist"]
            if dists:
                header = sum(popular.header_states_version(t, v) for v, t in dists) * 2 >= len(dists)
        old = libs.get(name, {})
        libs[name] = {
            "anchors": anchors,
            "fn_anchors": old.get("fn_anchors", []),
            "min_hits": min(3, len(anchors)),
            "rank": old.get("rank", next_rank),
            "source": old.get("source", "popular"),
            "trained_on": d["releases"],
            "version_header": header,
            "version_keys": d["version_keys"],
            # a refreshed entry never narrows how far its version may sit from its code
            "version_max_distance": max(dist, old.get("version_max_distance", 0)),
            "version_nearest": bool(near),
            "version_phrases": [],
        }
        if not old:
            next_rank += 1
        added[name] = f"add_package.py: {len(d['releases'])} releases, {len(anchors)} unique anchors"
        print(f"{name}: {len(anchors)} anchors, keys {d['version_keys']}, nearest {near}, distance {dist}", flush=True)
    db["added"] = {**db.get("added", {}), **added}
    Path(a.out).write_text(json.dumps(db, indent=1, sort_keys=True))


if __name__ == "__main__":
    main()
