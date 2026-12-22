#!/usr/bin/env python3
"""More published builds per package, for learned version patterns, build hashes and single-package fingerprints.

Usage:
  fetch_extra.py PACKAGES.json CACHE_DIR [--releases N] [--exclude PAIRS.json] [--workers W] [--dist] [--no-esm]

PACKAGES.json: a JSON list of npm package names. Per package: N (default 12) stable npm releases at evenly spaced
points of its release history up to the latest tag (the same fixed rule as `popular.py fetch`, with more points),
each fetched as jsDelivr's default file and `+esm` bundle (`popular.fetch_release`; gzip-compressed, nothing is
executed); with --dist also the release's own largest bundle (`versions_db.largest_bundle`, as `dist.js.gz`: the
browser build a site ships when the default file is an entry module). --exclude: [package, version] pairs that are never downloaded (keeps an evaluation's releases unseen).
Writes CACHE_DIR/plan-extra.json (package -> releases fetched). Releases already in CACHE_DIR are skipped.
"""
import argparse
import importlib.util
import json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("libfp_popular", HERE / "popular.py")
popular = importlib.util.module_from_spec(spec)
spec.loader.exec_module(popular)
spec_v = importlib.util.spec_from_file_location("libfp_versions_db", HERE / "versions_db.py")
versions_db = importlib.util.module_from_spec(spec_v)
spec_v.loader.exec_module(versions_db)


def fetch_dist(cache, name, ver):
    """The release's largest bundle as dist.js.gz (skipped when present)."""
    import gzip
    out = cache / popular.slug(name) / ver / "dist.js.gz"
    if out.exists():
        return "cached"
    best = versions_db.largest_bundle(name, ver)
    if not best:
        return "no bundle"
    body, ctype = popular.get(f"https://cdn.jsdelivr.net/npm/{name}@{ver}{best}", attempts=3)
    if not body or len(body) > popular.MAX_BYTES:
        return "none"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(gzip.compress(body, 6))
    return best


def fetch_plain(cache, name, ver):
    """The default file only."""
    d = cache / popular.slug(name) / ver
    if (d / "done").exists():
        return json.loads((d / "done").read_text())
    d.mkdir(parents=True, exist_ok=True)
    data, ctype = popular.get(f"https://cdn.jsdelivr.net/npm/{name}@{ver}", attempts=3)
    got = {}
    if data and any(t in ctype for t in popular.JS_TYPES) and len(data) <= popular.MAX_BYTES:
        import gzip
        (d / "default.js.gz").write_bytes(gzip.compress(data, 6))
        got["default"] = len(data)
    (d / "done").write_text(json.dumps(got))
    return got


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("packages")
    ap.add_argument("cache")
    ap.add_argument("--releases", type=int, default=12)
    ap.add_argument("--exclude")
    ap.add_argument("--workers", type=int, default=8)
    ap.add_argument("--dist", action="store_true")
    ap.add_argument("--no-esm", action="store_true", help="skip the +esm bundle, which jsDelivr builds on request (slow)")
    a = ap.parse_args()
    names = json.load(open(a.packages))
    exclude = {tuple(x) for x in json.load(open(a.exclude))} if a.exclude else set()
    cache = Path(a.cache)
    cache.mkdir(parents=True, exist_ok=True)

    def versions(name):
        try:
            vs, latest = popular.stable_versions(name)
        except RuntimeError as e:
            return name, [], str(e)
        return name, [v for v in popular.choose(vs, latest, a.releases) if (name, v) not in exclude], None

    plan, jobs = {}, []
    with ThreadPoolExecutor(a.workers) as ex:
        for name, picks, err in ex.map(versions, names):
            if err:
                print(f"{name}: {err}", flush=True)
                continue
            plan[name] = picks
            jobs += [(name, v) for v in picks]
    (cache / "plan-extra.json").write_text(json.dumps({"rule": f"{a.releases} evenly spaced stable releases, excluded pairs never fetched", "excluded": len(exclude), "packages": plan}, indent=1))

    def one(job):
        try:
            got = fetch_plain(cache, *job) if a.no_esm else popular.fetch_release(cache, *job)
            if a.dist:
                got = {**got, "dist": fetch_dist(cache, *job)}
            return job, got, None
        except Exception as e:  # noqa: BLE001
            return job, None, str(e)

    n = ok = 0
    with ThreadPoolExecutor(a.workers) as ex:
        for (name, v), got, err in ex.map(one, jobs):
            n += 1
            ok += bool(got)
            if err or n % 500 == 0:
                print(f"[{n}/{len(jobs)}] {name}@{v} {err or got}", flush=True)
    print(f"done: {n} releases, {ok} with at least one build, {len(plan)} packages", flush=True)


if __name__ == "__main__":
    main()
