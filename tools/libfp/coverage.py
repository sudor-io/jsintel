#!/usr/bin/env python3
"""Index coverage beyond the CDN ranking, and package relations, from npm metadata only.

The jsDelivr ranking (`popular.py select`) measures what pages load from a CDN; packages that
applications only bundle (state managers, form and data libraries) rank low there. npm's own
"high-impact" definition (`npm-high-impact`: one million weekly downloads or more, or 500
dependents) measures use by applications, but is dominated by build tooling. The rule here keeps
the high-impact packages whose latest release declares a browser-facing entry point.

Usage:
  coverage.py manifests TOP_DOWNLOAD.js OUT.jsonl [WORKERS]
      The latest manifest (registry `/<name>/latest`) of every package in npm-high-impact's
      `top-download` list (download order), reduced to the fields the rule reads. Resumable.
  coverage.py select MANIFESTS.jsonl CDN_SELECTION.json OUT.json [CDN_TOP]
      The selection: the first CDN_TOP (default 2000) packages of a jsDelivr ranking
      (`popular.py select … 2000`), then every manifest (download order) that declares a browser
      build (`browser`, `unpkg` or `jsdelivr` field, or an `exports` "browser" condition),
      excluding `@types/*`, platform-specific binaries (`os`/`cpu`) and packages without code.
  coverage.py module-tier SELECTION.json MANIFESTS.jsonl OUT.json [N]
      Adds the first N (default 2000) high-impact packages, in download order, whose only browser
      signal is a `module` (bundler) entry: what applications bundle. Identity index only.
  coverage.py relations NAMES_FILE… OUT.json [WORKERS]
      Per package (names from selection/libfp/plan JSON files): every runtime dependency any
      stable release declared (abbreviated packuments), and the dependencies a release pins at
      exactly its own version (monorepo components released in lockstep: `vue` pins
      `@vue/runtime-dom` 3.2.10 in 3.2.10), and its stable versions. Resumable through
      OUT.json.partial.
"""

import datetime
import importlib.util
import json
import re
import sys
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("libfp_popular", HERE / "popular.py")
popular = importlib.util.module_from_spec(spec)
spec.loader.exec_module(popular)

STABLE = re.compile(r"\d+\.\d+\.\d+")


def has_browser_condition(x):
    if isinstance(x, dict):
        return any(k == "browser" or has_browser_condition(v) for k, v in x.items())
    if isinstance(x, list):
        return any(has_browser_condition(v) for v in x)
    return False


def reduce_manifest(m):
    return {
        "name": m.get("name"),
        "version": m.get("version"),
        "browser": bool(m.get("browser")),
        "unpkg": bool(m.get("unpkg")),
        "jsdelivr": bool(m.get("jsdelivr")),
        "module": bool(m.get("module")),
        "exports_browser": has_browser_condition(m.get("exports")),
        "os": bool(m.get("os")),
        "cpu": bool(m.get("cpu")),
        "main": m.get("main"),
        "types_only": bool(m.get("types") or m.get("typings")) and not (m.get("main") or m.get("module") or m.get("exports") or m.get("browser")),
    }


def manifests(top_js, out, workers=16):
    names = re.findall(r"'([^']+)'", Path(top_js).read_text())
    done = set()
    if Path(out).exists():
        done = {json.loads(line)["q"] for line in open(out) if line.strip()}
    todo = [(i, n) for i, n in enumerate(names) if n not in done]

    def one(job):
        i, name = job
        try:
            data, _ = popular.get("https://registry.npmjs.org/" + urllib.parse.quote(name, safe="@") + "/latest", attempts=4)
        except RuntimeError as e:
            return {"q": name, "rank": i + 1, "error": str(e)}
        if not data:
            return {"q": name, "rank": i + 1, "error": "not found"}
        try:
            return {"q": name, "rank": i + 1, **reduce_manifest(json.loads(data))}
        except ValueError:
            return {"q": name, "rank": i + 1, "error": "bad json"}

    with open(out, "a") as f, ThreadPoolExecutor(workers) as ex:
        for k, r in enumerate(ex.map(one, todo)):
            f.write(json.dumps(r) + "\n")
            if k % 500 == 0:
                print(f"manifests: {k + 1}/{len(todo)}", flush=True)
                f.flush()


def browser_entry(m):
    """A browser build is declared: `browser`, a CDN file (`unpkg`, `jsdelivr`), or an `exports`
    "browser" condition. (`module` alone marks ESM, which Node-only packages ship too.)"""
    return m.get("browser") or m.get("unpkg") or m.get("jsdelivr") or m.get("exports_browser")


def module_tier(selection, manifests_file, out, n=2000):
    """A second tier: npm high-impact packages (download order) whose only browser signal is a
    `module` field — the ESM entry bundlers read, what applications bundle but pages rarely load
    from a CDN — up to `n` not already selected (excluding @types/*, platform binaries and
    type-only packages). Identity only: the version database is not built for this tier."""
    sel = json.load(open(selection))
    seen = {p["name"] for p in sel["packages"]}
    rows = sorted((json.loads(line) for line in open(manifests_file) if line.strip()), key=lambda r: r["rank"])
    pkgs = list(sel["packages"])
    added = 0
    for r in rows:
        name = r["q"]
        if added >= n or name in seen or r.get("error") or name.startswith("@types/") or r["os"] or r["cpu"] or r["types_only"]:
            continue
        if r.get("module") and not browser_entry(r):
            seen.add(name)
            pkgs.append({"name": name, "rank": len(pkgs) + 1, "download_rank": r["rank"], "source": "npm-high-impact-module"})
            added += 1
    res = dict(sel, packages=pkgs, rule=sel["rule"] + f"; plus a module tier: the first {n} npm high-impact packages (download order) whose only browser signal is a `module` (bundler ESM) entry (identity index only)")
    Path(out).write_text(json.dumps(res, indent=1))
    print(f"{added} module-tier packages; {len(pkgs)} in all -> {out}")


def select(manifests_file, cdn_selection, out, cdn_top=2000):
    cdn = json.load(open(cdn_selection))
    pkgs = [dict(p, source="jsdelivr") for p in cdn["packages"][:cdn_top]]
    seen = {p["name"] for p in pkgs}
    rows = sorted((json.loads(line) for line in open(manifests_file) if line.strip()), key=lambda r: r["rank"])
    skipped = {"types": 0, "platform": 0, "no browser entry": 0, "error": 0, "no code": 0}
    for r in rows:
        n = r["q"]
        if n in seen:
            continue
        if r.get("error"):
            skipped["error"] += 1
        elif n.startswith("@types/"):
            skipped["types"] += 1
        elif r["os"] or r["cpu"]:
            skipped["platform"] += 1
        elif r["types_only"]:
            skipped["no code"] += 1
        elif not browser_entry(r):
            skipped["no browser entry"] += 1
        else:
            seen.add(n)
            pkgs.append({"name": n, "rank": len(pkgs) + 1, "download_rank": r["rank"], "source": "npm-high-impact"})
    res = {
        "rule": (f"top {cdn_top} npm packages by jsDelivr hits over the past year; then npm high-impact packages "
                 "(npm-high-impact top-download: >= 1M weekly downloads), in download order, whose latest release "
                 "declares a browser build (browser, unpkg or jsdelivr field, or an exports 'browser' condition), "
                 "excluding @types/*, platform-specific binaries (os/cpu) and type-only packages"),
        "source": [cdn.get("source"), "https://www.npmjs.com/package/npm-high-impact (lib/top-download.js)"],
        "fetched": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "skipped": skipped,
        "packages": pkgs,
    }
    Path(out).write_text(json.dumps(res, indent=1))
    print(f"{len(pkgs)} packages ({sum(p['source'] == 'jsdelivr' for p in pkgs)} CDN, "
          f"{sum(p['source'] != 'jsdelivr' for p in pkgs)} high-impact); skipped {skipped} -> {out}")


def names_of(path):
    d = json.load(open(path))
    if isinstance(d, dict) and "libraries" in d:
        return list(d["libraries"])
    if isinstance(d, dict) and isinstance(d.get("packages"), dict):
        return list(d["packages"])
    if isinstance(d, dict) and isinstance(d.get("packages"), list):
        return [p["name"] if isinstance(p, dict) else p for p in d["packages"]]
    return list(d)


def relations(files, out, workers=12):
    names = sorted({n for f in files for n in names_of(f)})
    part = Path(str(out) + ".partial")
    res = {}
    if part.exists():
        for line in open(part):
            if line.strip():
                r = json.loads(line)
                res[r["name"]] = r
    todo = [n for n in names if n not in res]

    def one(name):
        try:
            data, _ = popular.get("https://registry.npmjs.org/" + urllib.parse.quote(name, safe="@"), accept="application/vnd.npm.install-v1+json", attempts=4)
        except RuntimeError as e:
            return {"name": name, "error": str(e)}
        if not data:
            return {"name": name, "error": "not found"}
        meta = json.loads(data)
        deps, lockstep = {}, {}
        for v, d in meta.get("versions", {}).items():
            if not STABLE.fullmatch(v):
                continue
            for dep, spec_ in (d.get("dependencies") or {}).items():
                deps.setdefault(dep, []).append(v)
                if isinstance(spec_, str) and spec_.lstrip("=v^~") == v:
                    lockstep.setdefault(dep, []).append(v)
        key = lambda v: tuple(int(x) for x in v.split("."))
        ranges = {k: [min(v, key=key), max(v, key=key)] for k, v in deps.items()}
        return {"name": name, "deps": {k: len(v) for k, v in sorted(deps.items())}, "lockstep": {k: len(v) for k, v in sorted(lockstep.items())},
                "ranges": dict(sorted(ranges.items())),
                "stable": sum(1 for v in meta.get("versions", {}) if STABLE.fullmatch(v)),
                "versions": sorted(v for v in meta.get("versions", {}) if STABLE.fullmatch(v))}

    with open(part, "a") as f, ThreadPoolExecutor(workers) as ex:
        for k, r in enumerate(ex.map(one, todo)):
            f.write(json.dumps(r) + "\n")
            res[r["name"]] = r
            if k % 250 == 0:
                print(f"relations: {k + 1}/{len(todo)}", flush=True)
                f.flush()
    Path(out).write_text(json.dumps({
        "rule": "runtime dependencies declared by any stable release (count of releases), and those pinned at the release's own version (lockstep)",
        "source": "https://registry.npmjs.org (abbreviated packuments)",
        "fetched": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "packages": {n: {k: v for k, v in r.items() if k != "name"} for n, r in sorted(res.items())},
    }, indent=0))
    print(f"{len(res)} packages -> {out}")


def main():
    a = sys.argv[1:]
    if not a:
        sys.exit(__doc__)
    if a[0] == "manifests":
        manifests(a[1], a[2], int(a[3]) if len(a) > 3 else 16)
    elif a[0] == "module-tier":
        module_tier(a[1], a[2], a[3], int(a[4]) if len(a) > 4 else 2000)
    elif a[0] == "select":
        select(a[1], a[2], a[3], int(a[4]) if len(a) > 4 else 2000)
    elif a[0] == "relations":
        files, rest = [x for x in a[1:] if x.endswith(".json")], [x for x in a[1:] if not x.endswith(".json")]
        out = files.pop()
        relations(files, out, int(rest[0]) if rest else 12)
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
