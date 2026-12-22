#!/usr/bin/env python3
"""Package relations for the library index: which packages a package's code includes, and which
packages are released in lockstep with an umbrella package. npm metadata and the packages' own
published builds only.

Usage:
  relations.py prefetch CACHE_DIR [WORKERS]
      Fetches the full build (see `observe`) of every release in CACHE_DIR/plan.json ahead.
  relations.py observe LIBFP.json CACHE_DIR ENGINE OUT.json [VDB] [WORKERS]
      Runs the engine (with library nesting off) on every build of every indexed package's
      training releases (jsDelivr default file, +esm bundle, and the package's own largest
      bundle, fetched and cached as dist.js.gz) and records
      the other packages it reports there: code that package's builds carry (a vendored loader,
      bundled plugins, a dependency inlined by its build).
  relations.py drop-copies LIBFP.json BASE.json DEPS.json OBSERVED.json OUT.json
      Drops the packages, not in BASE (an earlier index), that are another package's code
      published under a second name (each reported on the other's own builds, the copy's name
      containing the original's).
  relations.py apply LIBFP.json DEPS.json OBSERVED.json OUT.json [KNOWN.json …] [--usage SELECTION.json]
      Writes `includes` (runtime dependencies, three levels, of any stable release, that are
      in the identity index), `carries` (the
      packages observed on its own builds; aliases excluded from both) and `part_of` (the unique root of the lockstep relation: a package pinned at the
      pinning release's own version in at least half of the releases that declare it, whose own
      stable versions are (95 %) all the pinning package's, followed upwards) into the index.
"""

import gzip
import json
import os
import re
import subprocess
import sys
import tempfile
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

NORM = re.compile(r"[^a-z0-9]")


def norm(n):
    s = n.strip().lower()
    for suf in (".js", "-js", "js", ".css", "-css", "css"):
        if len(s) > len(suf) + 2 and s.endswith(suf):
            s = s[: -len(suf)]
            break
    return NORM.sub("", s)


def slug(name):
    return name.replace("/", "__")


_VDB = []


def _vdb():
    """versions_db.py, loaded once."""
    if not _VDB:
        import importlib.util
        spec = importlib.util.spec_from_file_location("libfp_vdb", Path(__file__).parent / "versions_db.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        _VDB.append(mod)
    return _VDB[0]


def full_build(cache, name, ver):
    """The release's own largest bundle (named after the package, in a build folder first: the
    version database's third build), cached as dist.js.gz next to its other builds; b"" when it
    has none. The minified default file often leaves out what the full build bundles (select2's
    AMD loader is only in select2.full.js)."""
    f = cache / slug(name) / ver / "dist.js.gz"
    if f.exists():
        return gzip.decompress(f.read_bytes())
    vdb_mod = _vdb()
    best = vdb_mod.largest_bundle(name, ver)
    body = b""
    if best:
        try:
            body, _ = vdb_mod.popular.get(f"https://cdn.jsdelivr.net/npm/{name}@{ver}{best}", attempts=3)
        except RuntimeError:
            body = None
        body = body or b""
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_bytes(gzip.compress(body, 6))
    return body


def observe(libfp, cache, engine, out, vdb=None, workers=8):
    libs = json.load(open(libfp))["libraries"]
    cache = Path(cache)
    env = dict(os.environ, JSINTEL_LIBS_FLAT="1")

    def one(name):
        fp = libs[name]
        files = []
        with tempfile.TemporaryDirectory(prefix="jsintel-rel-") as tmp:
            for v in fp.get("trained_on", []):
                d = cache / slug(name) / v
                try:
                    body = full_build(cache, name, v)
                except Exception:  # noqa: BLE001 - network: the other builds still count
                    body = b""
                if body:
                    p = Path(tmp) / f"{v}__dist.js"
                    p.write_bytes(body)
                    files.append(p)
                for form in ("default", "esm"):
                    f = d / f"{form}.js.gz"
                    if f.exists():
                        p = Path(tmp) / f"{v}__{form}.js"
                        p.write_bytes(gzip.decompress(f.read_bytes()))
                        files.append(p)
            if not files:
                return name, {}, 0
            cmd = [engine, "-f", "jsonl", *(["--lib-db", vdb] if vdb else []), *map(str, files)]
            try:
                r = subprocess.run(cmd, capture_output=True, timeout=900, env=env)
            except subprocess.TimeoutExpired:
                return name, {}, len(files)
        seen = defaultdict(set)
        group = {norm(name)} | {norm(g) for g in fp.get("group", [])}
        for line in r.stdout.decode("utf-8", "replace").splitlines():
            try:
                rep = json.loads(line)
            except ValueError:
                continue
            rel = Path(rep.get("file", "")).name.split("__")[0]
            for lib in rep.get("libraries") or []:
                if norm(lib["name"]) not in group:
                    seen[lib["name"]].add(rel)
        return name, {k: sorted(v) for k, v in seen.items()}, len(files)

    res = {}
    names = sorted(libs)
    with ThreadPoolExecutor(workers) as ex:
        for i, (name, seen, n) in enumerate(ex.map(one, names)):
            if seen:
                res[name] = seen
            if i % 200 == 0:
                print(f"observe: {i + 1}/{len(names)}", flush=True)
    Path(out).write_text(json.dumps({
        "rule": "packages the engine (nesting off) reports on each indexed package's own training builds, other than itself and its group",
        "packages": res,
    }, indent=0, sort_keys=True))
    print(f"{len(res)} packages carry other packages' code -> {out}")


def republished(libs, base, deps, observed):
    """Packages of LIBS that are another package's code under a second name: each is reported on
    the other's own builds (on at least half of the copy's), the copy is named after the original
    (`jquery-slim`; `@turf/turf` and `turf-jsts` only share bundled code), and neither declares the
    other as a dependency. Only packages that are not in BASE (an earlier index) are taken for the copy;
    {copy: original}."""
    out = {}
    for name in sorted(set(libs) - set(base)):
        n = max(len(libs[name].get("trained_on", [])), 1)
        for other, seen in (observed.get(name) or {}).items():
            if other not in base or other not in libs or len(seen) * 2 < n or name not in (observed.get(other) or {}):
                continue
            if norm(other.split("/")[-1]) not in NORM.sub("", name.lower()):
                continue
            if other in (deps.get(name) or {}).get("deps", {}) or name in (deps.get(other) or {}).get("deps", {}):
                continue
            out[name] = other
            break
    return out


def drop_copies(libfp, base_file, deps_file, observed_file, out):
    """Writes OUT: LIBFP without the republished packages, and without references to them."""
    d = json.load(open(libfp))
    libs = d["libraries"]
    gone = republished(libs, json.load(open(base_file))["libraries"], json.load(open(deps_file))["packages"], json.load(open(observed_file))["packages"])
    for n in gone:
        del libs[n]
    for fp in libs.values():
        for k in ("contained_in", "group"):
            if any(x in gone for x in fp.get(k, [])):
                fp[k] = [x for x in fp[k] if x not in gone]
    Path(out).write_text(json.dumps(d, indent=1, sort_keys=True))
    print(f"{len(gone)} republished packages dropped, {len(libs)} left -> {out}")
    for n, o in gone.items():
        print(f"  {n} = {o}")


def known_names(paths):
    out = set()
    for p in paths:
        d = json.load(open(p))
        if isinstance(d, dict) and "libraries" in d:
            out |= set(d["libraries"])
        elif isinstance(d, dict) and isinstance(d.get("packages"), dict):
            out |= set(d["packages"])
        elif isinstance(d, dict) and isinstance(d.get("packages"), list):
            out |= {x["name"] if isinstance(x, dict) else x for x in d["packages"]}
    return out


def apply(libfp, deps_file, observed_file, out, known_files, usage_file=None):
    """Writes OUT (the index without relations) and, next to it, OUT's `librel.json` sibling
    (`<dir>/librel.json`): the engine reads relations lazily, only for files with findings, and each package's entry only when it is found (hence one
    string per package: `name first last|…`)."""
    base = json.load(open(libfp))
    libs = base["libraries"]
    deps = json.load(open(deps_file))["packages"]
    observed = json.load(open(observed_file))["packages"] if observed_file != "-" else {}
    known = set(libs) | known_names(known_files)

    def direct(n):
        return set((deps.get(n) or {}).get("deps", {}))

    key = lambda v: tuple(int(x) for x in v.split("."))

    rel_includes, rel_carries = {}, {}
    # includes: dependency closure (three levels) that the engine can report, each with the range
    # of the package's own releases through which it is a dependency (first and last release
    # declaring the first-level dependency that leads to it)
    for name, fp in libs.items():
        rng = (deps.get(name) or {}).get("ranges") or {}
        via = {d: rng.get(d) for d in direct(name)}
        closure, frontier = set(via), set(via)
        for _ in range(2):
            nxt = set()
            for f in frontier:
                for d in direct(f) - closure - {name}:
                    a, b = via.get(d), via.get(f)
                    via[d] = b if a is None else a if b is None else [min(a[0], b[0], key=key), max(a[1], b[1], key=key)]
                    nxt.add(d)
            closure |= nxt
            frontier = nxt
        # aliases (one code base under two names) are not each other's parts, whichever side
        # records the group
        group = set(fp.get("group", [])) | {name} | {m for m, f in libs.items() if name in f.get("group", [])}
        # only what the engine can find by its code (indexed packages); a name a banner alone
        # gives is held by position (`nest`)
        inc = {d for d in closure if d in libs} - group
        car = set(observed.get(name, {})) - group - inc
        fp.pop("includes", None)
        fp.pop("carries", None)
        if inc:
            rel_includes[name] = "|".join(" ".join([d, *(via.get(d) or [])]) for d in sorted(inc))
        if car:
            rel_carries[name] = "|".join(sorted(car))

    # lockstep: Y pins X at Y's own version (in at least two releases and half of those that
    # declare X), and X never published on its own: at least 95 % of X's stable versions are Y
    # versions (`@vue/runtime-core` with `vue`; not `framer-motion` under its newer umbrella
    # `motion`, nor `react` under the old `react-dom` releases that pinned it)
    # and Y is not requested less than X (jsDelivr hits, USAGE): an add-on pins the package it
    # extends (`socket.io` and `socket.io-client`, `@lexical/yjs` and `lexical`)
    usage = {}
    if usage_file:
        ps = json.load(open(usage_file))["packages"]
        usage = {(x["name"] if isinstance(x, dict) else x): i for i, x in enumerate(ps)}
    up = defaultdict(set)
    vers = {n: set(d.get("versions") or ()) for n, d in deps.items()}
    for y, d in deps.items():
        for x, n in (d.get("lockstep") or {}).items():
            xv = vers.get(x) or set()
            if n >= 2 and n * 2 >= d.get("deps", {}).get(x, n) and xv and len(xv & vers[y]) >= 0.95 * len(xv) and usage.get(y, len(usage)) <= usage.get(x, len(usage)):
                up[x].add(y)

    def roots(x):
        seen, todo, out_ = set(), [x], set()
        while todo:
            c = todo.pop()
            ps = up.get(c, set()) - {c}
            if not ps and c != x:
                out_.add(c)
            for p in ps - seen:
                seen.add(p)
                todo.append(p)
        return out_

    parts = {}
    for name in sorted(known | set(deps)):
        rs = {r for r in roots(name) if r in known}
        if len(rs) == 1:
            parts[name] = next(iter(rs))
    for fp in libs.values():
        fp.pop("part_of", None)
    base.pop("part_of", None)
    rel = {
        "rule_includes": "runtime dependencies (three levels, any stable release) that are in the identity index, with the first and last of the package's releases declaring them",
        "rule_carries": "packages the engine reports on the package's own builds (default file, +esm bundle, its own largest bundle)",
        "rule_part_of": "unique root of the lockstep relation (pinned at the pinning release's own version, its versions (95 %) all the pinning package's)",
        "sources": [deps_file, observed_file],
        "includes": rel_includes,
        "carries": rel_carries,
        "part_of": parts,
    }
    base.pop("relations", None)
    Path(out).write_text(json.dumps(base, indent=1, sort_keys=True))
    (Path(out).parent / "librel.json").write_text(json.dumps(rel, separators=(",", ":"), sort_keys=True))
    print(f"includes on {len(rel_includes)} packages ({sum(v.count("|") + 1 for v in rel_includes.values())} names), carries on {len(rel_carries)}; part_of: {len(parts)} packages")


def prefetch(cache, workers=8):
    """Full builds of every release in CACHE_DIR/plan.json (the identity index's training
    releases), ahead of `observe`."""
    cache = Path(cache)
    plan = json.load(open(cache / "plan.json"))
    jobs = [(n, v) for n, p in plan.items() for v in p.get("releases", [])]

    def one(job):
        try:
            return job, len(full_build(cache, *job)), None
        except Exception as e:  # noqa: BLE001
            return job, 0, str(e)

    with ThreadPoolExecutor(workers) as ex:
        for i, ((n, v), size, err) in enumerate(ex.map(one, jobs)):
            if err or i % 500 == 0:
                print(f"[{i + 1}/{len(jobs)}] {n}@{v} {err or size}", flush=True)


def main():
    a = sys.argv[1:]
    if not a:
        sys.exit(__doc__)
    if a[0] == "prefetch":
        prefetch(a[1], int(a[2]) if len(a) > 2 else 8)
    elif a[0] == "observe":
        observe(a[1], a[2], a[3], a[4], a[5] if len(a) > 5 else None, int(a[6]) if len(a) > 6 else 8)
    elif a[0] == "drop-copies":
        drop_copies(*a[1:6])
    elif a[0] == "apply":
        usage = a[a.index("--usage") + 1] if "--usage" in a else None
        apply(a[1], a[2], a[3], a[4], [x for x in a[5:] if x not in ("--usage", usage)], usage)
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
