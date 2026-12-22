#!/usr/bin/env python3
"""Extend the fingerprint index so that every recorded release of a library is covered, from every build form.

`popular.py build` learns from the default file and the +esm bundle of 4 releases and keeps the 40 strings most
releases share: strings only an old release or only the browser build has are lost, and libraries whose few strings
are spread over releases are left out. This step keeps every existing entry and adds to it.

Usage:
  extend_index.py scan WORK_DIR CACHE_DIR [EXTRA_CACHE ...] [--exclude PAIRS.json] [--workers W]
      Per package: the string literals of each release (default, +esm and largest-bundle form), as the engine reads
      them. Writes WORK_DIR/<package slug>.pickle (resumable).
  extend_index.py build WORK_DIR LIBFP.json LOG.json DEPS.json OUT.json [--features FEATURES_DIR PLAN.json] [--exclude PAIRS.json]
      --features: the version database's recorded releases (`versions_db.py fetch`), read for functions too.
      LOG.json: `popular.py build`'s log (groups); DEPS.json: `coverage.py relations` output (npm dependencies).

Rules (none names a package):
  - A string is an anchor of P only when every package holding it is P, a package that bundles P (it holds at least a
    quarter of P's common strings, and P not most of its), or, for a group's first member, an alias. Every release of
    every package counts for this, excluded ones included.
  - A release's largest bundle that shares little (< 30 %) with the package's own other files while one other package
    holds half of it is a vendored copy of that package: not read.
  - --exclude releases (an evaluation's) never give an anchor.
  - Function fingerprints follow the same rules (`fn_cover`, up to MAX_FUNCTIONS): libraries with few strings have
    distinctive functions. FN_COVER of them per release; the engine asks for five.
  - `common` counts the leading anchors that came with the entry (strings most releases share). The engine lets a few of
    those identify a library; strings added here belong to single releases and need other evidence beside them.
  - Anchors are added until each release has COVER of them, least covered release first, most widely shared string
    first; at most MAX_ANCHORS per package. A package not in the index enters it with at least MIN_NEW anchors.
"""
import argparse, gzip, hashlib, importlib.util, json, pickle, subprocess, sys
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("libfp_popular", HERE / "popular.py")
popular = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = popular
spec.loader.exec_module(popular)

FORMS = ("default", "esm", "dist")
COVER, MAX_ANCHORS, MIN_NEW = 8, 60, 3
FN_COVER, MAX_FUNCTIONS, MIN_FUNCTIONS = 10, 64, 5
MAX_TRACKED_OWNERS = 60  # a string in more packages is vocabulary


def h8(s):
    return int.from_bytes(hashlib.blake2b(s.encode("utf-8", "replace"), digest_size=8).digest(), "little")


def scan_one(job):
    name, caches, exclude, out = job
    out = Path(out)
    if out.exists():
        return name, 0
    docs, seen = [], set()
    for c in caches:
        d = Path(c) / popular.slug(name)
        if not d.is_dir():
            continue
        for vd in d.iterdir():
            if not vd.is_dir() or not popular.re.fullmatch(r"\d+\.\d+\.\d+", vd.name):
                continue
            for form in FORMS:
                f = vd / f"{form}.js.gz"
                if f.exists() and (vd.name, form) not in seen:
                    seen.add((vd.name, form))
                    try:
                        t = gzip.decompress(f.read_bytes()).decode("utf-8", "replace")
                    except (OSError, EOFError):
                        continue
                    docs.append((f"{vd.name}|{form}", popular.JSD_IMPORT.sub('""', popular.strip_jsd(t))))
    per, ok, fns = {}, {}, {}
    # a few documents at a time: the probe holds a whole batch in memory
    for i in range(0, len(docs), 6):
        batch = dict(docs[i:i + 6])
        r = subprocess.run([popular.PROBE, "--stdin"], input=popular.framed(list(batch.items())), capture_output=True, timeout=900)
        for line in r.stdout.decode("utf-8", "replace").split("\n"):
            if not line.strip():
                continue
            j = json.loads(line)
            keep = set()
            for x in j["strings"]:
                if not 10 <= len(x) <= 160:
                    continue
                if x not in ok:
                    ok[x] = popular.anchor_ok(x, "\u0000")
                if ok[x]:
                    keep.add(x)
            per[tuple(j["file"].split("|"))] = keep
            fns[tuple(j["file"].split("|"))] = frozenset(int(h, 16) for h in j["fps"])
    tmp = out.with_suffix(".tmp")
    tmp.write_bytes(pickle.dumps({"name": name, "per": per, "fns": fns, "excluded": sorted(v for v, _ in per if (name, v) in exclude)}))
    tmp.replace(out)
    return name, len(docs)


def scan(a):
    work = Path(a.work)
    work.mkdir(parents=True, exist_ok=True)
    exclude = {tuple(x) for x in json.load(open(a.exclude))} if a.exclude else set()
    names = sorted({d.name.replace("__", "/") for c in a.caches for d in Path(c).iterdir() if d.is_dir() and not d.name.startswith("_")})
    jobs = [(n, a.caches, {e for e in exclude if e[0] == n}, work / f"{popular.slug(n)}.pickle") for n in names]
    with ProcessPoolExecutor(a.workers) as ex:
        for i, (n, k) in enumerate(ex.map(scan_one, jobs, chunksize=4)):
            if i % 500 == 0:
                print(f"{i + 1}/{len(jobs)} {n}", flush=True)
    print(f"scanned {len(jobs)} packages", flush=True)


def in_order(order, s):
    return (h for h in order if h in s)


def cover_functions(rel, good, support):
    """Up to MAX_FUNCTIONS of `good`, so that each release has FN_COVER of them."""
    order = sorted(good, key=lambda h: (-support[h], h))
    pool = {v: in_order(order, s) for v, s in rel.items()}
    chosen, have, done = {}, Counter(), set()
    while len(chosen) < MAX_FUNCTIONS:
        v = min((v for v in pool if v not in done and have[v] < FN_COVER), key=lambda v: (have[v], v), default=None)
        if v is None:
            break
        h = next(pool[v], None)
        if h is None:
            done.add(v)
        elif h not in chosen:
            chosen[h] = 1
            for w, s in rel.items():
                have[w] += h in s
    return list(chosen)


def load_functions(job):
    """{release: {form: functions}} of one package: cached builds and the version database's features."""
    name, work, features, releases = job
    f = Path(work) / f"{popular.slug(name)}.pickle"
    d = pickle.loads(f.read_bytes()) if f.exists() else {"fns": {}}
    out = defaultdict(dict)
    for (v, form), s in d.get("fns", {}).items():
        out[v][form] = s
    if features:
        spec = importlib.util.spec_from_file_location("libfp_versions_db", HERE / "versions_db.py")
        vdb = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(vdb)
        for v in releases:
            for form, (fps, _) in (vdb.read_release(Path(features), name, v) or {}).items():
                out[v][form] = out[v].get(form, frozenset()) | fps
    return name, dict(out)


def functions(libs, names, work, features, plan, deps, group, primary, exclude, workers):
    """Adds `fn_cover` to the index, and libraries only their functions identify. Returns (extended, new)."""
    jobs = [(n, work, features, plan.get(n, [])) for n in sorted(set(names) | set(plan))]
    D = {}
    with ProcessPoolExecutor(workers) as ex:
        for n, d in ex.map(load_functions, jobs, chunksize=32):
            if d:
                D[n] = d
    ns = sorted(D)
    owners = defaultdict(list)
    for i, n in enumerate(ns):
        for h in set().union(*[s for r in D[n].values() for s in r.values()]):
            if len(owners[h]) <= MAX_TRACKED_OWNERS:
                owners[h].append(i)
    held_all, common = [], []
    for i, n in enumerate(ns):
        own = set().union(*[s for r in D[n].values() for f, s in r.items() if f != "dist"] or [set()])
        for r in D[n].values():
            s = r.get("dist") or ()
            if len(s) >= 10 and len(own & s) < 0.3 * len(s):
                c = Counter(j for h in s for j in owners[h] if j != i)
                if c and c.most_common(1)[0][1] >= 0.5 * len(s):
                    r["dist"] = frozenset()
        held_all.append(set().union(*[s for r in D[n].values() for s in r.values()]))
        c = Counter(h for r in D[n].values() for h in set().union(*r.values()))
        common.append([h for h, k in c.most_common(400) if 2 * k >= len(D[n])])
    rank = max((fp.get("rank") or 0) for fp in libs.values()) + 1
    ext = new = 0
    for i, n in enumerate(ns):
        if primary.get(n, n) != n and n not in libs:
            continue
        held = Counter(j for h in common[i] for j in owners[h] if j != i)
        ok = {i} | {j for j in held if primary.get(n, n) == n and ns[j] in group.get(n, ())}
        for j, k in held.items():
            if len(common[i]) >= 10 and 4 * k >= len(common[i]) and ns[j] not in deps.get(n, ()):
                back = common[j]
                if not back or sum(h in held_all[i] for h in back) < 0.6 * len(back):
                    ok.add(j)
        rel = {v: frozenset().union(*r.values()) for v, r in D[n].items() if (n, v) not in exclude}
        support = Counter(h for s in rel.values() for h in s)
        good = {h for h in support if len(owners[h]) <= MAX_TRACKED_OWNERS and all(j in ok for j in owners[h])}
        chosen = cover_functions(rel, good, support)
        if len(chosen) < MIN_FUNCTIONS:
            continue
        if n in libs:
            ext += 1
        else:
            libs[n] = entry([], rel, rank)
            rank += 1
            new += 1
        libs[n]["fn_cover"] = "".join(f"{h:016x}" for h in chosen)
    return ext, new


def entry(anchors, releases, rank):
    return {"anchors": anchors, "min_hits": 3, "version_keys": [], "version_phrases": [], "version_header": False,
            "version_nearest": False, "version_max_distance": 50_000, "trained_on": sorted(releases, key=popular.key),
            "source": "popular", "rank": rank}


def build(a):
    db = json.load(open(a.libfp))
    libs, log = db["libraries"], json.load(open(a.log))
    for fp in libs.values():
        if fp["source"] == "popular":
            fp.setdefault("common", len(fp["anchors"]))
    deps = {n: set((d or {}).get("deps") or {}) for n, d in json.load(open(a.deps))["packages"].items()}
    primary, group = {}, defaultdict(set)
    for g in log["groups"]:
        for m in g["members"]:
            primary[m] = g["primary"]
            group[m] |= set(g["members"])

    data = {}
    for f in sorted(Path(a.work).glob("*.pickle")):
        d = pickle.loads(f.read_bytes())
        if d["per"]:
            data[d["name"]] = d
    names = sorted(data)
    # owners of every string (by hash), from every release and form
    owners = {}
    for i, n in enumerate(names):
        for x in set().union(*data[n]["per"].values()):
            k = h8(x)
            o = owners.get(k)
            if o is None:
                owners[k] = [i]
            elif len(o) <= MAX_TRACKED_OWNERS:
                o.append(i)
    print(f"{len(names)} packages, {len(owners)} strings", flush=True)

    vendored = 0
    for n in names:
        per = data[n]["per"]
        own = set().union(*[s for (v, f), s in per.items() if f != "dist"] or [set()])
        for (v, f) in [k for k in per if k[1] == "dist"]:
            s = per[(v, f)]
            if len(s) < 10 or len(s & own) >= 0.3 * len(s):
                continue
            c = Counter(o for x in s for o in owners[h8(x)] if names[o] != n)
            if c and c.most_common(1)[0][1] >= 0.5 * len(s):
                per[(v, f)] = set()
                vendored += 1
    print(f"{vendored} largest bundles are another package's code: not read", flush=True)

    support, common = {}, {}
    for n in names:
        d, rel = data[n], defaultdict(set)
        for (v, f), s in d["per"].items():
            if v not in d["excluded"]:
                rel[v] |= s
        support[n] = (rel, Counter(x for s in rel.values() for x in s))
        top = [x for x, c in support[n][1].items() if 2 * c >= len(rel)]
        common[n] = sorted(top, key=lambda x: (-support[n][1][x], x))[:400]
    allstr = {n: {h8(x) for s in data[n]["per"].values() for x in s} for n in names}

    added = Counter()
    next_rank = max((fp.get("rank") or 0) for fp in libs.values()) + 1
    for n in names:
        rel, sup = support[n]
        held = Counter(o for x in common[n] for o in owners[h8(x)] if names[o] != n)
        bundlers = set()
        for o, k in held.items():
            q = names[o]
            if len(common[n]) >= 10 and 4 * k >= len(common[n]) and q not in deps.get(n, ()):
                back = common[q]
                if not back or sum(h8(x) in allstr[n] for x in back) < 0.6 * len(back):
                    bundlers.add(o)
        me = {n} | (group[n] if primary.get(n, n) == n else set())
        good = {}
        for x, c in sup.items():
            o = owners[h8(x)]
            if len(o) > MAX_TRACKED_OWNERS or any(names[i] not in me and i not in bundlers for i in o):
                continue
            if sum(i not in bundlers for i in o) <= popular.MAX_OWNERS:
                good[x] = c
        fp = libs.get(n)
        if fp is None and primary.get(n, n) != n:
            continue  # an alias without strings of its own: its group's first member speaks
        old = (fp["anchors"] + fp.get("literal_anchors", [])) if fp else []
        chosen = list(old)
        have = {v: sum(x in s for x in old) for v, s in rel.items()}
        key = lambda x: (-good[x], -(len(x.split()) >= 3), -len(x), x)
        pool = {v: sorted((x for x in s if x in good and x not in old), key=key) for v, s in rel.items()}
        while pool and len(chosen) < max(MAX_ANCHORS, len(old)):
            v = min((v for v in pool if pool[v] and have[v] < COVER), key=lambda v: (have[v], v), default=None)
            if v is None:
                break
            x = pool[v].pop(0)
            if x in chosen:
                continue
            chosen.append(x)
            for w, s in rel.items():
                have[w] += x in s
        new = chosen[len(old):]
        if fp is not None:
            if new:
                k = "anchors" if fp["source"] == "popular" else "literal_anchors"
                fp[k] = fp.get(k, []) + new
                added["extended"] += 1
                added["strings"] += len(new)
            continue
        if len(new) < MIN_NEW:
            continue
        libs[n] = entry(new, rel, next_rank)
        next_rank += 1
        added["new"] += 1
        added["strings"] += len(new)
    plan = json.load(open(a.features[1]))["packages"] if a.features else {}
    exclude = {tuple(x) for x in json.load(open(a.exclude))} if a.exclude else set()
    del data, owners, support, common, allstr
    added["fn_extended"], added["fn_new"] = functions(libs, names, a.work, a.features[0] if a.features else None, plan, deps, group, primary, exclude, a.workers)
    db["extended"] = {"rule": "extend_index.py", "cover": COVER, "max_anchors": MAX_ANCHORS, **added}
    Path(a.out).write_text(json.dumps(db, indent=1, sort_keys=True))
    print(dict(added), len(libs), "libraries ->", a.out, flush=True)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan")
    s.add_argument("work"); s.add_argument("caches", nargs="+"); s.add_argument("--exclude"); s.add_argument("--workers", type=int, default=6)
    b = sub.add_parser("build")
    for x in ("work", "libfp", "log", "deps", "out"):
        b.add_argument(x)
    b.add_argument("--features", nargs=2); b.add_argument("--exclude"); b.add_argument("--workers", type=int, default=3)
    a = ap.parse_args()
    scan(a) if a.cmd == "scan" else build(a)
