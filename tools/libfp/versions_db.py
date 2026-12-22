#!/usr/bin/env python3
"""Release-level version database for JSIntel (function fingerprints + string features).

For every package in a plan and every selected release, the release's features — function-level
structural fingerprints and string literals, hashed exactly as the engine hashes them
(`jsintel_analyze::fnfp`, through `examples/fnfp.rs`) — are recorded; the database maps each
feature to the releases that contain it, as ranges over the package's releases in version order.
Only the features are kept; no code is stored.

Usage:
  versions_db.py plan SELECTION.json OUT.json [--recent N] [--minors M]
      Releases per package: the newest N stable releases (default 20), the last patch release of
      the M (default 20) most recent older minor lines, and the last patch release of every older
      major line.
      Fixed rule, from npm metadata only.
  versions_db.py fetch PLAN.json FEATURES_DIR [WORKERS]
      Per release, the default file and the +esm bundle from jsDelivr; features extracted and
      stored (FEATURES_DIR/<package>/<version>.bin.gz); texts are discarded.
  versions_db.py repair PLAN.json FEATURES_DIR [WORKERS] [--all]
      Releases with under a quarter of their package's richest release's features (jsDelivr gave
      only an entry module) get a third build: their largest JavaScript bundle (named after the
      package, in a build folder first). With --all, every release gets it, so all releases are
      recorded from the same kinds of builds.
  versions_db.py build PLAN.json FEATURES_DIR OUT_DIR [--max-owners K] [--only PKG,PKG]
      One shard per package (OUT_DIR/<package>.vdb, format below) and OUT_DIR/index.json; with
      --only, only those packages' shards are re-encoded (an incremental update).
  versions_db.py fnanchors PLAN.json FEATURES_DIR LIBFP.json OUT.json [DEPS.json]
      Function fingerprints that identify each package (unique to it, bundlers allowed; in at
      least half of its releases), for the identity table (`popular.py build --fn-anchors`).
  versions_db.py pack SHARD_DIR OUT.vdb [--hashes HASHES.bin]
      The shards into one container (read by `jsintel --lib-db OUT.vdb`); only changed packages need
      new shards before re-packing. --hashes adds the whole-file build hashes (`build_hashes.py`).
  versions_db.py eval PLAN.json FEATURES_DIR [--train default|esm|both] [--test default|esm]
      Cross-build attribution: database from one build of every release, queries from the other.

Shard format (little endian; varint = LEB128):
  b"JSVD" u8 format=1
  varint n_releases, then per release: varint len + UTF-8 version, varint feature count
  varint n_features, then per feature in ascending hash order:
      varint (hash - previous hash) — hashes are the low 48 bits of the engine's 64-bit hash
      varint n_ranges, then per range: varint (start - previous end), varint (length - 1)
  optionally: varint n, then every stable release of the package (varint-prefixed), indexed or not
Features present in every release carry no version information and are left out; so are
features found in more than K packages (shared code and helpers, default 4), not counting a
package's bundlers, the packages it bundles and its aliases (from the identity table).
"""

import gzip
import importlib.util
import json
import random
import re
import struct
import subprocess
import sys
import time
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("libfp_popular", HERE / "popular.py")
popular = importlib.util.module_from_spec(spec)
spec.loader.exec_module(popular)

PROBE = str(HERE.parents[1] / "target" / "release" / "examples" / "fnfp")
LIBFP = str(HERE.parents[1] / "crates" / "jsintel-analyze" / "data" / "libfp.json")
MASK48 = (1 << 48) - 1


def key(v):
    return tuple(int(x) for x in v.split("."))


def choose_releases(vs, recent=20, minors=20):
    """The newest `recent` stable releases, the last patch release of the `minors` most recent
    older minor lines, and the last patch release of every older major line."""
    vs = sorted(vs, key=key)
    if len(vs) <= recent:
        return vs
    old, new = vs[:-recent], vs[-recent:]
    minor_last, major_last = {}, {}
    for v in old:
        a, b, _ = v.split(".")
        minor_last[(a, b)] = v
        major_last[a] = v
    keep = set(sorted(minor_last.values(), key=key)[-minors:]) | set(major_last.values())
    return sorted(keep, key=key) + new


def plan(selection, out, recent=20, minors=20):
    sel = json.load(open(selection))
    names = sel["packages"] if isinstance(sel.get("packages"), list) else sel
    names = [p["name"] if isinstance(p, dict) else p for p in names]
    res = {"rule": f"newest {recent} stable releases + last patch of the {minors} most recent older minor lines + last patch of every older major line", "packages": {}}

    def one(name):
        # deprecated releases count: they still run on sites (every AngularJS release is deprecated)
        try:
            data, _ = popular.get("https://registry.npmjs.org/" + popular.urllib.parse.quote(name, safe="@"), accept="application/vnd.npm.install-v1+json")
        except RuntimeError as e:
            return name, None, str(e)
        if not data:
            return name, None, "not found"
        meta = json.loads(data)
        vs = sorted((v for v in meta.get("versions", {}) if re.fullmatch(r"\d+\.\d+\.\d+", v)), key=key)
        latest = meta.get("dist-tags", {}).get("latest")
        if latest in vs:
            vs = vs[: vs.index(latest) + 1]
        return name, (choose_releases(vs, recent, minors), vs), None
    res["all"] = {}
    with ThreadPoolExecutor(8) as ex:
        for name, got, err in ex.map(one, names):
            if got and got[0]:
                res["packages"][name], res["all"][name] = got
            else:
                print(f"{name}: {err or 'no stable releases'}", flush=True)
    Path(out).write_text(json.dumps(res, indent=1))
    print(f"{len(res['packages'])} packages, {sum(len(v) for v in res['packages'].values())} releases -> {out}")


def features_of(docs):
    """[(name, text)] -> {name: (fps set, string-feature set)} through the probe."""
    r = subprocess.run([PROBE, "--features"], input=popular.framed(docs), capture_output=True, timeout=1800)
    out = {}
    for line in r.stdout.decode("utf-8", "replace").split("\n"):
        if line.strip():
            d = json.loads(line)
            out[d["file"]] = ({int(h, 16) for h in d["fps"]}, {int(h, 16) for h in d["sfeat"]})
    return out


def pack_features(fps, strs):
    """fps and string features as two sorted little-endian u64 arrays with counts."""
    a, b = sorted(fps), sorted(strs)
    return struct.pack(f"<II{len(a)}Q{len(b)}Q", len(a), len(b), *a, *b)


def unpack(data):
    na, nb = struct.unpack_from("<II", data, 0)
    vals = struct.unpack_from(f"<{na + nb}Q", data, 8)
    return set(vals[:na]), set(vals[na:])


def fetch_one(feat_dir, name, ver):
    out = feat_dir / popular.slug(name) / f"{ver}.bin.gz"
    if out.exists():
        return "cached"
    docs = []
    for form, url in (("default", f"https://cdn.jsdelivr.net/npm/{name}@{ver}"), ("esm", f"https://cdn.jsdelivr.net/npm/{name}@{ver}/+esm")):
        try:
            data, ctype = popular.get(url, attempts=3)
        except RuntimeError:
            data, ctype = None, ""  # one form failing keeps the other
        if data and any(t in ctype for t in popular.JS_TYPES) and len(data) <= popular.MAX_BYTES:
            text = popular.JSD_IMPORT.sub('""', popular.strip_jsd(data.decode("utf-8", "replace")))
            docs.append((form, text))
    feats = features_of(docs) if docs else {}
    blob = bytearray()
    for form in ("default", "esm"):
        fps, strs = feats.get(form, (set(), set()))
        part = pack_features(fps, strs)
        blob += struct.pack("<I", len(part)) + part
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(gzip.compress(bytes(blob), 6))
    return {f: (len(feats[f][0]), len(feats[f][1])) for f in feats}


def read_release(feat_dir, name, ver):
    """{form: (fps, strings)} of a fetched release, or None."""
    f = feat_dir / popular.slug(name) / f"{ver}.bin.gz"
    if not f.exists():
        return None
    data = gzip.decompress(f.read_bytes())
    out, at = {}, 0
    for form in ("default", "esm"):
        (n,) = struct.unpack_from("<I", data, at)
        out[form] = unpack(data[at + 4:at + 4 + n])
        at += 4 + n
    d = feat_dir / popular.slug(name) / f"{ver}.dist.bin.gz"
    if d.exists():
        out["dist"] = unpack(gzip.decompress(d.read_bytes()))
    return out


def low_coverage(plan_file, feat_dir, share=0.25, floor=100):
    """Releases whose features (all builds) are under `share` of the package's richest release,
    when that has at least `floor`: jsDelivr's default file and bundle were only an entry module."""
    p = json.load(open(plan_file))["packages"]
    out = []
    for name, vs in p.items():
        sizes = {}
        for v in vs:
            r = read_release(feat_dir, name, v)
            if r:
                sizes[v] = sum(len(a) + len(b) for a, b in r.values())
        mx = max(sizes.values(), default=0)
        out += [(name, v) for v, c in sizes.items() if mx >= floor and c < share * mx]
    return out


def largest_bundle(name, ver):
    """Path of the release's own largest JavaScript bundle (jsDelivr file listing): build.py's
    choice, a file named after the package, in a build folder, then the largest; None if none."""
    data, _ = popular.get(f"https://data.jsdelivr.com/v1/packages/npm/{name}@{ver}?structure=flat", attempts=3)
    files = json.loads(data or b"{}").get("files", [])
    cands = [f for f in files if f["name"].endswith((".js", ".mjs", ".cjs")) and not popular.build.EXCLUDE.search(f["name"])
             and 4000 < f.get("size", 0) <= popular.MAX_BYTES]
    if not cands:
        return None
    raw = name.split("/")[-1].lower()
    bases = {b for b in {raw, re.sub(r"(js|-dist|\.js)$", "", raw), raw.split("-")[0], raw.replace(".js", "")} if len(b) >= 3}

    def rank(f):
        fname = f["name"].lower().rsplit("/", 1)[-1]
        named = any(fname.startswith(b) for b in bases)
        built = bool(re.search(r"/(dist|umd|build|bundles?|lib)/", f["name"])) or f["name"].count("/") == 1
        return (named, built, f["size"])

    return max(cands, key=rank)["name"]


def repair_one(feat_dir, name, ver):
    """Features of the release's largest JavaScript bundle (jsDelivr file listing), as a third build."""
    out = feat_dir / popular.slug(name) / f"{ver}.dist.bin.gz"
    if out.exists():
        return "cached"
    best = largest_bundle(name, ver)
    if not best:
        out.write_bytes(gzip.compress(pack_features(set(), set())))
        return "no bundle"
    body, ctype = popular.get(f"https://cdn.jsdelivr.net/npm/{name}@{ver}{best}", attempts=3)
    text = (body or b"").decode("utf-8", "replace")
    feats = features_of([("dist", text)]).get("dist", (set(), set())) if text else (set(), set())
    out.write_bytes(gzip.compress(pack_features(*feats), 6))
    return f"{best} {len(feats[0])}/{len(feats[1])}"


def repair(plan_file, feat_dir, workers=8, every=False):
    """Low-coverage releases, or with `every` all releases without one: a third build (the
    package's own largest bundle) for every release keeps the recorded builds alike across
    releases, so a development build's messages are not mistaken for one release's features."""
    if every:
        p = json.load(open(plan_file))["packages"]
        jobs = [(n, v) for n, vs in p.items() for v in vs if not (feat_dir / popular.slug(n) / f"{v}.dist.bin.gz").exists()]
        print(f"{len(jobs)} releases without a third build", flush=True)
    else:
        jobs = low_coverage(plan_file, feat_dir)
        print(f"{len(jobs)} low-coverage releases", flush=True)

    def one(job):
        try:
            return job, repair_one(feat_dir, *job), None
        except Exception as e:  # noqa: BLE001
            return job, None, str(e)

    done = 0
    with ThreadPoolExecutor(workers) as ex:
        for (n, v), got, err in ex.map(one, jobs):
            done += 1
            if err or done % 100 == 0:
                print(f"[{done}/{len(jobs)}] {n}@{v} {err or got}", flush=True)


def fetch(plan_file, feat_dir, workers=8):
    p = json.load(open(plan_file))["packages"]
    jobs = [(n, v) for n, vs in p.items() for v in vs]
    feat_dir.mkdir(parents=True, exist_ok=True)

    def one(job):
        try:
            return job, fetch_one(feat_dir, *job), None
        except Exception as e:  # noqa: BLE001
            return job, None, str(e)

    done = 0
    t0 = time.time()
    with ThreadPoolExecutor(workers) as ex:
        for (n, v), got, err in ex.map(one, jobs):
            done += 1
            if err or done % 200 == 0:
                print(f"[{done}/{len(jobs)} {time.time() - t0:.0f}s] {n}@{v} {err or got}", flush=True)


def varint(n):
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def ranges_of(idx):
    """Sorted release indexes -> [(start, length)]."""
    out = []
    for i in idx:
        if out and out[-1][0] + out[-1][1] == i:
            out[-1][1] += 1
        else:
            out.append([i, 1])
    return out


def encode_shard(releases, counts, table, all_releases=None):
    """releases: versions in order; counts: features per release; table: {hash48: [release idx]};
    all_releases: every stable release of the package (indexed or not), appended so the engine
    can widen a fit to the releases it has no features for."""
    buf = bytearray(b"JSVD") + bytes([1])
    buf += varint(len(releases))
    for v, c in zip(releases, counts):
        b = v.encode()
        buf += varint(len(b)) + b + varint(c)
    buf += varint(len(table))
    prev = 0
    for h in sorted(table):
        buf += varint(h - prev)
        prev = h
        rs = ranges_of(sorted(table[h]))
        buf += varint(len(rs))
        end = 0
        for s, n in rs:
            buf += varint(s - end) + varint(n - 1)
            end = s + n
    if all_releases:
        buf += varint(len(all_releases))
        for v in all_releases:
            b = v.encode()
            buf += varint(len(b)) + b
    return bytes(buf)


def release_features(feat_dir, name, ver, train):
    r = read_release(feat_dir, name, ver)
    if r is None:
        return None
    forms = [f for f in r if train == "both" or f == train]
    fs = set()
    for f in forms:
        a, b = r[f]
        fs |= a | b
    return {h & MASK48 for h in fs} if fs else None


def build(plan_file, feat_dir, out_dir, max_owners=4, train="both", only=None):
    """Shards for every package of the plan (or only `only`, reusing the others), in two passes:
    package unions for the shared-feature filter, then one package at a time."""
    plan_all = json.load(open(plan_file))
    p, every = plan_all["packages"], plan_all.get("all", {})
    out_dir.mkdir(parents=True, exist_ok=True)
    lib_table = json.load(open(LIBFP))["libraries"] if Path(LIBFP).exists() else {}
    # allowed co-owners of a package's features: its bundlers and aliases; a bundler's copies
    # of the packages it bundles are those packages' code, not its own
    related, bundles = defaultdict(set), defaultdict(set)
    for n, fp in lib_table.items():
        for c in fp.get("contained_in", []):
            related[n].add(c)
            bundles[c].add(n)
        for g in fp.get("group", []):
            if g != n:
                related[n].add(g)

    def releases_of(name):
        rels = [(v, release_features(feat_dir, name, v, train)) for v in sorted(p[name], key=key)]
        return [(v, f) for v, f in rels if f]

    # Pass 1: in how many packages each feature occurs, and which (for features in several).
    t0 = time.time()
    cnt, unions = Counter(), {}
    for name in p:
        u = set()
        for _, f in releases_of(name):
            u |= f
        if u:
            unions[name] = u
            cnt.update(u)
    multi = defaultdict(set)
    for name, u in unions.items():
        for h in u:
            if cnt[h] > 1:
                multi[h].add(name)
    del unions
    print(f"pass 1: {len(cnt)} features in {time.time() - t0:.0f}s", flush=True)
    # Pass 2: one shard per package. Features in more than max_owners packages are helpers and
    # shared code, not counting the package's bundlers and aliases; features also in a package
    # this one bundles belong to that package.
    index_file = out_dir / "index.json"
    index = json.load(open(index_file))["packages"] if (only and index_file.exists()) else {}
    for name in p:
        if only and name not in only and name in index:
            continue
        rels = releases_of(name)
        if len(rels) < 2:
            index.pop(name, None)
            continue
        rel = related[name] | {name}
        inner = bundles[name]
        n = len(rels)
        table = defaultdict(list)
        for i, (_, f) in enumerate(rels):
            for h in f:
                if cnt[h] == 1 or (len(multi[h] - rel) <= max_owners - 1 and not (multi[h] & inner)):
                    table[h].append(i)
        table = {h: ix for h, ix in table.items() if len(ix) < n}
        counts = Counter()
        for ix in table.values():
            for i in ix:
                counts[i] += 1
        data = encode_shard([v for v, _ in rels], [counts[i] for i in range(n)], table, every.get(name))
        (out_dir / f"{popular.slug(name)}.vdb").write_bytes(data)
        index[name] = {"releases": n, "features": len(table), "bytes": len(data), "published": len(every.get(name, []))}
    index_file.write_text(json.dumps({"format": 1, "train": train, "max_owners": max_owners, "built": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "packages": index}, indent=1))
    tot = sum(x["bytes"] for x in index.values())
    print(f"{len(index)} shards, {tot / 1e6:.2f} MB, {sum(x['features'] for x in index.values())} features, {time.time() - t0:.0f}s")


def fn_anchors(plan_file, feat_dir, libfp, out, per_package=24, deps_file=None):
    """Function fingerprints that identify a package: found in no other package's releases
    (except packages that bundle it: `contained_in` in LIBFP, and packages whose releases hold at
    least a quarter of its common functions and more of them than it holds of theirs — of two
    alike, the more popular), present in at least half of its releases (both builds counted), at
    most `per_package`, most widely present first."""
    p = json.load(open(plan_file))["packages"]
    table = json.load(open(libfp))["libraries"]
    support, owners = {}, defaultdict(set)
    for name, vs in p.items():
        cnt, n = Counter(), 0
        for v in vs:
            r = read_release(feat_dir, name, v)
            if not r:
                continue
            fps = r["default"][0] | r["esm"][0]
            if not fps:
                continue
            n += 1
            cnt.update(fps)
        if n:
            support[name] = (cnt, n)
            for h in cnt:
                owners[h].add(name)
    common = {name: [h for h, c in cnt.items() if c * 2 >= n] for name, (cnt, n) in support.items()}
    fns = {}
    for name, vs in p.items():
        s_ = set()
        for v in vs:
            r = read_release(feat_dir, name, v)
            if r:
                s_ |= r["default"][0] | r["esm"][0]
        fns[name] = s_

    def cover(a, b):
        """Share of b's common functions that a's releases hold."""
        cb = common.get(b) or []
        return sum(1 for h in cb if h in fns.get(a, ())) / len(cb) if cb else 0.0

    def rank(n):
        e = table.get(n) or {}
        return (e.get("source") != "curated", e.get("rank", 10**9), n)

    # a package's own dependencies (two levels): functions it shares with them are theirs
    deps_of = defaultdict(set)
    if deps_file:
        dd = json.load(open(deps_file))["packages"]
        direct = {k: set((d or {}).get("deps") or {}) for k, d in dd.items()}
        for k in support:
            first = direct.get(k, set())
            deps_of[k] = first | {x for f in first for x in direct.get(f, set())}
    res = {}
    for name, (cnt, n) in support.items():
        cm = common[name]
        # Packages that bundle this one (the identity table's string rule, on functions): they
        # hold at least a quarter of its common functions, and more of them than it holds of
        # theirs (it is inside them, not they inside it). Of two that hold each other alike (a
        # republished copy), only the more popular owns the shared functions. Without this, a
        # library that dozens of indexed packages bundle (ajv) has none.
        share = Counter(a for h in cm for a in owners[h] if a != name)
        bundlers = set()
        if len(cm) >= 8:
            for a, k in share.items():
                # a dependency of this package never bundles it
                if k * 4 < len(cm) or a in deps_of[name]:
                    continue
                there, back = k / len(cm), cover(name, a)
                if there > back + 0.1 or (abs(there - back) <= 0.1 and rank(name) < rank(a)):
                    bundlers.add(a)
        fp = table.get(name, {})
        allowed = {name} | set(fp.get("contained_in", [])) | bundlers
        good = [h for h in cm if owners[h] <= allowed and not owners[h] & deps_of[name]]
        good.sort(key=lambda h: (-cnt[h], h))
        if len(good) >= 4:
            res[name] = [f"{h:016x}" for h in good[:per_package]]
    Path(out).write_text(json.dumps({"rule": f"function fingerprints unique to the package (bundlers allowed: contained_in, packages holding a quarter of its common functions and more of them than it holds of theirs; of two alike, the more popular), in at least half of its releases; at most {per_package}", "packages": res}, indent=0))
    print(f"{len(res)} packages with function anchors ({sum(len(v) for v in res.values())}) -> {out}")


HASHES_ENTRY = "\0hashes"  # reserved index name: never a package name (engines before 0.3 ignore it)


def pack(shard_dir, out, hashes=None):
    """Shards of `shard_dir` (index.json + <package>.vdb) into one container file:
    b"JSVDB" u8 format=1, u32 index length, index (varint count; per package varint-prefixed
    name, varint offset, varint length; then a varint-prefixed JSON metadata string), shards.
    With `hashes` (a `build_hashes.py` blob), it is stored as one more entry under the reserved
    name `\\0hashes`, after the packages; the metadata records it."""
    idx = json.load(open(shard_dir / "index.json"))
    names = sorted(idx["packages"])
    blobs, entries, off = [], bytearray(), 0
    extra = [(HASHES_ENTRY, Path(hashes).read_bytes())] if hashes else []
    entries += varint(len(names) + len(extra))
    for name, b in [(n, (shard_dir / f"{popular.slug(n)}.vdb").read_bytes()) for n in names] + extra:
        nb = name.encode()
        entries += varint(len(nb)) + nb + varint(off) + varint(len(b))
        blobs.append(b)
        off += len(b)
    meta = {k: v for k, v in idx.items() if k != "packages"} | {"packages": len(names), "releases": sum(x["releases"] for x in idx["packages"].values())}
    if extra:
        meta["build_hashes"] = {"bytes": len(extra[0][1]), "format": 1}
    meta = json.dumps(meta).encode()
    entries += varint(len(meta)) + meta
    with open(out, "wb") as f:
        f.write(b"JSVDB" + bytes([1]) + struct.pack("<I", len(entries)) + bytes(entries))
        for b in blobs:
            f.write(b)
    print(f"{len(names)} packages, {(10 + len(entries) + off) / 1e6:.2f} MB -> {out}")


def attribute(table, n, query):
    """The releases that fit `query` best: fewest query features they lack, then ties kept.
    table: {hash: set(release idx)}; returns (candidates, matched, foreign_min)."""
    m = [table[h] for h in query if h in table]
    if not m:
        return [], 0, 0
    foreign = [0] * n
    for rs in m:
        for i in range(n):
            if i not in rs:
                foreign[i] += 1
    best = min(foreign)
    return [i for i in range(n) if foreign[i] == best], len(m), best


def evaluate(plan_file, feat_dir, train="esm", test="default", max_owners=4):
    p = json.load(open(plan_file))["packages"]
    per = {}
    for name, vs in p.items():
        rels = []
        for v in sorted(vs, key=key):
            r = read_release(feat_dir, name, v)
            if r:
                rels.append((v, r))
        if len(rels) >= 2:
            per[name] = rels
    owners = Counter()
    for name, rels in per.items():
        allf = set()
        for _, r in rels:
            for f in ("default", "esm"):
                allf |= r[f][0] | r[f][1]
        for h in allf:
            owners[h] += 1
    stats = Counter()
    sizes = []
    for kind in ("fps", "strings", "both"):
        exact = contains = total = nomatch = 0
        setsizes = []
        for name, rels in per.items():
            n = len(rels)

            def feats(r, forms):
                fs = set()
                for f in forms:
                    a, b = r[f]
                    fs |= (a if kind != "strings" else set()) | (b if kind != "fps" else set())
                return {h for h in fs if owners[h] <= max_owners}

            tforms = ["default", "esm"] if train == "both" else [train]
            table = defaultdict(set)
            for i, (_, r) in enumerate(rels):
                for h in feats(r, tforms):
                    table[h].add(i)
            table = {h: s for h, s in table.items() if len(s) < n}
            for i, (_, r) in enumerate(rels):
                q = feats(r, [test])
                if not q:
                    continue
                total += 1
                cands, matched, _ = attribute(table, n, q)
                if not cands:
                    nomatch += 1
                    continue
                contains += i in cands
                exact += cands == [i]
                setsizes.append(len(cands))
        setsizes.sort()
        med = setsizes[len(setsizes) // 2] if setsizes else 0
        print(f"{kind:8} train={train} test={test}: queries {total}, exact {exact / max(1, total):.3f}, "
              f"truth in candidates {contains / max(1, total):.3f}, median candidates {med}, no match {nomatch}")


def main():
    cmd = sys.argv[1]
    if cmd == "plan":
        recent = int(sys.argv[sys.argv.index("--recent") + 1]) if "--recent" in sys.argv else 20
        minors = int(sys.argv[sys.argv.index("--minors") + 1]) if "--minors" in sys.argv else 20
        plan(sys.argv[2], sys.argv[3], recent, minors)
    elif cmd == "fetch":
        fetch(sys.argv[2], Path(sys.argv[3]), int(sys.argv[4]) if len(sys.argv) > 4 else 8)
    elif cmd == "build":
        k = int(sys.argv[sys.argv.index("--max-owners") + 1]) if "--max-owners" in sys.argv else 4
        only = set(sys.argv[sys.argv.index("--only") + 1].split(",")) if "--only" in sys.argv else None
        build(sys.argv[2], Path(sys.argv[3]), Path(sys.argv[4]), k, only=only)
    elif cmd == "repair":
        rest = [x for x in sys.argv[4:] if x != "--all"]
        repair(sys.argv[2], Path(sys.argv[3]), int(rest[0]) if rest else 8, "--all" in sys.argv[4:])
    elif cmd == "fnanchors":
        fn_anchors(sys.argv[2], Path(sys.argv[3]), sys.argv[4], sys.argv[5], deps_file=sys.argv[6] if len(sys.argv) > 6 else None)
    elif cmd == "pack":
        pack(Path(sys.argv[2]), Path(sys.argv[3]), sys.argv[sys.argv.index("--hashes") + 1] if "--hashes" in sys.argv else None)
    elif cmd == "eval":
        tr = sys.argv[sys.argv.index("--train") + 1] if "--train" in sys.argv else "esm"
        te = sys.argv[sys.argv.index("--test") + 1] if "--test" in sys.argv else "default"
        evaluate(sys.argv[2], Path(sys.argv[3]), tr, te)
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
