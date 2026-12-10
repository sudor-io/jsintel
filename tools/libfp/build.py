#!/usr/bin/env python3
"""Build JSIntel's library fingerprints from published npm packages (training versions only).

Usage: build.py SPLIT.json CACHE_DIR OUT.json
       build.py --versions-only SPLIT.json CACHE_DIR EXISTING.json OUT.json

For every library in SPLIT.json and every *train* version (test versions are never downloaded):
  1. download the npm tarball (cached) and pick the package's browser build;
  2. extract the string literals of that file;
  3. keep, per library, literals that occur in that library's builds and in no other listed
     library's builds ("anchors"), preferring those present in many of its versions;
  4. find the literal equal to the build's own version and record the name it is assigned to
     (e.g. `VERSION`, `version`), so the version can be read from unseen builds.

Output (embedded into jsintel-analyze): {library: {anchors, min_hits, version_keys, trained_on}}.
The anchors are short strings from the libraries' own code (messages, property names), the
same kind of evidence any fingerprinting tool uses.
"""

import io
import json
import re
import sys
import tarfile
import urllib.parse
import urllib.request
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

UA = {"User-Agent": "jsintel-libfp"}
EXCLUDE = re.compile(r"(locale|i18n|/lang/|\.cjs$|/test|/vendor/|/components/|/debug/|/wasm/|fallback|/legacy/|/spec|\.d\.ts$|worker|/plugins?/|/addons?/|/src/|"
                     r"/node_modules/|\.map$|/types/|/examples?/|/docs?/|/demo|/scripts?/|gulpfile|gruntfile|karma|webpack\.config|rollup\.config)", re.I)
STRING = re.compile(r"""'((?:[^'\\\n]|\\.){10,160})'|"((?:[^"\\\n]|\\.){10,160})"|`((?:[^`\\$]|\\.){10,160})`""")
VERSION_LIT = re.compile(r"""([A-Za-z_$][\w$]*)["']?\s*[:=]\s*["'](v?%s)["']""")
# Getter forms: `{key:"version",get:function(){return"1.5.1"}}` (compiled classes) and
# `get version(){return"1.5.1"}`.
VERSION_GETTER = re.compile(r"""key\s*:\s*["']([A-Za-z_$][\w$]*)["']\s*,\s*get\s*:\s*function(?:\s+[A-Za-z_$][\w$]*)?\s*\(\)\s*\{\s*return\s*["'](v?%s)["']"""
                            r"""|\bget\s+([A-Za-z_$][\w$]*)\s*\(\)\s*\{\s*return\s*["'](v?%s)["']""")
# Words right before a version in a comment or message: "TinyMCE version 7.1.2",
# "in hls.js version 1.5.1", "showdown v 1.8.4".
PHRASE_BEFORE = re.compile(r"""([A-Za-z@][\w@/.-]*(?:[ \t]+[A-Za-z][\w.-]*){0,3})[ \t]*[:-]?[ \t]*(?:version[ \t]+)?v?[ \t]?%s\b""", re.I)
GENERIC = {"version", "v", "release", "build", "the", "of", "in", "for", "and", "with", "license", "licensed", "copyright", "is", "at"}
SEMVER = re.compile(r"\d+\.\d+\.\d+")
SEMVER_LIT = re.compile(r"""["']v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.]+)?)["']""")
NEGATIVES_PER_LIBRARY = 8


def negative_versions(lib, exclude):
    """Extra releases used only to reject strings shared across libraries: up to
    NEGATIVES_PER_LIBRARY spread over the history, never a test or already-seen version."""
    url = "https://registry.npmjs.org/" + urllib.parse.quote(lib, safe="@")
    req = urllib.request.Request(url, headers={"Accept": "application/vnd.npm.install-v1+json", **UA})
    meta = json.load(urllib.request.urlopen(req, timeout=60))
    vs = sorted((v for v in meta["versions"] if re.fullmatch(r"\d+\.\d+\.\d+", v) and v not in exclude),
                key=lambda v: tuple(int(x) for x in v.split(".")))
    n = min(NEGATIVES_PER_LIBRARY, len(vs))
    return sorted({vs[round(i * (len(vs) - 1) / max(1, n - 1))] for i in range(n)})


def nearest_version(text, anchors):
    """The version-shaped literal closest to any anchor occurrence (the run-time fallback)."""
    pos = [m.start() for a in anchors for m in re.finditer(re.escape(a), text)]
    if not pos:
        return None
    best = None
    for m in SEMVER_LIT.finditer(text):
        d = min(abs(m.start() - p) for p in pos)
        if best is None or d < best[0]:
            best = (d, m.group(1))
    return best and best[1]


def tarball(lib, ver, cache: Path):
    f = cache / f"{lib.replace('/', '__')}-{ver}.tgz"
    if not f.exists():
        meta_url = "https://registry.npmjs.org/" + urllib.parse.quote(lib, safe="@") + "/" + ver
        meta = json.load(urllib.request.urlopen(urllib.request.Request(meta_url, headers=UA), timeout=60))
        data = urllib.request.urlopen(urllib.request.Request(meta["dist"]["tarball"], headers=UA), timeout=300).read()
        f.write_bytes(data)
    return f


def browser_build(tgz: Path, lib: str):
    """The file a browser would load: unpkg/jsdelivr/browser field, else the largest plausible
    built .js file. Returns (path, text) or (None, None)."""
    with tarfile.open(tgz) as t:
        members = {m.name: m for m in t.getmembers() if m.isfile()}
        root = next(iter(members)).split("/")[0] if members else "package"
        pkg = {}
        if f"{root}/package.json" in members:
            try:
                pkg = json.load(t.extractfile(members[f"{root}/package.json"]))
            except ValueError:
                pkg = {}
        prefs = {f"{root}/{p.lstrip('./')}" for k in ("unpkg", "jsdelivr", "browser") if isinstance(p := pkg.get(k), str)}
        prefs |= {x + ".js" for x in prefs}
        raw = lib.split("/")[-1].lower()
        bases = {raw, raw.replace(".js", "").replace(".org", ""), re.sub(r"(js|-dist|\.js)$", "", raw), raw.split("-")[0],
                 re.sub(r"js$", "", raw.split("-")[0])}
        bases = {b for b in bases if len(b) >= 3}
        cands = [m for n, m in members.items() if n.endswith((".js", ".mjs")) and not EXCLUDE.search(n) and m.size > 4000]
        if not cands:
            return None, None

        def rank(m):
            fname = m.name.lower().rsplit("/", 1)[-1]
            named = any(fname.startswith(b) for b in bases)
            built = bool(re.search(r"/(dist|umd|build|bundles?)/", m.name)) or m.name.count("/") == 1
            prod = bool(re.search(r"\.min\.|\.prod\.|production", fname)) and "development" not in fname
            return (named, built, prod, m.name in prefs, not fname.endswith(".mjs"), m.size)
        # Apps ship production builds (development warnings stripped): prefer files named after
        # the package, in a build directory, production/minified, then the package's own
        # unpkg/jsdelivr/browser entry, then size.
        cands.sort(key=rank, reverse=True)
        m = cands[0]
        return m.name, t.extractfile(m).read().decode("utf-8", "replace")


CODE = re.compile(r"function\b|return\b|=>|\)\{|\};|===|!==|&&|\|\||\bvar\b|\bthis\.|\(\)")


def literals(text):
    out = set()
    for m in STRING.finditer(text):
        s = next(g for g in m.groups() if g is not None)
        # In minified code the scanner can pair the closing quote of one string with the
        # opening quote of the next and capture the code between them: drop code-like text.
        if "\\" in s or CODE.search(s) or sum(s.count(c) for c in "(){};=") > 3:
            continue
        out.add(s)
    return out


def specific(s, version):
    """A literal worth using as evidence: long enough, has letters, not version-bearing, not a
    bare identifier list or a lone common word."""
    if version in s or SEMVER.search(s):
        return False
    if not re.search(r"[A-Za-z]{3}", s) or len(set(s)) < 6:
        return False
    if len(s) < 14 and not re.search(r"[\s:/._-]", s):
        return False
    return True


def version_keys(builds):
    keys = Counter()
    for v, _, text in builds:
        found = [m.group(1) for m in re.finditer(VERSION_LIT.pattern % re.escape(v), text)]
        found += [m.group(1) or m.group(3) for m in re.finditer(VERSION_GETTER.pattern % (re.escape(v), re.escape(v)), text)]
        for k in set(found):
            # minified names (`m`, `yb`) change from build to build: only stable names count
            if ("version" in k.lower() or len(k) >= 4) and k not in ("exports", "value", "default", "name"):
                keys[k] += 1
    return [k for k, _ in keys.most_common(6)]


def version_phrases(lib, builds):
    """Phrases that introduce a build's own version, kept when they hold in at least half of the
    training builds that state their version in words, and name the library (not 'version')."""
    count, stating = Counter(), 0
    for v, _, text in builds:
        got = set()
        for m in re.finditer(PHRASE_BEFORE.pattern % re.escape(v), text, re.I):
            words = m.group(1).lower().split()
            # keep the shortest tail of the phrase that still contains a name-like word
            while words and words[0] in GENERIC:
                words = words[1:]
            # the version marker itself ("v", "version") is matched at run time, not kept
            while words and words[-1] in ("v", "version", "ver", "version:"):
                words = words[:-1]
            for i in range(len(words)):
                tail = words[i:]
                if tail and tail[0] not in GENERIC and len(tail[0]) >= 3:
                    got.add(" ".join(tail))
        if got:
            stating += 1
        count.update(got)
    need = max(2, (stating + 1) // 2) if stating >= 2 else 1
    # longest-first, phrases that contain a shorter kept phrase are redundant
    kept = sorted((p for p, c in count.items() if c >= need and names_library(lib, p)), key=lambda p: (len(p), p))
    out = []
    for p in kept:
        if not any(p.endswith(q) for q in out):
            out.append(p)
    return out[:4]


def phrase_regex(p):
    return re.compile(re.escape(p) + r"""[ \t]*[:-]?[ \t]*(?:version[ \t]+)?v?[ \t]?\d+\.\d+\.\d+""", re.I)


def _norm(x):
    return re.sub(r"[^a-z0-9]", "", x.lower())


def names_library(lib, phrase):
    """The phrase names the library (`lo-dash` for lodash, `uaparser.js` for ua-parser-js) or is
    a URL of it (`cdn.plyr.io/`); generic words ("editor", "library") are not evidence."""
    if "/" in phrase or re.search(r"\.(org|io|com|net)\b", phrase):
        return True
    base = lib.split("/")[-1]
    tokens = {_norm(base), _norm(re.sub(r"(\.js|js|\.org|\.net|-client|-dist)$", "", base))}
    tokens |= {_norm(t) for t in re.split(r"[-.]", base) if len(t) >= 3 and t not in ("js", "org", "net", "client", "dist", "core")}
    tokens = {t for t in tokens if len(t) >= 3}
    p = _norm(phrase)
    return any(t in p or p in t for t in tokens if len(p) >= 3)


def unique_phrases(lib, phrases, all_builds):
    """Keep phrases that name the library and introduce a version in no other library's
    training builds."""
    keep = []
    for p in (p for p in phrases if names_library(lib, p)):
        r = phrase_regex(p)
        if not any(r.search(t) for other, bs in all_builds.items() if other != lib for _, _, t in bs):
            keep.append(p)
    return keep


def versions_only(split, cache, existing, out):
    """Recompute only the version fields of an existing fingerprint file (anchors unchanged),
    from the same training builds."""
    db = json.load(open(existing))
    all_builds = {}
    for lib in db["libraries"]:
        all_builds[lib] = []
        for v in split["libraries"][lib]["train"]:
            try:
                path, text = browser_build(tarball(lib, v, cache), lib)
            except Exception as e:  # noqa: BLE001
                print(lib, v, "ERROR", e)
                continue
            if text:
                all_builds[lib].append((v, path, text))
    for lib, fp in db["libraries"].items():
        fp["version_keys"] = version_keys(all_builds[lib])
        fp["version_phrases"] = unique_phrases(lib, version_phrases(lib, all_builds[lib]), all_builds)
        print(f"== {lib:18} keys={fp['version_keys']} phrases={fp['version_phrases']}", flush=True)
    db["versions_recomputed"] = "build.py --versions-only (v3: getters, version phrases)"
    Path(out).write_text(json.dumps(db, indent=1, sort_keys=True))


def main():
    if sys.argv[1] == "--versions-only":
        return versions_only(json.load(open(sys.argv[2])), Path(sys.argv[3]), sys.argv[4], sys.argv[5])
    split, cache, out = json.load(open(sys.argv[1])), Path(sys.argv[2]), Path(sys.argv[3])
    cache.mkdir(parents=True, exist_ok=True)
    import importlib.util  # select.py's name clashes with the stdlib module: load it by path
    spec = importlib.util.spec_from_file_location("libfp_select", Path(__file__).parent / "select.py")
    sel = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(sel)
    SEEN = sel.SEEN  # versions of the Stage-1 corpus
    jobs = [(lib, v) for lib, d in split["libraries"].items() for v in d["train"]]
    neg_jobs = []
    for lib, d in split["libraries"].items():
        exclude = set(d["test"]) | set(d["train"]) | {v for l, v in SEEN if l == lib}
        try:
            neg_jobs += [(lib, v) for v in negative_versions(lib, exclude)]
        except Exception as e:
            print(f"{lib}: no negative versions ({e})", flush=True)

    def fetch(job):
        lib, v = job
        try:
            path, text = browser_build(tarball(lib, v, cache), lib)
        except Exception as e:  # network or archive problem: record, skip
            return lib, v, None, None, str(e)
        return lib, v, path, text, None

    builds = defaultdict(list)  # lib -> [(version, path, text)]
    with ThreadPoolExecutor(8) as ex:
        for lib, v, path, text, err in ex.map(fetch, jobs):
            if text:
                builds[lib].append((v, path, text))
            print(f"{lib:18} {v:10} {path or ('ERROR ' + err if err else 'no browser build')}", flush=True)
    negatives = defaultdict(list)  # lib -> [literals], used only to reject shared strings
    with ThreadPoolExecutor(8) as ex:
        for lib, v, path, text, err in ex.map(fetch, neg_jobs):
            if text:
                negatives[lib].append(literals(text))
            print(f"{lib:18} {v:10} negative {path or ('ERROR ' + err if err else 'no browser build')}", flush=True)

    lits = {lib: [(v, literals(t)) for v, _, t in bs] for lib, bs in builds.items()}
    owners = defaultdict(set)
    for lib, per in lits.items():
        for _, ls in per:
            for s in ls:
                owners[s].add(lib)
    for lib, sets in negatives.items():
        for ls in sets:
            for s in ls:
                owners[s].add(lib)

    db = {}
    for lib, per in sorted(lits.items()):
        support = Counter()
        for v, ls in per:
            for s in ls:
                if owners[s] == {lib} and specific(s, v):
                    support[s] += 1
        # Every training build keeps its own best anchors, so old and new major lines are both
        # represented; overall order: support across versions, then length.
        chosen = []
        for v, ls in sorted(per, key=lambda x: x[0]):
            mine = sorted((s for s in ls if s in support), key=lambda s: (-support[s], -len(s), s))[:10]
            chosen.extend(s for s in mine if s not in chosen)
        anchors = sorted(chosen, key=lambda s: (-support[s], -len(s), s))[:40]
        if len(anchors) < 2:
            print(f"== {lib:18} skipped: fewer than 2 distinctive strings", flush=True)
            continue
        hits = [sum(s in ls for s in anchors) for _, ls in per]
        # Enable the nearest-literal version fallback only where it reads its own training builds right.
        checks = [nearest_version(text, anchors) == v for v, _, text in builds[lib] if any(a in text for a in anchors)]
        nearest_ok = bool(checks) and sum(checks) / len(checks) >= 0.8
        # How far a build's own version literal sits from its anchors; at run time a version
        # candidate farther away than this (with margin) belongs to some other code.
        dists = []
        for v, _, text in builds[lib]:
            vpos = [m.start() for m in re.finditer(r"""["']v?%s["']""" % re.escape(v), text)]
            apos = [m.start() for a in anchors for m in re.finditer(re.escape(a), text)]
            if vpos and apos:
                dists.append(min(abs(x - y) for x in vpos for y in apos))
        max_distance = max(4000, int(1.5 * max(dists))) if dists else 50_000
        db[lib] = {
            "anchors": anchors,
            "min_hits": min(3, len(anchors)),
            "version_keys": version_keys(builds[lib]),
            "version_phrases": unique_phrases(lib, version_phrases(lib, builds[lib]), builds),
            "version_nearest": nearest_ok,
            "version_max_distance": max_distance,
            "version_nearest_checked": f"{sum(checks)}/{len(checks)}",
            "trained_on": sorted(v for v, _, _ in builds[lib]),
            "anchor_hits_per_training_build": hits,
        }
        print(f"== {lib:18} builds={len(per)} anchors={len(anchors)} hits/build={hits} version_keys={db[lib]['version_keys']} nearest={db[lib]['version_nearest_checked']}", flush=True)
    out.write_text(json.dumps({"built_from": "npm registry, training split from select.py",
                               "libraries": db}, indent=1, sort_keys=True))


if __name__ == "__main__":
    main()
