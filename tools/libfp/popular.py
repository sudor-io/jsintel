#!/usr/bin/env python3
"""Scalable library index: fingerprints for the most-used npm packages, built automatically.

The curated table (`build.py`, `libraries.txt`) covers 49 hand-picked libraries. This tool extends
it to a popularity-ranked package list chosen by a fixed rule, with the same evidence kinds
(strings unique to one package, learned version names and phrases) computed the same way.

Usage:
  popular.py select OUT.json [N]
      The top N (default 1000) npm packages by jsDelivr hits over the past year. The rule is fixed
      before any fingerprint is built and does not look at any benchmark.
  popular.py deps SELECTION.json OUT.json [MIN_DEPENDENTS]
      Commonly bundled packages: dependencies (runtime and peer, latest release, three levels) that
      at least MIN_DEPENDENTS (default 5) of the selected packages pull in; npm metadata only.
  popular.py fetch SELECTION.json LIBFP.json CACHE_DIR [RELEASES] [WORKERS]
      Per selected package (not already in the curated table): RELEASES (default 4) stable npm
      releases at 25/50/75/100 % of its release history (the newest included). Per curated
      library: the releases it was trained on (`trained_on`), used only to keep other packages'
      anchors unique. Each release is fetched twice from jsDelivr: its default file (what a page
      includes from a CDN) and its `+esm` bundle (the package bundled by Rollup/esbuild, what an
      application bundle contains). Files are stored gzip-compressed; nothing is executed.
  popular.py build SELECTION.json LIBFP.json CACHE_DIR OUT.json
      (LIBFP_FN_ANCHORS=FILE adds function anchors from `versions_db.py fnanchors`; LIBFP_DEPS=FILE,
      `coverage.py relations` output, keeps strings a package shares with its own dependencies
      out of its anchors)
      Anchors: string literals of a package's releases that occur in no other package's files
      (selected and curated), preferring those present in many of its releases. Packages whose
      code is largely the same as another package's (lodash / lodash-es) are grouped: the group's
      shared strings identify the group's first member (curated, else most used), and strings
      unique to one member still identify that member. Curated libraries keep their anchors
      minus any that now occur in another package's files. Version names and phrases as build.py.
"""

import datetime
import os
import gzip
import importlib.util
import json
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

spec = importlib.util.spec_from_file_location("libfp_build", Path(__file__).parent / "build.py")
build = importlib.util.module_from_spec(spec)
spec.loader.exec_module(build)

UA = {"User-Agent": "jsintel-libfp"}
MAX_BYTES = 8 << 20
JS_TYPES = ("javascript", "ecmascript")


def get(url, accept=None, attempts=5):
    """Body and content type of url; None on 4xx (permanent). Retries network errors."""
    headers = dict(UA)
    if accept:
        headers["Accept"] = accept
    headers["Accept-Encoding"] = "gzip"
    for i in range(attempts):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=120) as r:
                data = r.read(MAX_BYTES * 4 + 1)
                if r.headers.get("Content-Encoding") == "gzip":
                    data = gzip.decompress(data)
                return data, r.headers.get("Content-Type", "")
        except urllib.error.HTTPError as e:
            if 400 <= e.code < 500 and e.code != 429:
                return None, ""
        except Exception:  # noqa: BLE001 - network: retry
            pass
        time.sleep(2 ** i)
    raise RuntimeError(f"network failure: {url}")


def select(out, n):
    pkgs, page = [], 1
    while len(pkgs) < n:
        data, _ = get(f"https://data.jsdelivr.com/v1/stats/packages?type=npm&period=year&limit=100&page={page}")
        rows = json.loads(data or b"[]")
        if not rows:
            break
        for r in rows:
            if r.get("type") == "npm":
                pkgs.append({"name": r["name"], "hits": r["hits"], "rank": len(pkgs) + 1})
        page += 1
    res = {
        "rule": f"top {n} npm packages by jsDelivr hits over the past year",
        "source": "https://data.jsdelivr.com/v1/stats/packages?type=npm&period=year",
        "fetched": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "packages": pkgs[:n],
    }
    Path(out).write_text(json.dumps(res, indent=1))
    print(f"{len(res['packages'])} packages -> {out}")


def key(v):
    return tuple(int(x) for x in v.split("."))


def stable_versions(name):
    data, _ = get("https://registry.npmjs.org/" + urllib.parse.quote(name, safe="@"), accept="application/vnd.npm.install-v1+json")
    if not data:
        return [], None
    meta = json.loads(data)
    # deprecated releases count, as in the version database: they still run on sites (every
    # crypto-js and AngularJS release is deprecated)
    vs = sorted((v for v in meta.get("versions", {}) if re.fullmatch(r"\d+\.\d+\.\d+", v)), key=key)
    return vs, meta.get("dist-tags", {}).get("latest")


def choose(vs, latest, r):
    """Releases at 25/50/75/100 % of the stable history up to the latest tag."""
    if latest in vs:
        vs = vs[: vs.index(latest) + 1]
    if not vs:
        return []
    picks = []
    for i in range(r):
        f = (i + 1) / r
        v = vs[max(0, round(f * (len(vs) - 1)))]
        if v not in picks:
            picks.append(v)
    return picks


def slug(name):
    return name.replace("/", "__")


def fetch_release(cache, name, ver):
    """Default file and +esm bundle of name@ver into cache (skips what is already there)."""
    d = cache / slug(name) / ver
    done = d / "done"
    if done.exists():
        return json.loads(done.read_text())
    d.mkdir(parents=True, exist_ok=True)
    got = {}
    for form, url in (("default", f"https://cdn.jsdelivr.net/npm/{name}@{ver}"), ("esm", f"https://cdn.jsdelivr.net/npm/{name}@{ver}/+esm")):
        data, ctype = get(url)
        if data and any(t in ctype for t in JS_TYPES) and len(data) <= MAX_BYTES:
            (d / f"{form}.js.gz").write_bytes(gzip.compress(data, 6))
            got[form] = len(data)
    done.write_text(json.dumps(got))
    return got


def fetch(selection, libfp, cache, releases, workers):
    sel = json.load(open(selection))["packages"]
    cur = json.load(open(libfp))["libraries"]
    cache.mkdir(parents=True, exist_ok=True)
    jobs = []
    plan = {}
    meta_dir = cache / "_meta"
    meta_dir.mkdir(parents=True, exist_ok=True)

    def versions(name):
        f = meta_dir / (slug(name) + ".json")
        if f.exists():
            return name, json.loads(f.read_text()), None
        try:
            vs, latest = stable_versions(name)
        except RuntimeError as e:
            return name, None, str(e)
        f.write_text(json.dumps([vs, latest]))
        return name, [vs, latest], None

    todo = [p["name"] for p in sel if p["name"] not in cur]
    with ThreadPoolExecutor(workers) as ex:
        for i, (name, got, err) in enumerate(ex.map(versions, todo)):
            if err:
                print(f"{name}: {err}", flush=True)
                continue
            vs, latest = got
            picks = choose(vs, latest, releases)
            plan[name] = {"releases": picks, "stable_releases": len(vs)}
            jobs += [(name, v) for v in picks]
            if i % 100 == 0:
                print(f"versions resolved: {i + 1}/{len(todo)}", flush=True)
    for name, fp in cur.items():
        plan[name] = {"releases": fp.get("trained_on", []), "curated": True}
        jobs += [(name, v) for v in fp.get("trained_on", [])]
    (cache / "plan.json").write_text(json.dumps(plan, indent=1))

    def one(job):
        try:
            return job, fetch_release(cache, *job), None
        except Exception as e:  # noqa: BLE001
            return job, None, str(e)

    n = 0
    with ThreadPoolExecutor(workers) as ex:
        for (name, v), got, err in ex.map(one, jobs):
            n += 1
            print(f"[{n}/{len(jobs)}] {name}@{v} {err or got}", flush=True)


def read_forms(cache, name, ver):
    d = cache / slug(name) / ver
    out = []
    for form in ("default", "esm"):
        f = d / f"{form}.js.gz"
        if f.exists():
            out.append((form, gzip.decompress(f.read_bytes()).decode("utf-8", "replace")))
    return out


# A jsDelivr header names the tool, not the package: never evidence.
JSD_HEADER = re.compile(r"/\*\*\n \* (?:Minified|Bundled) by jsDelivr.*?\*/\n?", re.S)
# Header comments and build stamps (the engine's `VERSION_LINE`, libs.rs).
BLOCK_COMMENT = re.compile(r"/\*[\s\S]*?\*/")
VERSION_LINE = re.compile(r"(?im)^[ \t/*!]*(?:@?version\s*:?\s*v?|v)(\d+\.\d+\.\d+(?:-[0-9A-Za-z.]+)?)\b|^[ \t/]*v?(\d+\.\d+\.\d+)[ \t]+\(\d{4}-\d{2}-\d{2}\)[ \t]*$")
STAMP = re.compile(r"(?m)^[ \t]*//[ \t]*v?(\d+\.\d+\.\d+)[ \t]+\(\d{4}-\d{2}-\d{2}\)[ \t]*$")
NAMES_ITSELF = re.compile(r"(?i)^[\s/*!]*(?:@?license[\s/*!]+|@?preserve[\s/*!]+)?[a-z@][a-z0-9_./@-]{1,40}\s*(?:-\s*)?v?\d+\.\d+\.\d+")


def same_version(stated, v):
    """`5.0.0-1` (a build number after the version) states release 5.0.0."""
    return stated == v or re.sub(r"-\d+$", "", stated) == v


def header_states_version(text, v):
    """The release states its own version in a header comment that does not start with a
    name-and-version banner (`/** Copyright (c) Tiny Technologies … Version: 5.7.0 */`), or in a
    build stamp line (`// 4.7.6 (2018-01-29)`)."""
    for i, m in enumerate(BLOCK_COMMENT.finditer(text)):
        if i >= 50:
            break
        c = m.group(0)
        if NAMES_ITSELF.match(c):
            continue
        for x in VERSION_LINE.finditer(c):
            if same_version(x.group(1) or x.group(2), v):
                return True
    return any(same_version(x.group(1), v) for x in STAMP.finditer(text[:2_000_000]))


def strip_jsd(t):
    """Without the comment jsDelivr puts first (`Minified by jsDelivr …`, `Bundled by jsDelivr …`,
    `Skipped minification …`; each names `Original file: /npm/<name>@<version>/…`)."""
    if t.startswith("/**"):
        end = t.find("*/")
        if end > 0 and ("jsDelivr" in t[:end] or "Original file: /npm/" in t[:end]):
            return t[end + 2:].lstrip("\n")
    return t


# jsDelivr's +esm bundles import dependencies by CDN path (`from"/npm/zrender@5.4.4/+esm"`):
# not the package's code.
JSD_IMPORT = re.compile(r"""(["'])/npm/[^"'\s]+\1""")


def load_texts(cache, name, releases):
    rel = []
    for v in releases:
        forms = read_forms(cache, name, v)
        if forms:
            rel.append((v, "\n".join(JSD_IMPORT.sub('""', strip_jsd(t)) for _, t in forms)))
    return rel


# Code captured between the closing quote of one literal and the opening quote of the next in
# minified code: object-literal runs (`,a:null,b:!1,`), re-exports. Not stable across builds.
OBJECT_RUN = re.compile(r"[,{]\s*[A-Za-z_$][\w$]*\s*:")
CODE_BITS = re.compile(r"export\s*\{|import\s*\{|\}\s*from\b|[:=,(]\s*!(?:0|1)\b")


# Module specifiers (`./isArrayLikeObject.js`): bundlers replace them.
SPECIFIER = re.compile(r"^\.{1,2}/|^[\w@./-]+\.(?:m|c)?js$")


# Public data and platform vocabulary that many packages embed: IANA time zone names, MIME types,
# `Object.prototype.toString` tags (`[object Float32Array]`).
PUBLIC_DATA = re.compile(r"^(?:Africa|America|Antarctica|Arctic|Asia|Atlantic|Australia|Europe|Indian|Pacific|Etc)/[A-Za-z_+\-/]+$|^(?:application|audio|font|image|model|text|video|multipart)/[\w.+-]+$|^\[object [A-Za-z0-9 ]+\]$")
# A string in more packages' files than this is shared vocabulary, never a new package's anchor.
MAX_OWNERS = 6
# Strings held by more packages than this are vocabulary, not evidence that one package bundles
# another. (MAX_OWNERS, the earlier bound for both, made a popular library that more than six
# indexed packages bundle — zod, ajv — lose every anchor once the index grew: no string counted
# towards its bundlers, so none was "its own or its bundlers'".)
MAX_SHARED_OWNERS = 50


def anchor_ok(x, v):
    return (build.specific(x, v) and len(OBJECT_RUN.findall(x)) < 2 and not CODE_BITS.search(x) and not SPECIFIER.search(x)
            and not PUBLIC_DATA.match(x) and "sourceMappingURL" not in x and "sourceURL=" not in x)


def near_version(text, v, before=200, after=2):
    """(window, starts at the text's start) around each occurrence of `v`. The version regexes
    end at the version, so only these windows need scanning: whole multi-megabyte single-line
    files make the unanchored patterns crawl."""
    out, i = [], text.find(v)
    while i >= 0 and len(out) < 5000:
        a = max(0, i - before)
        out.append((text[a:i + len(v) + after], a == 0))
        i = text.find(v, i + 1)
    return out


def window_matches(pattern, text, v, group=1):
    """Matches of `pattern` in the windows before each occurrence of `v`, skipping those whose
    first group is cut by the window's start."""
    pat = re.compile(pattern, re.I) if isinstance(pattern, str) else pattern
    for w, at_start in near_version(text, v):
        for m in pat.finditer(w):
            g = next((x for x in range(group, (m.lastindex or 0) + 1) if m.group(x) is not None), None)
            if g is not None and m.start(g) == 0 and not at_start:
                continue
            yield m


def stable_version_keys(builds):
    """Names a release's own version is assigned to, kept when they hold it in at least half of
    the releases that assign their version to any name (names with "version" always count)."""
    per = []
    for v, _, text in builds:
        lit = re.compile(build.VERSION_LIT.pattern % re.escape(v))
        get = re.compile(build.VERSION_GETTER.pattern % (re.escape(v), re.escape(v)))
        found = {m.group(1) for m in window_matches(lit, text, v)}
        found |= {m.group(1) or m.group(3) for m in window_matches(get, text, v)}
        per.append({k for k in found if k and ("version" in k.lower() or len(k) >= 4) and k not in ("exports", "value", "default", "name")})
    stating = [f for f in per if f]
    if not stating:
        return []
    c = Counter(k for f in stating for k in f)
    need = max(1, (len(stating) + 1) // 2)
    return [k for k, n in c.most_common(6) if n >= need or "version" in k.lower()]


def version_phrases(lib, builds):
    """build.py's `version_phrases`, scanning only the windows before each version."""
    count, stating = Counter(), 0
    for v, _, text in builds:
        got = set()
        pat = re.compile(build.PHRASE_BEFORE.pattern % re.escape(v), re.I)
        for m in window_matches(pat, text, v):
            words = m.group(1).lower().split()
            while words and words[0] in build.GENERIC:
                words = words[1:]
            while words and words[-1] in ("v", "version", "ver", "version:"):
                words = words[:-1]
            for i in range(len(words)):
                tail = words[i:]
                if tail and tail[0] not in build.GENERIC and len(tail[0]) >= 3:
                    got.add(" ".join(tail))
        if got:
            stating += 1
        count.update(got)
    need = max(2, (stating + 1) // 2) if stating >= 2 else 1
    kept = sorted((p for p, c in count.items() if c >= need and build.names_library(lib, p)), key=lambda p: (len(p), p))
    out = []
    for p in kept:
        if not any(p.endswith(q) for q in out):
            out.append(p)
    return out[:4]


PROBE = str(Path(__file__).resolve().parents[2] / "target" / "release" / "examples" / "fnfp")


def framed(docs):
    """Framed documents for the probe's stdin: `<name>\\t<byte length>\\n<bytes>`."""
    out = bytearray()
    for name, text in docs:
        b = text.encode("utf-8", "replace")
        out += f"{name}\t{len(b)}\n".encode() + b
    return bytes(out)


def probe(args, docs):
    import subprocess
    r = subprocess.run([PROBE, *args], input=framed(docs), capture_output=True, timeout=3600)
    return [json.loads(line) for line in r.stdout.decode("utf-8", "replace").split("\n") if line.strip()]


def release_forms(cache, name, v):
    return [(form, JSD_IMPORT.sub('""', strip_jsd(t))) for form, t in read_forms(cache, name, v)]


def pass1(job):
    """Per package: string literals per release (from the syntax tree, kept only when they
    appear verbatim in the file, as the engine matches text), specific strings with their
    support, version names, header-version flag and version-phrase candidates."""
    cache, name, releases = job
    docs, texts = [], []
    for v in releases:
        forms = release_forms(cache, name, v)
        if forms:
            texts.append((v, "\n".join(t for _, t in forms)))
            docs += [(f"{v}|{form}", t) for form, t in forms]
    if not texts:
        return name, None
    by_doc = {d["file"]: d for d in probe(["--stdin"], docs)}
    per = []
    for v, _ in texts:
        lits = set()
        for form, t in ((f, t) for (n, t) in docs for f in [n.split("|", 1)[1]] if n.split("|", 1)[0] == v):
            for x in by_doc.get(f"{v}|{form}", {}).get("strings", []):
                if x in t:
                    lits.add(x)
        per.append((v, lits))
    support = Counter()
    for v, ls in per:
        for x in ls:
            if anchor_ok(x, v):
                support[x] += 1
    builds = [(v, "", t) for v, t in texts]
    header = sum(header_states_version(t, v) for v, t in texts)
    return name, {
        "releases": [v for v, _ in texts],
        "per": [(v, sorted(x for x in ls if x in support)) for v, ls in per],
        "support": support,
        "version_keys": stable_version_keys(builds),
        "phrases": version_phrases(name, builds),
        "version_header": header >= max(1, (len(texts) + 1) // 2),
    }


def pass_regions(job):
    """Candidates of a package that sit inside the code of a related package (one bundles the
    other) in its own files: that package's strings, not its own (Popper's development messages
    inside a tooltip bundle, core-js polyfill messages inside a storage library)."""
    cache, name, releases, mine, others = job
    excluded = set()
    for v in releases:
        for _, t in release_forms(cache, name, v):
            for q_cands in others.values():
                pos = sorted(i for x in q_cands for i in [t.find(x)] if i >= 0)
                if len(pos) < 3:
                    continue
                # densest run of the related package's strings (neighbours within 20 000 bytes)
                runs, start = [], 0
                for i in range(1, len(pos) + 1):
                    if i == len(pos) or pos[i] - pos[i - 1] > 20_000:
                        if i - start >= 3:
                            runs.append((pos[start] - 2_000, pos[i - 1] + 2_000))
                        start = i
                for x in mine:
                    i = t.find(x)
                    if i >= 0 and any(a <= i <= b for a, b in runs):
                        excluded.add(x)
    return name, excluded


def pass_owners(job):
    """Which candidate anchors occur, as substrings, anywhere in one package's files."""
    cache, name, releases, patfile = job
    docs = [(f"{v}|{form}", t) for v in releases for form, t in release_forms(cache, name, v)]
    found = set()
    for d in probe(["--find", patfile], docs):
        found |= set(d["found"])
    return name, found


SEMVER_ANY = re.compile(r"\d+\.\d+\.\d+")
PHRASE_GAP = re.compile(r"[ \t]*[:-]?[ \t]*(?:version[ \t]+)?v?[ \t]?$", re.I)


def pass2(job):
    """Per package: phrase hits (for uniqueness), and for popular packages the nearest-literal
    check and the version distance, given its anchors."""
    cache, name, releases, anchors, phrase_re = job
    texts = load_texts(cache, name, releases)
    hits = set()
    if phrase_re is not None:
        phrases, lengths = phrase_re
        for _, t in texts:
            for m in SEMVER_ANY.finditer(t):
                # what may stand between a phrase and the version: `: `, `- `, `version `, `v`
                w = PHRASE_GAP.sub("", t[max(0, m.start() - 120):m.start()]).lower()
                for n in lengths:
                    if len(w) >= n and w[-n:] in phrases and (len(w) == n or not w[-n - 1].isalnum()):
                        hits.add(w[-n:])
    near = dist = None
    if anchors:
        checks = [build.nearest_version(t, anchors) == v for v, t in texts if any(a in t for a in anchors)]
        near = bool(checks) and sum(checks) / len(checks) >= 0.8
        dists = []
        for v, t in texts:
            vpos = [m.start() for m in re.finditer(r"""["']v?%s["']""" % re.escape(v), t)]
            apos = [m.start() for a in anchors for m in re.finditer(re.escape(a), t)]
            if vpos and apos:
                dists.append(min(abs(x - y) for x in vpos for y in apos))
        dist = max(4000, int(1.5 * max(dists))) if dists else 50_000
    return name, hits, near, dist


def first_passes(cache, plan, cur, out, workers):
    """Pass 1 (literals, version learning) and the owners of every candidate anchor: which
    packages' files contain it anywhere (the engine matches text, so a string inside another
    package's longer string is not unique)."""
    from multiprocessing import Pool

    t0 = time.time()
    data = {}
    with Pool(workers) as pool:
        for name, d in pool.imap_unordered(pass1, [(cache, n, p["releases"]) for n, p in plan.items()], chunksize=4):
            if d:
                data[name] = d
    print(f"pass 1: {len(data)} packages in {time.time() - t0:.0f}s", flush=True)
    cands = {name: sorted(d["support"], key=lambda x: (-d["support"][x], -len(x), x))[:80] for name, d in data.items()}
    patterns = sorted({x for top in cands.values() for x in top} | {a for fp in cur.values() for a in fp["anchors"]})
    patfile = Path(str(out) + ".patterns.json")
    patfile.write_text(json.dumps(patterns))
    owners = defaultdict(set)
    t0 = time.time()
    with Pool(workers) as pool:
        for name, found in pool.imap_unordered(pass_owners, [(cache, n, data[n]["releases"], str(patfile)) for n in data], chunksize=2):
            for i in found:
                owners[patterns[i]].add(name)
    print(f"owners: {len(patterns)} candidate strings in {time.time() - t0:.0f}s", flush=True)
    return data, dict(owners), cands


def build_index(selection, libfp, cache, out, workers=6):
    from multiprocessing import Pool

    sel = json.load(open(selection))
    rank = {p["name"]: p["rank"] for p in sel["packages"]}
    base = json.load(open(libfp))
    cur = base["libraries"]
    plan = json.load(open(cache / "plan.json"))
    import pickle
    stash = Path(str(out) + ".stash.pickle")
    if os.environ.get("LIBFP_REUSE") and stash.exists():
        data, owners, cands = pickle.loads(stash.read_bytes())
        print(f"reused pass 1 and owners from {stash}", flush=True)
    else:
        data, owners, cands = first_passes(cache, plan, cur, out, workers)
        stash.write_bytes(pickle.dumps((data, owners, cands)))
    for name, d in data.items():
        keep = set(cands[name])
        d["support"] = Counter({x: c for x, c in d["support"].items() if x in keep})

    # How many of B's candidates each other package's files contain.
    cand_of = {n: set(cands[n]) for n in data}
    for n, fp in cur.items():
        if n in data:
            cand_of[n] = set(fp["anchors"])
    shared = defaultdict(Counter)  # B -> {A: candidates of B found in A's files}
    for b, xs in cand_of.items():
        for x in xs:
            ow = owners.get(x, ())
            if len(ow) > MAX_SHARED_OWNERS:
                continue  # shared vocabulary says nothing about bundling
            for a in ow:
                if a != b:
                    shared[b][a] += 1
    # A package's own dependencies (npm metadata, `LIBFP_DEPS`: `coverage.py relations` output,
    # two levels): strings it shares with them are theirs (react-responsive's prop-types
    # messages, addsearch-search-ui's Handlebars runtime), and a dependency never bundles it.
    deps_of = defaultdict(set)
    deps_file = os.environ.get("LIBFP_DEPS")
    if deps_file:
        dd = json.load(open(deps_file))["packages"]
        direct = {n: set((d or {}).get("deps") or {}) for n, d in dd.items()}
        for n in data:
            first = direct.get(n, set())
            deps_of[n] = first | {x for f in first for x in direct.get(f, set())}
    # Groups: one code base under several names (lodash / lodash-es). Containers: packages that
    # bundle B (an SDK bundling axios); B keeps the anchors it shares only with its containers,
    # and the engine counts B found inside a container's code as part of it.
    parent = {n: n for n in data}

    def find(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def holds(a, b, share):
        return len(cand_of[b]) >= 10 and shared[b][a] >= share * len(cand_of[b])

    # Aliases hold most (60 %) of each other's candidates; a bundler holds at least a quarter of
    # B's (a whole or tree-shaken copy). Fewer shared strings are coincidental vocabulary (Zepto
    # and jQuery method names): those strings are no anchors for B.
    containers = defaultdict(set)
    for b in data:
        for a in shared[b]:
            # a dependency of b never bundles b (their shared strings are the dependency's), and
            # a package and its dependency are not one code base; a package that depends on b
            # may well bundle it
            if a in deps_of[b]:
                continue
            if holds(a, b, 0.6) and holds(b, a, 0.6) and b not in deps_of[a]:
                parent[find(a)] = find(b)
            elif holds(a, b, 0.25) and not holds(b, a, 0.6):
                containers[b].add(a)
    members = defaultdict(list)
    for n in data:
        members[find(n)].append(n)
    group_of = {m: tuple(sorted(ms)) for ms in members.values() for m in ms}
    # Related packages (one bundles the other): strings of a package inside the other's code
    # region in its files are the other's.
    related = defaultdict(set)
    for b, cs in containers.items():
        for a in cs:
            related[a].add(b)
            related[b].add(a)
    jobs = [(cache, n, data[n]["releases"], sorted(cand_of[n] - set(cur.get(n, {}).get("anchors", []))) if n not in cur else [],
             {q: sorted(cand_of[q] - cand_of[n]) for q in related[n]}) for n in data if related[n] and n not in cur]
    in_other = {}
    t0 = time.time()
    with Pool(workers) as pool:
        for name, excluded in pool.imap_unordered(pass_regions, jobs, chunksize=2):
            in_other[name] = excluded
    print(f"regions: {sum(len(x) for x in in_other.values())} candidates inside related packages' code, {time.time() - t0:.0f}s", flush=True)

    def primary(ms):
        return sorted(ms, key=lambda m: (m not in cur, rank.get(m, 10**9), m))[0]

    log = {"groups": [{"members": sorted(ms), "primary": primary(ms)} for ms in members.values() if len(ms) > 1],
           "containers": {b: sorted(a) for b, a in containers.items()}, "curated_anchor_drops": {}, "skipped": {}}
    libs = {}
    for name in sorted(data):
        d = data[name]
        allowed = set(group_of[name]) | containers[name]
        if name in cur:
            # Curated anchors stay as validated; strings another package also holds are listed
            # in the build log, and the packages that bundle this library are recorded.
            fp = dict(cur[name])
            shared_with = {a: sorted(owners.get(a, {name}) - allowed) for a in fp["anchors"] if owners.get(a, {name}) - allowed}
            if shared_with:
                log["curated_anchor_drops"][name] = shared_with
            fp["source"] = "curated"
            fp["version_header"] = d["version_header"]
            if containers[name]:
                fp["contained_in"] = sorted(containers[name])
            # Whole string literals learned from its builds exactly as for popular packages
            # (unique as substrings across every package's files), beside the hand-picked
            # substring anchors: the curated anchors are often minified-code fragments that
            # source and re-minified builds do not contain.
            own = {name} | containers[name] | set(group_of[name])
            support = {x: c for x, c in d["support"].items()
                       if owners.get(x, {name}) <= own and len(owners.get(x, ()) - containers[name]) <= MAX_OWNERS and not owners.get(x, set()) & deps_of[name]
                       and anchor_ok(x, "\u0000") and x not in fp["anchors"]}
            chosen = []
            for v, ls in sorted(d["per"], key=lambda x: key(x[0])):
                mine = sorted((x for x in ls if x in support), key=lambda x: (-support[x], -len(x), x))[:10]
                chosen.extend(x for x in mine if x not in chosen)
            lit = sorted(chosen, key=lambda x: (-support[x], -len(x), x))[:40]
            if lit:
                fp["literal_anchors"] = lit
            else:
                fp.pop("literal_anchors", None)
            libs[name] = fp
            continue
        if name not in rank:
            continue
        is_primary = primary(group_of[name]) == name
        own = {name} | containers[name] | (set(group_of[name]) if is_primary else set())
        support = {x: c for x, c in d["support"].items()
                   if owners[x] <= own and len(owners[x] - containers[name]) <= MAX_OWNERS and not owners[x] & deps_of[name]
                   and x not in in_other.get(name, ()) and anchor_ok(x, "\u0000")}
        chosen = []
        for v, ls in sorted(d["per"], key=lambda x: key(x[0])):
            mine = sorted((x for x in ls if x in support), key=lambda x: (-support[x], -len(x), x))[:10]
            chosen.extend(x for x in mine if x not in chosen)
        anchors = sorted(chosen, key=lambda x: (-support[x], -len(x), x))[:40]
        if len(anchors) < 3:
            log["skipped"][name] = f"{len(anchors)} distinctive strings"
            continue
        libs[name] = {
            "anchors": anchors,
            "min_hits": 3,
            "version_keys": d["version_keys"],
            "version_phrases": d["phrases"],
            "version_header": d["version_header"],
            "trained_on": d["releases"],
            "source": "popular",
            "rank": rank[name],
            **({"group": sorted(group_of[name])} if len(group_of[name]) > 1 else {}),
            **({"contained_in": sorted(containers[name])} if containers[name] else {}),
        }
    # only containers that are in the table can be detected
    for fp in libs.values():
        if "contained_in" in fp:
            fp["contained_in"] = [a for a in fp["contained_in"] if a in libs]
            if not fp["contained_in"]:
                del fp["contained_in"]
    # Pass 2: phrase uniqueness over every package's files; nearest-literal check and version
    # distance for the new packages.
    phrases = sorted({p for n, fp in libs.items() if fp["source"] == "popular" for p in fp["version_phrases"]}, key=len, reverse=True)
    phrase_re = ({p.lower() for p in phrases}, sorted({len(p) for p in phrases}, reverse=True)) if phrases else None
    jobs = [(cache, n, plan[n]["releases"], libs[n]["anchors"] if n in libs and libs[n]["source"] == "popular" else None, phrase_re) for n in data]
    hit_by = defaultdict(set)
    t0 = time.time()
    with Pool(workers) as pool:
        for name, hits, near, dist in pool.imap_unordered(pass2, jobs, chunksize=4):
            for h in hits:
                hit_by[h].add(name)
            if name in libs and libs[name]["source"] == "popular":
                libs[name]["version_nearest"] = near
                libs[name]["version_max_distance"] = dist
    print(f"pass 2 in {time.time() - t0:.0f}s", flush=True)
    for name, fp in libs.items():
        if fp["source"] == "popular":
            fp["version_phrases"] = [p for p in fp["version_phrases"] if hit_by.get(p.lower(), set()) <= {name}]
    fn_file = os.environ.get("LIBFP_FN_ANCHORS")
    if fn_file:
        fa = json.load(open(fn_file))["packages"]
        for name, fp in libs.items():
            if name in fa:
                fp["fn_anchors"] = fa[name]
    res = {
        "built": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "curated_from": base.get("built_from", "libfp.json"),
        "selection": {k: sel[k] for k in ("rule", "source", "fetched")},
        "libraries": libs,
    }
    Path(out).write_text(json.dumps(res, indent=1, sort_keys=True))
    Path(str(out) + ".log.json").write_text(json.dumps(log, indent=1, sort_keys=True))
    print(f"{len(libs)} libraries ({sum(1 for f in libs.values() if f['source'] == 'popular')} popular), "
          f"{len(log['groups'])} groups, {len(log['skipped'])} skipped -> {out}")


def deps_select(selection, out, min_dependents=5, depth=3, workers=8):
    """Commonly bundled npm packages: dependencies (runtime and peer, of the latest release,
    followed `depth` levels) that at least `min_dependents` of the selected packages pull in.
    Benchmark-independent: npm metadata of the selection only."""
    seeds = [p["name"] for p in json.load(open(selection))["packages"]]
    deps_cache = {}

    def deps_of(name):
        if name in deps_cache:
            return name, deps_cache[name]
        try:
            data, _ = get("https://registry.npmjs.org/" + urllib.parse.quote(name, safe="@"), accept="application/vnd.npm.install-v1+json")
        except RuntimeError:
            data = None
        ds = []
        if data:
            meta = json.loads(data)
            latest = meta.get("dist-tags", {}).get("latest")
            v = meta.get("versions", {}).get(latest) or {}
            ds = sorted(set(v.get("dependencies") or {}) | set(v.get("peerDependencies") or {}))
        return name, ds

    closure = {s: {s} for s in seeds}
    frontier = {s: {s} for s in seeds}
    for level in range(depth):
        todo = sorted({d for fs in frontier.values() for d in fs} - set(deps_cache))
        with ThreadPoolExecutor(workers) as ex:
            for name, ds in ex.map(deps_of, todo):
                deps_cache[name] = ds
        nxt = {}
        for s, fs in frontier.items():
            new = {d for f in fs for d in deps_cache.get(f, [])} - closure[s]
            closure[s] |= new
            nxt[s] = new
        frontier = nxt
        print(f"level {level + 1}: {len(deps_cache)} packages read", flush=True)
    dependents = Counter()
    for s, c in closure.items():
        for d in c - {s}:
            dependents[d] += 1
    chosen = [(d, n) for d, n in dependents.most_common() if n >= min_dependents and d not in set(seeds)]
    res = {
        "rule": f"runtime and peer dependencies (latest release, {depth} levels) of the selected packages that at least {min_dependents} of them pull in, not themselves selected",
        "from": selection,
        "packages": [{"name": d, "dependents": n, "rank": i + 1} for i, (d, n) in enumerate(chosen)],
    }
    Path(out).write_text(json.dumps(res, indent=1))
    print(f"{len(chosen)} packages -> {out}")


def main():
    cmd = sys.argv[1]
    if cmd == "deps":
        deps_select(sys.argv[2], sys.argv[3], int(sys.argv[4]) if len(sys.argv) > 4 else 5)
        return
    if cmd == "select":
        select(sys.argv[2], int(sys.argv[3]) if len(sys.argv) > 3 else 1000)
    elif cmd == "fetch":
        fetch(sys.argv[2], sys.argv[3], Path(sys.argv[4]), int(sys.argv[5]) if len(sys.argv) > 5 else 4, int(sys.argv[6]) if len(sys.argv) > 6 else 8)
    elif cmd == "build":
        build_index(sys.argv[2], sys.argv[3], Path(sys.argv[4]), Path(sys.argv[5]))
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
