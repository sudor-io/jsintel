#!/usr/bin/env python3
"""Learned version patterns (`crates/jsintel-analyze/data/libver.json`): for every library the
engine fingerprints, the text that sits right before the release's own version string in its
published builds (`/*! Swiper `, `.version="`, `@license Foo v`, `VERSION:"`, …).

Usage:
  libver.py CACHE_DIR LIBFP.json OUT.json [--extra-cache DIR ...] [--exclude PAIRS.json] [--report REPORT.json]

CACHE_DIR is the release cache of `popular.py` (<package slug>/<version>/{default,dist}.js.gz).
--exclude: a JSON list of [package, version] pairs whose builds are never read (keeps an
evaluation's releases out of learning, as `build.py` keeps test versions out of fingerprints).

Rule, per library, from its own builds only:
  1. Every occurrence of a build's own version (as a whole version, optional `v` before it) gives
     candidate contexts: the last N characters before it, N in CONTEXT_LENGTHS.
  2. A context is applied to every build of the library: it is followed by a version-shaped
     string; the build reads right when the versions it finds are exactly its own, wrong when it
     finds any other.
  3. Kept when it reads at least MIN_SHARE (95 %) of the library's builds right, at least
     MIN_BUILDS of them, and none wrong; and it never precedes a version in any other library's
     builds (contexts of every version-shaped string in all other builds).
  4. At most MAX_PER_LIBRARY contexts per library: best coverage first, then longer (more
     specific), each adding a build the others miss or being as good as the first.
Only the contexts are written; no versions, no code.
"""
import argparse
import gzip
import json
import re
from collections import defaultdict
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

CONTEXT_LENGTHS = (6, 8, 10, 12, 16, 20, 24)
MIN_SHARE = 0.95
MIN_BUILDS = 3
MAX_PER_LIBRARY = 3
FORMS = ("default", "dist")
# A version-shaped string after a context: optional `v`, x.y.z, optional pre-release; not part
# of a longer number or word.
AFTER = re.compile(r"v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z]+(?:\.[0-9A-Za-z]+)*)?)(?![0-9A-Za-z])")
ANY_VERSION = re.compile(r"(?<![0-9A-Za-z.])v?\d+\.\d+\.\d+(?:-[0-9A-Za-z]+(?:\.[0-9A-Za-z]+)*)?(?![0-9A-Za-z])")


def strip_jsd(t):
    if t.startswith("/**"):
        end = t.find("*/")
        if end > 0 and ("jsDelivr" in t[:end] or "Original file: /npm/" in t[:end]):
            return t[end + 2:].lstrip("\n")
    return t


def usable(ctx):
    """A context worth testing: not only digits/space/punctuation, no line break, and not
    ending inside a number (the version must start a new token)."""
    return "\n" not in ctx and re.search(r"[A-Za-z]", ctx) and not ctx[-1].isdigit() and not ctx.endswith(".")


def read_texts(job):
    pkg, pdirs, exclude = job
    if isinstance(pdirs, (str, Path)):
        pdirs = [pdirs]
    out, seen = [], set()
    for vdir in sorted((v for d in pdirs if Path(d).is_dir() for v in Path(d).iterdir()), key=lambda x: x.name):
        v = vdir.name
        if not re.fullmatch(r"\d+\.\d+\.\d+(?:-[0-9A-Za-z.]+)?", v) or (pkg, v) in exclude or v in seen:
            continue
        seen.add(v)
        texts = []
        for form in FORMS:
            f = vdir / f"{form}.js.gz"
            if f.exists():
                try:
                    texts.append(strip_jsd(gzip.open(f).read().decode("utf-8", "replace")))
                except (OSError, EOFError):
                    pass
        if texts:
            out.append((v, "\n".join(texts)))
    return pkg, out


def found_after(ctx, text):
    vs = set()
    i = text.find(ctx)
    while i >= 0:
        m = AFTER.match(text, i + len(ctx))
        if m:
            vs.add(m.group(1))
        i = text.find(ctx, i + 1)
    return vs


def candidates(builds):
    """Contexts before each build's own version."""
    out = set()
    for v, text in builds:
        for m in re.finditer(r"(?<![0-9A-Za-z.])v?%s(?![0-9A-Za-z]|\.\d)" % re.escape(v), text):
            start = m.start()
            for n in CONTEXT_LENGTHS:
                if start >= n:
                    ctx = text[start - n:start]
                    if usable(ctx):
                        out.add(ctx)
    return out


def learn_one(args):
    pkg, builds, min_share = args if len(args) == 3 else (*args, MIN_SHARE)
    if len(builds) < MIN_BUILDS:
        return pkg, [], {"builds": len(builds), "why": "too few builds"}
    scored = []
    for ctx in candidates(builds):
        right = wrong = 0
        covered = []
        for v, text in builds:
            vs = found_after(ctx, text)
            if vs == {v}:
                right += 1
                covered.append(v)
            elif vs:
                wrong += 1
                break
        if wrong == 0 and right >= MIN_BUILDS and right >= min_share * len(builds):
            scored.append((right, len(ctx), ctx, frozenset(covered)))
    return pkg, scored, {"builds": len(builds), "valid_contexts": len(scored)}


def foreign_contexts(job):
    """Every context (all CONTEXT_LENGTHS) before any version-shaped string in one library's builds."""
    pkg, builds = job
    out = set()
    for _, text in builds:
        for m in ANY_VERSION.finditer(text):
            s = m.start()
            for n in CONTEXT_LENGTHS:
                if s >= n:
                    out.add(text[s - n:s])
    return pkg, out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cache")
    ap.add_argument("libfp")
    ap.add_argument("out")
    ap.add_argument("--exclude")
    ap.add_argument("--report")
    ap.add_argument("--extra-cache", action="append", default=[])
    ap.add_argument("--min-share", type=float, default=MIN_SHARE,
                    help="share of a library's builds a context must read right (never wrong in any); default 0.95")
    a = ap.parse_args()
    libs = sorted(json.load(open(a.libfp))["libraries"])
    exclude = {tuple(x) for x in json.load(open(a.exclude))} if a.exclude else set()
    caches = [Path(a.cache)] + [Path(c) for c in a.extra_cache]
    jobs = [(p, [c / p.replace("/", "__") for c in caches], exclude) for p in libs if any((c / p.replace("/", "__")).is_dir() for c in caches)]
    with ProcessPoolExecutor() as ex:
        builds = dict(ex.map(read_texts, jobs, chunksize=8))
        learned = list(ex.map(learn_one, [(k, v, a.min_share) for k, v in builds.items()], chunksize=8))
        owners = defaultdict(set)
        for pkg, ctxs in ex.map(foreign_contexts, builds.items(), chunksize=8):
            for c in ctxs:
                owners[c].add(pkg)
    out, report = {}, {"excluded_pairs": len(exclude), "libraries": {}}
    for pkg, scored, info in learned:
        unique = [s for s in scored if owners.get(s[2], set()) <= {pkg}]
        unique.sort(key=lambda s: (-s[0], -s[1], s[2]))
        kept, seen = [], set()
        for right, _, ctx, cov in unique:
            if len(kept) >= MAX_PER_LIBRARY:
                break
            if not kept or not cov <= seen or right == unique[0][0]:
                if any(ctx.endswith(k) or k.endswith(ctx) for k in kept):
                    continue  # one context of a family is enough
                kept.append(ctx)
                seen |= cov
        info["unique_contexts"] = len(unique)
        info["kept"] = kept
        report["libraries"][pkg] = info
        if kept:
            out[pkg] = kept
    Path(a.out).write_text(json.dumps({
        "schema": "jsintel-libver/1",
        "built_from": "published builds in the release cache (jsDelivr default file and largest bundle), "
                      "contexts before each build's own version; see tools/libfp/libver.py",
        "rule": {"context_lengths": CONTEXT_LENGTHS, "min_share": a.min_share, "min_builds": MIN_BUILDS,
                 "max_per_library": MAX_PER_LIBRARY, "foreign_check": "no other library's builds"},
        "libraries": out,
    }, indent=1, sort_keys=True, ensure_ascii=False) + "\n")
    n_build = sum(1 for i in report["libraries"].values() if i["builds"] >= MIN_BUILDS)
    print(f"{len(out)} of {len(libs)} libraries have patterns ({n_build} had >= {MIN_BUILDS} builds)")
    if a.report:
        Path(a.report).write_text(json.dumps(report, indent=1, sort_keys=True))


if __name__ == "__main__":
    main()
