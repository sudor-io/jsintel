#!/usr/bin/env python3
"""Choose, per library, the versions used to BUILD fingerprints (train) and the versions kept
for the v2 EVALUATION (test), before any fingerprint exists.

Usage: select.py libraries.txt OUT.json [SEED]
       select.py --v3 SPLIT_V2.json CACHE_DIR OUT.json SEED   (v3 test versions)
Reads npm registry metadata only (no package code). Stable x.y.z releases only. Versions that
appeared in the Stage-1 library corpus are excluded from both sets (already seen).
Test: 2 versions sampled at random (seeded). Train: up to 6 versions evenly spread over the
remaining releases, always including the newest.
"""
import json, random, re, sys, urllib.request, urllib.parse

SEEN = {("jquery", "3.4.1"), ("bootstrap", "3.3.7"), ("angular", "1.8.2"), ("angular", "1.7.8"), ("bootstrap", "4.3.1"),
        ("bootstrap", "5.3.3"), ("chart.js", "2.9.4"), ("chart.js", "4.4.0"), ("dompurify", "2.0.12"), ("dompurify", "3.1.6"),
        ("handlebars", "4.5.3"), ("handlebars", "4.7.8"), ("jquery", "1.12.4"), ("jquery", "3.7.1"), ("jquery-ui", "1.13.2"),
        ("lodash", "4.17.11"), ("lodash", "4.17.21"), ("moment", "2.29.1"), ("moment", "2.29.4"), ("react-dom", "16.14.0"),
        ("react-dom", "18.2.0"), ("underscore", "1.12.0"), ("underscore", "1.13.6"), ("vue", "2.6.14"), ("vue", "3.4.21")}


def key(v):
    return tuple(int(x) for x in v.split("."))


def v3(split_v2, cache, out, seed):
    """v3 test versions: per library, 2 random stable releases that were never downloaded for
    this work (no tarball in CACHE: not a training, negative, v2 test or Stage-1 version)."""
    from pathlib import Path
    prev = json.load(open(split_v2))["libraries"]
    have = {p.name for p in Path(cache).glob("*.tgz")}
    r = random.Random(seed)
    res = {"seed": seed, "from": split_v2, "libraries": {}}
    for lib, d in prev.items():
        url = "https://registry.npmjs.org/" + urllib.parse.quote(lib, safe="@")
        req = urllib.request.Request(url, headers={"Accept": "application/vnd.npm.install-v1+json", "User-Agent": "jsintel-libfp"})
        meta = json.load(urllib.request.urlopen(req, timeout=60))
        used = set(d["train"]) | set(d["test"]) | {v for l, v in SEEN if l == lib}
        vs = sorted((v for v in meta["versions"] if re.fullmatch(r"\d+\.\d+\.\d+", v) and v not in used
                     and f"{lib.replace('/', '__')}-{v}.tgz" not in have), key=key)
        test = sorted(r.sample(vs, min(2, len(vs))), key=key)
        res["libraries"][lib] = {"train": d["train"], "test": test, "test_v2": d["test"], "candidates": len(vs)}
        print(f"{lib:18} candidates={len(vs):4} test={test}", flush=True)
    json.dump(res, open(out, "w"), indent=1)


def main():
    if sys.argv[1] == "--v3":
        return v3(sys.argv[2], sys.argv[3], sys.argv[4], int(sys.argv[5]))
    libs = [l.strip() for l in open(sys.argv[1]) if l.strip() and not l.startswith("#")]
    seed = int(sys.argv[3]) if len(sys.argv) > 3 else 7171
    r = random.Random(seed)
    out = {"seed": seed, "libraries": {}}
    for lib in libs:
        url = "https://registry.npmjs.org/" + urllib.parse.quote(lib, safe="@")
        req = urllib.request.Request(url, headers={"Accept": "application/vnd.npm.install-v1+json", "User-Agent": "jsintel-libfp"})
        meta = json.load(urllib.request.urlopen(req, timeout=60))
        vs = sorted((v for v in meta["versions"] if re.fullmatch(r"\d+\.\d+\.\d+", v) and (lib, v) not in SEEN), key=key)
        test = sorted(r.sample(vs, min(2, max(0, len(vs) - 3))), key=key) if len(vs) >= 5 else []
        rest = [v for v in vs if v not in test]
        n = min(6, len(rest))
        train = sorted({rest[round(i * (len(rest) - 1) / max(1, n - 1))] for i in range(n)} | ({rest[-1]} if rest else set()), key=key)
        out["libraries"][lib] = {"releases": len(vs), "train": train, "test": test}
        print(f"{lib:18} releases={len(vs):4} train={train} test={test}", flush=True)
    json.dump(out, open(sys.argv[2], "w"), indent=1)


if __name__ == "__main__":
    main()
