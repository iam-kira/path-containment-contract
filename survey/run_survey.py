"""PCC Phase 2 — empirical survey of real shipping libraries against the corpus.

Feeds every distinct corpus input to each library at the configuration a careful
developer would actually use, then asks the fair question: **after the library
has processed the input, does a hazard still survive?** Some libraries reject a
hazard; some *neutralize* it by rewriting (tarfile strips a leading `/`, so
`/etc/passwd` becomes the safe `etc/passwd`); either way the user is protected.
A **miss** is only counted when the library passes through a name that PCC still
rejects — a residual hazard.

Each library is compared to PCC at the profile matching its realistic use:
  - stdlib `tarfile` `data` filter  ->  PCC profile "windows" (the filter runs
      under the host OS; this is the Windows reading. A Linux run gives the POSIX
      reading — see the note in RESULTS.md).
  - `pathvalidate` (platform="universal")  ->  PCC "portable-strict".

The point is not that a library is wrong — each solves a *different subset*. The
finding is that their residual misses are near-complementary, so no single
library covers the hazard set. That is the case for one shared corpus.

    python survey/run_survey.py        # writes survey/RESULTS.md
"""

import datetime
import json
import os
import platform as _platform
import sys

_BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(_BASE, "python"))
import pcc  # noqa: E402

import tarfile  # noqa: E402

try:
    import pathvalidate
    from pathvalidate import validate_filepath, ValidationError
    _PV_VERSION = pathvalidate.__version__
except ImportError:
    validate_filepath = None
    _PV_VERSION = None

CORPUS = os.path.join(_BASE, "vectors", "lexical.json")

TARFILE_PROFILE = "windows"
PATHVALIDATE_PROFILE = "portable-strict"


def _pcc(dest, name, profile):
    """Call pcc.contain, converting a surrogate-escaped str (a non-UTF-8 name a
    library passed through) back to its real bytes so PCC sees it faithfully."""
    if isinstance(name, str):
        try:
            name.encode("utf-8")
        except UnicodeEncodeError:
            name = name.encode("utf-8", "surrogateescape")
    return pcc.contain(dest, name, profile)


def _decode(v):
    """(raw, name_str): raw is what PCC sees (bytes for input_hex, else str);
    name_str is a str for the string-only library APIs."""
    if v.get("input_hex"):
        raw = bytes.fromhex(v["input_hex"])
        return raw, raw.decode("utf-8", "surrogateescape")
    return v["input"], v["input"]


def tarfile_eval(name_str, dest):
    """-> (decision, surviving_name). decision is 'accept' or 'reject';
    surviving_name is tarfile's (possibly rewritten) member name when accepted."""
    ti = tarfile.TarInfo(name=name_str)
    ti.type = tarfile.REGTYPE
    ti.size = 0
    try:
        m = tarfile.data_filter(ti, dest)
        return "accept", m.name
    except tarfile.FilterError:
        return "reject", None
    except Exception:
        return "reject", None  # any error -> member would not be extracted


def pathvalidate_eval(name_str, _dest):
    if validate_filepath is None:
        return "n/a", None
    try:
        validate_filepath(name_str, platform="universal")
        return "accept", name_str  # pathvalidate validates; it does not rewrite
    except ValidationError:
        return "reject", None
    except Exception:
        return "reject", None


def main():
    with open(CORPUS, encoding="utf-8") as f:
        corpus = json.load(f)

    rows, seen = [], set()
    for v in corpus["vectors"]:
        if v.get("mode") != "lexical":
            continue
        key = ("hex", v["input_hex"]) if v.get("input_hex") else ("str", v["input"])
        if key in seen:
            continue
        seen.add(key)
        raw, name_str = _decode(v)
        rows.append({"id": v["id"], "class": v.get("class", ""), "raw": raw, "name": name_str})

    libs = [
        ("tarfile (data filter)", TARFILE_PROFILE,
         "C:\\root" if os.name == "nt" else "/root", tarfile_eval),
        ("pathvalidate (universal)", PATHVALIDATE_PROFILE, "/root", pathvalidate_eval),
    ]

    results = {}
    for lib_name, profile, dest, eval_fn in libs:
        hazards = caught_reject = neutralized = 0
        miss, over = [], []
        for r in rows:
            pcc_in = _pcc(dest, r["raw"], profile)
            decision, surviving = eval_fn(r["name"], dest)
            if decision == "n/a":
                continue
            if pcc_in.contained:
                if decision == "reject":
                    over.append((r["id"], r["class"]))
                continue
            # input is a hazard under this profile
            hazards += 1
            if decision == "reject":
                caught_reject += 1
                continue
            residual = _pcc(dest, surviving, profile)
            if residual.contained:
                neutralized += 1  # library rewrote it to something safe
            else:
                miss.append((r["id"], r["class"], residual.reason))
        results[lib_name] = {
            "profile": profile, "hazards": hazards, "caught_reject": caught_reject,
            "neutralized": neutralized, "miss": miss, "over": over,
        }

    _write_report(results, len(rows))
    for lib, d in results.items():
        print(f"{lib}: vs {d['profile']} | hazards {d['hazards']} | "
              f"rejected {d['caught_reject']} + neutralized {d['neutralized']} | "
              f"MISS {len(d['miss'])} | over-reject {len(d['over'])}")


def _write_report(results, n_inputs):
    out = os.path.join(_BASE, "survey", "RESULTS.md")
    L = []
    L.append("# PCC Phase 2 — library survey\n")
    L.append(
        "_Auto-generated by [`run_survey.py`](run_survey.py). Each library is run at "
        "the configuration a careful developer would use, then compared to PCC at the "
        "matching profile. A hazard is **caught** if the library rejects it *or* "
        "rewrites it to a name PCC accepts (neutralized). A **miss** is a residual "
        "hazard: the library passes through a name PCC still rejects. An "
        "**over-reject** is the usability cost: PCC accepts the input, the library "
        "refuses it._\n")
    L.append(f"- Generated: {datetime.date.today().isoformat()}")
    L.append(f"- Host: {_platform.system()} / Python {_platform.python_version()}  "
             f"(tarfile's `data` filter is platform-coupled — this is the "
             f"{_platform.system()} reading)")
    L.append(f"- pathvalidate: {_PV_VERSION}")
    L.append(f"- Distinct corpus inputs: {n_inputs}\n")

    L.append("## Summary\n")
    L.append("| library | vs PCC profile | hazards | caught (reject + neutralize) | **residual misses** | over-rejects |")
    L.append("|---|---|---:|---:|---:|---:|")
    for lib, d in results.items():
        caught = d["caught_reject"] + d["neutralized"]
        L.append(f"| {lib} | `{d['profile']}` | {d['hazards']} | "
                 f"{caught} ({d['caught_reject']}+{d['neutralized']}) | "
                 f"**{len(d['miss'])}** | {len(d['over'])} |")
    L.append("")

    L.append("## Residual misses by hazard (PCC reason)\n")
    for lib, d in results.items():
        L.append(f"### {lib} — {len(d['miss'])} residual misses")
        if not d["miss"]:
            L.append("_none_\n")
            continue
        by_reason = {}
        for vid, _cls, reason in d["miss"]:
            by_reason.setdefault(reason, []).append(vid)
        L.append("| PCC reason | inputs passed through unhandled |")
        L.append("|---|---|")
        for reason in sorted(by_reason):
            L.append(f"| `{reason}` | {', '.join(by_reason[reason])} |")
        L.append("")

    L.append("## Reading this\n")
    L.append(
        "`tarfile`'s `data` filter is a **containment** check: it rejects traversal "
        "(`../`) and rooted paths, and neutralizes others by rewriting (a leading `/` "
        "is stripped, a `\\\\server\\share` becomes `server/share`). It does **no** "
        "Windows name hygiene, so reserved device names (`CON`), alternate data "
        "streams (`name:stream`), illegal characters, trailing dot/space and 8.3 "
        "aliases all survive. `pathvalidate` is the mirror image: a **name** "
        "validator that catches reserved names and illegal characters but performs "
        "**no containment**, so `../` traversal and rooted paths pass straight "
        "through. Their residual misses barely overlap — which is the argument for a "
        "single shared corpus that spans both.\n")
    with open(out, "w", encoding="utf-8") as f:
        f.write("\n".join(L))
    print(f"wrote {out}")


if __name__ == "__main__":
    main()
