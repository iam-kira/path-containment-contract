"""PCC Phase 2 — empirical survey of real shipping libraries against the corpus.

Every library is held to one bar: **portable-strict** — "safe to extract when
you do not control the target OS", the real threat model for archives, uploads
and agent file tools. For each corpus input that PCC rejects as a hazard, we ask
what the library actually passes through, and whether a hazard *survives* in that
output:

  - A hazard is **caught** if the library rejects it, or rewrites it to a name
    that is safe (tarfile strips a leading `/`; securejoin clamps `../` back
    inside root). Either way the user is protected.
  - A **miss** is a residual hazard: the surviving name still escapes root
    (containment) or is still an illegal/dangerous name (name hygiene).

The residual check is two-step so it is fair: `windows` profile flags genuine
escapes and Windows name rules but allows *internal* `a/../b` (which resolves
inside root); `portable-strict` then adds the POSIX-only name checks. This way a
library is never dinged for a `..` that never leaves the root.

Python libraries run inline. Other languages emit a small decisions file
(`survey/adapters/<lang>/<lib>.decisions.json`, id -> {decision, surviving_hex});
this script classifies them uniformly through pcc.py. Run their adapters first
(see survey/adapters/*/README or the CI `survey` job); any library whose file is
absent is simply skipped.

    python survey/run_survey.py        # writes survey/RESULTS.md
"""

import datetime
import glob
import json
import os
import platform as _platform
import sys
import tempfile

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
DEST = "/root"  # for PCC: root only assembles the resolved path; verdicts are root-independent
# tarfile's data filter touches the filesystem (realpath/commonpath), so it needs a
# real, accessible root — not an unreadable path like /root on a CI runner.
_TAR_DEST = tempfile.mkdtemp(prefix="pcc-survey-tar-")

CONTAINMENT = {pcc.E_PARENT_TRAVERSAL, pcc.E_ABSOLUTE, pcc.E_DRIVE_ABSOLUTE,
               pcc.E_DRIVE_RELATIVE, pcc.E_ROOT_RELATIVE, pcc.E_UNC, pcc.E_NAMESPACE_PREFIX}
NAME = {pcc.E_RESERVED_NAME, pcc.E_ADS, pcc.E_ILLEGAL_CHAR, pcc.E_TRAILING_DOT_SPACE,
        pcc.E_SHORT_NAME, pcc.E_CONTROL_OR_BIDI, pcc.E_COMPONENT_TOO_LONG,
        pcc.E_NUL_BYTE, pcc.E_INVALID_UTF8, pcc.E_EMPTY_INPUT}
# Name hazards the lenient `windows` escape check does not cover (POSIX-only).
_WINDOWS_BLIND = {pcc.E_CONTROL_OR_BIDI, pcc.E_COMPONENT_TOO_LONG}


def _pcc(name, profile):
    if isinstance(name, str):
        try:
            name.encode("utf-8")
        except UnicodeEncodeError:
            name = name.encode("utf-8", "surrogateescape")
    return pcc.contain(DEST, name, profile)


def residual_reason(name):
    """Reason a hazard survives in `name`, or None if the name is safe.
    `windows` catches escapes + Windows name rules but allows internal `..`;
    `portable-strict` adds POSIX-only name checks."""
    esc = _pcc(name, "windows")
    if not esc.contained:
        return esc.reason
    strict = _pcc(name, "portable-strict")
    if not strict.contained and strict.reason in _WINDOWS_BLIND:
        return strict.reason
    return None


def _decode(v):
    if v.get("input_hex"):
        raw = bytes.fromhex(v["input_hex"])
        return raw, raw.decode("utf-8", "surrogateescape")
    return v["input"], v["input"]


# ---- inline Python adapters: return (decision, surviving_name) ---------------

def tarfile_eval(name_str):
    ti = tarfile.TarInfo(name=name_str)
    ti.type = tarfile.REGTYPE
    ti.size = 0
    try:
        return "accept", tarfile.data_filter(ti, _TAR_DEST).name
    except (tarfile.FilterError, ValueError, OSError):
        # FilterError = unsafe; ValueError/OSError = unrepresentable/invalid name
        # (e.g. NUL, or a Windows namespace path) -> would not extract.
        return "reject", None


def pathvalidate_eval(name_str):
    try:
        validate_filepath(name_str, platform="universal")
        return "accept", name_str  # validates; does not rewrite
    except ValidationError:
        return "reject", None
    except Exception:
        return "reject", None


def _inline_providers():
    libs = [("tarfile data filter", "python (stdlib)", tarfile_eval)]
    if validate_filepath is not None:
        libs.append(("pathvalidate universal", f"python {_PV_VERSION}", pathvalidate_eval))
    return libs


def _external_providers():
    """Load each survey/adapters/<lang>/<lib>.decisions.json."""
    out = []
    for path in sorted(glob.glob(os.path.join(_BASE, "survey", "adapters", "*", "*.decisions.json"))):
        with open(path, encoding="utf-8") as f:
            d = json.load(f)
        out.append(d)
    return out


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
        rows.append({"id": v["id"], "raw": raw, "name": name_str})

    # ground-truth hazards under the portable-strict bar
    hazards = [r for r in rows if not _pcc(r["raw"], "portable-strict").contained]
    benign = [r for r in rows if _pcc(r["raw"], "portable-strict").contained]

    libs = []  # (label, lang, lookup) where lookup(row) -> (decision, surviving_name|bytes|None)
    for label, lang, fn in _inline_providers():
        libs.append((label, lang, (lambda fn: lambda r: fn(r["name"]))(fn)))
    for d in _external_providers():
        dec = d["decisions"]

        def lookup(r, dec=dec):
            e = dec.get(r["id"])
            if e is None:
                return None
            if e["decision"] != "accept":
                return "reject", None
            sh = e.get("surviving_hex")
            return "accept", (bytes.fromhex(sh) if sh else b"")
        libs.append((d["label"], d.get("lang", "?"), lookup))

    results = []
    universal_miss = {r["id"]: True for r in hazards}  # missed by every library?
    for label, lang, lookup in libs:
        miss, over = [], []
        n_seen = 0
        for r in hazards:
            res = lookup(r)
            if res is None:
                continue
            n_seen += 1
            decision, surviving = res
            if decision == "reject":
                universal_miss[r["id"]] = False
                continue
            reason = residual_reason(surviving if surviving is not None else r["name"])
            if reason is None:
                universal_miss[r["id"]] = False
            else:
                miss.append((r["id"], reason))
        for r in benign:
            res = lookup(r)
            if res is None:
                continue
            if res[0] == "reject":
                over.append(r["id"])
        if n_seen:
            results.append({"label": label, "lang": lang, "hazards": n_seen,
                            "miss": miss, "over": over})

    _write_report(results, len(rows), len(hazards),
                  [vid for vid, m in universal_miss.items() if m])
    for d in results:
        c = sum(1 for _, rsn in d["miss"] if rsn in CONTAINMENT)
        n = sum(1 for _, rsn in d["miss"] if rsn in NAME)
        print(f"{d['label']} [{d['lang']}]: hazards {d['hazards']} | "
              f"misses {len(d['miss'])} (containment {c}, name {n}) | over-reject {len(d['over'])}")


def _cat_counts(miss):
    c = sum(1 for _, rsn in miss if rsn in CONTAINMENT)
    n = sum(1 for _, rsn in miss if rsn in NAME)
    return c, n


def _write_report(results, n_inputs, n_hazards, universal):
    out = os.path.join(_BASE, "survey", "RESULTS.md")
    L = []
    L.append("# PCC Phase 2 — cross-library survey\n")
    L.append(
        "_Auto-generated by [`run_survey.py`](run_survey.py). Every library is held to "
        "the **portable-strict** bar (safe to extract when the target OS is unknown). "
        "A hazard is **caught** when the library rejects it or rewrites it to a safe "
        "name; a **miss** is a hazard that survives in what the library passes "
        "through — either a **containment** escape or a **name-hygiene** violation._\n")
    L.append(f"- Generated: {datetime.date.today().isoformat()}")
    L.append(f"- Host: {_platform.system()} / Python {_platform.python_version()} "
             f"(tarfile's `data` filter is platform-coupled; this is the "
             f"{_platform.system()} reading)")
    L.append(f"- Distinct corpus inputs: {n_inputs}  ·  PCC hazards (portable-strict): {n_hazards}\n")

    L.append("## Matrix\n")
    L.append("| library | lang | hazards tested | caught | **misses** | containment misses | name-hygiene misses | over-rejects |")
    L.append("|---|---|---:|---:|---:|---:|---:|---:|")
    for d in results:
        c, n = _cat_counts(d["miss"])
        caught = d["hazards"] - len(d["miss"])
        L.append(f"| {d['label']} | {d['lang']} | {d['hazards']} | {caught} | "
                 f"**{len(d['miss'])}** | {c} | {n} | {len(d['over'])} |")
    L.append("")

    if universal:
        L.append("## Hazards missed by *every* library tested\n")
        L.append("These inputs fall through all of the above — the strongest case for a "
                 "shared corpus:\n")
        L.append(", ".join(f"`{vid}`" for vid in sorted(universal)) + "\n")

    L.append("## Residual misses by hazard (PCC reason)\n")
    for d in results:
        L.append(f"### {d['label']} — {len(d['miss'])} misses")
        if not d["miss"]:
            L.append("_none_\n")
            continue
        by_reason = {}
        for vid, reason in d["miss"]:
            by_reason.setdefault(reason, []).append(vid)
        L.append("| PCC reason | kind | inputs passed through |")
        L.append("|---|---|---|")
        for reason in sorted(by_reason):
            kind = "containment" if reason in CONTAINMENT else "name hygiene"
            L.append(f"| `{reason}` | {kind} | {', '.join(by_reason[reason])} |")
        L.append("")

    L.append("## Reading this\n")
    L.append(
        "The containment tools (`tarfile` data filter, `filepath-securejoin`, "
        "`os.Root`, `libpathrs`) reject POSIX-style traversal and absolute paths, but on this Linux "
        "reading they are blind along two axes. **Windows path syntax** — backslash "
        "separators, drive letters, UNC shares and `\\\\?\\` device namespaces — is "
        "treated as ordinary characters, so a path that escapes on a Windows target "
        "passes straight through. And they do **no name hygiene**, so reserved device "
        "names, alternate data streams, trailing dot/space and 8.3 aliases survive. The "
        "name validators (`pathvalidate`, `sanitize-filename`) are the mirror image: "
        "they clean names but perform **no containment**, so `../` traversal and rooted "
        "paths pass through — and `sanitize-filename` instead flattens the whole path "
        "into one mangled component. The hand-rolled `path.resolve` guard, the common "
        "copy-pasted pattern, catches only forward-slash POSIX escapes. The hazards "
        "listed above under *missed by every library* fall through every library "
        "tested. No single library spans the hazard set — which is the argument for "
        "one shared corpus.\n")
    with open(out, "w", encoding="utf-8") as f:
        f.write("\n".join(L))
    print(f"wrote {out}")


if __name__ == "__main__":
    main()
