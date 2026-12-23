"""Runs the PCC lexical conformance corpus against the Python reference impl.

Asserts this implementation is PCC-conformant at level lexical: it reproduces
every vector's expected verdict, and for rejections the expected reason (and,
for contained vectors that pin it, the resolved path). Mirrors ../go/pcc_test.go.

    python test_corpus.py        # exits non-zero on any failure
"""

import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pcc  # noqa: E402

CORPUS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "vectors", "lexical.json")


def main():
    with open(CORPUS, encoding="utf-8") as f:
        corpus = json.load(f)
    vectors = corpus.get("vectors", [])
    assert vectors, "empty corpus"

    failures = []
    ran = 0
    for v in vectors:
        if v.get("mode") != "lexical":
            continue
        ran += 1
        vid, cls, profile = v["id"], v.get("class", ""), v["profile"]
        if profile not in pcc.profiles():
            failures.append(f"{vid}: unknown profile {profile!r}")
            continue

        name = bytes.fromhex(v["input_hex"]) if v.get("input_hex") else v["input"]
        exp = v["expect"]
        got = pcc.contain(v["root"], name, profile)

        if exp["verdict"] == "contained":
            if not got.contained:
                failures.append(f"{vid} ({cls}): want contained, got rejected({got.reason})")
            elif "resolved" in exp and got.resolved != exp["resolved"]:
                failures.append(f"{vid} ({cls}): resolved={got.resolved!r}, want {exp['resolved']!r}")
        elif exp["verdict"] == "rejected":
            if got.contained:
                failures.append(f"{vid} ({cls}): want rejected({exp['reason']}), got contained")
            elif got.reason != exp["reason"]:
                failures.append(f"{vid} ({cls}): reason={got.reason}, want {exp['reason']}")
        else:
            failures.append(f"{vid}: bad expect.verdict {exp['verdict']!r}")

    for msg in failures:
        print("FAIL", msg)
    print(f"ran {ran} lexical vectors, {len(failures)} failures")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
