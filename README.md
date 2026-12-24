# Path Containment Contract (PCC)

[![conformance](https://github.com/iam-kira/path-containment-contract/actions/workflows/conformance.yml/badge.svg)](https://github.com/iam-kira/path-containment-contract/actions/workflows/conformance.yml)

One cross-platform, cross-language contract — plus a shared conformance corpus —
for safely resolving an **untrusted path or filename** under a **trusted root**.

Archive extractors, upload handlers, workspace sandboxes, and agent file tools
all answer the same question — *does `input` stay inside `root`, and is it a
legal name on the target OS?* — and each language's library gets a **different**
subset of the hard cases wrong (Windows reserved names with extensions,
backslash-as-separator on POSIX, Unicode NFC/NFD, `::$DATA` streams, 8.3
aliases, symlink/TOCTOU escapes). There is no shared spec and no shared test
corpus. PCC is both.

## What's here

- **[`SPEC.md`](SPEC.md)** — the normative contract: the decision function,
  three profiles (`posix`, `windows`, `portable-strict`), the hazard taxonomy,
  and the reason-code registry.
- **[`vectors/lexical.json`](vectors/lexical.json)** — 66 language-neutral
  conformance vectors (`{root, input, profile → verdict, reason}`). An
  implementation is **PCC-conformant (level: lexical)** iff it reproduces every
  expected verdict and reason.
- **[`go/`](go/)** — the Go reference implementation; `go test ./...` runs the
  full corpus against it.
- **[`python/`](python/)** — an independent, stdlib-only Python reference
  implementation; `python python/test_corpus.py` runs the same corpus. Two
  independent implementations reproducing every verdict is the cross-language
  conformance evidence — and a check on the spec itself.
- **[`survey/`](survey/)** — the corpus run against seven real shipping libraries
  across four languages (`tarfile`, `filepath-securejoin`, `os.Root`,
  `libpathrs`, `pathvalidate`, `sanitize-filename`, and a hand-rolled
  `path.resolve` guard).
  [`RESULTS.md`](survey/RESULTS.md) is the matrix: containment tools do no name
  hygiene and are blind to Windows path syntax; name validators do no
  containment; and a handful of hazards (bidi/zero-width characters, 8.3 short
  names) fall through **every** library tested. No single library covers the
  hazard set — which is what a shared corpus is for.

## Run conformance (any language)

Load `vectors/lexical.json`, call your `contain(root, input, profile)` for each
vector, and compare against `expect`. Vectors with `input_hex` carry raw
(possibly non-UTF-8) bytes; all others are UTF-8 strings. See `SPEC.md` §9 for
the exact schema.

## Status & roadmap

- **v0.1 (now):** spec + lexical corpus. *Draft — comments and vector
  contributions welcome.*
- **v0.2:** resolved-mode corpus (symlink / junction / reparse / TOCTOU, needs
  filesystem fixtures) + set-level collision corpus (`sets/`) + reference
  validators in Go, Rust, Python, Node that pass the corpus.

The corpus is the primary artifact: it only grows, and a missing hazard is a bug
report. New attack vectors and platform quirks should be sent as new entries.
