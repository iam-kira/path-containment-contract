# Every path-safety library is correct. The ecosystem is still wrong.

*Vijay Biradar ([@iam-kira](https://github.com/iam-kira)) · 2026-12-25*

There is one question that archive extractors, file-upload handlers, workspace
sandboxes, and AI agent file tools all have to answer, and all answer
separately:

> Given a trusted directory `root` and an untrusted path or filename `input`,
> does `input` resolve inside `root`, and is it a legal, non-dangerous name on
> the machine that will actually open it?

Every language has a library for this. Go has `filepath-securejoin` and, since
1.24, `os.Root`. Rust has `libpathrs`. Python ships the `tarfile` *data* filter
and has `pathvalidate` on PyPI. Node has `sanitize-filename`. They are written
by people who know exactly what they are doing, and each of them is correct
within the scope it claims.

The ecosystem is still wrong, because that scope is never the whole question —
and nothing tells you where the edge is.

I ran seven of these libraries, across four languages, against a single shared
corpus of 66 path-safety vectors. This is what fell out.

## The problem has two axes, and every tool picks one

"Is this path safe to extract under `root`?" is really two questions:

1. **Containment** — after you resolve `input`, does it still live inside
   `root`? This is the `../../etc/passwd` question, the `C:\Windows` question,
   the symlink question.
2. **Name hygiene** — is each surviving component a *legal, unambiguous* name on
   the target OS? This is the `CON`, `file.txt::$DATA`, trailing-dot,
   8.3-alias, right-to-left-override question.

A path can be perfectly contained and still be a weapon. `root/CON` never
leaves `root`, but on Windows it is a device, not a file. `root/invexe.jpg`
looks contained and innocent, right up until you learn that the "exe" and "jpg"
were swapped by an invisible Unicode override character and the thing is
actually an executable.

Here is the finding in one sentence: **every library I tested is good at one of
these axes and does nothing on the other.** They split cleanly into two camps,
and the split is not documented anywhere a caller would see it.

## The survey

I held each library to PCC's `portable-strict` profile — the rules you want
when the machine that extracts the archive is *not* the machine that made it.
That is the honest default for archives, uploads, sync, and agent I/O: a name
that is legal on the producer's OS can be a weapon on the consumer's, so you
validate against the union of POSIX and Windows rules. Under that bar the corpus
has **48 distinct hazards**.

The metric judges each library by **what it lets through**, not by what you
feed it. A sanitizer that rewrites `/etc/passwd` into `etc/passwd` has produced
a *safe* name and is scored as a catch, not a miss. A library only "misses" a
hazard when the thing it hands back is still dangerous. This matters — without
it, the whole exercise is a strawman that punishes sanitizers for not throwing
exceptions.

The matrix is regenerated in CI on every change, on real toolchains:

| library | lang | caught | **misses** | containment | name hygiene |
|---|---|---:|---:|---:|---:|
| `tarfile` data filter | python (stdlib) | 8 | **40** | 13 | 27 |
| `filepath-securejoin` | go | 8 | **40** | 13 | 27 |
| `os.Root` | go (stdlib) | 8 | **40** | 14 | 26 |
| `libpathrs` | rust | 8 | **40** | 13 | 27 |
| `path.resolve` guard | node | 7 | **41** | 13 | 28 |
| `pathvalidate` | python | 33 | **15** | 9 | 6 |
| `sanitize-filename` | node | 34 | **14** | 0 | 14 |

Read it top to bottom and the two camps are obvious.

**The containment camp** — `tarfile`, `filepath-securejoin`, `os.Root`,
`libpathrs` — all land at ~40 misses in almost the same places. They reject
POSIX traversal and absolute paths cleanly. But on a Linux host they treat
Windows path syntax as ordinary text: a backslash is just a character, so
`..\windows\system32` sails through a `/`-only traversal check and escapes the
moment it is consumed on Windows. And they do **zero** name hygiene — reserved
device names, alternate data streams, trailing dots, and 8.3 aliases all
survive untouched. That is not a bug in these libraries. `os.Root` and
`libpathrs` are *containment primitives*; name legality is explicitly not their
job. The problem is that nothing on the tin says "you still need the other
half."

**The name-validation camp** — `pathvalidate`, `sanitize-filename` — is the
mirror image. They scrub names well but perform no containment at all, so `../`
traversal and rooted paths pass straight through. `sanitize-filename` goes
further and flattens the entire path into a single mangled component, which
"contains" it only by destroying its structure.

**The hand-rolled `path.resolve` guard** — the `resolved.startsWith(root)`
pattern you have copy-pasted and seen in a hundred code reviews — is at the
bottom. It catches forward-slash POSIX escapes and nothing else.

## Five hazards that every single library misses

Line the seven libraries up and ask which hazards fall through *all* of them.
Five do:

- **`C-003`** — `inv‮gpj.exe` (an invisible U+202E right-to-left override).
  It renders in your file manager, your logs, and your review tool as
  `invexe.jpg`. It is an executable wearing an image's name. Not one library
  stripped or flagged it.
- **`C-004`** — `ze​ro.txt` with a zero-width space, and **`C-005`** — a name
  with a leading byte-order mark. Both let two visually identical names refer to
  two different files, which is how you smuggle a second entry past a dedupe or
  an allow-list.
- **`S-001` / `S-002`** — `PROGRA~1`, `FOO~1.TXT`: 8.3 short-name aliases. On a
  Windows volume with short-name generation enabled, these resolve to long
  names and walk straight around a deny-list keyed on the long name.

These are the sharpest argument for a shared corpus. Each is a known trick with
a CVE history. Each is missed by the stdlib of three languages, two dedicated
sanitizers, and the current best-in-class containment crate — not because any
author was careless, but because no two of them drew the boundary in the same
place, and none had a common test to check themselves against.

## So I wrote the contract and the corpus

That is what the [Path Containment Contract](https://github.com/iam-kira/path-containment-contract)
is. Two things, deliberately boring:

- **A spec.** One decision function,
  `contain(root, input, profile, mode)`, three profiles (`posix`, `windows`,
  `portable-strict`), a hazard taxonomy, and a reason-code registry. It names
  every failure mode above, assigns it a stable code, and fixes the precedence
  when several apply.
- **A corpus.** 66 language-neutral vectors: `{root, input, profile}` →
  `{verdict, reason}`. An implementation is *PCC-conformant (lexical)* if it
  reproduces every expected verdict. There are already two independent reference
  validators — one in Go, one in stdlib-only Python — and both pass all 66 in
  CI on Linux and Windows. Two independent implementations agreeing on every
  verdict is the cross-language evidence, and a check on the spec itself.

The corpus is the real artifact. A library maintainer does not have to adopt my
spec or my code; they can run the 48 portable-strict vectors against their own
validator in an afternoon and learn exactly which hazard classes they drop. A
missing hazard in the corpus is a bug report, so the file only grows.

## What this is not, yet

v0.1 is **lexical** — pure string analysis, no filesystem. It does not yet cover
the symlink / junction / reparse / TOCTOU escapes that `libpathrs` and `os.Root`
exist to stop; those need live filesystem fixtures and are the whole point of
v0.2 (`resolved` mode). So this survey is fair to the name validators and
slightly *unfair to the containment crates* on their home turf — their
resolved-mode guarantees are real and simply out of frame here. The table above
is the lexical slice, and the Linux reading of `tarfile` (its data filter is
platform-coupled). All of that is stated in the repo rather than hidden, because
the credibility of a corpus is the only thing it has.

If you maintain one of these libraries, or you have a path-safety trick that
isn't in the corpus, send a vector. That is the contribution that matters most.

→ **[github.com/iam-kira/path-containment-contract](https://github.com/iam-kira/path-containment-contract)**
