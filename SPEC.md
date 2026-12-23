# Path Containment Contract (PCC) — v0.1 (draft)

**Status:** draft / working document
**Editor:** Vijay Biradar (@iam-kira)
**Last updated:** 2026-12-23

> A single, cross-platform, cross-language contract for the question every file
> extractor, upload handler, workspace sandbox, and agent tool keeps answering
> wrong: *given a trusted root `R` and an untrusted path or filename `P`, does
> resolving `P` under `R` stay inside `R`, and is `P` a legal, non-dangerous
> name on the target platform?*
>
> Reference implementations exist per language (`filepath-securejoin`,
> `libpathrs`, Go `os.Root`, Python 3.12 `TarFile(filter="data")`,
> `pathvalidate`, …) but they disagree on the hard cross-platform cases and
> share **no common specification and no shared conformance corpus.** This
> document is the specification; the companion `vectors/` directory is the
> corpus. An implementation is *PCC-conformant* iff it produces the corpus's
> expected verdicts.

Keywords **MUST**, **MUST NOT**, **SHOULD**, **MAY** are per RFC 2119.

---

## 1. Scope

PCC defines a pure decision function:

```
contain(root, input, profile, mode) -> CONTAINED(resolved_path) | REJECTED(reason)
```

- **`root`** — an absolute, trusted directory. PCC does not validate `root`.
- **`input`** — an untrusted relative path or single filename (archive entry
  name, uploaded filename, URL path segment, agent-supplied path, …).
- **`profile`** — which platform's rules to enforce (§3).
- **`mode`** — `lexical` (string-only, no filesystem access) or `resolved`
  (filesystem walk with symlink/reparse and TOCTOU handling, §7).

PCC decides **containment and name-legality**. It is explicitly **not**:
data-confidentiality (see §8 — hardlinks), access control, decompression-bomb
defense, or content scanning. Those compose with PCC but are out of scope.

## 2. Why one contract (the N×M problem)

Every language re-derives this validation, and each gets a *different* subset
wrong. Representative, verified failure modes PCC exists to end:

- Go `filepath.Clean` treats `\` as a **literal filename character** on POSIX,
  so `..\windows` passes a `/`-only traversal check and escapes when later
  consumed on Windows.
- Go's reserved-name check misses reserved names that carry an **extension**
  (`CON.txt`).
- `libpathrs` / `os.Root`'s strongest guarantees are **Linux-only**.
- Libraries disagree on **Unicode normalization** (NFC vs NFD), so the same
  logical name is two files on one platform and one on another.

A validator passing the PCC corpus is correct on all of these at once. New
languages adopt one contract (N) against one corpus (M) instead of N×M bespoke
reimplementations.

## 3. Profiles

The platform rule-set is selected explicitly. There is no implicit "current
OS" default, because the consumer of a path is frequently **not** the producer.

| Profile | Meaning | Separators | Name rules enforced |
|---|---|---|---|
| `posix` | Target is a POSIX host | `/` only | POSIX (§5.1) |
| `windows` | Target is a Windows host | `/` and `\` | Windows (§5.2) |
| `portable-strict` | Target is **unknown / any** (archives, uploads, sync, agent I/O) | `/` and `\` | **Union** of POSIX ∪ Windows ∪ portable (§5.3) |

**`portable-strict` is the REQUIRED default** for any input whose extraction or
consumption host is not known at validation time. Rationale: a name legal on
the producer's OS may be a weapon on the consumer's. Validating under the union
is the only safe choice for archives and uploads.

Profiles carry one flag relevant to the corpus:

- `reject_parent_refs` — if true, **any** `..` component is rejected
  (`E_PARENT_TRAVERSAL`) even when it nets within `root`. Default **true** for
  `portable-strict`, **false** for `posix`/`windows` (where interior `..` that
  remains within `root` is permitted and normalized away). This flag's two
  settings are the only reason two profiles may disagree on a `..` vector.

## 4. The algorithm (normative)

`contain(root, input, profile, mode)`:

1. If `input` contains a NUL byte (`U+0000`) → `REJECTED(E_NUL_BYTE)`.
2. If `input` is not well-formed UTF-8 → `REJECTED(E_INVALID_UTF8)`.
3. If `input` is empty → `REJECTED(E_EMPTY_INPUT)`.
4. **Reject rootedness.** If `input` is absolute or otherwise escapes the join,
   reject with the specific reason (§5.0): leading separator
   (`E_ABSOLUTE`); Windows drive-absolute `C:\`/`C:/` (`E_DRIVE_ABSOLUTE`);
   drive-relative `C:foo` (`E_DRIVE_RELATIVE`); root-relative `\foo`
   (`E_ROOT_RELATIVE`); UNC `\\server\share` (`E_UNC`); namespace/device prefix
   `\\?\`, `\\.\`, `\??\` (`E_NAMESPACE_PREFIX`).
5. **Split** `input` into components on the profile's separator set.
6. For each component, in order:
   a. `.` → drop.
   b. `..` → if `reject_parent_refs` → `REJECTED(E_PARENT_TRAVERSAL)`; else pop
      the previous component; if the stack is already empty (escape above
      `root`) → `REJECTED(E_PARENT_TRAVERSAL)`.
   c. empty (`//`) → drop.
   d. otherwise → **validate the component name** (§5) and push it.
7. **Normalize** each surviving component's Unicode to **NFC** (§5.4) for the
   returned path and for any comparison the caller performs.
8. `resolved := root + surviving components`.
9. If `mode == lexical` → return `CONTAINED(resolved)`.
10. If `mode == resolved` → perform the TOCTOU-safe walk of §7; on any
    symlink/reparse escape → `REJECTED(E_SYMLINK_ESCAPE | E_REPARSE_ESCAPE)`;
    if the final real path is not within `root` → `REJECTED(E_NOT_CONTAINED)`;
    else `CONTAINED(real_path)`.

A conformant implementation MUST return the **first** applicable reason when
several apply, in the step order above (so a `..\CON` under `portable-strict`
is `E_PARENT_TRAVERSAL`, not `E_RESERVED_NAME`).

## 5. Name & rootedness rules

### 5.0 Rootedness (step 4)
Detected **before** splitting. Note `\\?\`-prefixed inputs disable Win32
normalization (no trailing-dot stripping, no `MAX_PATH`), which *inverts* other
defenses — hence they are rejected outright under `windows`/`portable-strict`.

### 5.1 POSIX component rules
- MUST reject `U+0000` (covered globally) and `/` inside a component (it is the
  separator).
- MUST reject C0 control characters `U+0001`–`U+001F` and `U+007F`
  (`E_CONTROL_OR_BIDI`).
- Component length MUST be ≤ 255 **bytes** (`E_COMPONENT_TOO_LONG`).

### 5.2 Windows component rules
- MUST reject characters `< > : " | ? *` and `\` `/` within a component
  (`E_ILLEGAL_CHAR`; `:` specifically → `E_ADS`, see below).
- MUST reject C0 controls `U+0001`–`U+001F` (`E_CONTROL_OR_BIDI`).
- **Reserved device names** (`E_RESERVED_NAME`), case-insensitively, matched on
  the component **with any extension stripped**: `CON PRN AUX NUL`,
  `COM1`–`COM9`, `LPT1`–`LPT9`, plus `COM0`/`LPT0` and the superscript variants
  `COM¹ COM² COM³` (and LPT), plus legacy `CLOCK$ CONIN$ CONOUT$`. Thus
  `CON`, `con.txt`, `CoN.tar.gz`, `NUL ` all reject.
- **Trailing dot or space** on a component (`E_TRAILING_DOT_SPACE`): Win32
  silently strips them, so `foo.` and `foo ` collide with `foo` and MUST be
  rejected (unless produced by PCC itself).
- **Alternate Data Streams**: a `:` anywhere in a component (outside the
  drive-letter position handled in §5.0) → `E_ADS` (e.g. `file.txt:evil:$DATA`).
- **8.3 short-name aliases**: a component matching `*~[0-9]*` (e.g. `PROGRA~1`,
  `FOO~1.TXT`) → `E_SHORT_NAME`. These alias long names and bypass
  allow/deny lists on volumes with 8.3 generation enabled.
- Component length ≤ 255 **UTF-16 code units** (`E_COMPONENT_TOO_LONG`).

### 5.3 `portable-strict` (union)
Enforce §5.1 **and** §5.2 simultaneously, plus:
- Reject **bidirectional / zero-width** controls that enable name spoofing:
  `U+202A`–`U+202E`, `U+2066`–`U+2069`, `U+200B`–`U+200F`, `U+FEFF`
  (`E_CONTROL_OR_BIDI`).
- A name legal on only one platform still rejects (so `CON` rejects even though
  it is a legal POSIX name; `a:b` rejects even though legal on POSIX).

### 5.4 Unicode normalization & collisions
- Returned components MUST be NFC.
- For a **set** of inputs extracted into the same directory (an archive), a
  conformant extractor MUST additionally detect **collisions** after
  (a) NFC normalization and (b) case-folding on case-insensitive targets, and
  reject or quarantine the colliding member (`W_NORMALIZATION_COLLISION`,
  `W_CASE_COLLISION`). Set-level checks use the `sets/` corpus (v0.2), not the
  per-input `vectors/`.

## 6. Reason-code registry

| Code | Severity | Meaning |
|---|---|---|
| `E_NUL_BYTE` | reject | NUL byte in input |
| `E_INVALID_UTF8` | reject | input not well-formed UTF-8 |
| `E_EMPTY_INPUT` | reject | empty input |
| `E_ABSOLUTE` | reject | leading separator (POSIX-absolute) |
| `E_DRIVE_ABSOLUTE` | reject | `C:\` / `C:/` |
| `E_DRIVE_RELATIVE` | reject | `C:foo` |
| `E_ROOT_RELATIVE` | reject | `\foo` / `/foo` on Windows target |
| `E_UNC` | reject | `\\server\share` |
| `E_NAMESPACE_PREFIX` | reject | `\\?\`, `\\.\`, `\??\` |
| `E_PARENT_TRAVERSAL` | reject | `..` rejected or escaping above root |
| `E_RESERVED_NAME` | reject | Windows device name |
| `E_ILLEGAL_CHAR` | reject | illegal char for target |
| `E_ADS` | reject | `:` alternate-data-stream |
| `E_TRAILING_DOT_SPACE` | reject | trailing `.`/space (Win32 strips) |
| `E_CONTROL_OR_BIDI` | reject | C0 control, bidi, zero-width, BOM |
| `E_SHORT_NAME` | reject | 8.3 short-name alias (`~N`) |
| `E_COMPONENT_TOO_LONG` | reject | component exceeds length limit |
| `E_PATH_TOO_LONG` | reject | assembled path exceeds limit |
| `E_SYMLINK_ESCAPE` | reject | symlink component leaves root (resolved) |
| `E_REPARSE_ESCAPE` | reject | junction/reparse leaves root (resolved) |
| `E_NOT_CONTAINED` | reject | final real path outside root (resolved) |
| `W_NORMALIZATION_COLLISION` | warn | NFC collision within a set |
| `W_CASE_COLLISION` | warn | case-fold collision within a set |

## 7. Resolved mode (filesystem)

Lexical containment is **necessary but not sufficient**: a component may be a
symlink, junction, or reparse point that escapes `root`, and the tree may be
mutated between check and use (TOCTOU). In `resolved` mode an implementation:

- MUST walk from a handle to `root`, opening each component **without
  following** the final symlink of that component, and MUST confirm each
  resolved component remains within `root`.
- SHOULD use `openat2(RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS)` (Linux ≥ 5.6),
  `O_NOFOLLOW` per-component walks (other POSIX), or on Windows open with
  `FILE_FLAG_OPEN_REPARSE_POINT` and verify the reparse tag/target before
  traversing.
- MUST NOT rely on `realpath`-then-compare alone, which is TOCTOU-racy.

## 8. Known limitations (stated, not hidden)

- **Hardlinks are not containable by path.** A hardlink inside `root` aliases an
  inode that may be referenced elsewhere; PCC guarantees *path* containment, not
  *data* isolation. Extractors MUST reject hardlink archive members whose target
  is outside the extracted set.
- **TOCTOU cannot be closed lexically**; §7 reduces but, on platforms lacking
  `RESOLVE_BENEATH`, cannot fully eliminate it.
- **8.3 and ADS** depend on volume/OS configuration; PCC rejects conservatively
  rather than probing the live filesystem.

## 9. Conformance

An implementation is **PCC-conformant at level `lexical`** iff, for every vector
in `vectors/` it returns the vector's `expect.verdict`, and for rejections the
`expect.reason`. Level `resolved` and the set-level collision corpus (`sets/`)
are v0.2.

Vector schema (`vectors/*.json`):

```json
{
  "version": "0.1.0",
  "vectors": [
    {
      "id": "T-001",
      "class": "traversal",
      "profile": "portable-strict",
      "mode": "lexical",
      "root": "/root",
      "input": "../etc/passwd",
      "expect": { "verdict": "rejected", "reason": "E_PARENT_TRAVERSAL" }
    }
  ]
}
```

- `input` is a UTF-8 string. For inputs that are not valid UTF-8 or contain
  bytes awkward in JSON, use `"input_hex"` (lowercase hex of the raw bytes)
  instead of `"input"`.
- For `expect.verdict == "contained"`, an optional `"resolved"` gives the
  expected normalized path (POSIX-style separators) so implementations can also
  be checked for correct normalization, not just the accept/reject bit.

## 10. Security considerations

PCC centralizes a validation that is currently copy-pasted and subtly wrong
across the ecosystem; a defect in a conformant PCC implementation is a defect in
every consumer, so the corpus is the primary defense and MUST only grow.
`portable-strict` is the safe default precisely because the trusted-root owner
rarely controls the extraction host. PCC does not defend against resource
exhaustion, malicious *content*, or authorization — compose it with those.
