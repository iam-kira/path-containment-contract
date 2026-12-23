"""Path Containment Contract (PCC) v0.1 — Python reference implementation, lexical level.

An independent, stdlib-only port of the Go reference (../go/pcc.go). Both
implementations pass ../vectors/lexical.json; two independent impls agreeing on
the corpus is the cross-language conformance evidence. See ../SPEC.md.

Resolved mode (symlink/junction/reparse/TOCTOU, SPEC §7) is not implemented at
v0.1.
"""

import unicodedata
from dataclasses import dataclass

# Reason codes (SPEC §6).
E_NUL_BYTE = "E_NUL_BYTE"
E_INVALID_UTF8 = "E_INVALID_UTF8"
E_EMPTY_INPUT = "E_EMPTY_INPUT"
E_ABSOLUTE = "E_ABSOLUTE"
E_DRIVE_ABSOLUTE = "E_DRIVE_ABSOLUTE"
E_DRIVE_RELATIVE = "E_DRIVE_RELATIVE"
E_ROOT_RELATIVE = "E_ROOT_RELATIVE"
E_UNC = "E_UNC"
E_NAMESPACE_PREFIX = "E_NAMESPACE_PREFIX"
E_PARENT_TRAVERSAL = "E_PARENT_TRAVERSAL"
E_RESERVED_NAME = "E_RESERVED_NAME"
E_ILLEGAL_CHAR = "E_ILLEGAL_CHAR"
E_ADS = "E_ADS"
E_TRAILING_DOT_SPACE = "E_TRAILING_DOT_SPACE"
E_CONTROL_OR_BIDI = "E_CONTROL_OR_BIDI"
E_SHORT_NAME = "E_SHORT_NAME"
E_COMPONENT_TOO_LONG = "E_COMPONENT_TOO_LONG"


@dataclass(frozen=True)
class Caps:
    backslash_sep: bool
    reject_parent: bool
    ctrl7f: bool
    bidi: bool
    win_rules: bool
    byte_len: bool
    utf16_len: bool


# Per-profile rule flags (SPEC §3). portable-strict is the union of both
# platforms' rules, intended as the default for inputs whose target OS is
# unknown (archives, uploads).
_CAPS = {
    "posix":           Caps(False, False, True,  False, False, True,  False),
    "windows":         Caps(True,  False, False, False, True,  False, True),
    "portable-strict": Caps(True,  True,  True,  True,  True,  True,  True),
}


@dataclass(frozen=True)
class Result:
    contained: bool
    reason: str = ""    # set only when contained is False
    resolved: str = ""  # set only when contained is True (NFC, forward-slash)


def profiles():
    """The valid profile names."""
    return tuple(_CAPS)


def contain(root, name, profile):
    """Decide lexical containment of an untrusted `name` under a trusted `root`
    per `profile` ("posix" | "windows" | "portable-strict").

    `name` may be a str or raw bytes (archive/filesystem entries are often
    bytes and need not be valid UTF-8). Performs no filesystem access. See
    SPEC §4 for the algorithm.
    """
    caps = _CAPS.get(profile)
    if caps is None:
        raise ValueError(f"unknown profile: {profile!r}")

    data = name.encode("utf-8") if isinstance(name, str) else bytes(name)

    if b"\x00" in data:                         # §4.1
        return Result(False, E_NUL_BYTE)
    try:
        s = data.decode("utf-8")                # §4.2
    except UnicodeDecodeError:
        return Result(False, E_INVALID_UTF8)
    if s == "":                                 # §4.3
        return Result(False, E_EMPTY_INPUT)

    rooted = _detect_rooted(s, profile)         # §4.4
    if rooted:
        return Result(False, rooted)

    stack = []                                  # §4.5–4.6
    for comp in _split_comps(s, caps):
        if comp in ("", "."):
            continue
        if comp == "..":
            if caps.reject_parent or not stack:
                return Result(False, E_PARENT_TRAVERSAL)
            stack.pop()
            continue
        bad = _validate_name(comp, caps)
        if bad:
            return Result(False, bad)
        stack.append(comp)

    stack = [unicodedata.normalize("NFC", c) for c in stack]  # §4.7
    resolved = root                                           # §4.8
    if stack:
        resolved = root.rstrip("/\\") + "/" + "/".join(stack)
    return Result(True, resolved=resolved)


_NAMESPACE_PREFIXES = ("\\\\?\\", "\\\\.\\", "\\??\\")


def _detect_rooted(s, profile):
    if profile == "posix":
        return E_ABSOLUTE if s[0] == "/" else ""
    nn = s.replace("/", "\\")
    if nn.startswith(_NAMESPACE_PREFIXES):
        return E_NAMESPACE_PREFIX
    if nn.startswith("\\\\"):
        return E_UNC
    if len(s) >= 2 and _is_drive_letter(s[0]) and s[1] == ":":
        if len(s) >= 3 and s[2] in ("/", "\\"):
            return E_DRIVE_ABSOLUTE
        return E_DRIVE_RELATIVE
    if s[0] in ("/", "\\"):
        return E_ROOT_RELATIVE if profile == "windows" else E_ABSOLUTE
    return ""


def _split_comps(s, caps):
    if caps.backslash_sep:
        s = s.replace("\\", "/")
    return s.split("/")


_ILLEGAL = set('<>"|?*')


def _validate_name(comp, caps):
    for ch in comp:
        o = ord(ch)
        if 1 <= o <= 0x1F:
            return E_CONTROL_OR_BIDI
        if o == 0x7F and caps.ctrl7f:
            return E_CONTROL_OR_BIDI
        if caps.bidi and _is_bidi_zw(o):
            return E_CONTROL_OR_BIDI
    if caps.win_rules:
        if ":" in comp:
            return E_ADS
        if any(ch in _ILLEGAL for ch in comp):
            return E_ILLEGAL_CHAR
        if _is_reserved(comp):
            return E_RESERVED_NAME
        if comp.endswith(".") or comp.endswith(" "):
            return E_TRAILING_DOT_SPACE
        if _has_short_name(comp):
            return E_SHORT_NAME
    if caps.byte_len and len(comp.encode("utf-8")) > 255:
        return E_COMPONENT_TOO_LONG
    if caps.utf16_len and len(comp.encode("utf-16-le")) // 2 > 255:
        return E_COMPONENT_TOO_LONG
    return ""


def _is_bidi_zw(o):
    return (0x202A <= o <= 0x202E or   # bidi overrides/embeddings
            0x2066 <= o <= 0x2069 or   # bidi isolates
            0x200B <= o <= 0x200F or   # zero-width + LRM/RLM
            o == 0xFEFF)               # BOM / zero-width no-break space


def _build_reserved():
    names = {"CON", "PRN", "AUX", "NUL", "CLOCK$", "CONIN$", "CONOUT$"}
    for i in range(10):
        names.add(f"COM{i}")
        names.add(f"LPT{i}")
    for sup in ("\u00b9", "\u00b2", "\u00b3"):  # COM¹ COM² COM³ (and LPT)
        names.add("COM" + sup)
        names.add("LPT" + sup)
    return names


_RESERVED = _build_reserved()


def _is_reserved(comp):
    base = comp.split(".", 1)[0].rstrip(" ")
    return base.upper() in _RESERVED


def _has_short_name(comp):
    for i in range(len(comp) - 1):
        if comp[i] == "~" and "0" <= comp[i + 1] <= "9":
            return True
    return False


def _is_drive_letter(ch):
    return "A" <= ch <= "Z" or "a" <= ch <= "z"
