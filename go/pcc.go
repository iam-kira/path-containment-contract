// Package pcc is the reference implementation of the Path Containment Contract
// (PCC) v0.1, lexical level. It passes ../vectors/lexical.json. See ../SPEC.md.
//
// Resolved mode (symlink/junction/reparse/TOCTOU) is specified in SPEC.md §7
// and is not implemented at v0.1.
package pcc

import (
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

// Profile selects which platform's rules to enforce (SPEC.md §3).
type Profile int

const (
	POSIX Profile = iota
	Windows
	PortableStrict
)

// ParseProfile maps a corpus profile string to a Profile.
func ParseProfile(s string) (Profile, bool) {
	switch s {
	case "posix":
		return POSIX, true
	case "windows":
		return Windows, true
	case "portable-strict":
		return PortableStrict, true
	}
	return 0, false
}

// Reason is a PCC rejection code (SPEC.md §6).
type Reason string

const (
	NulByte       Reason = "E_NUL_BYTE"
	InvalidUTF8   Reason = "E_INVALID_UTF8"
	EmptyInput    Reason = "E_EMPTY_INPUT"
	Absolute      Reason = "E_ABSOLUTE"
	DriveAbsolute Reason = "E_DRIVE_ABSOLUTE"
	DriveRelative Reason = "E_DRIVE_RELATIVE"
	RootRelative  Reason = "E_ROOT_RELATIVE"
	UNC           Reason = "E_UNC"
	NamespacePfx  Reason = "E_NAMESPACE_PREFIX"
	ParentTrav    Reason = "E_PARENT_TRAVERSAL"
	ReservedName  Reason = "E_RESERVED_NAME"
	IllegalChar   Reason = "E_ILLEGAL_CHAR"
	ADS           Reason = "E_ADS"
	TrailingDotSp Reason = "E_TRAILING_DOT_SPACE"
	ControlOrBidi Reason = "E_CONTROL_OR_BIDI"
	ShortName     Reason = "E_SHORT_NAME"
	ComponentLong Reason = "E_COMPONENT_TOO_LONG"
)

// Result is the outcome of Contain.
type Result struct {
	Contained bool
	Reason    Reason // set only when Contained is false
	Resolved  string // set only when Contained is true (NFC, forward-slash)
}

// Contain decides lexical containment of an untrusted input under a trusted
// root, per the selected profile. It performs no filesystem access.
func Contain(root, input string, p Profile) Result {
	c := capsFor(p)

	if strings.IndexByte(input, 0) >= 0 { // §4.1
		return rej(NulByte)
	}
	if !utf8.ValidString(input) { // §4.2
		return rej(InvalidUTF8)
	}
	if input == "" { // §4.3
		return rej(EmptyInput)
	}
	if r := detectRooted(input, p); r != "" { // §4.4
		return rej(r)
	}

	var stack []string // §4.5–4.6
	for _, comp := range splitComps(input, c) {
		switch comp {
		case "", ".":
			continue
		case "..":
			if c.rejectParent || len(stack) == 0 {
				return rej(ParentTrav)
			}
			stack = stack[:len(stack)-1]
			continue
		}
		if r := validateName(comp, c); r != "" {
			return rej(r)
		}
		stack = append(stack, comp)
	}

	for i, comp := range stack { // §4.7 NFC
		stack[i] = norm.NFC.String(comp)
	}
	resolved := root
	if len(stack) > 0 { // §4.8
		resolved = strings.TrimRight(root, `/\`) + "/" + strings.Join(stack, "/")
	}
	return Result{Contained: true, Resolved: resolved}
}

func rej(r Reason) Result { return Result{Reason: r} }

type caps struct {
	backslashSep bool
	rejectParent bool
	ctrl7F       bool
	bidi         bool
	winRules     bool
	byteLen      bool
	utf16Len     bool
}

func capsFor(p Profile) caps {
	switch p {
	case POSIX:
		return caps{backslashSep: false, rejectParent: false, ctrl7F: true, bidi: false, winRules: false, byteLen: true, utf16Len: false}
	case Windows:
		return caps{backslashSep: true, rejectParent: false, ctrl7F: false, bidi: false, winRules: true, byteLen: false, utf16Len: true}
	default: // PortableStrict: union of both platforms (§5.3)
		return caps{backslashSep: true, rejectParent: true, ctrl7F: true, bidi: true, winRules: true, byteLen: true, utf16Len: true}
	}
}

func detectRooted(input string, p Profile) Reason {
	if p == POSIX {
		if input[0] == '/' {
			return Absolute
		}
		return ""
	}
	nn := strings.ReplaceAll(input, "/", "\\")
	switch {
	case strings.HasPrefix(nn, `\\?\`), strings.HasPrefix(nn, `\\.\`), strings.HasPrefix(nn, `\??\`):
		return NamespacePfx
	case strings.HasPrefix(nn, `\\`):
		return UNC
	}
	if len(input) >= 2 && isDriveLetter(input[0]) && input[1] == ':' {
		if len(input) >= 3 && (input[2] == '/' || input[2] == '\\') {
			return DriveAbsolute
		}
		return DriveRelative
	}
	if input[0] == '/' || input[0] == '\\' {
		if p == Windows {
			return RootRelative
		}
		return Absolute
	}
	return ""
}

func splitComps(input string, c caps) []string {
	var comps []string
	var b strings.Builder
	for i := 0; i < len(input); i++ {
		ch := input[i]
		if ch == '/' || (ch == '\\' && c.backslashSep) {
			comps = append(comps, b.String())
			b.Reset()
			continue
		}
		b.WriteByte(ch)
	}
	return append(comps, b.String())
}

func validateName(comp string, c caps) Reason {
	for _, r := range comp {
		if r >= 1 && r <= 0x1F {
			return ControlOrBidi
		}
		if r == 0x7F && c.ctrl7F {
			return ControlOrBidi
		}
		if c.bidi && isBidiZW(r) {
			return ControlOrBidi
		}
	}
	if c.winRules {
		if strings.IndexByte(comp, ':') >= 0 {
			return ADS
		}
		if strings.ContainsAny(comp, "<>\"|?*") {
			return IllegalChar
		}
		if isReserved(comp) {
			return ReservedName
		}
		if strings.HasSuffix(comp, ".") || strings.HasSuffix(comp, " ") {
			return TrailingDotSp
		}
		if hasShortName(comp) {
			return ShortName
		}
	}
	if c.byteLen && len(comp) > 255 {
		return ComponentLong
	}
	if c.utf16Len && utf16Len(comp) > 255 {
		return ComponentLong
	}
	return ""
}

func isBidiZW(r rune) bool {
	switch {
	case r >= 0x202A && r <= 0x202E: // bidi overrides/embeddings
		return true
	case r >= 0x2066 && r <= 0x2069: // bidi isolates
		return true
	case r >= 0x200B && r <= 0x200F: // zero-width + LRM/RLM
		return true
	case r == 0xFEFF: // BOM / zero-width no-break space
		return true
	}
	return false
}

var reserved = func() map[string]bool {
	m := map[string]bool{}
	for _, n := range []string{"CON", "PRN", "AUX", "NUL", "CLOCK$", "CONIN$", "CONOUT$"} {
		m[n] = true
	}
	for i := 0; i <= 9; i++ {
		d := string(rune('0' + i))
		m["COM"+d] = true
		m["LPT"+d] = true
	}
	for _, s := range []string{"\u00b9", "\u00b2", "\u00b3"} { // COM¹ COM² COM³ (and LPT)
		m["COM"+s] = true
		m["LPT"+s] = true
	}
	return m
}()

func isReserved(comp string) bool {
	base := comp
	if i := strings.IndexByte(base, '.'); i >= 0 {
		base = base[:i]
	}
	base = strings.TrimRight(base, " ")
	return reserved[strings.ToUpper(base)]
}

func hasShortName(comp string) bool {
	for i := 0; i+1 < len(comp); i++ {
		if comp[i] == '~' && comp[i+1] >= '0' && comp[i+1] <= '9' {
			return true
		}
	}
	return false
}

func utf16Len(s string) int { return len(utf16.Encode([]rune(s))) }

func isDriveLetter(b byte) bool {
	return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z')
}
