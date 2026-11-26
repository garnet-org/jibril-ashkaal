package ongoing

import (
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// EscapeUntrusted keeps printable characters and replaces every other one
// (control, format, unusual space, invalid UTF-8) by a visible Go escape, on
// one line. Shell and markup characters are kept: it does not quote for them.

func EscapeUntrusted(s string) string {
	clean := true
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if (r == utf8.RuneError && size == 1) || !unicode.IsPrint(r) {
			clean = false
			break
		}
		i += size
	}
	if clean {
		return s
	}

	var b strings.Builder
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && size == 1:
			b.WriteString(`\x`)
			b.WriteString(strconv.FormatUint(uint64(s[i])|0x100, 16)[1:])
		case unicode.IsPrint(r):
			b.WriteRune(r)
		default:
			// The quoted rune, without its quotes.
			quoted := strconv.QuoteRune(r)
			b.WriteString(quoted[1 : len(quoted)-1])
		}
		i += size
	}
	return b.String()
}
