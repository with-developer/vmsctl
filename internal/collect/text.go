package collect

import (
	"bufio"
	"bytes"
	"strings"
)

// The C programs whose files the collectors read (libpam, shadow-utils,
// libpwquality, pam_faillock) split and trim with isspace() in the C locale:
// ASCII whitespace only. A non-breaking space pasted from a web page is part
// of a token to them, so it must be to us too; Go's strings.TrimSpace and
// strings.Fields would drop it and report a value the program never sees.

const asciiSpace = " \t\n\v\f\r"

// isASCIISpaceRune reports whether r is ASCII whitespace.
func isASCIISpaceRune(r rune) bool { return r < 0x80 && strings.ContainsRune(asciiSpace, r) }

// trimASCII removes leading and trailing ASCII whitespace.
func trimASCII(s string) string { return strings.Trim(s, asciiSpace) }

// scanLF splits at line feeds only. bufio.ScanLines also drops a CR before one,
// which is a part of the line to most programs.
func scanLF(data []byte, atEOF bool) (advance int, token []byte, err error) {
	if i := bytes.IndexByte(data, '\n'); i >= 0 {
		return i + 1, data[:i], nil
	}
	if !atEOF || len(data) == 0 {
		return 0, nil, nil
	}
	return len(data), data, bufio.ErrFinalToken
}

// fieldsASCII splits s around runs of ASCII whitespace.
func fieldsASCII(s string) []string {
	return strings.FieldsFunc(s, isASCIISpaceRune)
}

// splitKeyValue splits a configuration line the way pam_faillock,
// libpwquality and pam_modutil_search_key do: the key ends at whitespace or
// "=", then whitespace and one "=" are skipped.
func splitKeyValue(line string) (key, value string) {
	i := strings.IndexFunc(line, func(r rune) bool { return r == '=' || isASCIISpaceRune(r) })
	if i < 0 {
		return line, ""
	}
	key, rest := line[:i], line[i:]
	rest = strings.TrimLeft(rest, asciiSpace)
	rest = strings.TrimPrefix(rest, "=")
	return key, strings.TrimLeft(rest, asciiSpace)
}

// stripInlineComment removes a comment that follows white space: "yes # all" and "yes\t; all" are yes.
func stripInlineComment(v string) string {
	for i := 1; i < len(v); i++ {
		if (v[i] == '#' || v[i] == ';') && (v[i-1] == ' ' || v[i-1] == '\t') {
			return v[:i]
		}
	}
	return v
}
