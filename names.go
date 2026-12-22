package main

import (
	"fmt"
	"path"
	"regexp"
	"runtime"
	"strings"
	"unicode"
	"unicode/utf16"

	"golang.org/x/text/cases"
	"golang.org/x/text/unicode/norm"
)

// maxName is the longest file name that every common file system takes.
const maxName = 255

// nameLength measures a name in the unit of that limit: UTF-16 on Windows and macOS,
// bytes elsewhere.
func nameLength(s string) int {
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		return len(utf16.Encode([]rune(s)))
	}
	return len(s)
}

// fit puts insert before the extension of name and shortens the front to keep the
// whole within limit.
func fit(name, insert string, limit int) string {
	ext := path.Ext(name)
	if ext == name || nameLength(ext) > 20 {
		ext = "" // a name with a dot in it, not an extension
	}
	stem := []rune(strings.TrimSuffix(name, ext))
	for over := nameLength(name+insert) - limit; over > 0 && len(stem) > 0; stem = stem[:len(stem)-1] {
		over -= nameLength(string(stem[len(stem)-1]))
	}
	return string(stem) + insert + ext
}

var (
	// device matches the names Windows keeps for devices, with any extension.
	device = regexp.MustCompile(`(?i)^(con|prn|aux|nul|conin\$|conout\$|(com|lpt)[1-9¹²³]) *(\.|$)`)
	// short matches names that Windows could take for the short form (8.3) of another.
	short = regexp.MustCompile(`^[^.]{1,6}~[0-9]+ *(\.|$)`)
)

// invisible reports whether r is a control character, or one that turns the direction
// of text around and so can make "gpj.exe" look like "exe.jpg".
func invisible(r rune) bool {
	return unicode.IsControl(r) || r >= 0x202a && r <= 0x202e || r >= 0x2066 && r <= 0x2069
}

// safeName turns a remote name into a plain file name that works on every system.
func safeName(name string, limit int) string {
	name = strings.Map(func(r rune) rune {
		if invisible(r) || strings.ContainsRune(`/\<>:"|?*`, r) {
			return '_'
		}
		return r
	}, trim(strings.ReplaceAll(name, "\x00", "")))
	name = trim(fit(name, "", limit)) // before the checks: this can make a bad name of a good one
	switch {
	case name == "":
		return "unnamed"
	case device.MatchString(name):
		return trim(fit("_"+name, "", limit))
	case short.MatchString(name):
		return strings.ReplaceAll(name, "~", "_")
	}
	return name
}

// trim drops the white space around a name, and dots at its end, which Windows ignores.
func trim(name string) string {
	return strings.TrimRightFunc(strings.TrimSpace(name), func(r rune) bool { return r == '.' || unicode.IsSpace(r) })
}

// names keeps files apart whose names differ only in ways that some file system
// ignores, such as case or how an accented letter is composed.
type names struct {
	fold  cases.Caser
	taken map[string]bool
	next  map[string]int // the number to try next
}

func newNames() *names { return &names{cases.Fold(), map[string]bool{}, map[string]int{}} }

func (l *names) key(p string) string { return l.fold.String(norm.NFC.String(p)) }

// claim returns p, or "p (1)", "p (2)" and so on if that is taken. The name of the
// partial download has to be free too.
func (l *names) claim(p string) string {
	dir, base := path.Split(p)
	numbered := func(n int) string {
		return dir + fit(base, fmt.Sprintf(" (%d)", n), maxName-len(".part"))
	}
	first := l.key(numbered(1)) // long names may share it
	for n := 0; ; n = max(n+1, l.next[first]) {
		free := p
		if n > 0 {
			free = numbered(n)
		}
		whole, part := l.key(free), l.key(free+".part")
		if !l.taken[whole] && !l.taken[part] {
			l.taken[whole], l.taken[part] = true, true
			if n > 0 {
				l.next[first] = n + 1
			}
			return free
		}
	}
}
