package collect

import (
	"bytes"
	"errors"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/with-developer/vmsctl/internal/facts"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

// The modules of PAM (pam_unix, pam_umask, pam_usertype) read login.defs with pam_modutil_search_key of libpam, not as useradd and the
// other programs of shadow-utils do (readLoginDefs), and on some systems the two read different files. Enterprise Linux 9 builds libpam
// with libeconf, which adds the files of login.defs.d, and shadow-utils without it; on Enterprise Linux 10 it is the other way around in
// effect: its libpam is linked with libeconf too, but reads no login.defs.d. What libpam does follows from three things, all found in the
// libraries and none from the name of the distribution:
//
//   - whether libpam.so.0 is linked with libeconf; without it, it reads /etc/login.defs in its own way (searchKey);
//   - the directory of the vendor that libpam was built with (VENDORDIR), /usr/share or /usr/etc, or none;
//   - the version of libeconf.
//
// When one of them is not known, every way that is left is tried, and the answer is known when they agree.

const loginDefsFile = "/etc/login.defs"

// econfEra is a range of versions of libeconf that read files alike, as seen with their sources and with libpam calling them.
type econfEra int

const (
	noEconf econfEra = iota // libpam reads the file itself
	econf04                 // 0.4: Enterprise Linux 9, Amazon Linux 2023
	econf05                 // 0.5 to 0.6.2: Enterprise Linux 10
	econf07                 // 0.7 to 0.7.6: Fedora 42
	econf08                 // 0.7.9 and later: Fedora 45, openSUSE Tumbleweed
)

// defsWay is a way in which libpam may read login.defs.
type defsWay struct {
	era    econfEra
	vendor string // the directory of the vendor, "" for none
}

// waysToReadDefs returns the ways in which the installed libpam may read login.defs, and why when there is more than one.
func (r *pamReader) waysToReadDefs() ([]defsWay, string) {
	if r.defsWays == nil {
		r.defsWays, r.defsUnsure = r.findDefsWays()
	}
	return r.defsWays, r.defsUnsure
}

func (r *pamReader) findDefsWays() (ways []defsWay, unsure string) {
	every := []econfEra{econf04, econf05, econf07, econf08}
	in := func(eras []econfEra, vendors []string) (out []defsWay) {
		for _, era := range eras {
			for _, vendor := range vendors {
				out = append(out, defsWay{era, vendor})
			}
		}
		return out
	}
	anyWay := append([]defsWay{{}}, in(every, []string{"", "/usr/share", "/usr/etc"})...)
	file, data, ok := r.findLibrary("libpam.so.0")
	if !ok {
		return anyWay, "libpam.so.0 not found, so how it reads " + loginDefsFile + " is not known"
	}
	lib, err := readSharedLibrary(data)
	if err != nil {
		return anyWay, file + ": " + err.Error() + ", so how it reads " + loginDefsFile + " is not known"
	}
	if !slices.Contains(lib.needed, "libeconf.so.0") {
		if slices.ContainsFunc(lib.needed, func(name string) bool { return strings.HasPrefix(name, "libeconf.") }) {
			return anyWay, file + ": linked with a libeconf that vmsctl does not know, so how it reads " + loginDefsFile + " is not known"
		}
		return []defsWay{{}}, ""
	}
	vendors, ok := vendorDirs(lib)
	if !ok {
		return anyWay, file + ": the directory of the vendor is not known, so neither is how it reads " + loginDefsFile
	}
	if len(vendors) > 1 {
		unsure = file + ": which directory is that of the vendor is not known, so neither is how it reads " + loginDefsFile
	}
	econf := path.Dir(file) + "/libeconf.so.0"
	eras := econfEras(path.Base(r.linkedTo(econf)))
	if len(eras) > 1 {
		unsure = econf + ": how this version reads " + loginDefsFile + " for libpam is not known"
	}
	return in(eras, vendors), unsure
}

// linkedTo follows the links of a library to the file, which has the version in its name; "" when it is not there.
func (r *pamReader) linkedTo(name string) string {
	if !exists(r.fsys, name) {
		return ""
	}
	for range 8 {
		target, err := r.fsys.ReadLink(name)
		if err != nil {
			break
		}
		if !path.IsAbs(target) {
			target = path.Join(path.Dir(name), target)
		}
		name = target
	}
	return name
}

var econfVersionRe = regexp.MustCompile(`^libeconf\.so\.0\.([0-9]{1,4})\.([0-9]{1,4})$`)

// econfEras returns how the libeconf with a file name may read files: more than one way for a version that was not looked at.
func econfEras(name string) []econfEra {
	m := econfVersionRe.FindStringSubmatch(name)
	if m == nil {
		return []econfEra{econf04, econf05, econf07, econf08}
	}
	minor, _ := strconv.Atoi(m[1])
	patch, _ := strconv.Atoi(m[2])
	switch {
	case minor < 4:
		return []econfEra{econf04, econf05}
	case minor == 4:
		return []econfEra{econf04}
	case minor == 5 || minor == 6 && patch <= 2:
		return []econfEra{econf05}
	case minor == 6:
		return []econfEra{econf05, econf07, econf08}
	case minor == 7 && patch == 6:
		return []econfEra{econf07}
	case minor == 7 && patch < 9:
		return []econfEra{econf07, econf08}
	}
	return []econfEra{econf08}
}

// vendorDirs returns the directory of the vendor that libpam was built with, "" for none: the one of its files in <vendor>/pam.d, when it
// has the name of the directory by itself too, which it gives to libeconf. A pam.d in /usr/lib is there in every build. Several are
// returned when it could be any of them; false when there are too many.
func vendorDirs(lib sharedLibrary) (dirs []string, ok bool) {
	const services = "/pam.d"
	seen := map[string]bool{"/etc": true}
	for _, data := range lib.loaded {
		for at := 0; ; {
			i := bytes.Index(data[at:], []byte(services))
			if i < 0 {
				break
			}
			end := at + i
			at = end + len(services)
			if after := data[at:]; !bytes.HasPrefix(after, []byte("\x00")) && !bytes.HasPrefix(after, []byte("/%s\x00")) {
				continue
			}
			start := bytes.LastIndexByte(data[max(0, end-maxLibraryName):end], 0)
			if start < 0 {
				continue
			}
			dir := string(data[max(0, end-maxLibraryName)+start+1 : end])
			if seen[dir] || !path.IsAbs(dir) || path.Clean(dir) != dir {
				continue
			}
			if seen[dir] = true; len(seen) > 8 {
				return nil, false
			}
			alone := []byte("\x00" + dir + "\x00")
			if slices.ContainsFunc(lib.loaded, func(data []byte) bool { return bytes.Contains(data, alone) }) {
				dirs = append(dirs, dir)
			}
		}
	}
	if len(dirs) == 0 {
		dirs = []string{""}
	}
	return dirs, true
}

// loginDefsKey returns what pam_modutil_search_key gives a module for a key of login.defs. When the ways in which libpam may read it differ
// in what the value means to the module, or a file cannot be read, unknown says why; meaning may be asked for a key that is not set.
func (r *pamReader) loginDefsKey(key string, meaning func(set facts.Setting, found bool) string) (set facts.Setting, found bool, unknown string) {
	ways, unsure := r.waysToReadDefs()
	for i, way := range ways {
		s, ok, why := r.readDefs(way, key)
		switch {
		case why != "" && len(ways) == 1:
			return facts.Setting{}, false, why
		case why != "":
			return facts.Setting{}, false, unsure + ", and " + why
		case i == 0:
			set, found = s, ok
		case meaning(s, ok) != meaning(set, found):
			return facts.Setting{}, false, unsure + ", and " + key + " depends on it"
		}
	}
	return set, found, ""
}

// readDefs reads a key in one way.
func (r *pamReader) readDefs(way defsWay, key string) (set facts.Setting, found bool, unknown string) {
	if way.era == noEconf {
		data, there, why := r.defsFile(loginDefsFile)
		if !there {
			return facts.Setting{}, false, why
		}
		set, found = searchKey(data, loginDefsFile, []string{key})[strings.ToLower(key)]
		return set, found, ""
	}
	files, why := r.econfFiles(way)
	if why != "" {
		return facts.Setting{}, false, why
	}
	var merged econfKey
	for i, f := range files {
		file := f.name
		data, there, why := r.defsFile(file)
		if why != "" {
			return facts.Setting{}, false, why
		}
		if !there {
			// The main file was there, so this is a link in login.defs.d that leads nowhere: libeconf gives up, and no key is set.
			return facts.Setting{}, false, ""
		}
		k, err := parseEconf(data, file, key, way.era)
		if errors.Is(err, errEconfBroken) {
			return facts.Setting{}, false, ""
		}
		switch {
		case err != nil:
		case i == 0: // the first one counts even when it is replaced
			merged = k
		case f.replaced:
		default:
			merged, err = mergeEconf(merged, k, way.era)
		}
		if err != nil {
			return facts.Setting{}, false, file + ": " + err.Error()
		}
	}
	if merged.first == nil || !merged.first.has {
		return facts.Setting{}, false, ""
	}
	return facts.Setting{Value: string(merged.first.value), Explicit: true, Source: merged.first.source}, true, ""
}

// econfFile is a file that libeconf reads.
type econfFile struct {
	name     string
	replaced bool // by a later one with the same name: what it sets does not count, but a line that libeconf refuses does
}

// econfFiles returns the files that libeconf reads for login.defs, in the order in which they override each other.
func (r *pamReader) econfFiles(way defsWay) (files []econfFile, unknown string) {
	main := ""
	for _, dir := range []string{"/etc", way.vendor} {
		if dir == "" {
			continue
		}
		_, there, why := r.defsFile(dir + "/login.defs")
		if why != "" {
			return nil, why
		}
		if there {
			main = dir
			files = []econfFile{{name: dir + "/login.defs"}}
			break
		}
	}
	var dirs []string
	switch {
	case way.vendor == "" && (way.era == econf05 || way.era == econf04 && main == ""):
		// These versions stop at the first directory without a name, which is that of the vendor.
	case way.era == econf04 && main == "/etc", way.vendor == "":
		dirs = []string{"/etc"}
	default:
		dirs = []string{way.vendor, "/etc"}
	}
	for _, dir := range dirs {
		entries, err := r.fsys.ReadDir(dir + "/login.defs.d")
		switch {
		case hostfs.IsUnreachable(err):
			continue
		case err != nil:
			return nil, err.Error()
		}
		for _, e := range entries { // hidden ones too
			name := path.Base(e.Path)
			if !strings.HasSuffix(name, ".defs") || name == ".defs" {
				continue
			}
			if vendor := way.vendor + "/login.defs.d/" + name; way.era != econf04 && dir == "/etc" {
				if i := slices.IndexFunc(files, func(f econfFile) bool { return f.name == vendor }); i >= 0 {
					files[i].replaced = true
				}
			}
			files = append(files, econfFile{name: dir + "/login.defs.d/" + name})
		}
	}
	return files, ""
}

// defsFile reads a file of login.defs as fopen and getline do for root: a directory and /dev/null are empty. there is false for one that
// does not exist, or a link that leads nowhere.
func (r *pamReader) defsFile(name string) (data string, there bool, unknown string) {
	if f, ok := r.defsFiles[name]; ok {
		return f.data, f.there, f.unknown
	}
	content, err := r.fsys.ReadFile(name)
	f := defsContent{data: string(content), there: true}
	if err != nil {
		f = defsContent{unknown: err.Error()}
		info, statErr := r.fsys.Stat(name)
		target, linkErr := r.fsys.ReadLink(name)
		if !path.IsAbs(target) {
			target = path.Join(path.Dir(name), target)
		}
		switch {
		case linkErr == nil && path.Clean(target) == "/dev/null", // a mounted root may not have it
			errors.Is(err, hostfs.ErrNotRegular) && statErr == nil && info.IsDir():
			f = defsContent{there: true}
		case hostfs.IsUnreachable(err):
			f = defsContent{}
		}
	}
	if r.defsFiles == nil {
		r.defsFiles = map[string]defsContent{}
	}
	r.defsFiles[name] = f
	return f.data, f.there, f.unknown
}

type defsContent struct {
	data    string
	there   bool
	unknown string // why it could not be read
}

// econfEntry is a line of a file with a key, with what the lines below it add to its value.
type econfEntry struct {
	value  []byte
	has    bool // a line with only the key has no value
	source string
}

// econfKey is what libeconf keeps of one file, or of several, for one key outside a section.
type econfKey struct {
	first, last *econfEntry // the entries of the key, nil without one
	entries     bool        // there are any entries at all
	bare        bool        // there is one without a value, of any key
	sections    bool        // there are entries in a section
}

var (
	errEconfBroken = errors.New("a line that libeconf refuses") // it then reads no file at all
	errEconfOdd    = errors.New("what libeconf makes of it is not known")
)

// maxEconfLine is where versions of libeconf before 0.6 split a line.
const maxEconfLine = 8190

// parseEconf reads a file as read_file of libeconf does with whitespace as the delimiter and "#" for comments: names are case-sensitive, a
// value is trimmed and loses the quotes around it, and a line without whitespace in it that follows an entry is a part of its value.
func parseEconf(data, file, key string, era econfEra) (econfKey, error) {
	var out econfKey
	var current *econfEntry // the last entry when it is of the key
	entryLine, line := -1, 0
	bare := false // the last entry has no value
	section := false
	for text := range strings.Lines(data) {
		line++
		if era <= econf05 && len(text) >= maxEconfLine {
			return out, errEconfOdd
		}
		text, _, _ = strings.Cut(strings.TrimSuffix(text, "\n"), "\x00")
		if text == "" {
			continue
		}
		name := strings.TrimLeft(text, asciiSpace)
		if cut := econfComment(name, era); cut >= 0 {
			if name = name[:cut]; name == "" && !strings.ContainsRune(asciiSpace, rune(text[0])) {
				continue // a comment at the start of the line; after spaces, it is a line of spaces
			}
		}
		if strings.HasPrefix(name, "[") {
			title, ok := strings.CutSuffix(strings.TrimRight(name[1:], asciiSpace), "]")
			if !ok || title == "" {
				return out, errEconfBroken
			}
			if title == "_none_" { // what libeconf calls the lines before the first section
				return out, errEconfOdd
			}
			section = true
			continue
		}
		rest, delimited := "", false
		if i := strings.IndexAny(name, asciiSpace); i >= 0 {
			delimited = strings.ContainsAny(name[i:], " \t")
			name, rest = name[:i], name[i+1:]
		}
		if !delimited && out.entries && entryLine+1 == line {
			entryLine, bare = line, false
			if current != nil {
				if !current.has {
					current.value, current.has = []byte("(null)"), true // as printf writes it
				}
				current.value = append(append(current.value, '\n'), stripComment(text)...)
			}
			continue
		}
		if name == "" {
			continue
		}
		out.bare = out.bare || bare
		out.entries, entryLine, current, bare = true, line, nil, rest == ""
		if out.sections = out.sections || section; section || name != key {
			continue
		}
		current = &econfEntry{source: fmt.Sprintf("%s:%d", file, line)}
		if rest != "" {
			current.value, current.has = []byte(econfValue(rest, era)), true
		}
		if out.last = current; out.first == nil {
			out.first = current
		}
	}
	out.bare = out.bare || bare
	return out, nil
}

// econfComment returns where the comment in a line starts, -1 for none. A "#" before a quote is not one to later versions, and to some of
// them only the last "#" of a line can be one.
func econfComment(name string, era econfEra) int {
	quote := strings.LastIndexByte(name, '"')
	first := strings.IndexByte(name, '#')
	switch era {
	case econf07:
		if last := strings.LastIndexByte(name, '#'); last == 0 || last > quote {
			return last
		}
		return -1
	case econf08:
		if first > 0 && first < quote {
			if after := strings.IndexByte(name[quote:], '#'); after >= 0 {
				return quote + after
			}
			return -1
		}
	case noEconf, econf04, econf05:
	}
	return first
}

// econfValue returns the value that follows a key and one space.
func econfValue(rest string, era econfEra) string {
	value, quoted := strings.CutPrefix(strings.TrimLeft(rest, asciiSpace), `"`)
	trimmed := strings.TrimRight(value, asciiSpace)
	if trimmed == "" && value != "" {
		trimmed = value[:1]
	}
	switch {
	case !quoted, era == econf04 && len(trimmed) <= 1:
		return trimmed
	case strings.HasSuffix(trimmed, `"`):
		return trimmed[:len(trimmed)-1]
	}
	return `"` + trimmed
}

// mergeEconf adds a later file to those before it, as econf_mergeFiles does: it gives a key that they have the last value in the file, and
// one that they do not have the first.
func mergeEconf(base, file econfKey, era econfEra) (econfKey, error) {
	if !base.entries && file.sections || era == econf04 && file.bare {
		return base, errEconfOdd // it reads in front of an empty list, or copies a value that is not there: the program may crash
	}
	out := econfKey{first: base.first, last: base.last, entries: base.entries || file.entries, sections: base.sections || file.sections}
	switch {
	case base.first == nil:
		out.first, out.last = file.first, file.last
	case file.last != nil:
		set := *file.last
		set.has = true
		out.first = &set
	}
	return out, nil
}
