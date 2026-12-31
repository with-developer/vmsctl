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
	econf08                 // 0.7.9 to 0.8.8: Fedora 45, openSUSE Tumbleweed
)

var everyEra = []econfEra{econf04, econf05, econf07, econf08}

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
	in := func(eras []econfEra, vendors []string) (out []defsWay) {
		for _, era := range eras {
			for _, vendor := range vendors {
				out = append(out, defsWay{era, vendor})
			}
		}
		return out
	}
	anyWay := append([]defsWay{{}}, in(everyEra, []string{"", "/usr/share", "/usr/etc"})...)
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
	econf := r.libraryBeside(file, "libeconf.so.0")
	eras := econfEras(path.Base(r.linkedTo(econf)))
	if len(eras) > 1 {
		unsure = econf + ": how this version reads " + loginDefsFile + " for libpam is not known"
	}
	return in(eras, vendors), unsure
}

// libraryBeside returns the path of a library that another one is linked with: in the directory of that one, or else the first in libDirs,
// and in the directory of that one when it is nowhere.
func (r *pamReader) libraryBeside(file, name string) string {
	beside := path.Join(path.Dir(file), name)
	if exists(r.fsys, beside) {
		return beside
	}
	for _, dir := range libDirs {
		candidates := []string{dir + "/" + name}
		if hostfs.HasMeta(dir) {
			candidates = r.glob(candidates[0])
		}
		for _, p := range candidates {
			if exists(r.fsys, p) {
				return p
			}
		}
	}
	return beside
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

// econfEras returns how the libeconf with a file name may read files: more than one way for a version that is not between two that were
// looked at (0.4.0, 0.4.1, 0.5.2, 0.6.2, 0.7.6, 0.7.9 and 0.8.8) and read alike.
func econfEras(name string) []econfEra {
	version := -1
	if m := econfVersionRe.FindStringSubmatch(name); m != nil {
		minor, _ := strconv.Atoi(m[1])
		patch, _ := strconv.Atoi(m[2])
		version = minor*10_000 + patch
	}
	for _, known := range []struct {
		first, last int
		era         econfEra
	}{{4_0000, 4_0001, econf04}, {5_0002, 6_0002, econf05}, {7_0006, 7_0006, econf07}, {7_0009, 8_0008, econf08}} {
		if known.first <= version && version <= known.last {
			return []econfEra{known.era}
		}
	}
	return everyEra
}

// vendorDirs returns the directory of the vendor that libpam was built with, "" for none: the one of its files in <vendor>/pam.d, when it
// has the name of the directory by itself too, which it gives to libeconf. A pam.d in /usr/lib is there in every build. Several are
// returned when it could be any of them; false when there are too many, or one that is too long.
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
			// The string starts after the end of another one, or where the segment does.
			from := max(0, end-maxLibraryName)
			start := from + bytes.LastIndexByte(data[from:end], 0) + 1
			if start == from && from > 0 {
				return nil, false
			}
			dir := string(data[start:end])
			if seen[dir] || !path.IsAbs(dir) || path.Clean(dir) != dir {
				continue
			}
			if seen[dir] = true; len(seen) > 8 {
				return nil, false
			}
			alone := []byte("\x00" + dir + "\x00")
			if slices.ContainsFunc(lib.loaded, func(data []byte) bool { return bytes.Contains(data, alone) || bytes.HasPrefix(data, alone[1:]) }) {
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
		if err := r.ctx.Err(); err != nil {
			return facts.Setting{}, false, err.Error()
		}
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
		dropIns, why := r.econfDropIns(dir)
		if why != "" {
			return nil, why
		}
		for _, name := range dropIns {
			if way.era != econf04 && dir == "/etc" {
				vendor := way.vendor + "/login.defs.d/" + path.Base(name)
				if i := slices.IndexFunc(files, func(f econfFile) bool { return f.name == vendor }); i >= 0 {
					files[i].replaced = true
				}
			}
			files = append(files, econfFile{name: name})
		}
	}
	return files, ""
}

// econfDropIns returns the files of login.defs.d in a directory that libeconf reads, in their order; hidden ones too.
func (r *pamReader) econfDropIns(dir string) (files []string, unknown string) {
	dir += "/login.defs.d"
	entries, err := r.fsys.ReadDir(dir)
	switch {
	case hostfs.IsUnreachable(err):
		return nil, ""
	case err != nil:
		return nil, err.Error()
	}
	for _, e := range entries {
		if name := path.Base(e.Path); strings.HasSuffix(name, ".defs") && name != ".defs" {
			files = append(files, dir+"/"+name)
		}
	}
	if len(files) > maxDefsFiles {
		return nil, dir + ": too many files"
	}
	return files, ""
}

// What is read of login.defs, for every way together; the file of a distribution has about 10 KB.
const (
	maxDefsFiles = 500
	maxDefsBytes = 2 << 20
)

// defsFile reads a file of login.defs as fopen and getline do for root: a directory and /dev/null are empty. there is false for one that
// does not exist, or a link that leads nowhere.
func (r *pamReader) defsFile(name string) (data string, there bool, unknown string) {
	if f, ok := r.defsFiles[name]; ok {
		return f.data, f.there, f.unknown
	}
	info, statErr := r.fsys.Stat(name)
	if statErr == nil && info.IsRegular() && info.Size > int64(maxDefsBytes-r.defsBytes) {
		return "", false, name + ": the files of login.defs are too large"
	}
	content, err := r.fsys.ReadFile(name)
	r.defsBytes += len(content)
	f := defsContent{data: string(content), there: true}
	if err != nil {
		f = defsContent{unknown: err.Error()}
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
