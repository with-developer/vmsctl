package collect

import (
	"crypto/sha256"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/with-developer/vmsctl/internal/hostfs"
)

// This file tells which rules the kernel refuses: auditctl -R stops at the first one, so the rules after it are not loaded. That is a
// rule for a path in a directory that does not exist, and a rule that is there already. It was seen on the kernel of Ubuntu 22.04
// (5.15), which is also where the places come from: the kernel follows the links of the directories to a path, not a link at its end, and
// compares files, whatever name a rule has for them.

const (
	auditMaxDepth = 64 // of the directories of a path
	auditMaxLinks = 40
	// auditMaxEntries is how many files are looked up. Each rule needs a few.
	auditMaxEntries = 20000
)

// auditTree looks up the paths of the rules on the target.
type auditTree struct {
	fsys   hostfs.FS
	live   bool
	host   *auditHost
	dirs   map[string]auditDir   // of directories, by the path of a rule
	filled map[string]bool       // whether a directory has entries
	files  map[string]auditEntry // by their paths without links
	// hasPolicy reports whether SELinux may have a policy.
	hasPolicy func() bool
	// noSelinux reports whether the running kernel is known to have no SELinux, or to have it off.
	noSelinux func() bool
	// takesLabels reports whether the kernel is known to take a filter by a label of SELinux.
	takesLabels func() bool
}

// auditPlace is where a path leads to.
type auditPlace struct {
	// path has no symbolic link in it, but it can be one. When found is false, it is as much of it as is known to be missing.
	path  string
	found bool
	isDir bool
	link  bool // a symbolic link
	// below is true when found is false and the path goes on below the missing part.
	below bool
	// inode is the device and the number of the file, zero when there is none.
	inode [2]uint64
	err   error // why it could not be looked up
}

// place finds the place that a rule is about, and tells whether the kernel takes a rule for it: refused says why it does not, unknown
// why that is not known. For a watch it sets whether that is one for a directory, as auditctl does.
func (t *auditTree) place(r *auditRule) (p auditPlace, refused, unknown string) {
	for _, f := range r.sent {
		if f.name == "exe" {
			if _, _, refused, unknown = t.parent(f.value); refused != "" || unknown != "" {
				return p, refused, unknown
			}
		}
	}
	i := slices.IndexFunc(r.sent, func(f auditField) bool { return f.name == "path" || f.name == "dir" })
	if i < 0 {
		return p, "", ""
	}
	name := r.sent[i].value // as it is written: a "/" at the end follows a link
	if name[0] != '/' {
		return p, "its path does not start with /", ""
	}
	if r.kind == "watch" {
		if p = t.look(name + "/"); p.err != nil {
			return p, "", "whether its path is a directory is not known"
		}
		if p.found && p.isDir {
			r.sent[i].name, r.dir = "dir", true
		}
	}
	if r.dir && r.kind != "watch" { // a watch is one for a path when there is no directory
		p = t.look(name)
		refused, unknown = t.missing(p, "its directory")
		return p, refused, unknown
	}
	parent, base, refused, unknown := t.parent(name)
	if refused != "" || unknown != "" {
		return parent, refused, unknown
	}
	if !parent.found { // a directory that every running system has, such as /run
		return auditPlace{path: path.Join(parent.path, base)}, "", ""
	}
	if p = t.look(path.Join(parent.path, base)); p.err != nil {
		return p, "", "whether its path is another name of a file is not known"
	}
	return p, "", ""
}

// parent finds the directory of a path or of a program, which has to be there; the file itself has not.
func (t *auditTree) parent(name string) (dir auditPlace, base, refused, unknown string) {
	parent, base := path.Split(name)
	if base == "." || base == ".." {
		return dir, base, "", "a path that ends in a dot is not looked up"
	}
	dir = t.dir(parent).place
	refused, unknown = t.missing(dir, "the directory of its path")
	return dir, base, refused, unknown
}

// auditRuntime are the directories that a running system fills. They exist at boot, but what will be in them is not known.
var auditRuntime = []string{"/run", "/proc", "/sys", "/dev", "/tmp"}

// missing judges a directory that has to be there when the rules are loaded.
func (t *auditTree) missing(p auditPlace, what string) (refused, unknown string) {
	inRuntime := slices.ContainsFunc(auditRuntime, func(dir string) bool { return strings.HasPrefix(p.path, dir+"/") })
	switch {
	case p.err != nil:
		return "", "whether " + what + " exists is not known"
	case inRuntime, p.below && slices.Contains(auditRuntime, p.path):
		return "", "whether " + what + " exists when the rules are loaded is not known"
	case slices.Contains(auditRuntime, p.path):
		return "", ""
	case !p.found && !t.live && !t.hasEntries(path.Dir(p.path)):
		return "", "whether " + what + " exists is not known: it can be on a file system that is not mounted"
	case !p.found:
		return what + " does not exist", ""
	}
	return "", ""
}

// hasEntries reports whether a directory is not empty, as the mount point of a file system that is not mounted is.
func (t *auditTree) hasEntries(dir string) bool {
	has, known := t.filled[dir]
	if !known {
		entries, err := t.fsys.ReadDir(dir)
		has = err == nil && len(entries) > 0
		t.filled[dir] = has
	}
	return has
}

// auditDir is where the directory of a path leads to, and what it took to get there.
type auditDir struct {
	place        auditPlace
	links, steps int
}

// auditEntry is a file as it was looked up, and where it leads to when it is a symbolic link.
type auditEntry struct {
	fi     hostfs.FileInfo
	target string
	err    error
}

// entry looks up a file once: the rules can name many files of one directory.
func (t *auditTree) entry(name string) auditEntry {
	e, known := t.files[name]
	if known {
		return e
	}
	if len(t.files) >= auditMaxEntries || len(name) > auditMaxLine {
		return auditEntry{err: undecided("too many files")}
	}
	if e.fi, e.err = t.fsys.Lstat(name); e.err == nil && e.fi.IsSymlink() {
		e.target, e.err = t.fsys.ReadLink(name)
	}
	t.files[name] = e
	return e
}

// look follows a path as the kernel does: all links in it, and one at its end when the path ends in "/", which has to be a directory
// then.
func (t *auditTree) look(name string) auditPlace {
	follow := strings.HasSuffix(name, "/")
	name = strings.TrimRight(name, "/")
	parent, base := path.Split(name)
	if base == "" {
		return auditPlace{path: "/", found: true, isDir: true}
	}
	dir := t.dir(parent)
	if dir.place.err != nil || !dir.place.found {
		dir.place.below = true
		return dir.place
	}
	return t.walk(dir, base, follow).place
}

// dir follows a path that ends in "/". The rest of the path below what is missing is not looked at.
func (t *auditTree) dir(name string) auditDir {
	d, known := t.dirs[name]
	if !known {
		d = t.walk(auditDir{place: auditPlace{path: "/", found: true, isDir: true}}, name, true)
		t.dirs[name] = d
	}
	return d
}

// walk follows a path from a directory on.
func (t *auditTree) walk(d auditDir, name string, follow bool) auditDir {
	parts := strings.FieldsFunc(name, func(c rune) bool { return c == '/' })
	end := func(p auditPlace) auditDir { return auditDir{p, d.links, d.steps} }
	for len(parts) > 0 {
		part := parts[0]
		parts = parts[1:]
		if d.steps++; d.steps > auditMaxDepth+auditMaxLinks {
			return end(auditPlace{path: name, err: undecided("too many directories")})
		}
		if !d.place.isDir {
			return end(auditPlace{path: path.Join(d.place.path, part), below: len(parts) > 0}) // below a file there is nothing
		}
		switch part {
		case ".":
			continue
		case "..":
			d.place = auditPlace{path: path.Dir(d.place.path), found: true, isDir: true}
			continue
		}
		next := path.Join(d.place.path, part)
		e := t.entry(next)
		if hostfs.IsMissing(e.err) {
			return end(auditPlace{path: next, below: len(parts) > 0})
		}
		if e.err != nil {
			return end(auditPlace{path: next, err: e.err})
		}
		if !e.fi.IsSymlink() || len(parts) == 0 && !follow {
			d.place = auditPlace{path: next, found: true, isDir: e.fi.IsDir(), link: e.fi.IsSymlink()}
			if e.fi.Ino != 0 {
				d.place.inode = [2]uint64{e.fi.Dev, e.fi.Ino}
			}
			continue
		}
		if d.links++; d.links > auditMaxLinks {
			return end(auditPlace{path: next, err: undecided("too many links")})
		}
		if path.IsAbs(e.target) {
			d.place = auditPlace{path: "/", found: true, isDir: true}
		}
		parts = append(strings.FieldsFunc(e.target, func(c rune) bool { return c == '/' }), parts...)
	}
	if follow && !d.place.isDir {
		return end(auditPlace{path: d.place.path})
	}
	return d
}

type auditSum [sha256.Size]byte

// auditSeen are the rules that are loaded, to find one that is there twice. The kernel compares the filters in their order, their values
// and the system calls. A value can be written as a number and as a name that this does not know the number of (uid=0, uid=root), so
// rules that differ in such a value only may be the same.
type auditSeen struct {
	same map[auditSum]string     // where a rule is, by all that the kernel compares
	like map[auditSum]auditForms // by all but the values that can be a number or a name, and the system calls
}

// auditForms are the ways that the rules which are alike are written.
type auditForms struct {
	values string // for each value and for the system calls, a digit: 1 for a number, 2 for a name, 3 for both
	calls  string // the system calls of the first rule
}

// add notes a rule. first is where the kernel has the same rule already, and refuses this one: it never refuses one of -A. unsure is
// true when it may.
func (s auditSeen) add(r auditRule) (first string, unsure bool) {
	var same, like strings.Builder
	var values []byte
	both := r.list + "," + r.action
	same.WriteString(both)
	like.WriteString(both)
	perm, arch := false, false
	for _, f := range r.sent {
		if f.name == "loginuid" {
			f.name = "auid"
		}
		value := f.value
		text, known := auditFields[f.name]
		switch {
		case f.name == "arch":
			arch = true
		case f.name == "perm":
			perm = true
		case known && !text:
			n, form := auditNumber(value)
			if value = n; form != '1' {
				value = strings.ToLower(n)
			}
			values = append(values, form)
		}
		head := "\x00" + f.name + "\x00" + f.op + "\x00"
		same.WriteString(head + value)
		like.WriteString(head)
		if text || !known {
			like.WriteString(value)
		}
	}
	calls := slices.Clone(r.calls)
	form := byte('2')
	for i, c := range calls {
		if n, f := auditNumber(c); f == '1' {
			calls[i], form = n, '3'
		}
	}
	slices.Sort(calls)
	named := strings.Join(slices.Compact(calls), ",")
	if named == "" && (!perm || !arch) {
		named = "all"
	}
	same.WriteString("\x00\x00" + named)
	values = append(values, form)

	key, likeKey := auditSum(sha256.Sum256([]byte(same.String()))), auditSum(sha256.Sum256([]byte(like.String())))
	if at, ok := s.same[key]; ok {
		if r.first {
			return "", false
		}
		return at, false
	}
	s.same[key] = r.source
	forms, ok := s.like[likeKey]
	if !ok {
		s.like[likeKey] = auditForms{string(values), named}
		return "", false
	}
	for i, v := range values {
		if values[i] = v | forms.values[i]; values[i] == '3' {
			unsure = true
		}
	}
	// audit 3.1 adds to the system calls those that the permissions stand for, when the rule says what machine it is for.
	if perm && (arch || named != "all" || forms.calls != "all") && named != forms.calls {
		unsure = true
	}
	forms.values = string(values)
	s.like[likeKey] = forms
	return "", unsure && !r.first
}

// auditNumber returns the value of a number as the kernel gets it, in 32 bits, with '1', and a name as it is, with '2'.
func auditNumber(v string) (string, byte) {
	if v == "unset" {
		v = "-1"
	}
	if n, err := strconv.ParseInt(v, 0, 64); err == nil {
		return strconv.FormatUint(uint64(uint32(n)), 10), '1' //nolint:gosec // the 32 bits are what counts
	}
	return v, '2'
}
