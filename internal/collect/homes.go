package collect

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"reflect"
	"slices"
	"strconv"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

// Homes are the `homes` facts: the home directory of every account in
// /etc/passwd and the shell startup files in it. Only metadata is read.
type Homes struct {
	// Accounts are the homes of the accounts in /etc/passwd. When a line for NIS ("+") takes in accounts of a directory, which are not
	// looked at, these are not all.
	Accounts []Home `json:"accounts"`
	// GroupsKnown is not determined when who is in a group that can write one of these files is not known: the account has
	// WritersUnsure then.
	GroupsKnown bool `json:"groups_known"`
}

// Home is one account's home directory.
type Home struct {
	User string `json:"user"`
	UID  int64  `json:"uid"`
	// LoginShell is the account's accounts.login_shell.
	LoginShell bool   `json:"login_shell"`
	Path       string `json:"path"`
	// Exists is false when nothing is at Path (or Path is empty).
	Exists bool `json:"exists"`
	// Owner and Mode describe Path (following a symbolic link) when it exists.
	OwnerUID int64  `json:"owner_uid"`
	Mode     string `json:"mode"` // octal, e.g. "0750"
	// Writers are the accounts, other than root, that the group of the directory or its access ACL lets write it, once for
	// each UID; more than 10 end with "others". The account itself can be one of them. Everyone that the bits of others
	// let is in Mode.
	Writers []Writer `json:"writers"`
	// WritersUnsure is true when a directory (SSSD, LDAP, NIS) can have put others in that group, when the group has a password, or
	// when /etc/passwd, /etc/group or /etc/gshadow cannot be read.
	WritersUnsure bool `json:"writers_unsure"`
	// StartupFiles are the shell startup files present in the directory, those
	// that the stock ones read in turn (.bash_aliases on Debian and Ubuntu,
	// .bashrc.d/* on RHEL 9 and later), and the directory .bashrc.d itself.
	StartupFiles []HomeFile `json:"startup_files"`
}

// HomeFile is one file in a home directory. A symbolic link is described by
// its target.
type HomeFile struct {
	Path string `json:"path"`
	UID  int64  `json:"uid"`
	Mode string `json:"mode"`
	// Writers and WritersUnsure are as those of the home directory.
	Writers       []Writer `json:"writers"`
	WritersUnsure bool     `json:"writers_unsure"`
	// Dangling is true for a symbolic link whose target does not exist:
	// whoever creates the target controls the file.
	Dangling bool `json:"dangling"`
}

// startupFiles are the per-user shell and session startup files, with the one
// that the .bashrc of Debian and Ubuntu reads.
var startupFiles = []string{
	".bash_aliases",
	".profile", ".bash_profile", ".bash_login", ".bashrc", ".bash_logout",
	".cshrc", ".login", ".logout", ".kshrc", ".zshenv", ".zprofile", ".zshrc", ".zlogin",
	".exrc", ".xinitrc", ".xsession", ".zlogout", ".xprofile", ".tcshrc", ".pam_environment", ".ssh/rc",
}

// startupDir is the directory whose files the .bashrc of RHEL 9 and later reads
// (~/.bashrc.d/*).
const startupDir = ".bashrc.d"

// Any user can fill a directory, and /etc/passwd of an image can have a line for
// each of many names of one home, so what is looked at is bounded. More makes the
// facts incomplete.
const (
	maxStartupDir   = 1000    // entries of one .bashrc.d
	maxStartupFiles = 200_000 // startup files of all homes
	maxHomeProblems = 100     // what is said about homes that cannot be looked at
)

// homesCollector looks at maxFiles startup files at most, maxStartupFiles when 0.
type homesCollector struct{ maxFiles int }

func (homesCollector) Name() string          { return "homes" }
func (homesCollector) Version() int          { return 4 }
func (homesCollector) Access() engine.Access { return engine.AccessFilesystem }
func (homesCollector) Type() reflect.Type    { return reflect.TypeFor[Homes]() }

func (c homesCollector) Collect(ctx context.Context, h *hostfs.Host) (engine.Facts, error) {
	var skipped []string
	homes := &Homes{Accounts: []Home{}, GroupsKnown: true}
	seen := map[string]Home{} // accounts often share a home (/, /var/empty), by its clean path
	limit := cmp.Or(c.maxFiles, maxStartupFiles)
	l := &homeLooker{fsys: h.FS, max: limit, left: limit, noted: map[string]bool{}}
	var stopped error // the context ended: stop looking at homes
	nis, err := eachEntry(h.FS, "/etc/passwd", 7, func(f []string, _ string) error {
		uid, err := strconv.ParseInt(f[2], 10, 64)
		if err != nil {
			return errMalformed
		}
		if stopped != nil || ctx.Err() != nil {
			stopped = ctx.Err()
			return nil
		}
		home := Home{User: f[0], UID: uid, LoginShell: !noLoginShells[f[6]], Path: f[5], Writers: []Writer{}, StartupFiles: []HomeFile{}}
		key := home.Path
		if path.IsAbs(key) {
			key = path.Clean(key)
		}
		if prev, ok := seen[key]; ok {
			prev.User, prev.UID, prev.LoginShell, prev.Path = home.User, home.UID, home.LoginShell, home.Path
			home = prev
		} else {
			l.observe(&home)
			seen[key] = home
		}
		homes.Accounts = append(homes.Accounts, home)
		return nil
	}, &skipped)
	if err == nil {
		err = stopped
	}
	if err != nil {
		return engine.Facts{}, err
	}
	skipped = append(skipped, l.problems...)
	facts := engine.Facts{Value: homes, Complete: len(skipped) == 0, Skipped: append(skipped, l.unsure...), Notes: directoryNote(h.FS, "passwd", "accounts")}
	if nis.unseen != "" {
		facts.Partial = []string{"accounts"}
		facts.Skipped = append(facts.Skipped, nis.unseen)
	}
	if len(l.unsure) > 0 {
		homes.GroupsKnown = false
		facts.Unknown = []string{"groups_known"}
	}
	return facts, nil
}

// homeLooker looks at the homes of a host.
type homeLooker struct {
	fsys     hostfs.FS
	max      int  // how many startup files are looked at
	left     int  // how many of them are left
	over     bool // there are more
	problems []string
	noted    map[string]bool
	groups   *groupTable // read when a group can write something
	unsure   []string    // why who can write something is not known
}

// problem notes what could not be observed, once.
func (l *homeLooker) problem(format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	switch {
	case l.noted[msg] || len(l.problems) > maxHomeProblems:
		return
	case len(l.problems) == maxHomeProblems:
		msg = "more of the homes could not be looked at"
	}
	l.noted[msg] = true
	l.problems = append(l.problems, msg)
}

// writers are the accounts that the group or the ACL of a file lets write it, and whether there may be more.
func (l *homeLooker) writers(file string, fi hostfs.FileInfo) ([]Writer, bool) {
	acl, err := hostfs.ReadACL(l.fsys, file)
	if err != nil {
		l.unsureOf(err.Error())
		return []Writer{}, true
	}
	if acl == nil && fi.Perm()&0o020 == 0 {
		return []Writer{}, false
	}
	if l.groups == nil {
		l.groups = readGroupTable(l.fsys)
	}
	writers, unsure := l.groups.writersOf(fi, acl)
	if unsure != "" {
		l.unsureOf(unsure)
	}
	return writers, unsure != ""
}

// unsureOf notes why who can write something is not known; a few reasons say enough.
func (l *homeLooker) unsureOf(why string) {
	if len(l.unsure) < 10 && !slices.Contains(l.unsure, why) {
		l.unsure = append(l.unsure, why)
	}
}

// observe fills in what is at the account's home directory.
func (l *homeLooker) observe(home *Home) {
	fsys := l.fsys
	p := path.Clean(home.Path)
	if home.Path == "" || !path.IsAbs(p) {
		return // no home directory to look at
	}
	fi, err := fsys.Stat(p)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		if target, ok := hostfs.DanglingLink(fsys, p); ok {
			l.problem("%s: symbolic link to %s, which does not exist", p, target)
		}
		return
	case err != nil:
		l.problem("%v", err)
		return
	}
	home.Exists, home.OwnerUID, home.Mode = true, fi.UID, fmt.Sprintf("%04o", fi.Perm())
	home.Writers, home.WritersUnsure = l.writers(p, fi)
	if !fi.IsDir() || l.over {
		return
	}
	for _, name := range startupFiles {
		l.look(home, path.Join(p, name), func(hostfs.FileInfo) bool { return true })
	}
	// Whoever can write the directory can add a file to it, so it counts too.
	// .bashrc reads the regular files that "*" gives: none that starts with a dot.
	dir := path.Join(p, startupDir)
	if !l.look(home, dir, hostfs.FileInfo.IsDir) {
		return
	}
	entries, truncated, err := hostfs.ReadDirN(fsys, dir, maxStartupDir)
	if err != nil {
		l.problem("%v", err)
		return
	}
	if truncated {
		l.problem("%s: more than %d files", dir, maxStartupDir)
	}
	for _, e := range entries {
		if name := e.Name(); name[0] != '.' {
			l.look(home, path.Join(dir, name), hostfs.FileInfo.IsRegular)
		}
	}
}

// look adds the startup file to those of the home, if there is one that counts,
// and reports whether it is there. One that cannot be looked at does not hide the others.
func (l *homeLooker) look(home *Home, file string, counts func(hostfs.FileInfo) bool) bool {
	found := HomeFile{Path: file, Writers: []Writer{}}
	f, err := l.fsys.Stat(file)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		if _, found.Dangling = hostfs.DanglingLink(l.fsys, file); !found.Dangling {
			return false
		}
	case err == nil && !counts(f):
		return false
	case err == nil:
		found.UID, found.Mode = f.UID, fmt.Sprintf("%04o", f.Perm())
	}
	if pointsToNull(l.fsys, file) {
		return false // a blanked file: nothing runs
	}
	if l.left == 0 {
		l.problem("the homes have more than %d startup files; the rest were not looked at", l.max)
		l.over = true
		return false
	}
	l.left--
	if err != nil && !found.Dangling {
		l.problem("%v", err)
		return false
	}
	if !found.Dangling {
		found.Writers, found.WritersUnsure = l.writers(file, f)
	}
	home.StartupFiles = append(home.StartupFiles, found)
	return !found.Dangling
}

// pointsToNull reports whether file is a symbolic link to /dev/null, the way
// to blank a file that others would otherwise create.
func pointsToNull(fsys hostfs.FS, file string) bool {
	li, err := fsys.Lstat(file)
	if err != nil || !li.IsSymlink() {
		return false
	}
	target, err := fsys.ReadLink(file)
	if err != nil {
		return false
	}
	if !path.IsAbs(target) {
		target = path.Join(path.Dir(file), target)
	}
	return path.Clean(target) == "/dev/null"
}
