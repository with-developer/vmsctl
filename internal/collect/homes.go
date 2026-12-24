package collect

import (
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
	Accounts []Home `json:"accounts"`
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
// (~/.bashrc.d/*); maxStartupDir is how many of them are looked at.
const (
	startupDir    = ".bashrc.d"
	maxStartupDir = 1000
)

type homesCollector struct{}

func (homesCollector) Name() string          { return "homes" }
func (homesCollector) Version() int          { return 2 }
func (homesCollector) Access() engine.Access { return engine.AccessFilesystem }
func (homesCollector) Type() reflect.Type    { return reflect.TypeFor[Homes]() }

func (homesCollector) Collect(ctx context.Context, h *hostfs.Host) (engine.Facts, error) {
	var skipped []string
	homes := &Homes{Accounts: []Home{}}
	seen := map[string]Home{} // accounts often share a home (/, /var/empty)
	var stopped error         // the context ended: stop looking at homes
	err := eachRecord(h.FS, "/etc/passwd", 7, func(f []string, _ string) error {
		uid, err := strconv.ParseInt(f[2], 10, 64)
		if err != nil {
			return errMalformed
		}
		if stopped != nil || ctx.Err() != nil {
			stopped = ctx.Err()
			return nil
		}
		home := Home{User: f[0], UID: uid, LoginShell: !noLoginShells[f[6]], Path: f[5], StartupFiles: []HomeFile{}}
		if prev, ok := seen[home.Path]; ok {
			home.Exists, home.OwnerUID, home.Mode, home.StartupFiles = prev.Exists, prev.OwnerUID, prev.Mode, prev.StartupFiles
		} else {
			if err := observeHome(h.FS, &home); err != nil {
				errs := []error{err}
				if joined, ok := err.(interface{ Unwrap() []error }); ok {
					errs = joined.Unwrap()
				}
				for _, e := range errs {
					if !slices.Contains(skipped, e.Error()) {
						skipped = append(skipped, e.Error())
					}
				}
			}
			seen[home.Path] = home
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
	return engine.Facts{Value: homes, Complete: len(skipped) == 0, Skipped: skipped}, nil
}

// observeHome fills in what is at the account's home directory. An error
// means part of it could not be observed.
func observeHome(fsys hostfs.FS, home *Home) error {
	p := path.Clean(home.Path)
	if home.Path == "" || !path.IsAbs(p) {
		return nil // no home directory to look at
	}
	fi, err := fsys.Stat(p)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		if target, ok := hostfs.DanglingLink(fsys, p); ok {
			return fmt.Errorf("%s: symbolic link to %s, which does not exist", p, target)
		}
		return nil
	case err != nil:
		return err
	}
	home.Exists, home.OwnerUID, home.Mode = true, fi.UID, fmt.Sprintf("%04o", fi.Perm())
	if !fi.IsDir() {
		return nil
	}
	var problems []error // a file that cannot be looked at does not hide the others
	look := func(file string, counts func(hostfs.FileInfo) bool) bool {
		if pointsToNull(fsys, file) {
			return false // a blanked file: nothing runs
		}
		f, err := fsys.Stat(file)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			if _, ok := hostfs.DanglingLink(fsys, file); ok {
				home.StartupFiles = append(home.StartupFiles, HomeFile{Path: file, Dangling: true})
			}
			return false
		case err != nil:
			problems = append(problems, err)
			return false
		case !counts(f):
			return false
		}
		home.StartupFiles = append(home.StartupFiles, HomeFile{Path: file, UID: f.UID, Mode: fmt.Sprintf("%04o", f.Perm())})
		return true
	}
	for _, name := range startupFiles {
		look(path.Join(p, name), func(hostfs.FileInfo) bool { return true })
	}
	// Whoever can write the directory can add a file to it, so it counts too.
	// .bashrc reads the regular files that "*" gives: none that starts with a dot.
	dir := path.Join(p, startupDir)
	if !look(dir, hostfs.FileInfo.IsDir) {
		return errors.Join(problems...)
	}
	entries, err := fsys.ReadDir(dir)
	if err != nil {
		return errors.Join(append(problems, err)...)
	}
	n := 0
	for _, e := range entries {
		name := path.Base(e.Path)
		if name[0] == '.' {
			continue
		}
		if n++; n > maxStartupDir {
			problems = append(problems, fmt.Errorf("%s: more than %d files", dir, maxStartupDir))
			break
		}
		look(path.Join(dir, name), hostfs.FileInfo.IsRegular)
	}
	return errors.Join(problems...)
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
