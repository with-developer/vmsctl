package collect

import (
	"context"
	"errors"
	"fmt"
	"path"
	"reflect"
	"strconv"
	"strings"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

// Rhosts are the `rhosts` facts: the files that let rlogin, rsh and pam_rhosts in without a password. Of what is in them only the
// places of the entries for anyone are given, no name of a host or a user.
type Rhosts struct {
	// System are /etc/hosts.equiv and the .rhosts of root, where they exist.
	System []RhostsFile `json:"system"`
	// Homes are the .rhosts files of the other home directories: those in /home, and those of the accounts in /etc/passwd.
	Homes []RhostsFile `json:"homes"`
}

// RhostsFile is one of the files. A symbolic link is described by its target; one to /dev/null is a file that is not there.
type RhostsFile struct {
	Path string `json:"path"`
	UID  int64  `json:"uid"`
	Mode string `json:"mode"` // octal, e.g. "0600"
	// Anyone are the entries that trust every host ("+", "+ alice") or every user of a host ("web1 +"), as "/root/.rhosts:3".
	Anyone []string `json:"anyone"`
}

type rhostsCollector struct{}

func (rhostsCollector) Name() string          { return "rhosts" }
func (rhostsCollector) Version() int          { return 2 }
func (rhostsCollector) Access() engine.Access { return engine.AccessFilesystem }
func (rhostsCollector) Type() reflect.Type    { return reflect.TypeFor[Rhosts]() }

func (rhostsCollector) Collect(ctx context.Context, h *hostfs.Host) (engine.Facts, error) {
	r := &Rhosts{System: []RhostsFile{}, Homes: []RhostsFile{}}
	out := engine.Facts{Value: r, Complete: true, Notes: directoryNote(h.FS, "passwd", "homes")}
	partial := map[string]bool{}
	missed := func(field, problem string) {
		if !partial[field] {
			partial[field] = true
			out.Partial = append(out.Partial, field)
		}
		if len(out.Skipped) < maxRhostsProblems {
			out.Skipped = append(out.Skipped, problem)
		}
	}
	seen := map[string]bool{}
	add := func(field, file string) {
		if seen[file] || ctx.Err() != nil {
			return
		}
		seen[file] = true
		f, exists, err := rhostsFile(h.FS, file)
		if exists {
			list := &r.Homes
			if field == "system" {
				list = &r.System
			}
			*list = append(*list, f)
		}
		if err != nil {
			missed(field, err.Error())
		}
	}

	add("system", "/etc/hosts.equiv")
	add("system", "/root/.rhosts")
	var homes, skipped []string
	nis, err := eachEntry(h.FS, "/etc/passwd", 7, func(f []string, _ string) error {
		uid, err := strconv.ParseInt(f[2], 10, 64)
		if err != nil {
			return errMalformed
		}
		home := path.Clean(f[5])
		switch {
		case f[5] == "" || !path.IsAbs(home):
		case uid == 0:
			add("system", path.Join(home, ".rhosts"))
		default:
			homes = append(homes, path.Join(home, ".rhosts"))
		}
		return nil
	}, &skipped)
	if err != nil && !hostfs.IsMissing(err) {
		missed("system", err.Error()) // where the home of root is, too
		missed("homes", err.Error())
	}
	inHome, problems, err := hostfs.GlobHidden(h.FS, "/home/*/.rhosts")
	if err != nil {
		problems = append(problems, err.Error())
	}
	for _, file := range append(inHome, homes...) {
		add("homes", file)
	}
	if nis.unseen != "" {
		skipped = append(skipped, nis.unseen)
	}
	for _, p := range append(skipped, problems...) {
		missed("homes", p)
	}
	return out, ctx.Err()
}

// maxRhostsProblems bounds what is said of the files that could not be read.
const maxRhostsProblems = 20

// rhostsFile looks at one file. With an error, what is known of it is still returned if it exists.
func rhostsFile(fsys hostfs.FS, file string) (f RhostsFile, exists bool, err error) {
	if pointsToNull(fsys, file) {
		return f, false, nil
	}
	fi, err := fsys.Stat(file)
	switch {
	case hostfs.IsMissing(err):
		// Whoever creates the target of a link to nothing makes the file.
		for p := file; p != "/"; p = path.Dir(p) {
			if target, ok := hostfs.DanglingLink(fsys, p); ok {
				return f, false, fmt.Errorf("%s: symbolic link to %s, which does not exist", p, target)
			}
		}
		return f, false, nil
	case err != nil:
		return f, false, err
	}
	f = RhostsFile{Path: file, UID: fi.UID, Mode: fmt.Sprintf("%04o", fi.Perm()), Anyone: []string{}}
	data, err := fsys.ReadFile(file)
	if errors.Is(err, hostfs.ErrNotRegular) {
		return f, true, nil // a directory in its place trusts nobody
	}
	if err != nil {
		return f, true, err
	}
	for i, line := range strings.Split(string(data), "\n") {
		if trustsAnyone(line) {
			f.Anyone = append(f.Anyone, fmt.Sprintf("%s:%d", file, i+1))
		}
	}
	return f, true, nil
}

// trustsAnyone reports whether an entry trusts every host or every user of a host: the C library reads a host and a user, "+" being
// any, and "-" before one refusing it.
func trustsAnyone(line string) bool {
	f := fieldsASCII(line)
	if len(f) == 0 || f[0][0] == '#' {
		return false
	}
	host, user := f[0], ""
	if len(f) > 1 {
		user = f[1]
	}
	return host == "+" && !strings.HasPrefix(user, "-") || user == "+" && !strings.HasPrefix(host, "-")
}
