package collect

import (
	"context"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/with-developer/vmsctl/internal/hostfs"
)

// maxModeChanges bounds the files that are kept of the command of an image, which is untrusted.
const maxModeChanges = 1000

var (
	modeTools   = []string{"chmod", "chown", "chgrp"}
	modeOption  = regexp.MustCompile(`^-([RvcfhHLP]+|-.*)$`) // chmod -w has a mode
	modeRemoves = regexp.MustCompile(`^[ugoa]*(-[rwxXst]*|=)(,[ugoa]*(-[rwxXst]*|=))*$`)
	braces      = regexp.MustCompile(`\{[^{}]*\}`) // of bash
)

// modeChange is what a chmod, chown or chgrp does to one file, or to all that match a pattern.
type modeChange struct {
	tool, to, file string
	below          bool // -R
}

// FilesChangedBy implements engine.CommandReader. It knows the files that a chmod, chown or chgrp of the command names, also with a pattern, by
// a directory with -R, and in the text of "sh -c". What the command does to files in another way, and what its scripts do, is not read. A
// change that gives nobody more than now does not count: chmod 600 of a file that has 0600, or chown root of one that root owns.
func (filesystemCollector) FilesChangedBy(ctx context.Context, h *hostfs.Host) func(hostfs.FileInfo) bool {
	changes, unread := changesOfCommand(ctx, h.FS, h.Command)
	if len(changes) == 0 && !unread {
		return func(hostfs.FileInfo) bool { return false }
	}
	w := &walker{}
	users, groups := w.names(h.FS)
	return func(fi hostfs.FileInfo) bool {
		leads := hostfs.RealPath(h.FS, fi.Path, nil)
		return unread || slices.ContainsFunc(changes, func(c modeChange) bool {
			return (c.names(fi.Path) || c.names(leads)) && c.gives(fi, users[fi.UID], groups[fi.GID])
		})
	}
}

// changesOfCommand reads the changes of a command; unread is true when it is too long, or too deep.
func changesOfCommand(ctx context.Context, fsys hostfs.FS, command []string) (changes []modeChange, unread bool) {
	names := func(w string) bool {
		return slices.ContainsFunc(modeTools, func(tool string) bool { return strings.Contains(w, tool) })
	}
	if !slices.ContainsFunc(command, names) {
		return nil, false
	}
	var paths []string // that the command names
	for _, text := range command {
		for p := range pathsIn(text) {
			if path.IsAbs(p) && path.Clean(p) != "/" {
				paths = append(paths, p)
			}
		}
	}
	slices.Sort(paths)
	paths = slices.Compact(paths)
	r := &commandReader{units: newUnitFiles(ctx, fsys, false), vars: map[string]string{}, lost: map[string]bool{}, work: maxImageCommandWork}
	r.env = func(string) (string, varState) { return "", varUnknown }
	depth := 0
	r.depends = func(words []string, _ bool) {
		for i, w := range words {
			switch {
			case slices.Contains(modeTools, path.Base(w)):
				if len(changes) <= maxModeChanges {
					changes = append(changes, r.modeChanges(path.Base(w), words[i+1:], paths)...)
				}
				return
			case slices.Contains(bystanders, words[0]):
				return // echo
			case names(w) && strings.ContainsAny(w, " \t\r\n;&|"): // the text of sh -c
				depth++
				r.shell(w, words[i+1:], depth)
				depth--
			}
		}
	}
	r.depends(command, false)
	return changes, len(changes) > maxModeChanges || r.unknown
}

// modeChanges reads the arguments of a chmod, chown or chgrp.
func (r *commandReader) modeChanges(tool string, args, paths []string) (changes []modeChange) {
	c := modeChange{tool: tool}
	var words, files []string
	for _, a := range args {
		if modeOption.MatchString(a) {
			c.below = c.below || a == "--recursive" || a[1] != '-' && strings.Contains(a, "R")
		} else {
			words = append(words, a)
		}
	}
	if len(words) < 2 {
		words = append(words, "", "") // the file is an argument of a function
	}
	c.to = words[0]
	seen := map[string]bool{}
	loops, paths := r.loops[:min(len(r.loops), maxModeChanges+1)], paths[:min(len(paths), maxModeChanges+1)]
	listed := len(loops) > 0 && !slices.ContainsFunc(loops, func(v string) bool { return strings.Contains(v, notKnown) })
	for _, w := range words[1:] {
		if seen[w] {
			continue
		}
		seen[w] = true
		open := strings.Contains(w, notKnown)
		if !open {
			files = append(files, strings.Fields(w)...) // a variable can have the values of two branches
		}
		for _, v := range loops {
			if !open {
				break
			}
			if !r.spend(len(w)+strings.Count(w, notKnown)*len(v), 0) {
				return nil
			}
			files = append(files, strings.ReplaceAll(w, notKnown, v))
		}
		if w == "" || open && len(r.lost) > 0 && !listed {
			files = append(files, paths...) // that, or what "read" gave: any that the command names
		}
		if len(files) > maxModeChanges {
			r.unknown = true
			return nil
		}
	}
	if !r.spend(len(files), 0) {
		return nil
	}
	for _, w := range files {
		file, known := r.file(braces.ReplaceAllString(w, "*"))
		if !strings.ContainsAny(w, "/*?[") {
			if _, err := r.units.fsys.Lstat(file); !known || err != nil {
				c.to = notKnown // it may be another mode or owner, of another branch
			}
		}
		if c.file = file; known {
			changes = append(changes, c)
		}
	}
	return changes
}

// names reports whether the change is one of a file.
func (c modeChange) names(file string) bool {
	for file != "" {
		if ok, _ := path.Match(c.file, file); ok || c.file == file {
			return true
		}
		if !c.below || file == "/" {
			return false
		}
		file = path.Dir(file)
	}
	return false
}

// gives reports whether somebody can get more of a file by the change, or it is not known. owner and group are the names that it has.
func (c modeChange) gives(fi hostfs.FileInfo, owner, group string) bool {
	if c.tool == "chmod" {
		mode, err := strconv.ParseUint(c.to, 8, 12)
		return (err != nil || uint32(mode)&^fi.Perm() != 0) && !modeRemoves.MatchString(c.to)
	}
	user, to, both := strings.Cut(c.to, ":")
	switch {
	case c.tool == "chgrp":
		user, to = "", c.to
	case both && to == "": // "app:" is the login group, which has the name of the user
		to = user
	}
	return user != "" && user != owner && user != strconv.FormatInt(fi.UID, 10) || to != "" && to != group && to != strconv.FormatInt(fi.GID, 10)
}
