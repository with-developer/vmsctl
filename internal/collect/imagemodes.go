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
	ownerRoot   = regexp.MustCompile(`^(root|0)?(:(root|0)?)?$`)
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
	names := func(w string) bool {
		return slices.ContainsFunc(modeTools, func(tool string) bool { return strings.Contains(w, tool) })
	}
	if !slices.ContainsFunc(h.Command, names) {
		return func(hostfs.FileInfo) bool { return false }
	}
	var changes []modeChange
	r := &commandReader{units: newUnitFiles(ctx, h.FS, false), vars: map[string]string{}, lost: map[string]bool{}, work: maxImageCommandWork}
	r.env = func(string) (string, varState) { return "", varUnknown }
	depth := 0
	r.depends = func(words []string, _ bool) {
		for i, w := range words {
			switch {
			case slices.Contains(modeTools, path.Base(w)):
				if len(changes) <= maxModeChanges {
					changes = append(changes, r.modeChanges(path.Base(w), words[i+1:], h.Command)...)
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
	r.depends(h.Command, false)
	unread := len(changes) > maxModeChanges || r.unknown // too long, or too deep
	return func(fi hostfs.FileInfo) bool {
		leads := hostfs.RealPath(h.FS, fi.Path, nil)
		return unread || slices.ContainsFunc(changes, func(c modeChange) bool { return (c.names(fi.Path) || c.names(leads)) && c.gives(fi) })
	}
}

// modeChanges reads the arguments of a chmod, chown or chgrp.
func (r *commandReader) modeChanges(tool string, args, command []string) (changes []modeChange) {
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
	for _, w := range words[1:] {
		if w != "" && (!strings.Contains(w, notKnown) || len(r.lost) == 0) {
			files = append(files, strings.Fields(w)...) // a variable can have the values of two branches
			continue
		}
		for _, text := range command { // that, or the variable of a loop: any file that the command names
			files = slices.AppendSeq(files, pathsIn(text))
		}
	}
	for _, w := range files {
		file, known := r.file(braces.ReplaceAllString(w, "*"))
		if _, err := r.units.fsys.Lstat(file); !strings.ContainsAny(w, "/*?[") && (!known || err != nil) {
			c.to = notKnown // it may be another mode or owner, of another branch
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

// gives reports whether somebody can get more of a file by the change, or it is not known.
func (c modeChange) gives(fi hostfs.FileInfo) bool {
	if c.tool == "chmod" {
		mode, err := strconv.ParseUint(c.to, 8, 12)
		return (err != nil || uint32(mode)&^fi.Perm() != 0) && !modeRemoves.MatchString(c.to)
	}
	user, group, _ := strings.Cut(c.to, ":")
	if c.tool == "chgrp" {
		user, group = "", c.to
	}
	return !ownerRoot.MatchString(user+":"+group) || user != "" && fi.UID != 0 || group != "" && fi.GID != 0
}
