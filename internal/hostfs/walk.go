package hostfs

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"sort"
	"strings"
	"time"
)

// Bounds on what a Glob or Walk records and returns.
const (
	maxProblems    = 50
	maxGlobMatches = 100_000
)

// Glob returns the paths matching pattern, in lexical order. Each element of
// the absolute pattern uses path.Match syntax, except that, as in glob(3), a
// name that starts with a dot is matched only by an element that starts with
// one (or with an escaped one): "*" and "?x" skip ".x", ".*" matches it.
// Symbolic links in the middle of a path are followed.
//
// Unlike filepath.Glob, it never hides what it could not see: directories it
// could not read are returned as problems, and the caller must treat the
// matches as incomplete when there are any.
//
// A symbolic link to a missing target on the way is a problem too, not an
// empty directory: whoever can create the target controls what matches.
func Glob(fsys FS, pattern string) (matches, problems []string, err error) {
	return glob(fsys, pattern, false)
}

// GlobHidden is Glob whose wildcards also match names that start with a dot,
// for the programs that read such names from a directory.
func GlobHidden(fsys FS, pattern string) (matches, problems []string, err error) {
	return glob(fsys, pattern, true)
}

func glob(fsys FS, pattern string, hidden bool) (matches, problems []string, err error) {
	if err := CheckPattern(pattern); err != nil {
		return nil, nil, err
	}
	paths := []string{"/"}
	for _, elem := range splitPath(pattern) {
		var next []string
		for _, dir := range paths {
			if !HasMeta(elem) {
				p := path.Join(dir, elem)
				_, err := fsys.Lstat(p)
				switch {
				case err == nil:
					next = append(next, p)
				case !errors.Is(err, fs.ErrNotExist):
					problems = addProblem(problems, err)
				default:
					problems = addDangling(fsys, problems, dir)
				}
				continue
			}
			entries, err := fsys.ReadDir(dir)
			if err != nil {
				if errors.Is(err, fs.ErrNotExist) {
					problems = addDangling(fsys, problems, dir)
				} else {
					problems = addProblem(problems, err)
				}
				continue
			}
			for _, e := range entries {
				if matchElem(elem, e.Name(), hidden) {
					next = append(next, e.Path)
				}
			}
		}
		if len(next) > maxGlobMatches {
			problems = addProblem(problems, fmt.Errorf("%s: more than %d matches; the rest were not examined", pattern, maxGlobMatches))
			next = next[:maxGlobMatches]
		}
		paths = next
	}
	sort.Strings(paths)
	return paths, problems, nil
}

// WalkOptions bounds a Walk.
type WalkOptions struct {
	// MaxEntries stops the walk after this many entries (default 1,000,000).
	MaxEntries int
	// MaxDirEntries is the most entries one directory may have; a larger
	// directory is listed only that far and makes the walk incomplete
	// (default 100,000), so one directory cannot take the whole budget
	// into memory.
	MaxDirEntries int
	// MaxDepth stops descending below this depth; the root is depth 0
	// (default 32).
	MaxDepth int
	// Timeout stops the walk after this long (default 60s).
	Timeout time.Duration
	// Skip, if set, is called with the path of every entry below the root
	// before its metadata is read; returning true leaves the entry out
	// without making the walk incomplete. Use it for paths known up front,
	// such as the mount points of network filesystems, where even reading
	// the metadata can hang.
	Skip func(path string) bool
	// Prune, if set, is called for every directory below the root; returning
	// true skips its contents without making the walk incomplete (e.g.
	// pseudo-filesystems).
	Prune func(FileInfo) bool
	// Shows, if set, is called for every directory whose contents are about to be
	// visited, and says as bits what fn sees of it at this path that it may not at
	// another. A directory that a bind mount shows again is visited again when
	// there is a bit that it had not before. Without it, it is visited once.
	Shows func(FileInfo) uint8
}

// dirLister is implemented by filesystems that can list a bounded number of
// directory entries, so a huge directory cannot exhaust a walk's memory.
// skip, if set, leaves out entries by path before reading their metadata.
type dirLister interface {
	readDirN(name string, n int, skip func(string) bool) (entries []FileInfo, truncated bool, err error)
}

func readDirN(fsys FS, name string, n int, skip func(string) bool) (entries []FileInfo, truncated bool, err error) {
	if dl, ok := fsys.(dirLister); ok {
		return dl.readDirN(name, n, skip)
	}
	entries, err = fsys.ReadDir(name)
	if skip != nil {
		entries = slices.DeleteFunc(entries, func(e FileInfo) bool { return skip(e.Path) })
	}
	if len(entries) > n {
		entries, truncated = entries[:n], true
	}
	return entries, truncated, err
}

// ReadDirN is ReadDir for a directory that anyone may have filled: it lists at
// most n entries, whichever they are, and reads no more than that into memory.
// truncated reports whether the directory has others.
func ReadDirN(fsys FS, name string, n int) (entries []FileInfo, truncated bool, err error) {
	return readDirN(fsys, name, n, nil)
}

// WalkResult says how much a Walk saw.
type WalkResult struct {
	Entries int
	// Complete is false if any directory could not be read or a limit was
	// reached; then some files were not visited.
	Complete bool
	// Problems describes what could not be seen (bounded).
	Problems []string
	// NotEntered lists automount points that were deliberately not entered:
	// listing them would mount a filesystem on the scanned host.
	NotEntered []string
}

// Walk visits root and everything below it, in lexical order, without
// following symbolic links (a symlinked root is followed), and calls fn with
// the Lstat metadata of each entry. If fn returns fs.SkipDir for a directory,
// its contents are skipped; any other error stops the walk and is returned.
//
// The result is Complete only if everything below root was visited: an
// unreadable or vanished directory, a limit, an interruption or an early stop
// all make it incomplete.
func Walk(ctx context.Context, fsys FS, root string, opts WalkOptions, fn func(FileInfo) error) (WalkResult, error) {
	if opts.MaxEntries <= 0 {
		opts.MaxEntries = 1_000_000
	}
	if opts.MaxDirEntries <= 0 {
		opts.MaxDirEntries = 100_000
	}
	if opts.MaxDepth <= 0 {
		opts.MaxDepth = 32
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 60 * time.Second
	}
	deadline := time.Now().Add(opts.Timeout)
	res := WalkResult{Complete: true}

	fi, err := fsys.Lstat(root)
	if err == nil && fi.IsSymlink() {
		fi, err = fsys.Stat(root)
	}
	if err != nil {
		res.stop(err.Error())
		return res, err
	}
	type item struct {
		fi    FileInfo
		depth int
	}
	stack := []item{{fi, 0}}
	// Directories already walked, by device and inode, and what they showed (see
	// WalkOptions): a bind mount shows the same tree again, possibly
	// inside itself.
	walked := map[[2]uint64]uint8{}
	for len(stack) > 0 {
		if err := ctx.Err(); err != nil {
			res.stop("interrupted")
			return res, err
		}
		if time.Now().After(deadline) {
			res.stop(fmt.Sprintf("stopped after %s", opts.Timeout))
			return res, nil
		}
		if res.Entries >= opts.MaxEntries {
			res.stop(fmt.Sprintf("stopped after %d entries", opts.MaxEntries))
			return res, nil
		}
		it := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		res.Entries++
		if err := fn(it.fi); err != nil {
			if errors.Is(err, fs.SkipDir) && it.fi.IsDir() {
				continue
			}
			res.stop("stopped early: " + err.Error())
			return res, err
		}
		if !it.fi.IsDir() || (it.depth > 0 && opts.Prune != nil && opts.Prune(it.fi)) {
			continue
		}
		if id := [2]uint64{it.fi.Dev, it.fi.Ino}; it.fi.Ino != 0 {
			var shows uint8
			if opts.Shows != nil {
				shows = opts.Shows(it.fi)
			}
			seen, before := walked[id]
			if before && seen|shows == seen {
				continue
			}
			walked[id] = seen | shows
		}
		if it.depth >= opts.MaxDepth {
			res.stop(fmt.Sprintf("%s: deeper than %d levels", it.fi.Path, opts.MaxDepth))
			continue
		}
		limit := min(max(opts.MaxEntries-res.Entries-len(stack), 0), opts.MaxDirEntries)
		entries, truncated, err := readDirN(fsys, it.fi.Path, limit, opts.Skip)
		switch {
		case errors.Is(err, ErrAutomount):
			res.NotEntered = append(res.NotEntered, it.fi.Path)
			continue
		case err != nil:
			// Includes a directory that vanished or was renamed since it was
			// listed: what it held was not seen.
			res.stop(err.Error())
			continue
		case truncated:
			res.stop(fmt.Sprintf("%s: too many entries to list within the limit", it.fi.Path))
		}
		for i := len(entries) - 1; i >= 0; i-- {
			stack = append(stack, item{entries[i], it.depth + 1})
		}
	}
	return res, nil
}

func (r *WalkResult) stop(problem string) {
	r.Complete = false
	r.Problems = addProblem(r.Problems, errors.New(problem))
}

// matchElem reports whether a pattern element matches a name; unless hidden
// is set, a leading dot of the name has to be matched explicitly.
func matchElem(elem, name string, hidden bool) bool {
	if !hidden && strings.HasPrefix(name, ".") && !strings.HasPrefix(elem, ".") && !strings.HasPrefix(elem, `\.`) {
		return false
	}
	ok, _ := path.Match(elem, name)
	return ok
}

// CheckPattern reports whether pattern is a valid Glob pattern: an absolute,
// clean path whose elements are valid path.Match patterns.
func CheckPattern(pattern string) error {
	if err := checkPath("glob", pattern); err != nil {
		return err
	}
	for _, elem := range splitPath(pattern) {
		if _, err := path.Match(elem, ""); err != nil {
			return fmt.Errorf("glob %q: %w", pattern, err)
		}
	}
	return nil
}

// HasMeta reports whether a path or path element has Glob metacharacters.
func HasMeta(p string) bool { return strings.ContainsAny(p, `*?[\`) }

// DanglingLink reports the target of p when p is a symbolic link whose
// target does not exist.
func DanglingLink(fsys FS, p string) (target string, ok bool) {
	li, err := fsys.Lstat(p)
	if err != nil || !li.IsSymlink() {
		return "", false
	}
	if _, err := fsys.Stat(p); !errors.Is(err, fs.ErrNotExist) {
		return "", false
	}
	target, err = fsys.ReadLink(p)
	switch {
	case err != nil:
		target = "an unreadable target"
	case target == "":
		target = "an empty target"
	}
	return target, true
}

// LinkTarget is the path that a symbolic link in dir leads to by its target. ok is false when the text does not say it: a ".." behind a
// name goes up from where that name leads, and that can be a link to anywhere. dir is a path without links.
func LinkTarget(dir, target string) (p string, ok bool) {
	named := false
	for elem := range strings.SplitSeq(target, "/") {
		switch elem {
		case "", ".":
		case "..":
			if named {
				return "", false
			}
		default:
			named = true
		}
	}
	if path.IsAbs(target) {
		return path.Clean(target), true
	}
	return path.Join(dir, target), true
}

// LinksToNull reports whether p is a symbolic link that leads to /dev/null, the way to blank a file. It goes the way that the kernel
// goes, as what a user writes can read like one and lead through another link to a file. Other links on the way count only when they
// are of root, as for Stat, and /dev need not be there, as in an image.
func LinksToNull(fsys FS, p string) bool {
	if fi, err := fsys.Lstat(p); err != nil || !fi.IsSymlink() {
		return false
	}
	at := RealPath(fsys, path.Dir(p), nil)
	if at == "" {
		return false
	}
	parts := []string{path.Base(p)}
	for links := 0; len(parts) > 0; {
		next := path.Join(at, parts[0]) // ".." is taken from a path without links
		parts = parts[1:]
		fi, err := fsys.Lstat(next)
		switch {
		case IsMissing(err):
			return !slices.Contains(parts, "..") && path.Join(next, path.Join(parts...)) == "/dev/null"
		case err != nil || !fi.IsSymlink() && !fi.IsDir() && len(parts) > 0:
			return false
		case !fi.IsSymlink():
			at = next
			continue
		}
		target, err := fsys.ReadLink(next)
		if links++; err != nil || target == "" || links > 40 || links > 1 && fi.UID != 0 {
			return false
		}
		if path.IsAbs(target) {
			at = "/"
		}
		parts = append(strings.Split(strings.Trim(target, "/"), "/"), parts...)
	}
	return at == "/dev/null"
}

// RealPath is where a path leads, with the symbolic links on the way followed; "" when there is nothing,
// or something that skip says not to touch (nil for nothing).
func RealPath(fsys FS, p string, skip func(string) bool) string {
	if at, missing := follow(fsys, p, skip); missing == "" {
		return at
	}
	return ""
}

// MissingBelow returns the last directory on the way to a path that leads nowhere, with the symbolic links followed, and what is missing in it; "" for one that is
// there.
func MissingBelow(fsys FS, p string) (dir, missing string) {
	if dir, missing = follow(fsys, p, nil); missing == "" {
		return "", ""
	}
	return dir, missing
}

// follow goes along a path: at is where it leads, and missing "" or where it stops, below at.
func follow(fsys FS, p string, skip func(string) bool) (at, missing string) {
	at, parts := "/", strings.Split(strings.Trim(p, "/"), "/")
	for links := 0; len(parts) > 0; {
		name := parts[0]
		parts = parts[1:]
		next := path.Join(at, name) // ".." is taken from a path without links
		if skip != nil && skip(next) {
			return at, next
		}
		fi, err := fsys.Lstat(next)
		if err != nil {
			return at, next
		}
		if fi.Mode&fs.ModeSymlink == 0 {
			at = next
			continue
		}
		target, err := fsys.ReadLink(next)
		if links++; err != nil || target == "" || links > 40 {
			return at, next
		}
		if path.IsAbs(target) {
			at = "/"
		}
		parts = append(strings.Split(strings.Trim(target, "/"), "/"), parts...)
	}
	return at, ""
}

// addDangling records dir as a problem if it is a symbolic link to a missing
// target, which Glob would otherwise see as an empty directory.
func addDangling(fsys FS, problems []string, dir string) []string {
	if target, ok := DanglingLink(fsys, dir); ok {
		return addProblem(problems, fmt.Errorf("%s: symbolic link to %s, which does not exist", dir, target))
	}
	return problems
}

func addProblem(problems []string, err error) []string {
	switch {
	case len(problems) < maxProblems:
		return append(problems, err.Error())
	case len(problems) == maxProblems:
		return append(problems, "… more problems not shown")
	}
	return problems
}
