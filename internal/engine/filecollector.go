package engine

import (
	"context"
	"errors"
	"maps"
	"path"
	"reflect"
	"slices"
	"strings"
	"sync"

	"github.com/with-developer/vmsctl/internal/hostfs"
	"github.com/with-developer/vmsctl/internal/panics"
)

// fileCollector observes the files that the planned file checks name: glob
// matches, metadata, links to missing targets, and the user and group names
// that owners are compared with. It runs like any other collector, bounded
// by the collector timeout, so evaluating file checks does no I/O
// (ADR 0006 §1). Rules cannot reference it.
//
// Patterns are observed independently, a few at a time. When the timeout
// expires, what was observed is kept: a path that hangs (a dead network
// mount) or a pattern that cannot be expanded only affects the checks that
// name it. A panic is a bug of vmsctl: after one, nothing that was observed is
// relied on, and the collector fails.
type fileCollector struct {
	patterns  []string        // absolute paths and globs
	ofWriters map[string]bool // the patterns whose files a check judges by who is in their group
	writers   WriterFinder    // needed for those
	mounted   map[string]bool // the patterns of the checks with empty_is_unmounted
	command   CommandReader   // nil when no collector is one
}

// CommandReader is a collector that also reads what the command of an image does to files, for file checks.
type CommandReader interface {
	// FilesChangedBy returns a function that reports whether the command of the image (Host.Command) can give the owner, group or mode of a
	// file more rights when a container starts. Goroutines share the function.
	FilesChangedBy(ctx context.Context, h *hostfs.Host) func(hostfs.FileInfo) bool
}

// WriterFinder is a collector that also tells who can write a file, for file checks with root_group_write.
type WriterFinder interface {
	// OtherWriters returns a function that names the accounts besides the owner and root that the group of a file or its ACL lets
	// write it, whatever its bits for others say. When it names none, unsure is why there may be some. Goroutines share the function.
	OtherWriters(fsys hostfs.FS) func(file string, fi hostfs.FileInfo) (names []string, unsure string)
}

// fileFacts is what the file collector observed.
type fileFacts struct {
	// Patterns has an entry for each pattern observed before the timeout.
	Patterns map[string]patternObservation
	IDs      *idMap
}

// patternObservation is what one path or glob resolved to.
type patternObservation struct {
	// Err is set when the pattern could not be expanded at all.
	Err string
	// Problems are what a glob could not see (unreadable directories, links
	// to missing targets on the way); its matches are incomplete then.
	Problems []string
	// Files are the path itself, or the glob's matches in lexical order.
	Files []fileObservation
}

// fileObservation is the metadata of one path.
type fileObservation struct {
	Path string
	Info hostfs.FileInfo // valid when the path exists and Err is empty
	// Real is Path with the links on the way to it followed, but not one at Path itself; "" when that cannot be told. Paths that have
	// the same one are one file: those of /lib and /usr/lib where /lib is a link.
	Real string
	// Writers are who else can write a file that its group can write, and WritersUnsure is why that is not known (WriterFinder); only
	// for the patterns that need it.
	Writers       []string
	WritersUnsure string
	// Unmounted is why a mounted root may lack the file system that has the file; only for the patterns that need it.
	Unmounted string
	// Changed is true when the command of an image can give more rights to the file (CommandReader).
	Changed bool
	// Missing is true when nothing exists at the path.
	Missing bool
	// Masked is true when the path is a symbolic link to /dev/null: how
	// systemd masks a unit and how a configuration file is blanked. It is
	// absent in effect, and /dev/null's own mode says nothing about it.
	Masked bool
	// DanglingLink is set when the path does not resolve because it, or a
	// directory on the way, is a symbolic link whose target (DanglingTarget)
	// does not exist. Creating the target would create the file.
	DanglingLink, DanglingTarget string
	// DanglingDir is the directory, without links in its path, in which the
	// target of a DanglingLink at Path itself is missing. It is empty unless
	// root alone can write it and every directory on the way there.
	DanglingDir string
	// Err is set when the path could not be observed.
	Err string
}

const (
	fileCollectorName = "files"
	fileWorkers       = 8
	notObserved       = ": not observed before the collector timeout"
)

func (*fileCollector) Name() string       { return fileCollectorName }
func (*fileCollector) Version() int       { return 1 }
func (*fileCollector) Access() Access     { return AccessFilesystem }
func (*fileCollector) Type() reflect.Type { return reflect.TypeFor[fileFacts]() }

func (c *fileCollector) Collect(ctx context.Context, h *hostfs.Host) (Facts, error) {
	var (
		mu       sync.Mutex
		observed = map[string]patternObservation{}
		ids      *idMap
		wg       sync.WaitGroup
		panicked []string // where, for each panic
		writers  func(string, hostfs.FileInfo) ([]string, string)
	)
	if c.writers != nil {
		writers = c.writers.OtherWriters(h.FS)
	}
	changed := func(hostfs.FileInfo) bool { return false }
	if c.command != nil && len(h.Command) > 0 {
		changed = c.command.FilesChangedBy(ctx, h)
	}
	// runCollector recovers from a panic in its own goroutine only: one in these would end vmsctl.
	guard := func(work func()) {
		defer func() {
			if recover() != nil {
				at := panics.Site()
				mu.Lock()
				defer mu.Unlock()
				panicked = append(panicked, at)
			}
		}()
		work()
	}
	work := make(chan string)
	for range fileWorkers {
		wg.Go(func() {
			for pattern := range work {
				guard(func() {
					if o, ok := observePattern(ctx, h.FS, pattern); ok {
						dirs := map[string]string{} // where the directories of the files are
						for i := range o.Files {
							f := &o.Files[i]
							dir := path.Dir(f.Path)
							if _, done := dirs[dir]; !done {
								dirs[dir] = hostfs.RealPath(h.FS, dir, nil)
							}
							if dirs[dir] != "" {
								f.Real = path.Join(dirs[dir], path.Base(f.Path))
							}
							if c.mounted[pattern] && !h.Live && !h.Image {
								f.Unmounted = unmounted(h.FS, f)
							}
							f.Changed = f.Info.Path != "" && changed(f.Info)
							if c.ofWriters[pattern] && f.Info.Perm()&0o020 != 0 {
								f.Writers, f.WritersUnsure = writers(f.Path, f.Info)
							}
						}
						mu.Lock()
						observed[pattern] = o
						mu.Unlock()
					}
				})
			}
		})
	}
	wg.Go(func() {
		guard(func() {
			m := loadIDMap(h.FS)
			mu.Lock()
			ids = m
			mu.Unlock()
		})
	})
	go func() {
		defer close(work)
		for _, p := range c.patterns {
			select {
			case work <- p:
			case <-ctx.Done():
				return
			}
		}
	}()
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-ctx.Done():
		// Keep what was observed; workers still blocked in I/O write to
		// the original map, not to this copy.
	}
	mu.Lock()
	ff := &fileFacts{Patterns: maps.Clone(observed), IDs: ids}
	at := slices.Clone(panicked)
	mu.Unlock()
	if len(at) > 0 {
		return Facts{}, panickedError{fileCollectorName, slices.Min(at)} // not the first one: that differs from run to run
	}
	if ff.IDs == nil {
		err := errors.New("/etc/passwd and /etc/group" + notObserved)
		ff.IDs = &idMap{users: idTable{err: err}, groups: idTable{err: err}}
	}

	var skipped []string
	for _, p := range c.patterns {
		o, ok := ff.Patterns[p]
		switch {
		case !ok:
			skipped = append(skipped, p+notObserved)
		case o.Err != "":
			skipped = append(skipped, o.Err)
		default:
			skipped = append(skipped, o.Problems...)
			for _, f := range o.Files {
				if f.Err != "" {
					skipped = append(skipped, f.Err)
				}
			}
		}
	}
	skipped = append(skipped, ff.IDs.problems()...)
	f := Facts{Value: ff, Complete: true}
	if len(skipped) > 0 {
		f.Complete = false
		f.Skipped = boundList(distinct(skipped), maxSkipped)
	}
	return f, nil
}

// observePattern observes one path, or expands a glob and observes its
// matches. It reports false when ctx ended before it was done.
func observePattern(ctx context.Context, fsys hostfs.FS, pattern string) (patternObservation, bool) {
	if !isGlob(pattern) {
		return patternObservation{Files: []fileObservation{observeFile(fsys, pattern)}}, true
	}
	// Wildcards match hidden names too: what a check leaves out, it says with skip_names.
	matches, problems, err := hostfs.GlobHidden(fsys, pattern)
	if err != nil {
		return patternObservation{Err: err.Error()}, true
	}
	o := patternObservation{Problems: problems, Files: make([]fileObservation, 0, len(matches))}
	for _, m := range matches {
		if ctx.Err() != nil {
			return patternObservation{}, false
		}
		o.Files = append(o.Files, observeFile(fsys, m))
	}
	return o, true
}

// observeFile records the metadata of p. When p does not resolve, it is
// missing only if no element on the way is a symbolic link to a missing
// target.
func observeFile(fsys hostfs.FS, p string) fileObservation {
	if li, err := fsys.Lstat(p); err == nil && li.IsSymlink() {
		if target, err := fsys.ReadLink(p); err == nil && linkTarget(p, target) == nullDevice {
			return fileObservation{Path: p, Masked: true}
		}
	}
	fi, err := fsys.Stat(p)
	switch {
	case err == nil:
		return fileObservation{Path: p, Info: fi}
	case !hostfs.IsMissing(err):
		return fileObservation{Path: p, Err: err.Error()}
	}
	q := "/"
	for _, elem := range strings.Split(strings.TrimPrefix(p, "/"), "/") {
		q = path.Join(q, elem)
		li, err := fsys.Lstat(q)
		switch {
		case hostfs.IsMissing(err):
			return fileObservation{Path: p, Missing: true}
		case err != nil:
			return fileObservation{Path: p, Err: err.Error()}
		case !li.IsSymlink():
			continue
		}
		if target, ok := hostfs.DanglingLink(fsys, q); ok {
			o := fileObservation{Path: p, DanglingLink: q, DanglingTarget: target}
			if q == p {
				o.DanglingDir = rootOnlyDir(fsys, p)
			}
			return o
		}
	}
	return fileObservation{Path: p, Err: p + ": changed while being observed"}
}

// unmounted says why what was seen at f may not be what the host has there: f is an empty directory, or it is missing and the nearest
// directory above it is empty, as a mount point is without its file system. "" when neither is so.
func unmounted(fsys hostfs.FS, f *fileObservation) string {
	dir := f.Path
	switch {
	case f.Missing:
		for dir != "/" {
			dir = path.Dir(dir)
			if _, err := fsys.Stat(dir); !hostfs.IsMissing(err) {
				break
			}
		}
	case !f.Info.IsDir():
		return ""
	}
	entries, err := fsys.ReadDir(dir)
	switch {
	case err != nil:
		return "whether a file system that is not mounted belongs at " + dir + " is not known: " + err.Error()
	case len(entries) == 0:
		return dir + " is empty in this mounted root: the file system that belongs there may not be mounted"
	}
	return ""
}

// maxLinks is how many links the kernel follows in one path (path_resolution(7)).
const maxLinks = 40

// rootOnlyDir follows the symbolic link at p to its missing target and returns
// the directory the target would be in, when nobody but root can create it
// there or change the way to it: every directory and link on the way belongs
// to root, and no group or other user can write the directories. It returns ""
// otherwise, also when that directory does not exist.
func rootOnlyDir(fsys hostfs.FS, p string) string {
	if fi, err := fsys.Lstat("/"); err != nil || !rootOnly(fi) {
		return ""
	}
	dir, links := "/", 0
	for elems := strings.Split(p, "/"); len(elems) > 0; {
		elem := elems[0]
		elems = elems[1:]
		switch elem {
		case "", ".":
			continue
		case "..":
			dir = path.Dir(dir)
			continue
		}
		next := path.Join(dir, elem)
		fi, err := fsys.Lstat(next)
		switch {
		case hostfs.IsMissing(err) && len(elems) == 0:
			return dir
		case err != nil || fi.UID != 0:
			return ""
		case rootOnly(fi):
			dir = next
			continue
		case !fi.IsSymlink():
			return ""
		}
		target, err := fsys.ReadLink(next)
		if links++; err != nil || links > maxLinks {
			return ""
		}
		if path.IsAbs(target) {
			dir = "/"
		}
		elems = append(strings.Split(target, "/"), elems...)
	}
	return ""
}

// rootOnly reports whether fi is a directory that only root can write.
func rootOnly(fi hostfs.FileInfo) bool {
	return fi.IsDir() && fi.UID == 0 && fi.Perm()&0o022 == 0
}

const nullDevice = "/dev/null"

// linkTarget is where the link at p points, as a clean absolute path.
func linkTarget(p, target string) string {
	if path.IsAbs(target) {
		return path.Clean(target)
	}
	return path.Join(path.Dir(p), target)
}

// isGlob reports whether a file check path is a glob (hostfs.Glob syntax).
func isGlob(p string) bool { return hostfs.HasMeta(p) }
