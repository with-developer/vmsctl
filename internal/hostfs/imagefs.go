package hostfs

import (
	"cmp"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

// ImageFS is the merged filesystem of a container image (ADR 0011). Its tree is held in memory, and of the contents of its
// files those that a scan usually reads. Contents that are not in memory read as an error, and ReadWanted brings them
// from the layers: whoever reads the image does so again after that (ADR 0027). It is built once by
// an ImageBuilder from untrusted layers and the image it shows never changes, so collectors may read it from
// several goroutines. Like every FS here it is read-only, symbolic links resolve inside it, the denylist
// applies to content reads, and only regular files can be read.
//
// Nothing outside the image is reachable, so symbolic links are followed whoever owns them.
type ImageFS struct {
	root   *imgNode
	reader ImageReader

	mu     sync.Mutex // guards imgContent.data of the tree, and what follows
	kept   int64
	wanted map[*imgContent]string // with the directory it was asked for in
}

// ImageReader reads the contents of files again from the layers of the image.
type ImageReader interface {
	// ReadStored returns the contents at each place, in the order of places: by layer, then by offset.
	ReadStored(ctx context.Context, places []ImageStored) ([][]byte, error)
	Close() error
}

// ImageStored is where the contents of a file are: in which layer (the number its ImageReader knows it by), at which
// offset of the unpacked layer, how long they are, and the SHA-256 they had when the digests of the layer were checked.
type ImageStored struct {
	Layer        int
	Offset, Size int64
	Sum          [sha256.Size]byte
}

// errNotInMemory is what a file reads as whose contents are still in the layers. It says nothing about the file: a scan
// that met it does not count (ReadWanted).
var errNotInMemory = errors.New("the contents are not read from the image yet")

type imgNode struct {
	mode     fs.FileMode
	uid, gid int64
	size     int64
	mtime    time.Time
	content  *imgContent
	// notKept is a regular file whose contents the loader can neither keep nor find again (a large sparse
	// file): it reads as "too large", never as empty or absent.
	notKept  bool
	denied   secret // the kinds of the files on the denylist that it is a hard link to
	links    *int   // how many names the file has: hard links share it
	target   string
	children map[string]*imgNode
	layer    int
}

// imgContent is the bytes of a regular file; hard links share it. data is nil while they are only in the layer.
type imgContent struct {
	data   []byte
	refs   int
	stored ImageStored
}

var _ FS = (*ImageFS)(nil)

// Limits an ImageBuilder holds an image to. They keep a hostile layer from using the memory of the scanner.
const (
	// MaxImageNodes is the most files, directories and links an image may have.
	MaxImageNodes = 1_000_000
	// MaxImageContent is the most bytes of file contents in memory: of the files that the scan reads, and of sparse files.
	MaxImageContent = 512 << 20
	// ImageAhead is the most bytes of contents that the loader keeps because a scan is likely to read them.
	ImageAhead = 64 << 20
	// ImageKeepSize is the largest file whose contents are kept, except for the package databases.
	ImageKeepSize = 1 << 20
	// imageNextSize is the largest file that is read along with a wanted one of its directory.
	imageNextSize = 64 << 10
	maxImagePath  = 4096
	maxImageName  = 255
	maxImageLinks = 40
)

// ErrImageLimit is returned when an image goes past a limit: the scan is refused, because a partial
// filesystem would make checks for absent files pass.
var ErrImageLimit = errors.New("the image is past a limit")

// imageOften are the places where the collectors read most of what they read (path.Match syntax for a file, or a
// directory with a trailing slash). It decides nothing but speed: see ImageReadOften.
var imageOften = []string{
	"/etc/", "/usr/etc/", "/root/", "/usr/lib/systemd/", "/lib/systemd/", "/usr/local/lib/systemd/", "/usr/lib/pam.d/", "/usr/share/pam.d/",
	"/usr/share/crypto-policies/", "/usr/lib/os-release", "/usr/lib/issue", "/usr/lib/issue.net", "/usr/bin/su", "/bin/su", "/bin/busybox", "/usr/sbin/useradd", "/usr/sbin/sshd",
	"/usr/lib*/security/pam_*.so", "/usr/lib/*/security/pam_*.so", "/lib*/security/pam_*.so", "/lib/*/security/pam_*.so",
	"/usr/lib*/libpwquality.so*", "/var/lib/dpkg/updates/", "/usr/lib/*/libpwquality.so*",
	"/usr/lib*/libpam.so*", "/usr/lib/*/libpam.so*", "/lib*/libpam.so*", "/lib/*/libpam.so*",
}

// imagePackageDBs are the package databases, which may be larger than ImageKeepSize.
var imagePackageDBs = []string{
	"/var/lib/dpkg/status", "/var/lib/rpm/", "/usr/lib/sysimage/rpm/",
	"/lib/apk/db/installed", "/usr/lib/apk/db/installed", "/lib/apk/db-uvol/installed", "/usr/lib/apk/db-uvol/installed",
}

// ImageReadOften reports whether the regular file at name, size bytes long, is one that a scan is likely to read. The
// loader keeps those, up to ImageAhead. A file that is not among them is read all the same, only later: nothing may
// depend on this being right.
func ImageReadOften(name string, size int64) bool {
	return anyImagePlace(imagePackageDBs, name) || size <= ImageKeepSize && anyImagePlace(imageOften, name)
}

func anyImagePlace(places []string, name string) bool {
	for _, p := range places {
		if strings.HasSuffix(p, "/") {
			if strings.HasPrefix(name, p) {
				return true
			}
		} else if ok, _ := path.Match(p, name); ok {
			return true
		}
	}
	return false
}

// ImageEntryType is what an entry of a layer is.
type ImageEntryType int

// The entry types of a layer that an image filesystem can hold.
const (
	ImageDir ImageEntryType = iota
	ImageFile
	ImageSymlink
	ImageHardlink
	ImageSpecial
)

// ImageEntry is one entry of a layer, with its path already made absolute and clean by the loader.
type ImageEntry struct {
	Path    string
	Type    ImageEntryType
	Perm    uint32 // classic octal permission bits, including 04000, 02000 and 01000
	UID     int64
	GID     int64
	ModTime time.Time
	// Size is the size of a regular file. Data holds its contents when Keep is set; else Stored says where they are.
	// A file with neither has contents that cannot be read ("too large").
	Size   int64
	Data   []byte
	Keep   bool
	Stored *ImageStored
	// Target is the target of a symbolic link, or the absolute path of the file a hard link points to.
	Target string
	// Special is the file type of a device or a pipe (fs.ModeDevice, fs.ModeCharDevice, fs.ModeNamedPipe).
	Special fs.FileMode
}

// ImageBuilder applies the layers of an image in order.
type ImageBuilder struct {
	root  *imgNode
	layer int
	nodes int
	kept  int64
	done  bool
}

// NewImageBuilder returns a builder holding an empty root directory.
func NewImageBuilder() *ImageBuilder {
	return &ImageBuilder{root: &imgNode{mode: fs.ModeDir | 0o755, children: map[string]*imgNode{}, mtime: memModTime}, layer: 0}
}

// BeginLayer starts the next layer. A whiteout or an opaque directory of a layer only removes what the
// layers before it made, wherever in the layer it is.
func (b *ImageBuilder) BeginLayer() { b.layer++ }

// Finish ends the build. The builder cannot be used after that. The filesystem reads the contents that were not kept
// through r (nil when there are none), and closes it.
func (b *ImageBuilder) Finish(r ImageReader) *ImageFS {
	b.done = true
	return &ImageFS{root: b.root, reader: r, kept: b.kept, wanted: map[*imgContent]string{}}
}

// Fits reports whether the contents of a file of size bytes still fit in the budget: ask before reading
// them into memory.
func (b *ImageBuilder) Fits(size int64) bool { return b.kept+size <= MaxImageContent }

// FitsAhead is Fits for a file that is kept only because a scan is likely to read it.
func (b *ImageBuilder) FitsAhead(size int64) bool { return b.kept+size <= ImageAhead }

func newDir(layer int) *imgNode {
	return &imgNode{mode: fs.ModeDir | 0o755, children: map[string]*imgNode{}, mtime: memModTime, layer: layer}
}

// parent returns the directory that holds the last element of p, following symbolic links in the parents
// as a real extraction does (an absolute target starts at the image root), and creating the parents that
// are missing (0755, root:root). p is absolute and clean, and not "/".
func (b *ImageBuilder) parent(p string, create bool) (dirNode *imgNode, name, canon string, err error) {
	dir, name := path.Split(p)
	parts := splitPath(dir)
	cur := b.root
	stack := []*imgNode{b.root}
	var names []string // the directories below the root that stack holds, for the canonical path
	for links := 0; len(parts) > 0; {
		comp := parts[0]
		parts = parts[1:]
		switch comp {
		case "", ".":
			continue
		case "..":
			if len(stack) > 1 {
				stack, names = stack[:len(stack)-1], names[:len(names)-1]
			}
			cur = stack[len(stack)-1]
			continue
		}
		next, ok := cur.children[comp]
		if !ok {
			if !create {
				return nil, "", "", fs.ErrNotExist
			}
			if err := b.count(); err != nil {
				return nil, "", "", err
			}
			next = newDir(b.layer)
			cur.children[comp] = next
		}
		switch {
		case next.mode&fs.ModeSymlink != 0:
			if links++; links > maxImageLinks {
				return nil, "", "", fmt.Errorf("%q: %w", p, errLoop)
			}
			if path.IsAbs(next.target) {
				stack, names = stack[:1], names[:0]
				cur = b.root
			}
			parts = append(splitPath(next.target), parts...)
			continue
		case !next.mode.IsDir():
			return nil, "", "", fmt.Errorf("%q: a parent is not a directory", p)
		}
		stack, names = append(stack, next), append(names, comp)
		cur = next
	}
	return cur, name, "/" + strings.Join(names, "/"), nil
}

// lookup finds the node at p, following symbolic links in the parents but not in the last element.
// It also returns the canonical path of the node, with the links in the parents resolved.
func (b *ImageBuilder) lookup(p string) (*imgNode, string, error) {
	if p == "/" {
		return b.root, "/", nil
	}
	dir, name, canon, err := b.parent(p, false)
	if err != nil {
		return nil, "", err
	}
	n, ok := dir.children[name]
	if !ok {
		return nil, "", fs.ErrNotExist
	}
	return n, path.Join(canon, name), nil
}

func (b *ImageBuilder) count() error {
	if b.nodes++; b.nodes > MaxImageNodes {
		return fmt.Errorf("more than %d files: %w", MaxImageNodes, ErrImageLimit)
	}
	return nil
}

// release gives back what a node that leaves the image held.
func (b *ImageBuilder) release(n *imgNode) {
	if n.mode.IsDir() {
		for _, c := range n.children {
			b.release(c)
		}
	}
	if n.content != nil {
		if n.content.refs--; n.content.refs == 0 {
			b.kept -= int64(len(n.content.data))
		}
	}
	if n.links != nil {
		*n.links--
	}
	b.nodes--
}

// Add applies one entry of the current layer.
func (b *ImageBuilder) Add(e ImageEntry) error {
	if b.done {
		return errors.New("the image is finished")
	}
	if e.Path == "/" {
		if e.Type != ImageDir {
			return errors.New("the root of the image is not a directory")
		}
		b.root.mode = fs.ModeDir | modeFromPerm(e.Perm)
		b.root.uid, b.root.gid = e.UID, e.GID
		return nil
	}
	if err := checkImagePath(e.Path); err != nil {
		return err
	}
	dir, name, _, err := b.parent(e.Path, true)
	if err != nil {
		return err
	}
	old := dir.children[name]
	if e.Type == ImageDir && old != nil && old.mode.IsDir() {
		old.mode = fs.ModeDir | modeFromPerm(e.Perm) // a directory entry of a layer merges into the directory
		old.uid, old.gid, old.mtime, old.layer = e.UID, e.GID, e.ModTime, b.layer
		return nil
	}
	n := &imgNode{uid: e.UID, gid: e.GID, mtime: e.ModTime, layer: b.layer}
	switch e.Type {
	case ImageDir:
		n.mode, n.children = fs.ModeDir|modeFromPerm(e.Perm), map[string]*imgNode{}
	case ImageFile:
		n.mode, n.size, n.links = modeFromPerm(e.Perm), e.Size, new(int)
		*n.links = 1
		switch {
		case e.Keep:
			if int64(len(e.Data)) != e.Size {
				return fmt.Errorf("%q: %d bytes kept of %d", e.Path, len(e.Data), e.Size)
			}
			if b.kept+e.Size > MaxImageContent {
				return fmt.Errorf("more than %d MiB of file contents: %w", MaxImageContent>>20, ErrImageLimit)
			}
			b.kept += e.Size
			n.content = &imgContent{data: e.Data, refs: 1}
			if e.Data == nil { // an empty file is kept too
				n.content.data = []byte{}
			}
		case e.Stored != nil:
			if e.Stored.Size != e.Size {
				return fmt.Errorf("%q: %d bytes stored of %d", e.Path, e.Stored.Size, e.Size)
			}
			n.content = &imgContent{refs: 1, stored: *e.Stored}
		default:
			n.notKept = true
		}
	case ImageSymlink:
		if e.Target == "" || len(e.Target) > maxImagePath || strings.ContainsRune(e.Target, 0) {
			return fmt.Errorf("%q: not a usable link target", e.Path)
		}
		n.mode, n.target = fs.ModeSymlink|0o777, e.Target
	case ImageSpecial:
		n.mode = e.Special | modeFromPerm(e.Perm)
	case ImageHardlink:
		if err := checkImagePath(e.Target); err != nil {
			return fmt.Errorf("%q: hard link target: %w", e.Path, err)
		}
		t, canon, err := b.lookup(e.Target)
		if err != nil {
			return fmt.Errorf("%q: hard link to %q: %w", e.Path, e.Target, err)
		}
		if t.mode.IsDir() {
			return fmt.Errorf("%q: hard link to a directory", e.Path)
		}
		// A hard link is the same file: mode and owner come from it, not from the link's header.
		c := *t
		c.layer = b.layer
		c.denied = t.denied | secretKind(e.Target) | secretKind(canon) // by the name given and by where it really is
		if c.content != nil {
			c.content.refs++
		}
		if c.links != nil {
			*c.links++
		}
		n = &c
	default:
		return fmt.Errorf("%q: unsupported entry type", e.Path)
	}
	if old != nil {
		b.release(old) // replaced: a file over a directory removes the whole directory
		delete(dir.children, name)
	}
	if err := b.count(); err != nil {
		return err
	}
	dir.children[name] = n
	return nil
}

// Whiteout removes what the layers before this one have at p. Entries of this layer stay.
func (b *ImageBuilder) Whiteout(p string) error {
	if p == "/" {
		return errors.New("the root of the image cannot be removed")
	}
	if err := checkImagePath(p); err != nil {
		return err
	}
	dir, name, _, err := b.parent(p, false)
	if errors.Is(err, fs.ErrNotExist) {
		return nil // nothing to remove
	}
	if err != nil {
		return err
	}
	b.removeLower(dir, name)
	return nil
}

// Opaque removes everything the layers before this one have in directory p.
func (b *ImageBuilder) Opaque(p string) error {
	if err := checkImagePath(p); err != nil {
		return err
	}
	n, _, err := b.lookup(p)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !n.mode.IsDir() {
		return nil
	}
	for name := range n.children {
		b.removeLower(n, name)
	}
	return nil
}

// removeLower removes the node dir/name unless it is of the current layer; a directory that still has
// entries of the current layer stays.
func (b *ImageBuilder) removeLower(dir *imgNode, name string) {
	n, ok := dir.children[name]
	if !ok {
		return
	}
	if n.mode.IsDir() {
		for c := range n.children {
			b.removeLower(n, c)
		}
		if len(n.children) > 0 || n.layer >= b.layer {
			return
		}
	} else if n.layer >= b.layer {
		return
	}
	b.release(n)
	delete(dir.children, name)
}

func checkImagePath(p string) error {
	if !strings.HasPrefix(p, "/") || path.Clean(p) != p || strings.ContainsRune(p, 0) {
		return fmt.Errorf("%q: %w", p, ErrInvalidPath)
	}
	if len(p) > maxImagePath {
		return fmt.Errorf("a path of %d bytes: %w", len(p), ErrImageLimit)
	}
	for _, c := range splitPath(p) {
		if len(c) > maxImageName {
			return fmt.Errorf("a name of %d bytes: %w", len(c), ErrImageLimit)
		}
	}
	return nil
}

// resolve finds the node at name: one component at a time, ".." never above the root, symbolic links
// followed (the last one only if follow is set). It returns the canonical path and the node.
func (f *ImageFS) resolve(name string, follow bool) (string, *imgNode, error) {
	stack := []string{}
	nodes := []*imgNode{f.root}
	parts := splitPath(name)
	for links := 0; len(parts) > 0; {
		comp := parts[0]
		parts = parts[1:]
		switch comp {
		case "", ".":
			continue
		case "..":
			if len(stack) > 0 {
				stack, nodes = stack[:len(stack)-1], nodes[:len(nodes)-1]
			}
			continue
		}
		cur := nodes[len(nodes)-1]
		if !cur.mode.IsDir() {
			return "", nil, fs.ErrNotExist
		}
		n, ok := cur.children[comp]
		if !ok {
			return "", nil, fs.ErrNotExist
		}
		if n.mode&fs.ModeSymlink != 0 && (len(parts) > 0 || follow) {
			if links++; links > maxImageLinks {
				return "", nil, errLoop
			}
			if path.IsAbs(n.target) {
				stack, nodes = stack[:0], nodes[:1]
			}
			parts = append(splitPath(n.target), parts...)
			continue
		}
		stack, nodes = append(stack, comp), append(nodes, n)
	}
	return "/" + strings.Join(stack, "/"), nodes[len(nodes)-1], nil
}

func (f *ImageFS) info(name string, n *imgNode) FileInfo {
	nlink := int64(1)
	if n.links != nil && *n.links > 1 {
		nlink = int64(*n.links)
	}
	return FileInfo{Path: name, Mode: n.mode, UID: n.uid, GID: n.gid, Size: n.size, ModTime: n.mtime, Nlink: nlink}
}

// Stat implements FS.
func (f *ImageFS) Stat(name string) (FileInfo, error) {
	if err := checkPath("stat", name); err != nil {
		return FileInfo{}, err
	}
	_, n, err := f.resolve(name, true)
	if err != nil {
		return FileInfo{}, &fs.PathError{Op: "stat", Path: name, Err: err}
	}
	return f.info(name, n), nil
}

// Lstat implements FS.
func (f *ImageFS) Lstat(name string) (FileInfo, error) {
	if err := checkPath("lstat", name); err != nil {
		return FileInfo{}, err
	}
	_, n, err := f.resolve(name, false)
	if err != nil {
		return FileInfo{}, &fs.PathError{Op: "lstat", Path: name, Err: err}
	}
	return f.info(name, n), nil
}

// ReadLink implements FS.
func (f *ImageFS) ReadLink(name string) (string, error) {
	if err := checkPath("readlink", name); err != nil {
		return "", err
	}
	_, n, err := f.resolve(name, false)
	if err == nil && n.mode&fs.ModeSymlink == 0 {
		err = errors.New("not a symbolic link")
	}
	if err != nil {
		return "", &fs.PathError{Op: "readlink", Path: name, Err: err}
	}
	return n.target, nil
}

// ReadFile implements FS.
func (f *ImageFS) ReadFile(name string) ([]byte, error) { return f.read(name, anySecret, MaxReadSize) }

// readSensitive reads a denylisted file for a parser in this package.
func (f *ImageFS) readSensitive(name string) ([]byte, error) { return f.read(name, 0, MaxReadSize) }

// readSNMP implements sensitiveReader.
func (f *ImageFS) readSNMP(name string) ([]byte, error) {
	return f.read(name, anySecret&^snmpSecret, MaxReadSize)
}

// readBind implements sensitiveReader.
func (f *ImageFS) readBind(name string) ([]byte, error) {
	return f.read(name, anySecret&^bindSecret, MaxReadSize)
}

// readFstab implements sensitiveReader.
func (f *ImageFS) readFstab(name string) ([]byte, error) {
	return f.read(name, anySecret&^fstabSecret, MaxReadSize)
}

// readSSSD implements sensitiveReader.
func (f *ImageFS) readSSSD(name string) ([]byte, error) {
	return f.read(name, anySecret&^sssdSecret, MaxReadSize)
}

// readLarge reads a file that may be larger than MaxReadSize, up to limit.
func (f *ImageFS) readLarge(name string, limit int64) ([]byte, error) {
	return f.read(name, anySecret, limit)
}

// read reads a file, unless its name, or that of the file that it is a link to, is one of a kind to refuse.
// Without any it does not look for another file's links either.
func (f *ImageFS) read(name string, refuse secret, limit int64) ([]byte, error) {
	if err := checkPath("read", name); err != nil {
		return nil, err
	}
	if secretKind(name)&refuse != 0 {
		return nil, &fs.PathError{Op: "read", Path: name, Err: ErrDenied}
	}
	resolved, n, err := f.resolve(name, true)
	switch {
	case err != nil:
	case !n.mode.IsRegular():
		err = ErrNotRegular
	case (n.denied|secretKind(resolved))&refuse != 0:
		err = ErrDenied
	case n.size > limit:
		err = ErrTooLarge
	case n.notKept:
		err = fmt.Errorf("the image loader did not keep the contents: %w", ErrTooLarge)
	}
	if err != nil {
		return nil, &fs.PathError{Op: "read", Path: name, Err: err}
	}
	f.mu.Lock()
	data := n.content.data
	if data == nil {
		f.wanted[n.content] = path.Dir(resolved)
	}
	f.mu.Unlock()
	if data == nil {
		return nil, &fs.PathError{Op: "read", Path: name, Err: errNotInMemory}
	}
	return append([]byte{}, data...), nil
}

// ReadWanted reads the contents that were asked for and were not in memory, and reports whether there were any: then
// what was read of the image before says nothing (a collector may take a file it cannot read for an empty one), and has to
// be read again. The contents must be what they were when the digests of the layers were checked. An error, also of an image that
// changed or is gone, is final: the image cannot be scanned.
//
// The small files next to a wanted one come along while there is room: a collector may stop at the first file of a
// directory that it cannot read, and would ask for the others one by one.
func (f *ImageFS) ReadWanted(ctx context.Context) (bool, error) {
	f.mu.Lock()
	contents := make([]*imgContent, 0, len(f.wanted))
	size := f.kept
	var dirs []string
	for c, dir := range f.wanted {
		contents, dirs = append(contents, c), append(dirs, dir)
		size += c.stored.Size
	}
	slices.Sort(dirs)
	for _, dir := range slices.Compact(dirs) {
		_, d, err := f.resolve(dir, true)
		if err != nil {
			continue
		}
		for _, n := range d.children {
			c := n.content
			if c == nil || c.data != nil || n.size > imageNextSize || size+n.size > ImageAhead {
				continue
			}
			if _, ok := f.wanted[c]; !ok {
				f.wanted[c] = dir
				contents = append(contents, c)
				size += n.size
			}
		}
	}
	clear(f.wanted)
	f.mu.Unlock()
	if len(contents) == 0 {
		return false, nil
	}
	if size > MaxImageContent {
		return false, fmt.Errorf("more than %d MiB of file contents to read: %w", MaxImageContent>>20, ErrImageLimit)
	}
	if f.reader == nil {
		return false, errors.New("the image has no layers to read from")
	}
	slices.SortFunc(contents, func(a, b *imgContent) int {
		return cmp.Or(cmp.Compare(a.stored.Layer, b.stored.Layer), cmp.Compare(a.stored.Offset, b.stored.Offset))
	})
	places := make([]ImageStored, len(contents))
	for i, c := range contents {
		places[i] = c.stored
	}
	data, err := f.reader.ReadStored(ctx, places)
	if err != nil {
		return false, fmt.Errorf("reading the image again: %w", err)
	}
	for i, p := range places {
		if len(data) != len(places) || int64(len(data[i])) != p.Size || sha256.Sum256(data[i]) != p.Sum {
			return false, errors.New("the image changed while it was scanned")
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	for i, c := range contents {
		if c.data == nil {
			c.data = data[i]
			f.kept += c.stored.Size
		}
	}
	return true, nil
}

// Close closes the image. ReadWanted cannot be used after it.
func (f *ImageFS) Close() error {
	if f.reader == nil {
		return nil
	}
	return f.reader.Close()
}

// ReadDir implements FS.
func (f *ImageFS) ReadDir(name string) ([]FileInfo, error) {
	entries, _, err := f.readDirN(name, -1, nil)
	return entries, err
}

func (f *ImageFS) readDirN(name string, limit int, skip func(string) bool) ([]FileInfo, bool, error) {
	if err := checkPath("readdir", name); err != nil {
		return nil, false, err
	}
	_, n, err := f.resolve(name, true)
	if err == nil && !n.mode.IsDir() {
		err = fs.ErrNotExist
	}
	if err != nil {
		return nil, false, &fs.PathError{Op: "readdir", Path: name, Err: err}
	}
	names := make([]string, 0, len(n.children))
	for c := range n.children {
		names = append(names, c)
	}
	sort.Strings(names)
	var out []FileInfo
	for _, c := range names {
		p := path.Join(name, c)
		if skip != nil && skip(p) {
			continue
		}
		if limit >= 0 && len(out) == limit {
			return out, true, nil
		}
		out = append(out, f.info(p, n.children[c]))
	}
	return out, false, nil
}
