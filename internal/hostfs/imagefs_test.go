package hostfs

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"testing"
	"time"
)

func file(p string, data string, perm uint32) ImageEntry {
	return ImageEntry{Path: p, Type: ImageFile, Perm: perm, Size: int64(len(data)), Data: []byte(data), Keep: true, ModTime: time.Unix(1700000000, 0)}
}

func dir(p string) ImageEntry { return ImageEntry{Path: p, Type: ImageDir, Perm: 0o755} }

func build(t *testing.T, entries ...ImageEntry) *ImageFS {
	t.Helper()
	b := NewImageBuilder()
	b.BeginLayer()
	for _, e := range entries {
		if err := b.Add(e); err != nil {
			t.Fatalf("%+v: %v", e, err)
		}
	}
	return b.Finish(nil)
}

func TestImageFSBehavesLikeARoot(t *testing.T) {
	f := build(t,
		dir("/etc"), file("/etc/passwd", "root:x:0:0\n", 0o644), file("/etc/shadow", "root:$6$h:::", 0o640),
		ImageEntry{Path: "/etc/shadow-link", Type: ImageSymlink, Target: "shadow"},
		ImageEntry{Path: "/abs", Type: ImageSymlink, Target: "/etc"},
		ImageEntry{Path: "/loop", Type: ImageSymlink, Target: "loop"},
		ImageEntry{Path: "/up", Type: ImageSymlink, Target: "../../../etc"}, // never above the root
	)
	if got, err := f.ReadFile("/abs/passwd"); err != nil || string(got) != "root:x:0:0\n" {
		t.Errorf("through an absolute link: %q %v", got, err)
	}
	if got, err := f.ReadFile("/up/passwd"); err != nil || len(got) == 0 {
		t.Errorf("a link that climbs: %q %v", got, err)
	}
	if _, err := f.ReadFile("/etc/shadow"); !errors.Is(err, ErrDenied) {
		t.Errorf("shadow: %v", err)
	}
	if _, err := f.ReadFile("/etc/shadow-link"); !errors.Is(err, ErrDenied) {
		t.Errorf("a link to the shadow file: %v", err)
	}
	if got, err := f.readSensitive("/etc/shadow"); err != nil || len(got) == 0 {
		t.Errorf("a parser reads it: %v", err)
	}
	if _, err := f.Stat("/loop"); err == nil {
		t.Error("a link loop")
	}
	if _, err := f.ReadFile("/etc"); !errors.Is(err, ErrNotRegular) {
		t.Errorf("a directory: %v", err)
	}
	if _, err := f.ReadFile("/etc/passwd/x"); !IsMissing(err) {
		t.Errorf("below a file: %v", err)
	}
	if _, err := f.ReadFile("etc/passwd"); !errors.Is(err, ErrInvalidPath) {
		t.Errorf("a relative path: %v", err)
	}
	// Read the file twice: what is returned is a copy.
	a, _ := f.ReadFile("/etc/passwd")
	a[0] = 'X'
	if b, _ := f.ReadFile("/etc/passwd"); b[0] != 'r' {
		t.Error("the contents of the image were changed through a read")
	}
}

func TestImageFSWalk(t *testing.T) {
	f := build(t, dir("/a"), dir("/a/b"), file("/a/b/c", "1", 0o4755), file("/a/d", "2", 0o644), file("/z", "3", 0o644),
		ImageEntry{Path: "/a/link", Type: ImageSymlink, Target: "/a"})
	var seen []string
	res, err := Walk(context.Background(), f, "/", WalkOptions{}, func(fi FileInfo) error {
		seen = append(seen, fi.Path)
		return nil
	})
	if err != nil || !res.Complete {
		t.Fatalf("%+v %v", res, err)
	}
	if got := strings.Join(seen, " "); got != "/ /a /a/b /a/b/c /a/d /a/link /z" {
		t.Errorf("walked %s", got)
	}
	// Skip and the limit of entries per directory.
	es, truncated, err := f.readDirN("/a", 1, func(p string) bool { return p == "/a/b" })
	if err != nil || !truncated || len(es) != 1 || es[0].Path != "/a/d" {
		t.Errorf("%+v %v %v", es, truncated, err)
	}
}

func TestImageBuilderLimitsAndErrors(t *testing.T) {
	b := NewImageBuilder()
	b.BeginLayer()
	for _, bad := range []ImageEntry{
		{Path: "relative", Type: ImageDir},
		{Path: "/a/../b", Type: ImageDir},
		{Path: "/x\x00y", Type: ImageFile, Keep: true},
		{Path: "/" + strings.Repeat("n", 300), Type: ImageDir},
		{Path: "/l", Type: ImageSymlink},
		{Path: "/", Type: ImageFile},
	} {
		if err := b.Add(bad); err == nil {
			t.Errorf("%+v was accepted", bad)
		}
	}
	if err := b.Add(ImageEntry{Path: "/f", Type: ImageFile, Keep: true, Size: 3, Data: []byte("ab")}); err == nil {
		t.Error("a file shorter than its size")
	}
	// What is kept is bounded, and a replaced file gives its share back.
	big := make([]byte, MaxImageContent/5)
	for i := range 5 {
		if err := b.Add(ImageEntry{Path: "/big", Type: ImageFile, Keep: true, Size: int64(len(big)), Data: big}); err != nil {
			t.Fatalf("round %d: %v", i, err)
		}
	}
	var err error
	for i := range 6 {
		err = b.Add(ImageEntry{Path: "/big" + string(rune('a'+i)), Type: ImageFile, Keep: true, Size: int64(len(big)), Data: big})
		if err != nil {
			break
		}
	}
	if !errors.Is(err, ErrImageLimit) {
		t.Errorf("the budget was not enforced: %v", err)
	}
}

func TestImageReadOften(t *testing.T) {
	for _, tc := range []struct {
		name string
		size int64
		want bool
	}{
		{"/etc/passwd", 100, true},
		{"/etc/pam.d/su", 100, true},
		{"/etc/huge", ImageKeepSize + 1, false},
		{"/usr/lib/aarch64-linux-gnu/security/pam_faillock.so", 68 << 10, true},
		{"/usr/lib64/security/pam_faillock.so", 68 << 10, true},
		{"/usr/bin/bash", 100, false},
		{"/usr/local/lib/node_modules/npm/package.json", 100, false},
		{"/var/lib/dpkg/status", 5 << 20, true},
		{"/lib/apk/db/installed", 5 << 20, true},
		{"/lib/apk/db/scripts.tar", 5 << 20, false},
		{"/var/lib/rpm/rpmdb.sqlite", 40 << 20, true},
		{"/usr/lib/sysimage/rpm/Packages.db", 40 << 20, true},
	} {
		if got := ImageReadOften(tc.name, tc.size); got != tc.want {
			t.Errorf("%s %d: %v", tc.name, tc.size, got)
		}
	}
}

// layerReader is an ImageReader over one string; what it was asked for, and an error to answer with.
type layerReader struct {
	layer  string
	err    error
	reads  int
	closed bool
}

func (r *layerReader) ReadLayer(_ int, off, size int64) ([]byte, error) {
	r.reads++
	if r.err != nil {
		return nil, r.err
	}
	return []byte(r.layer[off : off+size]), nil
}

func (r *layerReader) Close() error { r.closed = true; return nil }

func storedFile(p, layer, data string) ImageEntry {
	return ImageEntry{Path: p, Type: ImageFile, Perm: 0o644, Size: int64(len(data)),
		Stored: &ImageStored{Offset: int64(strings.Index(layer, data)), Sum: sha256.Sum256([]byte(data))}}
}

func TestContentsAreReadFromTheLayer(t *testing.T) {
	r := &layerReader{layer: "....root:x:0....hash...."}
	b := NewImageBuilder()
	b.BeginLayer()
	for _, e := range []ImageEntry{
		dir("/etc"), storedFile("/etc/passwd", r.layer, "root:x:0"), storedFile("/etc/shadow", r.layer, "hash"),
		{Path: "/etc/link", Type: ImageSymlink, Target: "passwd"}, {Path: "/etc/hard", Type: ImageHardlink, Target: "/etc/passwd"},
		{Path: "/etc/leak", Type: ImageHardlink, Target: "/etc/shadow"},
	} {
		if err := b.Add(e); err != nil {
			t.Fatal(err)
		}
	}
	f := b.Finish(r)
	for _, name := range []string{"/etc/passwd", "/etc/link", "/etc/hard", "/etc/passwd"} {
		got, err := f.ReadFile(name)
		if err != nil || string(got) != "root:x:0" {
			t.Errorf("%s = %q, %v", name, got, err)
		}
		if len(got) > 0 {
			got[0] = '!' // a caller's change does not reach the next reader
		}
	}
	if r.reads != 1 {
		t.Errorf("%d reads of the layer for one small file, want 1", r.reads)
	}
	for _, name := range []string{"/etc/shadow", "/etc/leak"} {
		if _, err := f.ReadFile(name); !errors.Is(err, ErrDenied) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if r.reads != 1 {
		t.Error("the contents of a denied file were read")
	}
	if got, err := f.readSensitive("/etc/shadow"); err != nil || string(got) != "hash" {
		t.Errorf("the parser of shadow: %q %v", got, err)
	}
	if err := f.Err(); err != nil {
		t.Errorf("Err after refusals of the denylist: %v", err)
	}
	h := NewImageHost(f, "x")
	if err := h.Close(); err != nil || !r.closed {
		t.Errorf("the host did not close the image: %v", err)
	}
}

// Contents that cannot be read again are never those of an absent or an empty file, and the image says so.
func TestContentsThatCannotBeReadAgain(t *testing.T) {
	const layer = "..data.."
	for name, r := range map[string]*layerReader{
		"a layer that is gone": {err: &fs.PathError{Op: "open", Path: "blobs/x", Err: fs.ErrNotExist}},
		"other bytes":          {layer: "..DATA.."},
		"no reader":            nil,
	} {
		t.Run(name, func(t *testing.T) {
			b := NewImageBuilder()
			b.BeginLayer()
			for _, e := range []ImageEntry{storedFile("/f", layer, "data"), file("/kept", "k", 0o644)} {
				if err := b.Add(e); err != nil {
					t.Fatal(err)
				}
			}
			f := b.Finish(nil)
			if r != nil {
				f = b.Finish(r)
			}
			h := NewImageHost(f, "x")
			if err := h.Err(); err != nil {
				t.Fatal(err)
			}
			got, err := f.ReadFile("/f")
			if err == nil || got != nil || IsMissing(err) || errors.Is(err, ErrTooLarge) {
				t.Errorf("read = %q, %v", got, err)
			}
			if _, err := f.ReadFile("/kept"); err != nil {
				t.Error(err)
			}
			if h.Err() == nil {
				t.Error("the host does not say that a file could not be read")
			}
		})
	}
}

// What is read from the layers is kept only while it fits.
func TestKeptContentsAreBounded(t *testing.T) {
	r := &layerReader{layer: strings.Repeat("x", ImageKeepSize)}
	b := NewImageBuilder()
	b.BeginLayer()
	const files = MaxImageContent/ImageKeepSize + 5
	name := func(i int) string { return fmt.Sprintf("/f%d", i) }
	for i := range files {
		if err := b.Add(storedFile(name(i), r.layer, r.layer)); err != nil {
			t.Fatal(err)
		}
	}
	f := b.Finish(r)
	for range 2 {
		for i := range files {
			if got, err := f.ReadFile(name(i)); err != nil || len(got) != ImageKeepSize {
				t.Fatalf("%d %v", len(got), err)
			}
		}
	}
	if f.kept != MaxImageContent || r.reads != files+5 {
		t.Errorf("%d bytes kept, %d reads", f.kept, r.reads)
	}
}

func TestHardLinksOfFilesWithoutContents(t *testing.T) {
	b := NewImageBuilder()
	b.BeginLayer()
	if err := b.Add(ImageEntry{Path: "/big", Type: ImageFile, Perm: 0o755, Size: 5 << 20}); err != nil {
		t.Fatal(err)
	}
	if err := b.Add(ImageEntry{Path: "/also", Type: ImageHardlink, Target: "/big"}); err != nil {
		t.Fatal(err)
	}
	f := b.Finish(nil)
	if fi, err := f.Lstat("/also"); err != nil || fi.Nlink != 2 || fi.Size != 5<<20 {
		t.Errorf("%+v %v", fi, err)
	}
	if !NewImageBuilder().Fits(MaxImageContent) || NewImageBuilder().Fits(MaxImageContent+1) {
		t.Error("Fits")
	}
}

// A hard link reached through a symbolic link in its path to the shadow file is denied like the file itself.
func TestHardLinkThroughALinkedParentIsDenied(t *testing.T) {
	b := NewImageBuilder()
	b.BeginLayer()
	for _, e := range []ImageEntry{
		dir("/etc"), file("/etc/shadow", "root:$6$h:::", 0o640),
		{Path: "/lnk", Type: ImageSymlink, Target: "/etc"},
		dir("/tmp"), {Path: "/tmp/copy", Type: ImageHardlink, Target: "/lnk/shadow"},
	} {
		if err := b.Add(e); err != nil {
			t.Fatalf("%+v: %v", e, err)
		}
	}
	f := b.Finish(nil)
	if _, err := f.ReadFile("/tmp/copy"); !errors.Is(err, ErrDenied) {
		t.Errorf("a hard link through a linked parent: %v", err)
	}
}

func TestBuilderErrorsQuoteHostileNames(t *testing.T) {
	b := NewImageBuilder()
	b.BeginLayer()
	_ = b.Add(file("/a", "1", 0o644))
	evil := "/a/\x1b]0;pwned\x07/x"
	err := b.Add(file(evil, "2", 0o644))
	if err == nil || strings.ContainsAny(err.Error(), "\x1b\x07") {
		t.Errorf("parent not a directory: %q", err)
	}
	err = b.Add(ImageEntry{Path: "/l", Type: ImageHardlink, Target: "/\x1b[2Knone"})
	if err == nil || strings.ContainsAny(err.Error(), "\x1b") {
		t.Errorf("hard link to nothing: %q", err)
	}
}
