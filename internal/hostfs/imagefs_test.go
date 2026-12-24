package hostfs

import (
	"context"
	"crypto/sha256"
	"errors"
	"strconv"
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
	if err := b.Add(ImageEntry{Path: "/f", Type: ImageFile, Size: 3, Stored: &ImageStored{Size: 4}}); err == nil {
		t.Error("a file stored with another size")
	}
	// Contents past the budget refuse the image, and a replaced file gives its share back.
	big := make([]byte, 100<<20)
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

// layerReader is an ImageReader over one string: the places it was asked for, and an error to answer with.
type layerReader struct {
	layer  string
	err    error
	places []ImageStored
	closed bool
}

func (r *layerReader) ReadStored(_ context.Context, places []ImageStored) ([][]byte, error) {
	r.places = append(r.places, places...)
	var out [][]byte
	for _, p := range places {
		if r.err != nil {
			return nil, r.err
		}
		out = append(out, []byte(r.layer[p.Offset:p.Offset+p.Size]))
	}
	return out, nil
}

func (r *layerReader) Close() error { r.closed = true; return nil }

func storedFile(p, layer, data string) ImageEntry {
	return ImageEntry{Path: p, Type: ImageFile, Perm: 0o644, Size: int64(len(data)),
		Stored: &ImageStored{Offset: int64(strings.Index(layer, data)), Size: int64(len(data)), Sum: sha256.Sum256([]byte(data))}}
}

// Contents that are not in memory are an error, which is not that of an absent file, until they are brought from the layers.
func TestContentsAreReadFromTheLayers(t *testing.T) {
	r := &layerReader{layer: "....hash....root:x:0...."}
	b := NewImageBuilder()
	b.BeginLayer()
	for _, e := range []ImageEntry{
		dir("/etc"), dir("/usr"), storedFile("/etc/passwd", r.layer, "root:x:0"), storedFile("/etc/shadow", r.layer, "hash"), storedFile("/usr/never", r.layer, "...."),
		{Path: "/etc/link", Type: ImageSymlink, Target: "passwd"}, {Path: "/etc/hard", Type: ImageHardlink, Target: "/etc/passwd"},
		{Path: "/etc/leak", Type: ImageHardlink, Target: "/etc/shadow"},
	} {
		if err := b.Add(e); err != nil {
			t.Fatal(err)
		}
	}
	f := b.Finish(r)
	h := NewImageHost(f, "x")
	if again, err := h.ReadWanted(t.Context()); again || err != nil {
		t.Errorf("before anything was read: %v, %v", again, err)
	}
	for _, name := range []string{"/etc/shadow", "/etc/leak"} { // refused as ever, and not brought either
		if _, err := f.ReadFile(name); !errors.Is(err, ErrDenied) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := ReadLargeFile(f, "/etc/passwd", 7); !errors.Is(err, ErrTooLarge) {
		t.Errorf("a file larger than what was asked for: %v", err)
	}
	if again, err := h.ReadWanted(t.Context()); again || err != nil {
		t.Errorf("after refusals: %v, %v", again, err)
	}
	for _, name := range []string{"/etc/passwd", "/etc/link", "/etc/hard"} {
		if got, err := f.ReadFile(name); err == nil || got != nil || IsMissing(err) || errors.Is(err, ErrTooLarge) {
			t.Errorf("%s in the first round = %q, %v", name, got, err)
		}
	}
	if _, err := f.readSensitive("/etc/shadow"); err == nil {
		t.Error("the shadow file is in memory")
	}
	if again, err := h.ReadWanted(t.Context()); !again || err != nil {
		t.Fatalf("ReadWanted = %v, %v", again, err)
	}
	if len(r.places) != 2 || r.places[0].Offset != 4 || r.places[1].Offset != 12 {
		t.Errorf("asked for %+v, want the two files, once each, in the order of the layer", r.places)
	}
	for _, name := range []string{"/etc/passwd", "/etc/link", "/etc/hard", "/etc/passwd"} {
		got, err := f.ReadFile(name)
		if err != nil || string(got) != "root:x:0" {
			t.Fatalf("%s = %q, %v", name, got, err)
		}
		got[0] = '!' // a caller's change does not reach the next reader
	}
	if got, err := f.readSensitive("/etc/shadow"); err != nil || string(got) != "hash" {
		t.Errorf("the parser of shadow: %q %v", got, err)
	}
	if again, err := h.ReadWanted(t.Context()); again || err != nil {
		t.Errorf("when all was there: %v, %v", again, err)
	}
	if err := h.Close(); err != nil || !r.closed {
		t.Errorf("the host did not close the image: %v", err)
	}
}

// The small files of the directory come along with a wanted one, so that a collector which stops at the first file it cannot
// read does not ask for them one by one.
func TestSmallFilesNextToAWantedOne(t *testing.T) {
	r := &layerReader{layer: "a" + strings.Repeat("b", imageNextSize+1)}
	b := NewImageBuilder()
	b.BeginLayer()
	for _, e := range []ImageEntry{
		dir("/d"), dir("/other"), storedFile("/d/1", r.layer, "ab"), storedFile("/d/2", r.layer, "abb"), storedFile("/d/large", r.layer, r.layer[1:]),
		storedFile("/other/3", r.layer, "abbb"), {Path: "/d/link", Type: ImageSymlink, Target: "/other/3"},
	} {
		if err := b.Add(e); err != nil {
			t.Fatal(err)
		}
	}
	f := b.Finish(r)
	_, _ = f.ReadFile("/d/1")
	if again, err := f.ReadWanted(t.Context()); !again || err != nil {
		t.Fatalf("ReadWanted = %v, %v", again, err)
	}
	for name, want := range map[string]bool{"/d/1": true, "/d/2": true, "/d/large": false, "/other/3": false} {
		if _, err := f.ReadFile(name); (err == nil) != want {
			t.Errorf("%s: %v, want in memory: %v", name, err, want)
		}
	}
}

// An image may have more contents than fit in memory (#587): only what is read of them counts.
func TestMoreContentsThanFit(t *testing.T) {
	r := &layerReader{layer: strings.Repeat("x", ImageKeepSize)}
	b := NewImageBuilder()
	b.BeginLayer()
	for i := range 3 * MaxImageContent / ImageKeepSize {
		if err := b.Add(storedFile("/f"+strconv.Itoa(i), r.layer, r.layer)); err != nil {
			t.Fatal(err)
		}
	}
	f := b.Finish(r)
	_, _ = f.ReadFile("/f700")
	if again, err := f.ReadWanted(t.Context()); !again || err != nil {
		t.Fatalf("ReadWanted = %v, %v", again, err)
	}
	if got, err := f.ReadFile("/f700"); err != nil || len(got) != ImageKeepSize || f.kept != ImageKeepSize {
		t.Errorf("%d bytes, %v, %d in memory", len(got), err, f.kept)
	}
}

func TestContentsThatCannotBeReadAgain(t *testing.T) {
	const layer = "..data.."
	build := func(r ImageReader, size int64) *ImageFS {
		b := NewImageBuilder()
		b.BeginLayer()
		e := storedFile("/f", layer, "data")
		if size > 0 {
			e.Size, e.Stored.Size = size, size
		}
		if err := b.Add(e); err != nil {
			t.Fatal(err)
		}
		return b.Finish(r)
	}
	for name, tc := range map[string]struct {
		f    *ImageFS
		want string
	}{
		"a layer that is gone": {build(&layerReader{err: errors.New("gone")}, 0), "gone"},
		"other bytes":          {build(&layerReader{layer: "..DATA.."}, 0), "changed"},
		"no reader":            {build(nil, 0), "no layers"},
		"too much":             {build(&layerReader{layer: layer}, MaxImageContent+1), "past a limit"},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := ReadLargeFile(tc.f, "/f", 1<<40); err == nil {
				t.Fatal("it was in memory")
			}
			if again, err := tc.f.ReadWanted(t.Context()); again || err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("ReadWanted = %v, %v; want %q", again, err, tc.want)
			}
		})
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
	if !NewImageBuilder().FitsAhead(ImageAhead) || NewImageBuilder().FitsAhead(ImageAhead+1) {
		t.Error("FitsAhead")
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
