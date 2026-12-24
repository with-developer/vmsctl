package image

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/with-developer/vmsctl/internal/hostfs"
)

// body is n bytes that are not the same for two seeds, and that do not compress away.
func body(seed uint64, n int) string {
	r := rand.New(rand.NewPCG(seed, 1))
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(r.Uint32())
	}
	return string(b)
}

func tempFile(t testing.TB, data []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "image.tar")
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// forms are the ways an image of these layers is stored.
func forms(t *testing.T, layers ...[]byte) map[string]string {
	t.Helper()
	packed := make([][]byte, len(layers))
	for i, l := range layers {
		packed[i] = gz(t, l)
	}
	return map[string]string{
		"docker":                 tempFile(t, dockerArchive(t, nil, layers...)),
		"docker, gzip":           tempFile(t, dockerArchive(t, nil, packed...)),
		"oci":                    tempFile(t, ociArchive(t, layers...)),
		"oci, gzip":              tempFile(t, ociArchive(t, packed...)),
		"oci directory":          layoutDir(t, ociFiles(t, layers...)...),
		"oci directory, gzip":    layoutDir(t, ociFiles(t, packed...)...),
		"docker, mixed":          tempFile(t, dockerArchive(t, nil, append([][]byte{packed[0]}, layers[1:]...)...)),
		"oci directory, mixed 2": layoutDir(t, ociFiles(t, append([][]byte{layers[0]}, packed[1:]...)...)...),
	}
}

// Contents come out the same whatever the form of the image, the size and the place of the file, and the way to it: a file
// that a later layer replaced, a link, a file moved behind a linked directory, a long name (its header has more blocks).
func TestContentsOfEveryForm(t *testing.T) {
	long := "opt/" + strings.Repeat("long-name/", 20) + "f"
	l1 := []ent{
		{name: "lib", typ: tar.TypeSymlink, link: "usr/lib"},
		{name: "etc/os-release", body: "ID=x\n"}, {name: "etc/passwd", body: "old"}, {name: "opt/a", body: "gone"},
		{name: "opt/empty"}, {name: "opt/one", body: "1"}, {name: "opt/block", body: body(1, 512)}, {name: "opt/block1", body: body(2, 513)},
		{name: "opt/big", body: body(3, 3<<20)}, {name: "usr/bin/tool", body: body(4, 70_000), mode: 0o755}, {name: long, body: "deep"},
	}
	l2 := []ent{
		{name: "etc/passwd", body: "new"}, {name: "opt/.wh.a"}, {name: "lib/moved", body: "through a link"}, {name: "opt/block", body: body(5, 700)},
		{name: "opt/hard", typ: tar.TypeLink, link: "usr/bin/tool"}, {name: "opt/soft", typ: tar.TypeSymlink, link: "../usr/bin/tool"},
		{name: "opt/of-replaced", typ: tar.TypeLink, link: "opt/block"}, {name: "opt/block", body: "third"},
	}
	want := map[string]string{
		"/etc/os-release": "ID=x\n", "/etc/passwd": "new", "/opt/empty": "", "/opt/one": "1", "/opt/block": "third", "/opt/block1": body(2, 513),
		"/opt/big": body(3, 3<<20), "/usr/bin/tool": body(4, 70_000), "/opt/hard": body(4, 70_000), "/opt/soft": body(4, 70_000), "/" + long: "deep",
		"/usr/lib/moved": "through a link", "/lib/moved": "through a link", "/opt/of-replaced": body(5, 700),
	}
	for name, p := range forms(t, layerTar(t, l1...), layerTar(t, l2...)) {
		t.Run(name, func(t *testing.T) {
			img, err := Load(context.Background(), p)
			if err != nil {
				t.Fatal(err)
			}
			defer img.FS.Close()
			var wg sync.WaitGroup
			for range 3 { // in the random order of a map, from several goroutines, more than once
				for f, w := range want {
					wg.Go(func() {
						if got, err := img.FS.ReadFile(f); err != nil || got == nil || string(got) != w {
							t.Errorf("%s: %d bytes, %v; want %d", f, len(got), err, len(w))
						}
					})
				}
			}
			wg.Wait()
			missing(t, img, "/opt/a")
			if err := img.FS.Err(); err != nil {
				t.Error(err)
			}
		})
	}
}

// An image whose files are more than what is kept in memory is read (#587); before, it was refused.
func TestMoreContentsThanAreKept(t *testing.T) {
	const files = hostfs.MaxImageContent/hostfs.ImageKeepSize + 8
	var es []ent
	for i := range files {
		// Under /etc they are among those that are kept, so that the last ones find no room.
		es = append(es, ent{name: fmt.Sprintf("etc/f%03d", i), body: strings.Repeat(string(rune('a'+i%26)), hostfs.ImageKeepSize)})
	}
	img := mustLoad(t, dockerArchive(t, nil, gz(t, layerTar(t, es...))))
	for _, i := range []int{files - 1, 0, files - 5, files - 2} {
		got, err := img.FS.ReadFile(fmt.Sprintf("/etc/f%03d", i))
		if err != nil || len(got) != hostfs.ImageKeepSize || got[0] != byte('a'+i%26) || got[len(got)-1] != got[0] {
			t.Errorf("file %d: %d bytes, %v", i, len(got), err)
		}
	}
}

// The archive is read again during the scan. When it is not what was checked any more, a file is an error, never what
// is there now and never absent.
func TestImageChangedAfterItWasLoaded(t *testing.T) {
	secret := "PermitRootLogin yes\n"
	l := layerTar(t, ent{name: "opt/f", body: secret}, ent{name: "opt/g", body: "g"})
	for name, change := range map[string]func(t *testing.T, p string){
		"other bytes": func(t *testing.T, p string) {
			raw, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Contains(raw, []byte(secret)) { // gzip: spoil the end of the deflate stream
				i := bytes.Index(raw, []byte{0x1f, 0x8b, 8})
				for j := i + 10; j < i+60; j++ {
					raw[j] ^= 0xff
				}
			}
			if err := os.WriteFile(p, bytes.ReplaceAll(raw, []byte(secret), []byte("PermitRootLogin no \n")), 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"cut short": func(t *testing.T, p string) {
			if err := os.Truncate(p, 30); err != nil {
				t.Fatal(err)
			}
		},
		"gone": func(t *testing.T, p string) {
			if err := os.Remove(p); err != nil {
				t.Fatal(err)
			}
		},
	} {
		for form, p := range forms(t, l) {
			t.Run(name+", "+form, func(t *testing.T) {
				img, err := Load(context.Background(), p)
				if err != nil {
					t.Fatal(err)
				}
				defer img.FS.Close()
				target := p
				if fi, err := os.Stat(p); err == nil && fi.IsDir() {
					layer := l
					if strings.Contains(form, "gzip") {
						layer = gz(t, l)
					}
					target = filepath.Join(p, "blobs", "sha256", hexsum(layer))
				}
				change(t, target)
				got, err := img.FS.ReadFile("/opt/f")
				if name == "gone" && target == p { // the open archive outlives its name
					if err != nil || string(got) != secret {
						t.Errorf("read = %q, %v", got, err)
					}
					return
				}
				if err == nil || got != nil || hostfs.IsMissing(err) {
					t.Errorf("read = %q, %v", got, err)
				}
				if img.FS.Err() == nil {
					t.Error("the image does not say that it could not be read")
				}
			})
		}
	}
}

// Reading files again out of a compressed layer is bounded, in all, and it ends with the scan.
func TestReadingAgainIsBounded(t *testing.T) {
	p := tempFile(t, dockerArchive(t, nil, gz(t, layerTar(t, ent{name: "opt/a", body: body(1, 100_000)}, ent{name: "opt/b", body: "b"}))))
	open := func(ctx context.Context) *layers {
		f, err := os.Open(p)
		if err != nil {
			t.Fatal(err)
		}
		idx, err := indexOuter(f)
		if err != nil {
			t.Fatal(err)
		}
		ls := &layers{src: archive{f: f, idx: idx}, list: []layer{{name: "a/layer.tar", packed: true}}}
		ls.ctx, ls.stop = context.WithCancel(ctx)
		t.Cleanup(func() { _ = ls.Close() })
		return ls
	}
	ls := open(context.Background())
	if _, err := ls.ReadLayer(0, 512, 100); err != nil {
		t.Fatal(err)
	}
	if _, err := ls.ReadLayer(0, 1000, 100); err != nil { // further on: the same pass
		t.Fatal(err)
	}
	if ls.again != 1100 {
		t.Errorf("%d bytes unpacked for two files in order, want 1100", ls.again)
	}
	if _, err := ls.ReadLayer(0, 512, 100); err != nil || ls.again != 1712 { // before: from the start
		t.Errorf("%d bytes unpacked, %v", ls.again, err)
	}
	ls.again = maxAgain - 200
	if _, err := ls.ReadLayer(0, 512, 100); !errors.Is(err, hostfs.ErrImageLimit) {
		t.Errorf("past the bound: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	ls = open(ctx)
	cancel()
	if _, err := ls.ReadLayer(0, 512, 100); !errors.Is(err, context.Canceled) {
		t.Errorf("interrupted: %v", err)
	}
	ls = open(context.Background())
	_ = ls.Close()
	if _, err := ls.ReadLayer(0, 512, 100); err == nil {
		t.Error("a closed image was read")
	}
}

// sparseTar is a layer with one file the way GNU tar writes a sparse one (format 0.1): its map is in PAX records, and the
// layer has only the data. data is at the start of the file, which is size bytes long.
func sparseTar(t testing.TB, name, data string, size int64) []byte {
	t.Helper()
	records := ""
	for _, kv := range []string{
		"GNU.sparse.major=0", "GNU.sparse.minor=1", "GNU.sparse.name=" + name, "GNU.sparse.numblocks=1",
		fmt.Sprintf("GNU.sparse.map=0,%d", len(data)), fmt.Sprintf("GNU.sparse.size=%d", size),
	} {
		n := len(kv) + 2 // the space and the line end
		for len(fmt.Sprint(n))+len(kv)+2 != n {
			n = len(fmt.Sprint(n)) + len(kv) + 2
		}
		records += fmt.Sprintf("%d %s\n", n, kv)
	}
	raw := layerTar(t, ent{name: "PaxHeaders/x", body: records}, ent{name: "GNUSparseFile/x", body: data}, ent{name: "opt/after", body: "after"})
	raw[156] = tar.TypeXHeader // the writer does not make such a header itself: the type, then the checksum
	copy(raw[148:156], "        ")
	sum := 0
	for _, c := range raw[:512] {
		sum += int(c)
	}
	copy(raw[148:156], fmt.Sprintf("%06o\x00 ", sum))
	return raw
}

// What a layer has of a sparse file is not its contents: a small one is kept as the file it makes, a large one is too large.
func TestSparseFiles(t *testing.T) {
	small := sparseTar(t, "opt/sparse", "head", 2000)
	big := sparseTar(t, "opt/big", "head", 5<<30)
	db := sparseTar(t, "var/lib/rpm/rpmdb.sqlite", "head", 3<<20)
	for name, p := range forms(t, small, big, db) {
		t.Run(name, func(t *testing.T) {
			img, err := Load(context.Background(), p)
			if err != nil {
				t.Fatal(err)
			}
			defer img.FS.Close()
			if got := read(t, img, "/opt/sparse"); got != "head"+strings.Repeat("\x00", 1996) {
				t.Errorf("the small file is %d bytes: %.10q", len(got), got)
			}
			if got, err := hostfs.ReadLargeFile(img.FS, "/var/lib/rpm/rpmdb.sqlite", 4<<20); err != nil || len(got) != 3<<20 || string(got[:5]) != "head\x00" {
				t.Errorf("a package database: %d bytes, %v", len(got), err)
			}
			if got := read(t, img, "/opt/after"); got != "after" {
				t.Errorf("the file after it: %q", got)
			}
			if fi, err := img.FS.Stat("/opt/big"); err != nil || fi.Size != 5<<30 {
				t.Errorf("%+v %v", fi, err)
			}
			if _, err := hostfs.ReadLargeFile(img.FS, "/opt/big", 6<<30); !errors.Is(err, hostfs.ErrTooLarge) {
				t.Errorf("the large file: %v", err)
			}
			if err := img.FS.Err(); err != nil {
				t.Error(err)
			}
		})
	}
}

// Sparse files say little and are long: what is kept of them is bounded, and the scan refused.
func TestManySparseFilesAreRefused(t *testing.T) {
	var ls [][]byte
	for i := range hostfs.MaxImageContent/hostfs.ImageKeepSize + 1 {
		ls = append(ls, sparseTar(t, fmt.Sprintf("opt/s%d", i), "x", hostfs.ImageKeepSize))
	}
	cfg := map[string]any{"os": "linux"}
	var names, diffs []string
	var files []file
	for i, l := range ls {
		names = append(names, fmt.Sprintf("l%d", i))
		diffs = append(diffs, "sha256:"+hexsum(l))
		files = append(files, file{name: names[i], body: l})
	}
	cfg["rootfs"] = map[string]any{"diff_ids": diffs}
	files = append(files, file{name: "c", body: jsonOf(t, cfg)}, file{name: "manifest.json", body: jsonOf(t, []map[string]any{{"Config": "c", "Layers": names}})})
	if _, err := load(t, outer(t, files...)); !errors.Is(err, hostfs.ErrImageLimit) {
		t.Errorf("err = %v", err)
	}
}
