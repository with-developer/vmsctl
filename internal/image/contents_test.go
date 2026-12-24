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
	"testing"

	"github.com/with-developer/vmsctl/internal/collect"
	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/hostfs"
	"github.com/with-developer/vmsctl/profiles"
	"github.com/with-developer/vmsctl/rules"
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
			for f := range want { // the first round, in the random order of a map
				_, _ = img.FS.ReadFile(f)
			}
			if again, err := img.FS.ReadWanted(t.Context()); !again || err != nil {
				t.Fatalf("ReadWanted = %v, %v", again, err)
			}
			for f, w := range want {
				if got, err := img.FS.ReadFile(f); err != nil || got == nil || string(got) != w {
					t.Errorf("%s: %d bytes, %v; want %d", f, len(got), err, len(w))
				}
			}
			missing(t, img, "/opt/a")
		})
	}
}

// scanOf scans the image at p with everything built in, and returns the result as a document, without its times and IDs.
func scanOf(t *testing.T, p string) string {
	t.Helper()
	content, err := engine.Load(rules.FS, profiles.FS)
	if err != nil {
		t.Fatal(err)
	}
	e, err := engine.New(content, collect.All()...)
	if err != nil {
		t.Fatal(err)
	}
	img, err := Load(t.Context(), p)
	if err != nil {
		t.Fatal(err)
	}
	h := hostfs.NewImageHost(img.FS, "app:1")
	defer h.Close()
	res, err := e.Scan(t.Context(), h, engine.Options{Profiles: []string{"kisa-2026", "essentials"}})
	if err != nil {
		t.Fatal(err)
	}
	res.Scan = engine.ScanInfo{}
	for i := range res.Checks {
		res.Checks[i].DurationMs = 0
	}
	for i := range res.Collectors {
		res.Collectors[i].DurationMs = 0
	}
	return string(jsonOf(t, res))
}

// What the loader keeps because a scan is likely to read it decides nothing: a scan gives the same result when there was no
// room for any of it.
func TestWhatIsKeptDoesNotDecide(t *testing.T) {
	entries := []ent{
		{name: "etc/os-release", body: "ID=debian\nVERSION_ID=\"12\"\n"}, {name: "etc/passwd", body: "root:x:0:0::/root:/bin/bash\napp:x:1000:1000::/home/app:/bin/bash\n"},
		{name: "etc/group", body: "root:x:0:\n"}, {name: "etc/shadow", body: "root:*:20000:0:99999:7:::\n", mode: 0o640},
		{name: "etc/profile", body: "TMOUT=300\n. /opt/site/profile\n"}, {name: "opt/site/profile", body: ". /opt/site/more\n"}, {name: "opt/site/more", body: "export TMOUT\numask 022\n"},
		{name: "etc/login.defs", body: "PASS_MAX_DAYS 99999\nPASS_MIN_LEN 8\n"}, {name: "etc/pam.d/su", body: "auth required pam_wheel.so\n"}, {name: "etc/pam.d/common-password", body: "password requisite pam_pwquality.so minlen=9\n"},
		{name: "etc/ssh/sshd_config", body: "Include /opt/site/sshd.conf\n"}, {name: "opt/site/sshd.conf", body: "PermitRootLogin yes\n"},
		{name: "usr/local/lib/systemd/system/telnet.socket", body: "[Socket]\nListenStream=23\n[Install]\nWantedBy=sockets.target\n"},
		{name: "etc/systemd/system/sockets.target.wants/telnet.socket", typ: tar.TypeSymlink, link: "/usr/local/lib/systemd/system/telnet.socket"},
		{name: "var/lib/dpkg/status", body: "Package: sudo\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1.9\n\n"},
		{name: "usr/sbin/useradd", body: "libeconf.so"}, {name: "usr/bin/su", body: "su-l"},
	}
	var filler []ent
	for i := range hostfs.ImageAhead / hostfs.ImageKeepSize {
		filler = append(filler, ent{name: fmt.Sprintf("etc/filler/%d", i), body: strings.Repeat("\x00", hostfs.ImageKeepSize)})
	}
	drop := layerTar(t, ent{name: "etc/.wh.filler"})
	kept := scanOf(t, tempFile(t, dockerArchive(t, nil, layerTar(t, entries...))))
	if !strings.Contains(kept, "/opt/site/sshd.conf") || !strings.Contains(kept, "telnet.socket") {
		t.Error("the scan did not read the files that others name")
	}
	full := tempFile(t, dockerArchive(t, nil, gz(t, layerTar(t, append(filler, entries...)...)), drop))
	img, err := Load(t.Context(), full)
	if err != nil {
		t.Fatal(err)
	}
	defer img.FS.Close()
	if _, err := img.FS.ReadFile("/etc/passwd"); err == nil {
		t.Fatal("there was room for /etc/passwd: the test shows nothing")
	}
	if got := scanOf(t, full); got != kept {
		t.Errorf("another result without what is kept:\n%s\n%s", kept, got)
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
				if got, err := img.FS.ReadFile("/opt/f"); err == nil || hostfs.IsMissing(err) {
					t.Errorf("read = %q, %v", got, err)
				}
				again, err := img.FS.ReadWanted(t.Context())
				if name == "gone" && target == p { // the open archive outlives its name
					if !again || err != nil || read(t, img, "/opt/f") != secret {
						t.Errorf("ReadWanted = %v, %v", again, err)
					}
					return
				}
				if again || err == nil {
					t.Errorf("ReadWanted = %v, %v", again, err)
				}
				if got, err := img.FS.ReadFile("/opt/f"); err == nil {
					t.Errorf("read = %q", got)
				}
			})
		}
	}
}

// Reading files again out of compressed layers is bounded, in all, and it ends with the scan. A layer is gone over once,
// whatever is read of it.
func TestReadingAgainIsBounded(t *testing.T) {
	p := tempFile(t, dockerArchive(t, nil, gz(t, layerTar(t, ent{name: "opt/a", body: body(1, 100_000)}, ent{name: "opt/b", body: "b"}))))
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	idx, err := indexOuter(f)
	if err != nil {
		t.Fatal(err)
	}
	ls := &layers{src: archive{f: f, idx: idx}, list: []layer{{name: "a/layer.tar", packed: true}}}
	defer ls.Close()
	places := []hostfs.ImageStored{{Offset: 512, Size: 100}, {Offset: 1000, Size: 100}}
	if got, err := ls.ReadStored(t.Context(), places); err != nil || len(got) != 2 || string(got[1]) != body(1, 100_000)[488:588] || ls.again != 1100 {
		t.Errorf("%d bytes unpacked for two files, %v; want 1100", ls.again, err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := ls.ReadStored(ctx, places); !errors.Is(err, context.Canceled) {
		t.Errorf("interrupted: %v", err)
	}
	ls.again = maxAgain - 200
	if _, err := ls.ReadStored(t.Context(), places); !errors.Is(err, hostfs.ErrImageLimit) {
		t.Errorf("past the bound: %v", err)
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
