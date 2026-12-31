package collect

import (
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/with-developer/vmsctl/internal/facts"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

// gunzipped reads a compressed file of testdata.
func gunzipped(tb testing.TB, name string) string {
	tb.Helper()
	data, err := os.ReadFile("testdata/" + name)
	if err != nil {
		tb.Fatal(err)
	}
	z, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		tb.Fatal(err)
	}
	out, err := io.ReadAll(z)
	if err != nil {
		tb.Fatal(err)
	}
	return string(out)
}

// addLibpam installs the libpam.so.0 of a distribution, whose machine code is blanked in testdata/libpam, and the link to a version of
// libeconf, "" for none.
func addLibpam(tb testing.TB, m *hostfs.MemFS, library, dir, libeconf string) {
	tb.Helper()
	m.AddFile(dir+"/libpam.so.0.85.1", gunzipped(tb, "libpam/"+library+".so.gz"), 0o755, 0, 0).AddSymlink(dir+"/libpam.so.0", "libpam.so.0.85.1")
	if libeconf != "" {
		m.AddFile(dir+"/libeconf.so."+libeconf, "\x7fELF", 0o755, 0, 0).AddSymlink(dir+"/libeconf.so.0", "libeconf.so."+libeconf)
	}
}

// libpamSystems are the systems whose libpam answered the cases of login-defs.json.
var libpamSystems = map[string]struct{ library, dir, libeconf string }{
	"rocky-9":             {"rocky-9", "/usr/lib64", "0.4.1"},
	"almalinux-10":        {"almalinux-10", "/usr/lib64", "0.6.2"},
	"fedora-42":           {"fedora-42", "/usr/lib64", "0.7.6"},
	"fedora-45":           {"fedora-42", "/usr/lib64", "0.7.9"}, // built alike
	"opensuse-tumbleweed": {"opensuse-tumbleweed", "/usr/lib64", "0.8.8"},
	"debian-13":           {"debian-13", "/usr/lib/aarch64-linux-gnu", ""},
}

// What pam_modutil_search_key of six distributions returned for the same files: "=" and the value, null for none, or CRASH for a libeconf
// that did not survive them. login-defs.json was written for this, login-defs-random.json.gz has files made of random lines.
func TestLoginDefsOfLibpam(t *testing.T) {
	t.Parallel()
	type answers map[string]map[string]*string
	load := func(data string) (cases []struct {
		Name    string
		Files   map[string]string
		Links   map[string]string
		Dirs    []string
		Answers answers
	}) {
		if err := json.Unmarshal([]byte(data), &cases); err != nil {
			t.Fatal(err)
		}
		return cases
	}
	written, err := os.ReadFile("testdata/libpam/login-defs.json")
	if err != nil {
		t.Fatal(err)
	}
	// Of a few files it is not known what libeconf does, where it crashes with some of them, or in a version that no longer does.
	const fixedLater = "only a section in a drop-in over an empty file"
	known, unknown := 0, 0
	for _, tc := range append(load(string(written)), load(gunzipped(t, "libpam/login-defs-random.json.gz"))...) {
		for name, system := range libpamSystems {
			m := hostfs.NewMemFS()
			addLibpam(t, m, system.library, system.dir, system.libeconf)
			for file, content := range tc.Files {
				m.AddFile(file, content, 0o644, 0, 0)
			}
			for link, target := range tc.Links {
				m.AddSymlink(link, target)
			}
			for _, dir := range tc.Dirs {
				m.AddDir(dir, 0o755, 0, 0)
			}
			r := newPAMReader(t.Context(), hostfs.NewTestHost(m, nil, false))
			if len(tc.Answers[name]) != 2 {
				t.Fatalf("%s: no answers of %s", tc.Name, name)
			}
			for key, want := range tc.Answers[name] {
				set, found, why := r.loginDefsKey(key, func(facts.Setting, bool) string { t.Error("more than one way to read"); return "" })
				switch {
				case why != "":
					unknown++
					allowed := strings.HasPrefix(tc.Name, "random") || tc.Name == fixedLater || want != nil && *want == "CRASH"
					if !allowed || !strings.HasSuffix(why, errEconfOdd.Error()) {
						t.Errorf("%s: %s of %s: %s", tc.Name, key, name, why)
					}
				case found != (want != nil), found && "="+set.Value != *want:
					t.Errorf("%s: %s of %s: %t %q, want %v", tc.Name, key, name, found, set.Value, quotedOrNone(want))
				default:
					known++
				}
			}
		}
	}
	if unknown*20 > known {
		t.Errorf("%d answers are known, %d are not", known, unknown)
	}
}

func quotedOrNone(s *string) string {
	if s == nil {
		return "none"
	}
	return fmt.Sprintf("%q", *s)
}

// How the library is found and read.
func TestWaysToReadLoginDefs(t *testing.T) {
	t.Parallel()
	const el9, el10 = "[{1 /usr/share}]", "[{2 }]"
	for name, tc := range map[string]struct {
		host func(m *hostfs.MemFS)
		want string // the ways, or how many there are
		why  string
	}{
		"Enterprise Linux 9":           {func(m *hostfs.MemFS) { addLibpam(t, m, "rocky-9", "/usr/lib64", "0.4.1") }, el9, ""},
		"Enterprise Linux 9 for amd64": {func(m *hostfs.MemFS) { addLibpam(t, m, "rocky-9-amd64", "/usr/lib64", "0.4.1") }, el9, ""},
		"below a link /lib64": {func(m *hostfs.MemFS) {
			addLibpam(t, m, "rocky-9", "/usr/lib64", "0.4.1")
			m.AddSymlink("/lib64", "usr/lib64")
		}, el9, ""},
		"without a merged /usr": {func(m *hostfs.MemFS) { addLibpam(t, m, "rocky-9", "/lib64", "0.4.1") }, el9, ""},
		"the 32-bit one too": {func(m *hostfs.MemFS) {
			addLibpam(t, m, "debian-13", "/usr/lib", "")
			addLibpam(t, m, "rocky-9", "/usr/lib64", "0.4.1")
		}, el9, ""},
		"Enterprise Linux 10":        {func(m *hostfs.MemFS) { addLibpam(t, m, "almalinux-10", "/usr/lib64", "0.6.2") }, el10, ""},
		"Fedora 42":                  {func(m *hostfs.MemFS) { addLibpam(t, m, "fedora-42", "/usr/lib64", "0.7.6") }, "[{3 }]", ""},
		"openSUSE Tumbleweed":        {func(m *hostfs.MemFS) { addLibpam(t, m, "opensuse-tumbleweed", "/usr/lib64", "0.8.8") }, "[{4 /usr/etc}]", ""},
		"openSUSE Leap 15.6":         {func(m *hostfs.MemFS) { addLibpam(t, m, "opensuse-leap-15.6", "/lib64", "0.5.2") }, "[{0 }]", ""},
		"Debian 13":                  {func(m *hostfs.MemFS) { addLibpam(t, m, "debian-13", "/usr/lib/aarch64-linux-gnu", "") }, "[{0 }]", ""},
		"a version not looked at":    {func(m *hostfs.MemFS) { addLibpam(t, m, "fedora-42", "/usr/lib64", "0.6.5") }, "4", "/usr/lib64/libeconf.so.0: how this version reads /etc/login.defs for libpam is not known"},
		"a later version":            {func(m *hostfs.MemFS) { addLibpam(t, m, "fedora-42", "/usr/lib64", "0.8.9") }, "4", "/usr/lib64/libeconf.so.0: how this version"},
		"between two that are alike": {func(m *hostfs.MemFS) { addLibpam(t, m, "fedora-42", "/usr/lib64", "0.8.1") }, "[{4 }]", ""},
		"libeconf in another directory": {func(m *hostfs.MemFS) {
			addLibpam(t, m, "rocky-9", "/lib64", "")
			m.AddFile("/usr/lib/aarch64-linux-gnu/libeconf.so.0.4.1", "", 0o755, 0, 0).AddSymlink("/usr/lib/aarch64-linux-gnu/libeconf.so.0", "libeconf.so.0.4.1")
		}, el9, ""},
		"libeconf that is not there": {func(m *hostfs.MemFS) { addLibpam(t, m, "rocky-9", "/usr/lib64", "") }, "4", "/usr/lib64/libeconf.so.0: how this version"},
		"libeconf without the number": {func(m *hostfs.MemFS) {
			addLibpam(t, m, "rocky-9", "/usr/lib64", "")
			m.AddFile("/usr/lib64/libeconf.so.0", "", 0o755, 0, 0)
		}, "4", "/usr/lib64/libeconf.so.0: how this version"},
		"no libpam":                   {func(*hostfs.MemFS) {}, "13", "libpam.so.0 not found"},
		"a libpam that is no library": {func(m *hostfs.MemFS) { m.AddFile("/usr/lib64/libpam.so.0", "/usr/lib/pam.d/%s", 0o755, 0, 0) }, "13", "/usr/lib64/libpam.so.0: not a shared library"},
	} {
		m := hostfs.NewMemFS()
		tc.host(m)
		ways, why := newPAMReader(t.Context(), hostfs.NewTestHost(m, nil, false)).waysToReadDefs()
		if got := fmt.Sprint(ways); got != tc.want && fmt.Sprint(len(ways)) != tc.want || !strings.HasPrefix(why, tc.why) || (why == "") != (tc.why == "") {
			t.Errorf("%s: %s %q, want %s %q", name, got, why, tc.want, tc.why)
		}
	}
}

// The hash and the umask of a host whose pam_unix line names no hash.
func TestLoginDefsDropInsOfPAM(t *testing.T) {
	t.Parallel()
	const (
		stock = "UMASK 022\nENCRYPT_METHOD SHA512\n"
		weak  = "UMASK 000\nENCRYPT_METHOD MD5\n"
		site  = "/etc/login.defs.d/50-site.defs"
		el9   = "rocky-9 0.4.1"
		el10  = "almalinux-10 0.6.2"
		line  = "/etc/pam.d/passwd:1"
	)
	for name, tc := range map[string]struct {
		library string // and the version of libeconf
		files   map[string]string
		hash    string // of new passwords and its place, "?" and why when it is not known
		umask   string
	}{
		"stock":                    {el9, map[string]string{loginDefsFile: stock}, "sha512 /etc/login.defs:2", "022 /etc/login.defs:1"},
		"a drop-in on EL9":         {el9, map[string]string{loginDefsFile: stock, site: weak}, "md5 " + site + ":2", "000 " + site + ":1"},
		"a drop-in on EL10":        {el10, map[string]string{loginDefsFile: stock, site: weak}, "sha512 /etc/login.defs:2", "022 /etc/login.defs:1"},
		"a drop-in on Debian":      {"debian-13 ", map[string]string{loginDefsFile: stock, site: weak}, "sha512 /etc/login.defs:2", "022 /etc/login.defs:1"},
		"a drop-in with SHA512":    {el9, map[string]string{loginDefsFile: weak, site: stock}, "sha512 " + site + ":2", "000 /etc/login.defs:1"}, // useradd reads the main file
		"names in lower case":      {el10, map[string]string{loginDefsFile: "umask 022\nencrypt_method SHA512\n"}, "des " + line, "022 default"},
		"after a section":          {el10, map[string]string{loginDefsFile: "[x]\n" + stock}, "des " + line, "022 /etc/login.defs:2"},
		"a broken line":            {el9, map[string]string{loginDefsFile: stock + "[x\n"}, "des " + line, "022 /etc/login.defs:1"},
		"a broken line, and login": {el9, map[string]string{loginDefsFile: stock + "[x\n", "/etc/default/login": "UMASK=000\n"}, "des " + line, "000 /etc/default/login:1"},
		"a word below the value":   {el9, map[string]string{loginDefsFile: "ENCRYPT_METHOD PLAIN\nPLANTED\nUMASK 022\n"}, "plain /etc/login.defs:1", "022 /etc/login.defs:3"},
		"a crash":                  {el9, map[string]string{loginDefsFile: stock, site: "FOO\n"}, "? " + site + ": what libeconf makes of it is not known", "022? " + site + ": what libeconf"},
		"unknown, no drop-in":      {"none ", map[string]string{loginDefsFile: stock}, "sha512 /etc/login.defs:2", "022 /etc/login.defs:1"},
		"unknown, a drop-in":       {"none ", map[string]string{loginDefsFile: stock, site: weak}, "? libpam.so.0 not found, so how it reads /etc/login.defs is not known, and ENCRYPT_METHOD depends on it", "022? libpam.so.0 not found, so how it reads /etc/login.defs is not known, and UMASK depends on it"},
		"unknown, the same twice":  {"none ", map[string]string{loginDefsFile: stock, site: "FOO bar\nUMASK 0022\nENCRYPT_METHOD sha512\n"}, "sha512 /etc/login.defs:2", "022 /etc/login.defs:1"},
		"unknown, a section":       {"none ", map[string]string{loginDefsFile: "[x]\n" + stock}, "? libpam.so.0 not found", "022? libpam.so.0 not found"},
		"unknown version":          {"fedora-42 0.6.5", map[string]string{loginDefsFile: stock, site: weak}, "? /usr/lib64/libeconf.so.0: how this version", "022? /usr/lib64/libeconf.so.0: how this version"},
	} {
		m := hostfs.NewMemFS().AddFile("/etc/pam.d/passwd", "password required pam_unix.so\n", 0o644, 0, 0).
			AddFile("/etc/pam.d/login", "session optional pam_umask.so\n", 0o644, 0, 0).AddFile("/usr/sbin/useradd", "libc.so.6", 0o755, 0, 0)
		if library, libeconf, _ := strings.Cut(tc.library, " "); library != "none" {
			addLibpam(t, m, library, "/usr/lib64", libeconf)
		}
		for file, content := range tc.files {
			m.AddFile(file, content, 0o644, 0, 0)
		}
		p, f := collectOf[PAM](t, pamCollector{}, m, false)
		if got := said(f, "effective", "password_hash", p.Effective); !strings.HasPrefix(strings.ReplaceAll(got, " | ", " "), tc.hash) || !f.Complete || strings.Contains(strings.ToLower(got), "planted") {
			t.Errorf("%s: the hash is %q, want %q", name, got, tc.hash)
		}
		ld, f := collectOf[LoginDefs](t, loginDefsCollector{}, m, false)
		umask := ld.Effective["umask"]
		got := umask.Value + " " + umask.Source
		if len(f.Partial) > 0 {
			got = umask.Value + "? " + strings.TrimPrefix(strings.Join(f.Skipped, "; "), "the umask of sessions: ")
		}
		if !strings.HasPrefix(got, tc.umask) {
			t.Errorf("%s: the umask is %q, want %q", name, got, tc.umask)
		}
	}
}

// Many or large files are not read, and the answer is not known: every way goes through all of them.
func TestLoginDefsLimits(t *testing.T) {
	t.Parallel()
	const dir = "/etc/login.defs.d"
	const noLibrary = "libpam.so.0 not found, so how it reads /etc/login.defs is not known, and "
	for name, tc := range map[string]struct {
		files, size int
		want        string
	}{
		"few":        {20, 1000, ""},
		"many":       {maxDefsFiles + 1, 10, noLibrary + dir + ": too many files"},
		"large ones": {40, maxDefsBytes / 20, noLibrary + dir + "/"},
		"one":        {1, maxDefsBytes + 1, noLibrary + dir + "/000.defs: the files of login.defs are too large"},
	} {
		m := hostfs.NewMemFS().AddFile("/etc/site", strings.Repeat("# x\n", tc.size/4+1), 0o644, 0, 0)
		for i := range tc.files {
			m.AddSymlink(fmt.Sprintf("%s/%03d.defs", dir, i), "/etc/site")
		}
		r := newPAMReader(t.Context(), hostfs.NewTestHost(m, nil, false))
		_, _, why := r.loginDefsKey("UMASK", func(s facts.Setting, _ bool) string { return s.Value })
		if !strings.HasPrefix(why, tc.want) || (why == "") != (tc.want == "") {
			t.Errorf("%s: %q, want %q", name, why, tc.want)
		}
		if r.defsBytes > maxDefsBytes || r.rootIsRegular() != (tc.want != "") {
			t.Errorf("%s: %d bytes read", name, r.defsBytes)
		}
	}
}

// The directory of the vendor, from the strings of the segments.
func TestVendorDirs(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		segments []string
		want     string // "?" when it is not known
	}{
		"both in the middle":          {[]string{"x\x00/usr/etc\x00/usr/etc/pam.d\x00"}, "/usr/etc"},
		"the directory at the start":  {[]string{"/usr/etc\x00/usr/etc/pam.d/%s\x00"}, "/usr/etc"},
		"its services at the start":   {[]string{"/usr/etc/pam.d/%s\x00/usr/etc\x00"}, "/usr/etc"},
		"in two segments":             {[]string{"/usr/etc/pam.d\x00", "/usr/etc\x00"}, "/usr/etc"},
		"a part of a longer one":      {[]string{"/usr/etc/pam.d\x00/x/usr/etc\x00/usr/etc/x\x00"}, ""},
		"no file of a service":        {[]string{"/usr/etc\x00/usr/etc/pam.d.x\x00"}, ""},
		"not an absolute path":        {[]string{"usr/etc\x00usr/etc/pam.d\x00"}, ""},
		"not a clean path":            {[]string{"/usr/../etc\x00/usr/../etc/pam.d\x00"}, ""},
		"a string that is too long":   {[]string{"/" + strings.Repeat("x", 300) + "/pam.d\x00"}, "?"},
		"the root directory":          {[]string{"\x00/pam.d\x00"}, ""},
		"without the end of a string": {[]string{"/usr/etc\x00/usr/etc/pam.d"}, ""},
	} {
		var lib sharedLibrary
		for _, s := range tc.segments {
			lib.loaded = append(lib.loaded, []byte(s))
		}
		dirs, ok := vendorDirs(lib)
		got := strings.Join(dirs, " ")
		if !ok {
			got = "?"
		}
		if got != tc.want {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
	}
}

// A line of a drop-in that gives root the uid of a regular user counts wherever a libpam may read it.
func TestRootIsRegularByVendor(t *testing.T) {
	t.Parallel()
	for file, want := range map[string]bool{
		"/usr/share/login.defs": true, "/usr/share/login.defs.d/50-x.defs": true, "/usr/etc/login.defs.d/.x.defs": true, "/etc/login.defs.d/x.defs": true,
		"/etc/login.defs.d/x.conf": false,
	} {
		m := hostfs.NewMemFS().AddFile(loginDefsFile, "UID_MIN 1000\n", 0o644, 0, 0).AddFile(file, "UID_MIN 0\n", 0o644, 0, 0)
		if got := newPAMReader(t.Context(), hostfs.NewTestHost(m, nil, false)).rootIsRegular(); got != want {
			t.Errorf("%s: %t", file, got)
		}
	}
	// That of a vendor that only the library names.
	library := builtLibrary{wide: true, order: binary.LittleEndian, text: "\x00libeconf.so.0\x00/usr/vendor\x00/usr/vendor/pam.d\x00", names: []uint64{1}, segments: 1}
	m := hostfs.NewMemFS().AddFile("/usr/lib64/libpam.so.0", string(library.bytes()), 0o755, 0, 0).AddFile("/usr/vendor/login.defs", "UID_MIN 0\n", 0o644, 0, 0)
	if !newPAMReader(t.Context(), hostfs.NewTestHost(m, nil, false)).rootIsRegular() {
		t.Error("the directory that libpam was built with is not looked at")
	}
}

// builtLibrary makes a library with one loaded segment for the whole file and a dynamic section, in any class and byte order.
type builtLibrary struct {
	wide     bool
	order    binary.AppendByteOrder
	text     string // the strings, from the start of the table of names
	names    []uint64
	segments int // how often the loaded segment is named
}

func (b builtLibrary) bytes() []byte {
	class, order, word, header, entry := byte(1), byte(1), 4, 52, 32
	if b.wide {
		class, word, header, entry = 2, 8, 64, 56
	}
	if b.order == binary.AppendByteOrder(binary.BigEndian) {
		order = 2
	}
	put := func(out []byte, values ...uint64) []byte {
		for _, v := range values {
			if b.wide {
				out = b.order.AppendUint64(out, v)
			} else {
				out = b.order.AppendUint32(out, uint32(v))
			}
		}
		return out
	}
	const base = 0x10000
	count := b.segments + 1
	dynamic := header + count*entry
	size := (len(b.names) + 2) * 2 * word
	total := uint64(dynamic + size + len(b.text))
	out := append([]byte{0x7f, 'E', 'L', 'F', class, order, 1}, make([]byte, 9)...)
	out = b.order.AppendUint16(out, 3)
	out = b.order.AppendUint16(out, 0)
	out = b.order.AppendUint32(out, 1)
	out = put(out, 0, uint64(header), 0)
	out = b.order.AppendUint32(out, 0)
	for _, v := range []int{header, entry, count, 0, 0, 0} {
		out = b.order.AppendUint16(out, uint16(v))
	}
	for i := range count {
		kind, offset, length := uint32(1), uint64(0), total
		if i == count-1 {
			kind, offset, length = 2, uint64(dynamic), uint64(size)
		}
		out = b.order.AppendUint32(out, kind)
		if b.wide {
			out = b.order.AppendUint32(out, 4)
			out = put(out, offset, base+offset, 0, length, length, 1)
		} else {
			out = put(out, offset, base+offset, 0, length, length, 4, 1)
		}
	}
	for _, name := range b.names {
		out = put(out, 1, name)
	}
	out = put(out, 5, uint64(base+dynamic+size), 0, 0)
	return append(out, b.text...)
}

func TestReadSharedLibrary(t *testing.T) {
	t.Parallel()
	const text = "\x00libc.so.6\x00libeconf.so.0\x00/usr/etc\x00/usr/etc/pam.d/%s\x00"
	good := builtLibrary{wide: true, order: binary.LittleEndian, text: text, names: []uint64{1, 11}, segments: 1}
	with := func(change func(b *builtLibrary)) []byte {
		b := good
		change(&b)
		return b.bytes()
	}
	patched := func(at int, value ...byte) []byte {
		data := good.bytes()
		copy(data[at:], value)
		return data
	}
	for name, tc := range map[string]struct {
		data []byte
		want string // the libraries and the directory of the vendor, "" for an error
	}{
		"64-bit":             {good.bytes(), "libc.so.6 libeconf.so.0 /usr/etc"},
		"64-bit, big-endian": {with(func(b *builtLibrary) { b.order = binary.BigEndian }), "libc.so.6 libeconf.so.0 /usr/etc"},
		"32-bit":             {with(func(b *builtLibrary) { b.wide = false }), "libc.so.6 libeconf.so.0 /usr/etc"},
		"32-bit, big-endian": {with(func(b *builtLibrary) { b.wide, b.order = false, binary.BigEndian }), "libc.so.6 libeconf.so.0 /usr/etc"},
		"no libraries":       {with(func(b *builtLibrary) { b.names = nil }), "/usr/etc"},
		"no vendor": {with(func(b *builtLibrary) {
			b.text = "\x00libc.so.6\x00libeconf.so.0\x00/usr/share/locale\x00/etc\x00/etc/pam.d\x00/usr/lib/pam.d\x00"
		}), "libc.so.6 libeconf.so.0 "},
		"two vendors": {with(func(b *builtLibrary) { b.text = text + "/usr/share\x00/usr/share/pam.d\x00" }),
			"libc.so.6 libeconf.so.0 /usr/etc /usr/share"},
		"many vendors": {with(func(b *builtLibrary) {
			for i := range 10 {
				b.text += fmt.Sprintf("/v%d\x00/v%d/pam.d\x00", i, i)
			}
		}), "libc.so.6 libeconf.so.0 ?"},
		"empty":                             {nil, ""},
		"a script":                          {[]byte("#!/bin/sh\n" + strings.Repeat(" ", 100)), ""},
		"cut after the header":              {good.bytes()[:64], ""},
		"cut in the header":                 {good.bytes()[:40], ""},
		"cut in the names":                  {good.bytes()[:len(good.bytes())-3], ""},
		"another class":                     {patched(4, 3), ""},
		"another byte order":                {patched(5, 0), ""},
		"program headers outside":           {patched(32, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff), ""},
		"no program headers":                {patched(56, 0, 0), ""},
		"too many program headers":          {patched(56, 0xff, 0xff), ""},
		"a segment outside":                 {patched(64+32, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff), ""},
		"a segment that starts outside":     {patched(64+8, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff), ""},
		"the dynamic section is not there":  {patched(64+56, 9), ""},
		"the same segment again and again":  {with(func(b *builtLibrary) { b.segments = 100 }), ""},
		"a name outside":                    {with(func(b *builtLibrary) { b.names = []uint64{1 << 40} }), ""},
		"a name without an end":             {with(func(b *builtLibrary) { b.text += "x"; b.names = []uint64{uint64(len(text))} }), ""},
		"a name that is too long":           {with(func(b *builtLibrary) { b.text = strings.Repeat("x", 300) + "\x00" }), ""},
		"too many names":                    {with(func(b *builtLibrary) { b.names = make([]uint64, 300) }), ""},
		"the table of names is not mapped":  {patched(64+2*56+2*16+8, 1, 0, 0, 0, 0, 0, 0, 0), ""},
		"a dynamic section without its end": {patched(64+56+32, 8), ""},
	} {
		lib, err := readSharedLibrary(tc.data)
		got := ""
		if err == nil {
			vendors, ok := vendorDirs(lib)
			if !ok {
				vendors = []string{"?"}
			}
			got = strings.Join(slices.Concat(lib.needed, vendors), " ")
		}
		if got != tc.want || (err == nil) == (tc.want == "") {
			t.Errorf("%s: %q, %v, want %q", name, got, err, tc.want)
		}
	}
}

// The library and the files come from the scanned host: any content gives an answer or an error, never a panic, and soon.
func FuzzSharedLibrary(f *testing.F) {
	for _, name := range []string{"rocky-9", "opensuse-tumbleweed", "debian-13"} {
		f.Add([]byte(gunzipped(f, "libpam/"+name+".so.gz")))
	}
	for _, wide := range []bool{false, true} {
		f.Add(builtLibrary{wide: wide, order: binary.BigEndian, text: "\x00libeconf.so.0\x00/usr/etc\x00/usr/etc/pam.d\x00", names: []uint64{1}, segments: 1}.bytes())
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		start := time.Now()
		if lib, err := readSharedLibrary(data); err == nil {
			dirs, ok := vendorDirs(lib)
			if ok && len(dirs) == 0 {
				t.Error("no directory, not even an empty one")
			}
		}
		if spent := time.Since(start); spent > 2*time.Second {
			t.Errorf("took %v", spent)
		}
	})
}

func FuzzLoginDefsOfLibpam(f *testing.F) {
	f.Add("UMASK 022\nENCRYPT_METHOD SHA512\n", "[x]\nUMASK \"000\" # x\nFOO\n")
	f.Add("[x\n", "UMASK\n000\n")
	f.Fuzz(func(t *testing.T, main, dropIn string) {
		start := time.Now()
		m := hostfs.NewMemFS().AddFile(loginDefsFile, main, 0o644, 0, 0).AddFile("/etc/login.defs.d/50-x.defs", dropIn, 0o644, 0, 0).
			AddFile("/usr/etc/login.defs.d/50-x.defs", main, 0o644, 0, 0)
		r := newPAMReader(t.Context(), hostfs.NewTestHost(m, nil, false))
		set, found, why := r.loginDefsKey("UMASK", func(s facts.Setting, found bool) string { return fmt.Sprint(found, s.Value) })
		if (why != "" || !found) && set != (facts.Setting{}) {
			t.Errorf("%+v, %t, %q", set, found, why)
		}
		if spent := time.Since(start); spent > 2*time.Second {
			t.Errorf("took %v", spent)
		}
	})
}
