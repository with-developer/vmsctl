package collect

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/with-developer/vmsctl/internal/hostfs"
)

func collectNFS(t *testing.T, m *hostfs.MemFS) (*NFS, bool) {
	t.Helper()
	f, err := nfsCollector{}.Collect(context.Background(), hostfs.NewTestHost(m, nil, false))
	if err != nil {
		t.Fatal(err)
	}
	return f.Value.(*NFS), f.Complete && len(f.Partial) == 0
}

func exportsConf(text string) *hostfs.MemFS {
	return hostfs.NewMemFS().AddFile(nfsExports, text, 0o644, 0, 0)
}

// The packaged /etc/exports of Ubuntu 24.04 holds only comments.
func TestNFSPackagedExports(t *testing.T) {
	t.Parallel()
	n, complete := collectNFS(t, fixtureFS(t, "ubuntu-24.04"))
	if !n.Present || !complete || len(n.Exports) != 0 {
		t.Errorf("%+v complete %v", n, complete)
	}
}

func TestNFSExports(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name, conf string
		want       []NFSExport
	}{
		{"hosts with options", "/srv/homes host1(rw,sync,no_subtree_check) host2(ro,sync)\n", []NFSExport{
			{Path: "/srv/homes", Client: "host1", Writable: true}, {Path: "/srv/homes", Client: "host2"}}},
		{"everyone", "/pub *(ro)\n", []NFSExport{{Path: "/pub", Client: "*", Everyone: true}}},
		{"every address as a network", "/a 0.0.0.0/0(rw) ::/0(ro) 0.0.0.0/0.0.0.0(ro) 10.0.0.0/8(ro)\n", []NFSExport{
			{Path: "/a", Client: "0.0.0.0/0", Everyone: true, Writable: true}, {Path: "/a", Client: "::/0", Everyone: true},
			{Path: "/a", Client: "0.0.0.0/0.0.0.0", Everyone: true}, {Path: "/a", Client: "10.0.0.0/8"}}},
		{"all_squash maps root too", "/a h1(rw,all_squash,no_root_squash)\n", []NFSExport{{Path: "/a", Client: "h1", Writable: true}}},
		{"a network", "/data 192.0.2.0/24(rw,no_root_squash)\n", []NFSExport{{Path: "/data", Client: "192.0.2.0/24", Writable: true, NoRootSquash: true}}},
		{"no client", "/pub\n", []NFSExport{{Path: "/pub", Client: "*", Everyone: true}}},
		{"only options", "/pub (rw)\n", []NFSExport{{Path: "/pub", Client: "*", Everyone: true, Writable: true}}},
		{"a space before the options", "/pub host1 (rw)\n", []NFSExport{
			{Path: "/pub", Client: "host1"}, {Path: "/pub", Client: "*", Everyone: true, Writable: true}}},
		{"kerberos and netgroups", "/srv/nfs4 gss/krb5i(rw,sync,fsid=0) @trusted(rw)\n", []NFSExport{
			{Path: "/srv/nfs4", Client: "gss/krb5i", Everyone: true, Writable: true}, {Path: "/srv/nfs4", Client: "@trusted", Writable: true}}},
		{"a wildcard host name", "/pub *.example.org(ro)\n", []NFSExport{{Path: "/pub", Client: "*.example.org"}}},
		{"a continued line", "/srv/a host1(rw) \\\n    host2(rw,no_root_squash)\n", []NFSExport{
			{Path: "/srv/a", Client: "host1", Writable: true}, {Path: "/srv/a", Client: "host2", Writable: true, NoRootSquash: true}}},
		{"a quoted path", "\"/srv/with space\" host1(ro)\n", []NFSExport{{Path: "/srv/with space", Client: "host1"}}},
		{"comments and blank lines", "# c\n\n  # indented\n/a h(ro) # not for *(rw)\n", []NFSExport{{Path: "/a", Client: "h"}}},
		{"no client but a comment", "/pub # for the lab\n", []NFSExport{{Path: "/pub", Client: "*", Everyone: true}}},
		{"a comment is not continued", "/a h(ro) # c \\\n/b\n", []NFSExport{{Path: "/a", Client: "h"}, {Path: "/b", Client: "*", Everyone: true}}},
		{"default options", "/a -rw,no_root_squash h1 h2(root_squash) h3(ro)\n/b h1(rw)\n", []NFSExport{
			{Path: "/a", Client: "h1", Writable: true, NoRootSquash: true}, {Path: "/a", Client: "h2", Writable: true},
			{Path: "/a", Client: "h3", NoRootSquash: true}, {Path: "/b", Client: "h1", Writable: true}}},
		{"default options for the clients after them", "/a h1(rw) -no_root_squash h2(rw)\n", []NFSExport{
			{Path: "/a", Client: "h1", Writable: true}, {Path: "/a", Client: "h2", Writable: true, NoRootSquash: true}}},
		{"default options without a client", "/a -rw,no_root_squash\n", []NFSExport{
			{Path: "/a", Client: "*", Everyone: true, Writable: true, NoRootSquash: true}}},
		{"default options after the last client", "/a h1(rw) -sync\n", []NFSExport{
			{Path: "/a", Client: "h1", Writable: true}, {Path: "/a", Client: "*", Everyone: true}}},
		{"the last of opposite options", "/a h1(no_root_squash,root_squash,rw,ro) h2(root_squash,no_root_squash,ro,rw)\n", []NFSExport{
			{Path: "/a", Client: "h1"}, {Path: "/a", Client: "h2", Writable: true, NoRootSquash: true}}},
		{"no_all_squash", "/a -all_squash,no_root_squash h1 h2(no_all_squash)\n", []NFSExport{
			{Path: "/a", Client: "h1"}, {Path: "/a", Client: "h2", NoRootSquash: true}}},
		{"options of one security flavor", "/a h1(sec=sys,ro,sec=krb5,rw,no_root_squash) h2(no_root_squash,sec=sys:krb5,root_squash)\n", []NFSExport{
			{Path: "/a", Client: "h1", Writable: true, NoRootSquash: true}, {Path: "/a", Client: "h2"}}},
		{"octal codes in a client", "/a \\052(rw\\054no_root_squash)\n", []NFSExport{
			{Path: "/a", Client: "*", Everyone: true, Writable: true, NoRootSquash: true}}},
		{"root squashed to root", "/a h1(rw,anonuid=0) h2(rw,anonuid=1000) h3(all_squash,anonuid=00)\n", []NFSExport{
			{Path: "/a", Client: "h1", Writable: true, AnonRoot: true}, {Path: "/a", Client: "h2", Writable: true}, {Path: "/a", Client: "h3", AnonRoot: true}}},
		{"the last anonuid", "/a -anonuid=0 h1 h2(anonuid=65534)\n/b h1(anonuid=65534,anonuid=4294967296) h2(anongid=0)\n", []NFSExport{
			{Path: "/a", Client: "h1", AnonRoot: true}, {Path: "/a", Client: "h2"}, {Path: "/b", Client: "h1", AnonRoot: true}, {Path: "/b", Client: "h2"}}},
		{"a file of Windows lines", "/a h(rw)\r\n/b h(ro)\r\n", []NFSExport{{Path: "/a", Client: "h", Writable: true}, {Path: "/b", Client: "h"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			n, complete := collectNFS(t, exportsConf(tt.conf))
			if !complete {
				t.Error("not complete")
			}
			for i := range n.Exports {
				n.Exports[i].Where = ""
			}
			if !slices.Equal(n.Exports, tt.want) {
				t.Errorf("exports\n%+v, want\n%+v", n.Exports, tt.want)
			}
		})
	}
}

// The exports are the ones that exportfs makes of the same files: testdata/nfs-exports
// has what it wrote to /var/lib/nfs/etab on real distributions (capture.sh).
func TestNFSExportsAsExportfs(t *testing.T) {
	t.Parallel()
	unescape := strings.NewReplacer(`\n`, "\n", `\r`, "\r", `\t`, "\t", `\\`, `\`)
	stops := regexp.MustCompile(`syntax error|unknown keyword|unknown flavor|bad anonuid`)
	// An etab entry lists the flags of each security flavor after its sec=.
	root := regexp.MustCompile(`,sec=[^=]*,no_root_squash,no_all_squash`)
	writable := regexp.MustCompile(`,sec=[^=]*,rw,`)
	anonRoot := regexp.MustCompile(`,anonuid=0,`)
	captured, err := os.ReadFile(filepath.Join("testdata", "nfs-exports", "exportfs.txt"))
	if err != nil {
		t.Fatal(err)
	}
	cases := strings.Split(strings.TrimPrefix(string(captured), "= "), "\n= ")
	if len(cases) < 40 {
		t.Fatalf("%d cases", len(cases))
	}
	for _, c := range cases {
		conf, result, _ := strings.Cut(c, "\n")
		t.Run(conf, func(t *testing.T) {
			n := &NFS{}
			problems := parseExports("exports", []byte(unescape.Replace(conf)), n)
			if stops.MatchString(result) && len(problems) == 0 {
				t.Errorf("no problem, but exportfs says %s", result)
			}
			got := map[string]NFSExport{}
			for _, e := range n.Exports {
				key := strings.ReplaceAll(e.Path, " ", `\040`) + " " + e.Client
				if _, ok := got[key]; !ok { // exportfs ignores the second entry for a client
					got[key] = e
				}
			}
			for line := range strings.Lines(result) {
				entry, ok := strings.CutPrefix(line, "< ")
				if !ok {
					continue
				}
				dir, rest, _ := strings.Cut(entry, "\t")
				client, opts, _ := strings.Cut(rest, "(")
				if client == "" {
					client = "*"
				}
				key := "/" + strings.TrimPrefix(dir, "/") + " " + client
				e, ok := got[key]
				if !ok {
					key = strings.TrimPrefix(key, "/") // exportfs has made a relative path absolute
					e, ok = got[key]
				}
				if !ok || e.NoRootSquash != root.MatchString(opts) || e.Writable != writable.MatchString(opts) || e.AnonRoot != anonRoot.MatchString(opts) {
					t.Errorf("%+v, want %s", e, entry)
				}
				delete(got, key)
			}
			for key, e := range got { // what exportfs refuses, it says
				if !strings.Contains(result, e.Client+"\n") && !strings.Contains(result, "unknown ") {
					t.Errorf("exportfs does not have %s", key)
				}
			}
		})
	}
}

// Of entries for the same directory and client, the first counts. Each was compared with the etab that exportfs of nfs-utils 2.6.2
// (Debian 12) and 2.5.4 (AlmaLinux 9) wrote.
func TestNFSRepeatedEntries(t *testing.T) {
	t.Parallel()
	const strong, weak = "/a 10.0.0.1(ro)\n", "/a 10.0.0.1(rw,no_root_squash)\n"
	for name, tc := range map[string]struct {
		conf, more string // /etc/exports, and a file in /etc/exports.d
		want       string // the lines of the entries that count, + for one with no_root_squash
		complete   bool
	}{
		"the first is strong":              {strong + weak, "", "/etc/exports:1", true},
		"the first is weak":                {weak + strong, "", "/etc/exports:1+", true},
		"on one line":                      {"/a 10.0.0.1(ro) 10.0.0.1(rw,no_root_squash)\n", "", "/etc/exports:1", true},
		"three times":                      {strong + weak + weak, "", "/etc/exports:1", true},
		"another client":                   {strong + "/a 10.0.0.2(rw,no_root_squash)\n", "", "/etc/exports:1 /etc/exports:2+", true},
		"another directory":                {strong + "/b 10.0.0.1(rw,no_root_squash)\n", "", "/etc/exports:1 /etc/exports:2+", true},
		"everyone, in two ways":            {"/a *(ro)\n/a (rw,no_root_squash)\n", "", "/etc/exports:1", true},
		"no client is not everyone":        {"/a\n/a *(rw,no_root_squash)\n", "", "/etc/exports:1 /etc/exports:2+", true},
		"no client twice":                  {"/a\n/a -no_root_squash\n", "", "/etc/exports:1", true},
		"a quoted path":                    {strong + "\"/a\" 10.0.0.1(rw,no_root_squash)\n", "", "/etc/exports:1", true},
		"another way to write the network": {"/a 10.0.0.0/24(ro)\n/a 10.0.0.0/255.255.255.0(rw,no_root_squash)\n", "", "/etc/exports:1 /etc/exports:2+", true},
		// exportfs takes these for the same when /a exists, and when a name is not that of a netgroup.
		"another way to write the path": {strong + "/a/ 10.0.0.1(rw,no_root_squash)\n", "", "/etc/exports:1 /etc/exports:2+", true},
		"another case":                  {"/a h1(ro)\n/a H1(rw,no_root_squash)\n", "", "/etc/exports:1 /etc/exports:2+", true},
		// exportfs ignores the entry of the second file, unless it stopped in the first.
		"in another file":                          {strong, weak, "/etc/exports:1 /etc/exports.d/x.exports:1+", true},
		"twice in the other file":                  {"", strong + weak, "/etc/exports.d/x.exports:1", true},
		"an option that is unknown":                {"/a 10.0.0.1(ro,zzz)\n" + weak, "", "/etc/exports:1", false},
		"the second has an option that is unknown": {strong + "/a 10.0.0.1(rw,no_root_squash,zzz)\n", "", "/etc/exports:1", false},
	} {
		m := exportsConf(tc.conf)
		if tc.more != "" {
			m.AddFile("/etc/exports.d/x.exports", tc.more, 0o644, 0, 0)
		}
		n, complete := collectNFS(t, m)
		var got []string
		for _, e := range n.Exports {
			where := e.Where
			if e.NoRootSquash {
				where += "+"
			}
			got = append(got, where)
		}
		if strings.Join(got, " ") != tc.want || complete != tc.complete {
			t.Errorf("%s: %q complete %v, want %q complete %v", name, got, complete, tc.want, tc.complete)
		}
	}
}

func TestNFSEveryone(t *testing.T) {
	t.Parallel()
	for client, want := range map[string]bool{
		"*": true, "**": true, "?*": true, "*?": true, "*.*": true, "*.*.*": true, "?.*": true, "???*": true,
		"[a-z]*": true, "[^.]*": true, "[]a]*": true, "*[0-9]": true, "*-*": true, "*[": true,
		"*.example.com": false, "*.com": false, "web*": false, "web?": false, "10.0.0.*": false, "*1": false,
		"[a-z]*.example.com": false, "[]a]b*": false, `\w*`: false, "h1": false, "-": false,
		"0.0.0.0/0": true, "10.0.0.1/0": true, "10.0.0.1/": true, "10.0.0.0/00": true, "0.0.0.0/0.0.0.0": true,
		"::/0": true, "[::]/0": true, "::/::": true,
		"0.0.0.0/1": true, "128.0.0.0/1": true, "64.0.0.0/7": true, "10.0.0.0/0.0.0.255": true, "0.0.0.0/254.0.0.0": true,
		"2000::/3": true, "2000::/e000::": true,
		"10.0.0.0/8": false, "10.0.0.0/255.0.0.0": false, "10.0.0.1/32": false, "10.0.0.1": false, "0.0.0.0": false,
		"fc00::/7": false, "fc00::/fe00::": false, "2001:db8::/32": false, "::1": false, "[2001:db8::1]": false,
		"10.0.0.0/x": false, "10.0.0.0/-1": false, "10.0.0.0/255.0": false, "example.com/0": false,
		"gss/krb5": true, "gss/krb5i": true, "gss/krb5p": true,
		"@hosts": false, "@*": false,
	} {
		if got := nfsEveryone(client); got != want {
			t.Errorf("%q: %v, want %v", client, got, want)
		}
	}
}

// What exportfs cannot read, or reads in a way nobody means, leaves the facts incomplete;
// the exports before it still count, and after an option that is not known the others do too.
func TestNFSExportsProblems(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("a", 2000)
	for _, tt := range []struct {
		name, conf, problem string
		exports             int
	}{
		{"an option that is not known", "/a h(rw)\n/b h(rw,no_rootsquash)\n/c h(rw)\n", ":2: an option", 3},
		{"a default option that is not known", "/a h(rw)\n/b -norootsquash h(rw)\n", ":2: an option", 2},
		{"an option in capitals", "/a h(RW)\n", ":1: an option", 1},
		{"an empty option", "/a h(rw,,sync)\n", ":1: an option", 1},
		{"a value where none is taken", "/a h(sync=1)\n", ":1: an option", 1},
		{"no value where one is taken", "/a h(fsid)\n", ":1: an option", 1},
		{"an anonuid that is a name", "/a h(anonuid=root)\n/b *(rw)\n", ":1: an anonuid", 0},
		{"an anonuid that is a hexadecimal number", "/a h1(ro) h2(anonuid=0x0)\n", ":1: an anonuid", 1},
		{"an anonuid without a value", "/a h(anonuid=)\n", ":1: an anonuid", 0},
		{"an anonuid among the options of a line", "/a -anonuid=x h\n", ":1: an anonuid", 0},
		{"a very long anonuid that is not a number", "/a h(anonuid=99999999999999999999x)\n", ":1: an anonuid", 0},
		{"a very long negative anonuid that is not a number", "/a h(anonuid=-99999999999999999999x)\n", ":1: an anonuid", 0},
		{"a flavor that is not known", "/a h(sec=krb4)\n", ":1: an option", 1},
		{"options that are not known, once for a line", "/a -x h(y) *(rw,sec=z:sys,no_root_squash)\n", ":1: an option", 2},
		{"a space in the options", "/a h(rw, no_root_squash)\n", ":1: a client", 0},
		{"options that a line ends", "/a h(rw,\\\n no_root_squash)\n", ":1: a client", 0},
		{"options that are not closed", "/a h(\n", ":1: a client", 0},
		{"text after the options", "/a h(rw)# c\n", ":1: a client", 0},
		{"a quote that is not closed", "/a h(rw)\n\"/b h(rw)\n", ":2: a path", 1},
		{"a quote in a client", "/a \"h(rw)\n/b\n", ":1: a client", 0},
		{"a long path", "/" + long + " h(rw)\n", ":1: a path", 0},
		{"a long client", "/a h(rw) " + long + "\n", ":1: a client", 1},
		{"a blank Windows line before an export", "/a h(rw)\r\n\r\n/b *(rw)\r\n", ":2: a line", 1},
		{"a relative path", "a h(rw)\n/b h(rw)\n", ":1: the path", 2},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f, err := nfsCollector{}.Collect(context.Background(), hostfs.NewTestHost(exportsConf(tt.conf), nil, false))
			if err != nil {
				t.Fatal(err)
			}
			if !f.Complete || !slices.Equal(f.Partial, []string{"exports"}) || len(f.Skipped) != 1 || !strings.HasPrefix(f.Skipped[0], nfsExports+tt.problem) {
				t.Errorf("complete %v, partial %v, skipped %q", f.Complete, f.Partial, f.Skipped)
			}
			if n := f.Value.(*NFS); len(n.Exports) != tt.exports {
				t.Errorf("exports %+v", n.Exports)
			}
		})
	}
	// Nothing is lost when only blank lines and comments follow.
	if n, complete := collectNFS(t, exportsConf("/a h(rw)\r\n\r\n# c\r\n")); !complete || len(n.Exports) != 1 {
		t.Errorf("%+v complete %v", n, complete)
	}
	// A line longer than any buffer is read to its end.
	if n, complete := collectNFS(t, exportsConf("/a"+strings.Repeat(" h(rw)", 300_000)+" *(rw)\n")); !complete || !n.Exports[len(n.Exports)-1].Everyone {
		t.Errorf("%d exports, complete %v", len(n.Exports), complete)
	}
}

func TestNFSExportsDirectoryAndProblems(t *testing.T) {
	t.Parallel()
	m := exportsConf("/a h(ro)\n").
		AddDir(nfsExportsDir, 0o755, 0, 0).
		AddFile(nfsExportsDir+"/extra.exports", "/b *(rw,no_root_squash)\n", 0o644, 0, 0).
		AddFile(nfsExportsDir+"/.hidden.exports", "/c *(rw)\n", 0o644, 0, 0). // exportfs leaves it out
		AddFile(nfsExportsDir+"/notes.txt", "/c *(rw)\n", 0o644, 0, 0)
	n, complete := collectNFS(t, m)
	if !complete || len(n.Exports) != 2 || n.Exports[1].Path != "/b" || !n.Exports[1].NoRootSquash {
		t.Errorf("%+v complete %v", n.Exports, complete)
	}
	// A line that is not an export leaves the facts incomplete: it may be an export.
	if _, complete := collectNFS(t, exportsConf("not a path *(rw)\n")); complete {
		t.Error("a line that is not an export must make the facts incomplete")
	}
	if n, complete := collectNFS(t, hostfs.NewMemFS()); n.Present || !complete {
		t.Errorf("%+v complete %v", n, complete)
	}
	// Whether there are exports at all is not certain when only the directory cannot be read.
	noDir := hostfs.NewMemFS().AddDir(nfsExportsDir, 0o755, 0, 0).SetError(nfsExportsDir, fsErrPermission)
	if f, err := (nfsCollector{}).Collect(context.Background(), hostfs.NewTestHost(noDir, nil, false)); err != nil || f.Complete {
		t.Errorf("complete %v, err %v", f.Complete, err)
	}
}

// A file that cannot be read leaves the list partial: what the other files export still counts, and can fail the check.
func TestNFSUnreadableFile(t *testing.T) {
	t.Parallel()
	extra := nfsExportsDir + "/extra.exports"
	for _, tt := range []struct {
		name    string
		m       *hostfs.MemFS
		problem string
		exports []string
	}{
		{"/etc/exports", exportsConf("/a h(ro)\n").SetError(nfsExports, fsErrPermission), nfsExports + " cannot be read (run vmsctl as root)", nil},
		{"/etc/exports, with another file", exportsConf("/a h(ro)\n").AddFile(extra, "/b *(rw)\n", 0o644, 0, 0).SetError(nfsExports, fsErrPermission), nfsExports + " cannot be read", []string{"/b"}},
		{"a file of exports.d", exportsConf("/a *(ro)\n").AddFile(extra, "/b h(rw)\n", 0o644, 0, 0).AddFile(nfsExportsDir+"/x.exports", "/c h\n", 0o644, 0, 0).SetError(extra, fsErrPermission), extra + " cannot be read", []string{"/a", "/c"}},
		{"an error of another kind", exportsConf("/a *(ro)\n").AddFile(extra, "", 0o644, 0, 0).SetError(extra, errors.New("input/output error")), extra, []string{"/a"}},
		{"a link to a file that cannot be looked at", exportsConf("/a *(ro)\n").AddSymlink(extra, "/srv/private/x").AddFile("/srv/private/x", "/b *(rw)\n", 0o644, 0, 0).SetError("/srv/private/x", fsErrPermission), extra + " cannot be read (run vmsctl as root)", []string{"/a"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f, err := nfsCollector{}.Collect(context.Background(), hostfs.NewTestHost(tt.m, nil, false))
			if err != nil {
				t.Fatal(err)
			}
			if !f.Complete || !slices.Equal(f.Partial, []string{"exports"}) || len(f.Skipped) != 1 || !strings.Contains(f.Skipped[0], tt.problem) {
				t.Errorf("complete %v, partial %v, skipped %q", f.Complete, f.Partial, f.Skipped)
			}
			n := f.Value.(*NFS)
			var paths []string
			for _, e := range n.Exports {
				paths = append(paths, e.Path)
			}
			if !n.Present || !slices.Equal(paths, tt.exports) {
				t.Errorf("present %v, exports %v, want %v", n.Present, paths, tt.exports)
			}
		})
	}
	// A link that leads nowhere is no file.
	if n, complete := collectNFS(t, exportsConf("/a h\n").AddSymlink(extra, "/nowhere")); !complete || len(n.Exports) != 1 {
		t.Errorf("%+v complete %v", n, complete)
	}
}

func FuzzNFSExports(f *testing.F) {
	f.Add([]byte("/srv h1(rw) \\\n h2(ro,no_root_squash)\n\"/a b\" *(ro)\n"))
	f.Add([]byte("\"unterminated\n"))
	f.Add([]byte("/a -sec=sys:krb5,no_root_squash h1(ro) [a-]*(rw) 10.0.0.0/0.0.0.255 # c\n\\057b \\052()\r\n"))
	f.Fuzz(func(_ *testing.T, data []byte) {
		_, _ = nfsCollector{}.Collect(context.Background(), hostfs.NewTestHost(exportsConf(string(data)), nil, false))
	})
}
