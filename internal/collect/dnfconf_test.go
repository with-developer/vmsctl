package collect

import (
	"context"
	"io/fs"
	"maps"
	"strings"
	"testing"

	"github.com/with-developer/vmsctl/internal/facts"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

// networkHost is the fixture of Rocky Linux 9 with changes, as logsTimeHost has them.
func networkHost(t testing.TB, changes map[string]string) *hostfs.MemFS {
	t.Helper()
	files := loadTree(t, "network/rocky-9")
	for _, name := range []string{"/dev/null", "/usr/bin/dnf", nmProgram, "/usr/sbin/firewalld"} {
		files[name] = ""
	}
	maps.Copy(files, changes)
	m := hostfs.NewMemFS()
	for name, content := range files {
		if target, ok := strings.CutPrefix(content, "\x00"); !ok {
			m.AddFile(name, content, 0o644, 0, 0)
		} else if target != "" {
			m.AddSymlink(name, target)
		}
	}
	return m
}

func one(name, text string) map[string]string { return map[string]string{name: text} }

const notDNF = facts.InvalidPrefix + "not a boolean, so dnf passes over the line"

// What dnf 4.14 of Rocky Linux 9 took the same lines for.
func TestDNFSettings(t *testing.T) {
	t.Parallel()
	const at = " | /etc/dnf/dnf.conf:"
	for _, tt := range []struct{ name, conf, key, want string }{
		{"on", "[main]\ngpgcheck=1\n", "gpgcheck", "yes" + at + "2"},
		{"blanks and case of the value", "[main]\ngpgcheck = TRUE\n", "gpgcheck", "yes" + at + "2"},
		{"on, in quotes", "[main]\ngpgcheck=\"On\"\n", "gpgcheck", "yes" + at + "2"},
		{"off", "[main]\ngpgcheck=no\n", "gpgcheck", "no" + at + "2"},
		{"the last line counts", "[main]\ngpgcheck=1\ngpgcheck=0\n", "gpgcheck", "no" + at + "3"},
		{"a section that is there again", "[main]\ngpgcheck=1\n[x]\nname=x\n[main]\ngpgcheck=0\n", "gpgcheck", "no" + at + "6"},
		{"a comment", "[main]\n#gpgcheck=1\n", "gpgcheck", " | no line in [main] of /etc/dnf/dnf.conf sets gpgcheck"},
		{"a comment after the value", "[main]\ngpgcheck=1 # hunter2\n", "gpgcheck", notDNF + at + "2"},
		{"no value", "[main]\ngpgcheck=\n", "gpgcheck", notDNF + at + "2"},
		{"another number", "[main]\ngpgcheck=2\n", "gpgcheck", notDNF + at + "2"},
		{"the name has a case", "[main]\nGPGcheck=1\n", "gpgcheck", " | no line in [main] of /etc/dnf/dnf.conf sets gpgcheck"},
		{"another section", "[main]\n[x]\nlocalpkg_gpgcheck=1\n", "localpkg_gpgcheck", " | no line in [main] of /etc/dnf/dnf.conf sets localpkg_gpgcheck"},
		{"secrets", "[main]\nproxy=http://u:hunter2@proxy.example\nproxy_username=hunter2\nproxy_password=hunter2\ngpgcheck=1\n", "gpgcheck", "yes" + at + "5"},
	} {
		d, f := collectOf[DNF](t, dnfCollector{}, networkHost(t, one(dnfConf, tt.conf)), false)
		if got := said(f, "settings", tt.key, d.Settings); got != tt.want || !d.Present {
			t.Errorf("%s: %q, want %q", tt.name, got, tt.want)
		}
		noHunter2(t, f)
	}
	d, f := collectOf[DNF](t, dnfCollector{}, networkHost(t, one(dnfConf, "\x00")), false)
	if !d.Present || said(f, "settings", "gpgcheck", d.Settings) != " | no line in [main] of /etc/dnf/dnf.conf sets gpgcheck" {
		t.Errorf("no dnf.conf: %+v", f)
	}
	if d, f := collectOf[DNF](t, dnfCollector{}, hostfs.NewMemFS(), false); d.Present || !f.Complete {
		t.Errorf("no dnf: %+v", f)
	}
	for name, m := range map[string]*hostfs.MemFS{
		"a line that is none":    networkHost(t, one(dnfConf, "[main]\ngpgcheck=1\nhunter2\n")),
		"a line before":          networkHost(t, one(dnfConf, "hunter2=1\n[main]\ngpgcheck=1\n")),
		"a blank that dnf keeps": networkHost(t, one(dnfConf, "[main]\ngpgcheck=1\f\n")),
		"unreadable":             networkHost(t, nil).SetError(dnfConf, fs.ErrPermission),
	} {
		if _, err := (dnfCollector{}).Collect(context.Background(), hostfs.NewTestHost(m, nil, false)); err == nil || strings.Contains(err.Error(), "hunter2") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func repositories(d *DNF) string {
	var out []string
	for _, r := range d.Repositories {
		out = append(out, r.ID+"="+r.GPGCheck+" "+r.Source)
	}
	return strings.Join(out, ", ")
}

func TestDNFRepositories(t *testing.T) {
	t.Parallel()
	const (
		file = "/etc/yum.repos.d/x.repo"
		at   = " " + file + ":"
	)
	none := map[string]string{"/etc/yum.repos.d/rocky.repo": "\x00", "/etc/yum.repos.d/rocky-extras.repo": "\x00"}
	for _, tt := range []struct {
		name          string
		files         map[string]string
		want, partial string
	}{
		{"on", one(file, "[a]\nbaseurl=https://u:hunter2@x.example/\nusername=hunter2\npassword=hunter2\ngpgcheck=1\n"), "a=yes" + at + "5", ""},
		{"off, and not in use", one(file, "[a]\nenabled=0\ngpgcheck=0\n"), "a=no" + at + "3", ""},
		{"without a line", one(file, "[a]\nenabled=1\n"), "a= " + file, ""},
		{"a variable, which can be anything", one(file, "[a]\ngpgcheck=$hunter2\n"), "a=" + notDNF + at + "2", ""},
		{"two repositories, main in a file of repositories", one(file, "[b]\ngpgcheck=1\n[main]\ngpgcheck=0\n[a]\ngpgcheck=0\n"), "a=no" + at + "6, b=yes" + at + "2", ""},
		{"in two files", map[string]string{file: "[a]\ngpgcheck=1\n", "/etc/yum.repos.d/y.repo": "[a]\ngpgcheck=0\n"}, "a=yes" + at + "2, a=no /etc/yum.repos.d/y.repo:2", ""},
		{"in dnf.conf", one(dnfConf, "[main]\n[a]\ngpgcheck=0\n"), "a=no /etc/dnf/dnf.conf:3", ""},
		{"other files", map[string]string{"/etc/yum.repos.d/.x.repo": "[a]\n", "/etc/yum.repos.d/x.repo.rpmnew": "[a]\n", "/etc/dnf/dnf.conf.d/x.conf": "[a]\n"}, "", ""},
		{"the other directories", map[string]string{"/etc/yum/repos.d/x.repo": "[a]\ngpgcheck=1\n", "/etc/distro.repos.d/x.repo": "[b]\ngpgcheck=1\n"}, "a=yes /etc/yum/repos.d/x.repo:2, b=yes /etc/distro.repos.d/x.repo:2", ""},
		{"reposdir", map[string]string{dnfConf: "[main]\nreposdir=/srv/a, /srv/b\n", file: "[x]\n", "/srv/b/y.repo": "[y]\ngpgcheck=1\n"}, "y=yes /srv/b/y.repo:2", ""},
		{"reposdir in quotes", map[string]string{dnfConf: "[main]\nreposdir='/srv/b'\n", file: "[x]\n", "/srv/b/y.repo": "[y]\ngpgcheck=1\n"}, "y=yes /srv/b/y.repo:2", ""},
		{"reposdir with quotes inside", map[string]string{dnfConf: "[main]\nreposdir='/srv/b','/srv/hunter2'\n", file: "[x]\n"}, "", "/etc/dnf/dnf.conf:2: reposdir has a value that is not followed"},
		{"a blank that dnf keeps", one(file, "[x]\ngpgcheck=1\v\n"), "", file + " has a vertical tab or a form feed, which dnf takes for a part of a value"},
		{"reposdir with a pattern", map[string]string{dnfConf: "[main]\nreposdir=/srv/hunter2*\n", file: "[x]\n"}, "", "/etc/dnf/dnf.conf:2: reposdir has a value that is not followed"},
		{"a file with a line that is none", one(file, "[a]\nhunter2\n"), "", file + " has a line that dnf does not take, so dnf passes over the file"},
		{"a name with a blank", one(file, "[a hunter2]\ngpgcheck=1\n"), "=yes" + at + "2", ""},
		{"a name with a variable", one(file, "[a-$releasever]\ngpgcheck=1\n"), "a-$releasever=yes" + at + "2", ""},
	} {
		files := maps.Clone(none)
		maps.Copy(files, tt.files)
		d, f := collectOf[DNF](t, dnfCollector{}, networkHost(t, files), false)
		if got := repositories(d); got != tt.want {
			t.Errorf("%s: %q, want %q", tt.name, got, tt.want)
		}
		if got := strings.Join(f.Skipped, "; "); got != tt.partial || (strings.Join(f.Partial, " ") == "repositories") != (tt.partial != "") {
			t.Errorf("%s: skipped %q (partial %v), want %q", tt.name, got, f.Partial, tt.partial)
		}
		noHunter2(t, f)
	}
	d, f := collectOf[DNF](t, dnfCollector{}, networkHost(t, nil), false)
	if len(d.Repositories) < 10 || len(f.Partial) > 0 {
		t.Errorf("Rocky Linux 9: %+v", f)
	}
	for _, r := range d.Repositories {
		if r.GPGCheck != "yes" || r.ID == "" {
			t.Errorf("Rocky Linux 9: %+v", r)
		}
	}
	for _, name := range []string{"/etc/yum.repos.d", "/etc/yum.repos.d/rocky.repo"} {
		if _, f := collectOf[DNF](t, dnfCollector{}, networkHost(t, nil).SetError(name, fs.ErrPermission), false); len(f.Partial) != 1 {
			t.Errorf("%s cannot be read: %+v", name, f)
		}
	}
	many := map[string]string{}
	for i := range dnfMaxRepoFiles + 1 {
		many["/etc/yum.repos.d/"+strings.Repeat("a", i%200+1)+string(rune('a'+i/200))+".repo"] = ""
	}
	if _, f := collectOf[DNF](t, dnfCollector{}, networkHost(t, many), false); len(f.Partial) != 1 {
		t.Errorf("many files: %+v", f)
	}
}

func FuzzDNFConf(f *testing.F) {
	f.Add([]byte("[main]\ngpgcheck=1\nreposdir=/etc/yum.repos.d,/x\n[a]\ngpgcheck = \"yes\"\n"))
	fuzzCollector(f, dnfCollector{}, dnfConf, "network/rocky-9")
}

func FuzzDNFRepositories(f *testing.F) {
	f.Add([]byte("[a$b]\ngpgcheck=$x\n continued\n[a$b]\n"))
	fuzzCollector(f, dnfCollector{}, "/etc/yum.repos.d/rocky.repo", "network/rocky-9")
}

// What `NetworkManager --print-config` of 1.54 showed for the same files.
func TestNetworkManagerDNS(t *testing.T) {
	t.Parallel()
	const (
		nothing = " | no line in [main] of /etc/NetworkManager/NetworkManager.conf or its drop-ins sets dns"
		etc     = nmDir + "/conf.d/"
		run     = "/run/NetworkManager/conf.d/"
		usr     = "/usr/lib/NetworkManager/conf.d/"
		unit    = "/etc/systemd/system/NetworkManager.service.d/x.conf"
		refused = " has a line that NetworkManager does not take, so it does not start"
		dnsNone = "[main]\ndns=none\n"
	)
	for _, tt := range []struct {
		name  string
		files map[string]string
		want  string
	}{
		{"stock", nil, nothing},
		{"set", one(nmConf, dnsNone), "none | " + nmConf + ":2"},
		{"the file of the old name", map[string]string{nmConf: dnsNone, nmDir + "/nm-system-settings.conf": ""}, "? " + nmDir + "/nm-system-settings.conf is there, which NetworkManager reads in place of " + nmConf},
		{"blanks", one(nmConf, " [main]\n  dns =  default  \n"), "default | " + nmConf + ":2"},
		{"the last line counts, also of a section that is there again", one(nmConf, dnsNone+"[x]\ndns=default\n[main]\ndns=systemd-resolved\n"), "systemd-resolved | " + nmConf + ":6"},
		{"another section", one(nmConf, "[global]\ndns=none\n"), nothing},
		{"a case", one(nmConf, "[main]\nDNS=none\n"), nothing},
		{"a comment", one(nmConf, "[main]\n#dns=none\n"), nothing},
		{"a comment after the value", one(nmConf, "[main]\ndns=none # hunter2\n"), facts.InvalidPrefix + "a word that NetworkManager does not know | " + nmConf + ":2"},
		{"no value", one(nmConf, "[main]\ndns=\n"), facts.InvalidPrefix + "a word that NetworkManager does not know | " + nmConf + ":2"},
		{"a drop-in of /etc after the file", map[string]string{nmConf: dnsNone, etc + "a.conf": "[main]\ndns=default\n"}, "default | " + etc + "a.conf:2"},
		{"a drop-in of /usr before it", map[string]string{nmConf: dnsNone, usr + "a.conf": "[main]\ndns=default\n"}, "none | " + nmConf + ":2"},
		{"a drop-in of /run after that of /usr", map[string]string{run + "a.conf": dnsNone, usr + "z.conf": "[main]\ndns=default\n"}, "none | " + run + "a.conf:2"},
		{"the last name of a directory", map[string]string{etc + "b.conf": dnsNone, etc + "a.conf": "[main]\ndns=default\n"}, "none | " + etc + "b.conf:2"},
		{"a file that hides another", map[string]string{usr + "a.conf": dnsNone, etc + "a.conf": "\n"}, nothing},
		{"a hidden file", one(etc+".a.conf", dnsNone), "none | " + etc + ".a.conf:2"},
		{"another ending", one(etc+"a.conf.bak", dnsNone), nothing},
		{"a condition", one(etc+"a.conf", dnsNone+"[.config]\nenable=nm-version-min:99\n"), "? " + etc + "a.conf:2: whether the file counts depends on its section [.config], which is not followed"},
		{"a condition in the main file, which counts always", one(nmConf, dnsNone+"[.config]\nenable=no\n"), "none | " + nmConf + ":2"},
		{"a condition in a file about something else", one(etc+"a.conf", "[.config]\nenable=no\n[logging]\nlevel=INFO\n"), nothing},
		{"a change of the list", one(etc+"a.conf", "[main]\ndns+=none\n"), "? " + etc + "a.conf:2: a change of dns that is not followed"},
		{"set over D-Bus", one(nmIntern, "[main]\ndns=default\n"), "? " + nmIntern + " can change dns, which is not followed"},
		{"set over D-Bus, something else", one(nmIntern, "[main]\nx=default\n"), nothing},
		{"a line that is none", one(nmConf, "[main]\nhunter2\n"), "? " + nmConf + refused},
		{"a line before a section", one(nmConf, "hunter2=1\n"), "? " + nmConf + refused},
		{"a section without its end", one(nmConf, "[main\ndns=none\n"), "? " + nmConf + refused},
		{"another file on the command line", map[string]string{nmConf: dnsNone, unit: "[Service]\nExecStart=\nExecStart=/usr/sbin/NetworkManager --no-daemon --config=/srv/hunter2\n"}, "? NetworkManager is started by NetworkManager.service in a way that vmsctl cannot follow, and may read other settings than those of " + nmConf + " (" + unit + ":3)"},
		{"a file mounted over it", map[string]string{nmConf: dnsNone, unit: "[Service]\nBindReadOnlyPaths=/srv/hunter2:" + nmConf + "\n"}, "? NetworkManager.service can give NetworkManager another " + nmConf + " than that of the host (" + unit + ":2)"},
	} {
		n, f := collectOf[NetworkManager](t, networkManagerCollector{}, networkHost(t, tt.files), false)
		if got := said(f, "settings", "dns", n.Settings); got != tt.want || !n.Present {
			t.Errorf("%s: %q, want %q", tt.name, got, tt.want)
		}
		noHunter2(t, f)
	}
	for _, name := range []string{nmConf, nmDir + "/conf.d", usr + "a.conf"} {
		m := networkHost(t, one(usr+"a.conf", "")).AddFile(etc+"z.conf", "", 0o644, 0, 0).SetError(name, fs.ErrPermission)
		if _, f := collectOf[NetworkManager](t, networkManagerCollector{}, m, false); len(f.Unknown) != 1 {
			t.Errorf("%s cannot be read: %+v", name, f)
		}
	}
	// `NetworkManager --print-config` 1.54 ends with "Not a regular file" there.
	m := networkHost(t, one(nmConf, dnsNone)).AddSpecial("/dev/zero", fs.ModeDevice|fs.ModeCharDevice, 0o666, 0, 0).AddSymlink(etc+"a.conf", "/dev/zero")
	if _, f := collectOf[NetworkManager](t, networkManagerCollector{}, m, false); len(f.Unknown) != 1 || !strings.Contains(f.Skipped[0], "not a regular file") {
		t.Errorf("a link to a device: %+v", f)
	}
	if n, f := collectOf[NetworkManager](t, networkManagerCollector{}, networkHost(t, one(nmProgram, "\x00")), false); n.Present || len(f.Unknown) > 0 {
		t.Errorf("not installed: %+v", f)
	}
}

func FuzzNetworkManagerConf(f *testing.F) {
	f.Add([]byte("[main]\ndns=none\ndns+=x\n[.config]\n[main]\n"))
	fuzzCollector(f, networkManagerCollector{}, nmConf, "network/rocky-9")
}

func TestFirewalldBackend(t *testing.T) {
	t.Parallel()
	const unit = "/etc/systemd/system/firewalld.service.d/x.conf"
	stock := loadTree(t, "firewall/rocky-9")
	conf := func(text string) map[string]string { return one(firewalldConf, text) }
	with := func(name, text string) map[string]string {
		return map[string]string{firewalldConf: "FirewallBackend=nftables\n", name: text}
	}
	const other = "? firewalld is started by firewalld.service in a way that vmsctl cannot follow, and may read other settings than those of " + firewalldConf + " ("
	for _, tt := range []struct {
		name  string
		files map[string]string
		want  string
	}{
		{"stock", nil, "nftables | " + firewalldConf + ":72"},
		{"iptables", conf("FirewallBackend=iptables\n"), "iptables | " + firewalldConf + ":1"},
		{"the first counts", conf("FirewallBackend=nftables\nFirewallBackend=iptables\n"), "nftables | " + firewalldConf + ":1"},
		{"a comment", conf("#FirewallBackend=nftables\n"), " | " + firewalldConf},
		{"another word", conf("FirewallBackend=hunter2\n"), facts.InvalidPrefix + "neither nftables nor iptables | " + firewalldConf + ":1"},
		{"no arguments file", with("/etc/sysconfig/firewalld", "\x00"), "nftables | " + firewalldConf + ":1"},
		{"debug", with("/etc/sysconfig/firewalld", "FIREWALLD_ARGS=--debug\n"), "nftables | " + firewalldConf + ":1"},
		{"debug with a number", with("/etc/sysconfig/firewalld", "FIREWALLD_ARGS=--debug=2\n"), "nftables | " + firewalldConf + ":1"},
		{"lines of Windows", conf("FirewallBackend=iptables\r\n"), "iptables | " + firewalldConf + ":1"},
		{"another end of a line", conf("#\rFirewallBackend=iptables\nFirewallBackend=nftables\n"), "? " + firewalldConf + " has a control character, where firewalld may see the end of a line or a blank"},
		{"another configuration", with("/etc/sysconfig/firewalld", "FIREWALLD_ARGS=--system-config=/srv/hunter2\n"), other + "/usr/lib/systemd/system/firewalld.service:13)"},
		{"another command", with(unit, "[Service]\nExecStart=\nExecStart=/srv/firewalld.sh hunter2\n"), other + unit + ":3)"},
	} {
		files := maps.Clone(stock)
		maps.Copy(files, tt.files)
		w, f := collectOf[Firewall](t, firewallCollector{}, networkHost(t, files), false)
		if got := said(f, "firewalld.settings", "FirewallBackend", w.Firewalld.Settings); got != tt.want {
			t.Errorf("%s: %q, want %q", tt.name, got, tt.want)
		}
		noHunter2(t, f)
	}
	w, f := collectOf[Firewall](t, firewallCollector{}, networkHost(t, nil).SetError(firewalldConf, fs.ErrPermission), false)
	if got := said(f, "firewalld.settings", "FirewallBackend", w.Firewalld.Settings); !strings.HasPrefix(got, "? ") {
		t.Errorf("unreadable: %q", got)
	}
	if w, f := collectOf[Firewall](t, firewallCollector{}, hostfs.NewMemFS(), false); len(w.Firewalld.Settings)+len(f.Unknown) > 0 {
		t.Errorf("not installed: %+v", f)
	}
}
