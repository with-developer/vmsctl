package collect

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

func collectBind(t *testing.T, m *hostfs.MemFS) (*Bind, bool) {
	t.Helper()
	f, err := bindCollector{}.Collect(context.Background(), hostfs.NewTestHost(m, nil, false))
	if err != nil {
		t.Fatal(err)
	}
	return f.Value.(*Bind), f.Complete && len(f.Partial) == 0
}

// The packaged configurations of Ubuntu 24.04 (bind9) and Rocky Linux 9 (bind).
func TestBindDistributionDefaults(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"ubuntu-24.04", "rocky-9"} {
		t.Run(name, func(t *testing.T) {
			b, complete := collectBind(t, fixtureFS(t, name))
			if !b.Present || !complete || len(b.Zones) < 4 {
				t.Fatalf("present %v, complete %v, zones %+v", b.Present, complete, b.Zones)
			}
			for _, z := range b.Zones {
				// Every packaged zone is one for the host itself, and takes BIND's defaults.
				if !z.Local || z.Transfer != "any" || z.Update != "none" {
					t.Errorf("zone %+v", z)
				}
			}
		})
	}
}

func TestBindFactsHoldNoSecret(t *testing.T) {
	t.Parallel()
	m := hostfs.NewMemFS().AddFile("/etc/named.conf", `key "k" { secret "Sup3r-Secret-Tsig=="; };
zone "example.org" { type master; allow-update { key k; }; };`, 0o644, 0, 0)
	b, _ := collectBind(t, m)
	if len(b.Zones) != 1 || b.Zones[0].Update != "restricted" {
		t.Fatalf("%+v", b.Zones)
	}
}

func TestBindIncompleteAndAbsent(t *testing.T) {
	t.Parallel()
	if b, complete := collectBind(t, hostfs.NewMemFS()); b.Present || !complete {
		t.Errorf("%+v complete %v", b, complete)
	}
	m := hostfs.NewMemFS().AddFile("/etc/named.conf", `include "/etc/named.missing"; zone "a" { type master; };`, 0o644, 0, 0)
	if _, complete := collectBind(t, m); complete {
		t.Error("a missing include must make the facts incomplete")
	}
	m = hostfs.NewMemFS().AddFile("/etc/named.conf", "zone", 0o644, 0, 0).SetError("/etc/named.conf", fsErrPermission)
	if _, err := (bindCollector{}).Collect(context.Background(), hostfs.NewTestHost(m, nil, false)); err == nil || !strings.Contains(err.Error(), "run vmsctl as root") {
		t.Errorf("err = %v", err)
	}
}

const (
	// closedBind lets nobody in, openBind lets everybody transfer and update a zone, plainBind sets nothing, and patternBind includes the
	// files that a pattern matches.
	closedBind  = "options { allow-transfer { none; }; };\nzone \"corp.test\" { type master; file \"corp\"; };\n"
	openBind    = "options { allow-transfer { any; }; allow-update { any; }; };\nzone \"corp.test\" { type master; file \"corp\"; };\n"
	patternBind = "include \"/etc/bind/zones.d/*.conf\";\n"
	plainBind   = "zone \"corp.test\" { type master; file \"corp\"; };\n"
)

// bindHost is a captured distribution with BIND, whose usual named.conf is text. startNamed starts its unit; OpenRC does so already.
func bindHost(t *testing.T, distro, text string) *hostfs.MemFS {
	t.Helper()
	m := fixtureFS(t, "bind/"+distro).AddFile("/usr/sbin/named", "\x7fELF", 0o755, 0, 0)
	usual := "/etc/named.conf"
	if _, err := m.ReadDir("/etc/bind"); err == nil {
		usual = "/etc/bind/named.conf"
	}
	if text != "" {
		m.AddFile(usual, text, 0o640, 0, 0)
	}
	if script, err := m.ReadFile("/etc/init.d/named"); err == nil {
		m.AddFile("/etc/init.d/named", string(script), 0o755, 0, 0)
	}
	if _, err := m.Stat("/usr/lib/systemd/system/named.service"); err == nil {
		m.AddSymlink("/lib", "usr/lib")
	}
	return m
}

func startNamed(m *hostfs.MemFS) {
	m.AddSymlink("/etc/systemd/system/multi-user.target.wants/named.service", "/usr/lib/systemd/system/named.service")
}

// The verdicts of both checks for the ways to start BIND with another file. Each was tried on the distribution, with a transfer and an
// update of a client without a key.
func TestBindStartVerdicts(t *testing.T) {
	t.Parallel()
	const instance = "[Service]\nExecStart=/usr/sbin/named -f -u bind -c /etc/bind/%i.conf\n"
	tests := []struct {
		name, distro, usual string
		change              func(*hostfs.MemFS)
		transfer, update    engine.Status
		other               bool // named.service does not start
	}{
		{"as installed, Debian 12", "debian-12", "", nil, "PASS", "PASS", false},
		{"as installed, Debian 13", "debian-13", "", nil, "PASS", "PASS", false},
		{"as installed, Ubuntu 22.04", "ubuntu-22.04", "", nil, "PASS", "PASS", false},
		{"as installed, Ubuntu 24.04", "ubuntu-24.04", "", nil, "PASS", "PASS", false},
		{"as installed, Rocky Linux 9", "rocky-9", "", nil, "PASS", "PASS", false},
		{"as installed, CentOS 7", "centos-7", "", nil, "PASS", "PASS", false},

		{"no allow-transfer, BIND 9.18", "debian-12", plainBind, nil, "FAIL", "PASS", false},
		{"no allow-transfer, BIND 9.18 of Ubuntu", "ubuntu-24.04", plainBind, nil, "FAIL", "PASS", false},
		{"no allow-transfer, BIND 9.16", "rocky-9", plainBind, nil, "FAIL", "PASS", false},
		{"no allow-transfer, BIND 9.11", "centos-7", plainBind, nil, "FAIL", "PASS", false},
		{"no allow-transfer, BIND 9.20", "debian-13", plainBind, nil, "PASS", "PASS", false},
		{"no allow-transfer, BIND 9.20 of Alpine", "alpine-3.22", plainBind, nil, "PASS", "PASS", false},
		{"any, BIND 9.20", "debian-13", openBind, nil, "FAIL", "FAIL", false},
		{"every address, with blanks around the slash", "debian-12", "zone corp.test { type primary; allow-transfer { 0.0.0.0 / 0; }; allow-update { :: / 0; }; };", nil, "FAIL", "FAIL", false},
		{"a list that named does not take", "debian-12", "zone corp.test { type primary; allow-transfer { 10.0.0.1 any; }; allow-update { !!any; }; };", nil, "ERROR", "ERROR", false},
		{"no allow-transfer, a version that is not known", "debian-13", plainBind, func(m *hostfs.MemFS) {
			m.AddFile("/var/lib/dpkg/status", "", 0o644, 0, 0)
		}, "FAIL", "PASS", false},
		{"no allow-transfer, and another BIND than that of the package", "debian-13", closedBind, func(m *hostfs.MemFS) {
			m.AddFile("/usr/local/sbin/named", "\x7fELF2", 0o755, 0, 0).AddFile("/etc/named-own.conf", plainBind, 0o644, 0, 0)
			enable(m, "dns.service", "[Service]\nExecStart=/usr/local/sbin/named -f -c /etc/named-own.conf\n")
		}, "FAIL", "PASS", false},
		{"the same file for a BIND of 9.20 and for one of another version", "debian-13", plainBind, func(m *hostfs.MemFS) {
			m.AddFile("/usr/local/sbin/named", "\x7fELF2", 0o755, 0, 0)
			enable(m, "zz.service", "[Service]\nExecStart=/usr/local/sbin/named -f -c /etc/bind/named.conf\n")
		}, "FAIL", "PASS", false},

		{"no allow-transfer, and the program is a link to another BIND", "debian-13", plainBind, func(m *hostfs.MemFS) {
			m.AddSymlink("/usr/sbin/named", "/opt/bind/sbin/named").AddFile("/opt/bind/sbin/named", "\x7fELF2", 0o755, 0, 0)
		}, "FAIL", "PASS", false},

		{"an open zone in a file that a pattern matches, BIND 9.18", "debian-12", patternBind, zoneFiles, "FAIL", "FAIL", false},
		{"an open zone in a file that a pattern matches, BIND 9.20", "debian-13", patternBind, zoneFiles, "FAIL", "FAIL", false},
		{"an open zone in a file that a pattern matches, BIND 9.20 of Alpine", "alpine-3.22", patternBind, zoneFiles, "FAIL", "FAIL", false},
		{"a pattern that matches safe zones", "ubuntu-22.04", closedBind + patternBind, func(m *hostfs.MemFS) {
			m.AddFile("/etc/bind/zones.d/a.conf", "zone \"a.test\" { type master; file \"a\"; };\n", 0o644, 0, 0)
		}, "PASS", "PASS", false},
		{"a pattern, and a BIND that takes none", "rocky-9", patternBind, zoneFiles, "ERROR", "ERROR", false}, // it does not start
		{"a pattern, and a version that is not known", "debian-12", patternBind, func(m *hostfs.MemFS) {
			zoneFiles(m)
			m.AddFile("/var/lib/dpkg/status", "", 0o644, 0, 0)
		}, "ERROR", "ERROR", false},
		{"a pattern that matches a file of keys in a directory of its own", "debian-12", closedBind + "include \"/etc/bind/keys/*.key\";\n", func(m *hostfs.MemFS) {
			m.AddFile("/etc/bind/keys/xfer.key", "key xfer { algorithm hmac-sha256; secret \"PLANTED==\"; };\n", 0o640, 0, 0)
		}, "ERROR", "ERROR", false},

		{"OPTIONS of /etc/default/named", "debian-12", closedBind, func(m *hostfs.MemFS) {
			m.AddFile("/etc/default/named", "RESOLVCONF=no\nOPTIONS=\"-u bind -c /etc/bind/site.conf\"\n", 0o644, 0, 0).AddFile("/etc/bind/site.conf", openBind, 0o644, 0, 0)
		}, "FAIL", "FAIL", false},
		{"OPTIONS names a safe file, and the usual one is open", "ubuntu-22.04", openBind, func(m *hostfs.MemFS) {
			m.AddFile("/etc/default/named", "OPTIONS=\"-u bind -c/etc/bind/site.conf\"\n", 0o644, 0, 0).AddFile("/etc/bind/site.conf", closedBind, 0o644, 0, 0)
		}, "PASS", "PASS", false},
		{"OPTIONS names a file that is not there", "debian-12", closedBind, func(m *hostfs.MemFS) {
			m.AddFile("/etc/default/named", "OPTIONS=\"-u bind -c /etc/bind/site.conf\"\n", 0o644, 0, 0)
		}, "ERROR", "ERROR", false},
		{"NAMEDCONF of /etc/sysconfig/named", "rocky-9", closedBind, func(m *hostfs.MemFS) {
			m.AddFile("/etc/sysconfig/named", "NAMEDCONF=/etc/named/site.conf\n", 0o644, 0, 0).AddFile("/etc/named/site.conf", openBind, 0o640, 0, 0)
		}, "FAIL", "FAIL", false},
		{"NAMEDCONF on CentOS 7", "centos-7", closedBind, func(m *hostfs.MemFS) {
			m.AddFile("/etc/sysconfig/named", "NAMEDCONF=\"/etc/named/site.conf\"\n", 0o644, 0, 0).AddFile("/etc/named/site.conf", openBind, 0o640, 0, 0)
		}, "FAIL", "FAIL", false},
		{"a drop-in", "ubuntu-24.04", closedBind, func(m *hostfs.MemFS) {
			m.AddFile("/etc/systemd/system/named.service.d/file.conf", "[Service]\nExecStart=\nExecStart=/usr/sbin/named -f -u bind -c /srv/dns/named.conf\n", 0o644, 0, 0).AddFile("/srv/dns/named.conf", openBind, 0o644, 0, 0)
		}, "FAIL", "FAIL", false},
		{"an option that is not known", "debian-12", closedBind, func(m *hostfs.MemFS) {
			m.AddFile("/etc/default/named", "OPTIONS=\"-u bind -Z\"\n", 0o644, 0, 0)
		}, "ERROR", "ERROR", false},
		{"a file tree of its own", "debian-12", closedBind, func(m *hostfs.MemFS) {
			m.AddFile("/etc/systemd/system/named.service.d/root.conf", "[Service]\nRootDirectory=/srv/dns\n", 0o644, 0, 0)
		}, "ERROR", "ERROR", false},
		{"a second instance", "debian-12", closedBind, func(m *hostfs.MemFS) {
			m.AddFile("/etc/systemd/system/named@.service", instance, 0o644, 0, 0).AddSymlink("/etc/systemd/system/multi-user.target.wants/named@internal.service", "/etc/systemd/system/named@.service").
				AddFile("/etc/bind/internal.conf", openBind, 0o644, 0, 0)
		}, "FAIL", "FAIL", false},
		{"a second instance whose file is missing", "debian-12", closedBind, func(m *hostfs.MemFS) {
			m.AddFile("/etc/systemd/system/named@.service", instance, 0o644, 0, 0).AddSymlink("/etc/systemd/system/multi-user.target.wants/named@internal.service", "/etc/systemd/system/named@.service")
		}, "ERROR", "ERROR", false},
		{"another service, through a link to named", "debian-12", closedBind, func(m *hostfs.MemFS) {
			m.AddSymlink("/usr/local/bin/dns-server", "/usr/sbin/named").AddFile("/srv/dns.conf", openBind, 0o644, 0, 0)
			enable(m, "dns.service", "[Service]\nExecStart=/usr/local/bin/dns-server -g -c /srv/dns.conf\n")
		}, "FAIL", "FAIL", true},
		{"another service, through a shell", "debian-12", openBind, func(m *hostfs.MemFS) {
			enable(m, "dns.service", "[Service]\nExecStart=/bin/sh -c 'exec /usr/sbin/named -g -c /srv/dns.conf'\n")
		}, "ERROR", "ERROR", true},
		{"not started", "debian-12", openBind, nil, "NOT_APPLICABLE", "NOT_APPLICABLE", true},

		{"a chroot with a file of its own", "debian-12", closedBind, func(m *hostfs.MemFS) {
			m.AddFile("/etc/default/named", "OPTIONS=\"-u bind -t /var/lib/named\"\n", 0o644, 0, 0).AddFile("/var/lib/named/etc/bind/named.conf", openBind, 0o644, 0, 0)
		}, "FAIL", "FAIL", false},
		{"a chroot without the file", "debian-12", closedBind, func(m *hostfs.MemFS) {
			m.AddFile("/etc/default/named", "OPTIONS=\"-u bind -c /etc/bind/named.conf -t /var/lib/named\"\n", 0o644, 0, 0)
		}, "ERROR", "ERROR", false},
		{"named-chroot, before its mounts", "rocky-9", openBind, namedChroot, "FAIL", "FAIL", true},
		{"named-chroot, before its mounts, safe", "rocky-9", closedBind, namedChroot, "PASS", "PASS", true},
		{"named-chroot of CentOS 7, before its mounts", "centos-7", openBind, namedChroot, "FAIL", "FAIL", true},
		{"named-sdb-chroot of CentOS 7, before its mounts", "centos-7", openBind, func(m *hostfs.MemFS) {
			m.AddFile("/usr/lib/systemd/system/named-sdb-chroot-setup.service", "[Unit]\nBindsTo=named-sdb-chroot.service\n[Service]\nExecStart=/usr/libexec/setup-named-chroot.sh /var/named/chroot_sdb on /etc/named-chroot.files\n", 0o644, 0, 0)
			enable(m, "named-sdb-chroot.service", "[Unit]\nRequires=named-sdb-chroot-setup.service\n[Service]\nEnvironment=NAMEDCONF=/etc/named.conf\nEnvironmentFile=-/etc/sysconfig/named\nExecStart=/usr/sbin/named-sdb -u named -c ${NAMEDCONF} -t /var/named/chroot_sdb $OPTIONS\n")
		}, "FAIL", "FAIL", true},
		{"named-pkcs11, without allow-transfer", "rocky-9", plainBind, func(m *hostfs.MemFS) {
			enable(m, "named-pkcs11.service", "[Service]\nEnvironment=NAMEDCONF=/etc/named.conf\nExecStart=/usr/sbin/named-pkcs11 -u named -c ${NAMEDCONF} $OPTIONS\n")
		}, "FAIL", "PASS", true},
		{"named-chroot, with a file of its own", "rocky-9", closedBind, func(m *hostfs.MemFS) {
			namedChroot(m)
			m.AddFile("/var/named/chroot/etc/named.conf", openBind, 0o640, 0, 0)
		}, "FAIL", "FAIL", true},
		{"named-chroot, and the setup is another one", "rocky-9", closedBind, func(m *hostfs.MemFS) {
			namedChroot(m)
			m.AddFile("/etc/systemd/system/named-chroot-setup.service", "[Service]\nExecStart=/usr/local/bin/setup\n", 0o644, 0, 0)
		}, "ERROR", "ERROR", true},

		{"the init script, with sysvinit", "debian-12", closedBind, sysvNamed("OPTIONS=\"-u bind -c /etc/bind/site.conf\"\n"), "FAIL", "FAIL", true},
		{"the init script of Debian 13, with sysvinit", "debian-13", closedBind, sysvNamed("RESOLVCONF=no\nOPTIONS=\"-u bind\"\n"), "PASS", "PASS", true},
		{"the init script, and a file that does more", "debian-12", closedBind, sysvNamed("[ -e /x ] &&\nOPTIONS=\"-u bind\"\n"), "ERROR", "ERROR", true},
		{"OpenRC", "alpine-3.22", closedBind, func(m *hostfs.MemFS) {
			m.AddFile("/etc/conf.d/named", "OPTS=\"-c /etc/bind/site.conf\"\nCPU=\"1\"\n", 0o644, 0, 0).AddFile("/etc/bind/site.conf", openBind, 0o644, 0, 0)
		}, "FAIL", "FAIL", false},
		{"OpenRC, and options in the number of processors", "alpine-3.22", closedBind, func(m *hostfs.MemFS) {
			m.AddFile("/etc/conf.d/named", "CPU=\"-c/etc/bind/site.conf\"\n", 0o644, 0, 0).AddFile("/etc/bind/site.conf", openBind, 0o644, 0, 0)
		}, "ERROR", "ERROR", false},
		{"OpenRC, and options in the priority", "alpine-3.22", closedBind, func(m *hostfs.MemFS) {
			m.AddFile("/etc/conf.d/named", "NICELEVEL=\"0 --chroot /srv/dns\"\n", 0o644, 0, 0)
		}, "ERROR", "ERROR", false},
		{"OpenRC, and a setting that is not known", "alpine-3.22", closedBind, func(m *hostfs.MemFS) {
			m.AddFile("/etc/conf.d/named", "chroot=/srv/dns\n", 0o644, 0, 0)
		}, "ERROR", "ERROR", false},
	}
	e := builtinEngine(t)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := bindHost(t, tt.distro, tt.usual)
			if tt.distro != "alpine-3.22" && !tt.other {
				startNamed(m)
			}
			if tt.change != nil {
				tt.change(m)
			}
			got := scanChecks(t, e, hostfs.NewTestHost(m, nil, false))
			transfer, update := got["services.bind-restrict-transfer"], got["services.bind-restrict-update"]
			if transfer.Status != tt.transfer || update.Status != tt.update {
				t.Errorf("transfer %s, update %s, want %s and %s\n%s\n%s", transfer.Status, update.Status, tt.transfer, tt.update, transfer.Reason, update.Reason)
			}
			if other := got["services.review-dns-other"].Status; other != engine.StatusNotApplicable {
				t.Errorf("review-dns-other is %s", other)
			}
		})
	}
}

// zoneFiles are files for the include of patternBind: a safe zone, and an open one.
func zoneFiles(m *hostfs.MemFS) {
	m.AddFile("/etc/bind/zones.d/a.conf", "zone \"a.test\" { type master; file \"a\"; allow-transfer { none; }; };\n", 0o644, 0, 0).
		AddFile("/etc/bind/zones.d/b.conf", "zone \"b.test\" { type master; file \"b\"; allow-transfer { any; }; allow-update { any; }; };\n", 0o644, 0, 0)
}

// namedChroot starts named-chroot.service instead of named.service.
func namedChroot(m *hostfs.MemFS) {
	m.AddSymlink("/etc/systemd/system/multi-user.target.wants/named-chroot.service", "/usr/lib/systemd/system/named-chroot.service").AddDir("/var/named/chroot/etc/named", 0o750, 0, 0)
}

// sysvNamed starts the init script of Debian with sysvinit.
func sysvNamed(defaults string) func(*hostfs.MemFS) {
	return func(m *hostfs.MemFS) {
		m.AddFile("/usr/lib/sysvinit/init", "", 0o755, 0, 0).AddSymlink("/sbin/init", "/usr/lib/sysvinit/init").AddSymlink("/etc/rc2.d/S01named", "../init.d/named").
			AddFile("/etc/default/named", defaults, 0o644, 0, 0).AddFile("/etc/bind/site.conf", openBind, 0o644, 0, 0)
	}
}

// BIND that is started and has no configuration where it looks for one is for a review.
func TestBindWithoutConfiguration(t *testing.T) {
	t.Parallel()
	m := hostfs.NewMemFS().AddFile("/usr/sbin/named", "\x7fELF", 0o755, 0, 0)
	enable(m, "named.service", "[Service]\nExecStart=/usr/sbin/named -f\n")
	got := scanChecks(t, builtinEngine(t), hostfs.NewTestHost(m, nil, false))
	if a, b := got["services.bind-restrict-transfer"].Status, got["services.review-dns-other"].Status; a != engine.StatusNotApplicable || b != engine.StatusManual {
		t.Errorf("transfer %s, review %s", a, b)
	}

	m = hostfs.NewMemFS().AddFile("/usr/sbin/named", "\x7fELF", 0o755, 0, 0).AddSymlink("/usr/local/bin/resolver", "/usr/sbin/named")
	enable(m, "resolver.service", "[Service]\nExecStart=/usr/local/bin/resolver -f\n")
	if r := scanChecks(t, builtinEngine(t), hostfs.NewTestHost(m, nil, false))["services.review-dns-other"]; r.Status != engine.StatusManual || len(r.Evidence) == 0 {
		t.Errorf("another name: %s, evidence %v", r.Status, r.Evidence)
	}
}

func TestNamedOptions(t *testing.T) {
	t.Parallel()
	arg := func(line string) (args []commandArg) {
		for i, w := range strings.Fields(line) {
			open := strings.Index(w, "$")
			args = append(args, commandArg{text: w, open: open, source: fmt.Sprintf("unit:%d", i+1)})
		}
		return args
	}
	tests := []struct {
		line, file, root string
		server           bool
		problem          string
	}{
		{"", "", "", true, ""},
		{"-f -u bind", "", "", true, ""},
		{"-u named -c /etc/named.conf -t /var/named/chroot/", "/etc/named.conf", "/var/named/chroot", true, ""},
		{"-fgc/a -4t /b", "/a", "/b", true, ""},
		{"-c /a -c /b", "/b", "", true, ""},
		{"-n 4 -d3 -S 1000 -x f -L /l -M fill -p 5353", "", "", true, ""},
		{"-u -c -t /b", "", "/b", true, ""}, // the user is "-c"
		{"-n $CPUS -c /a", "/a", "", true, "a value that is not known at unit:2"},
		{"-u$USER -c /a", "", "", true, "a value that is not known at unit:1"}, // the user is "-c" when it is empty
		{"-c $CONF", "", "", true, "a path that is not known at unit:2"},
		{"-c /etc/$NAME", "", "", true, "a path that is not known at unit:2"},
		{"-c named.conf", "", "", true, "does not begin with a slash at unit:2"},
		{"$OPTIONS", "", "", true, "an argument that is not known at unit:1"},
		{"-f$OPTIONS", "", "", true, "an option that is not known at unit:1"},
		{"-c", "", "", true, "without its argument at unit:1"},
		{"-Z PLANTED", "", "", true, "does not know at unit:1"},
		{"-C", "", "", true, "does not know at unit:1"},
		{"PLANTED", "", "", true, "an argument that is not known at unit:1"},
		{"-v", "", "", false, ""},
		{"-fV", "", "", false, ""},
	}
	for _, tt := range tests {
		o, server, problem := parseNamedOptions(arg(tt.line))
		if server != tt.server || !strings.Contains(problem, tt.problem) || tt.problem == "" && (problem != "" || o.File != tt.file || o.Root != tt.root) || strings.Contains(problem, "PLANTED") {
			t.Errorf("%q: %+v, server %v, problem %q", tt.line, o, server, problem)
		}
	}
}

// Only the version of the package that has the program tells BIND's default, and whether it takes patterns.
func TestBindVersions(t *testing.T) {
	t.Parallel()
	status := func(packages ...string) string {
		text := ""
		for _, p := range packages {
			f := strings.Fields(p)
			text += "Package: " + f[0] + "\nStatus: install ok " + f[2] + "\nArchitecture: amd64\nVersion: " + f[1] + "\n\n"
		}
		return text
	}
	tests := []struct {
		program        string
		status         string
		oldest, newest int
	}{
		{"/usr/sbin/named", status("bind9 1:9.20.0-1 installed"), 9020, 9020},
		{"/usr/sbin/named", status("bind9 1:9.21.3-1 installed"), 9021, 9021},
		{"/usr/sbin/named", status("bind9 10.0.1 installed"), 10000, 10000},
		{"/usr/sbin/named", status("bind9 1:9.19.24-1 installed"), 9019, 9019},
		{"/usr/sbin/named", status("bind9 1:9.18.49-1~deb12u3 installed"), 9018, 9018},
		{"/usr/sbin/named", status("bind9 1:9.20.30-1 half-configured"), 0, 0},
		{"/usr/sbin/named", status("bind9 9.x installed"), 0, 0},
		{"/usr/sbin/named", status("bind 32:9.20.1-1 installed", "bind9.18 32:9.18.29-1 installed"), 9018, 9020},
		{"/usr/sbin/named", status("bind9-libs 1:9.20.30-1 installed"), 0, 0},
		{"/usr/local/sbin/named", status("bind9 1:9.20.0-1 installed"), 0, 0},
		{"/usr/sbin/named", "", 0, 0},
	}
	for _, tt := range tests {
		h := hostfs.NewTestHost(hostfs.NewMemFS().AddFile("/var/lib/dpkg/status", tt.status, 0o644, 0, 0), nil, false)
		if oldest, newest := bindVersions(t.Context(), h, tt.program); oldest != tt.oldest || newest != tt.newest {
			t.Errorf("%s, %q: %d to %d, want %d to %d", tt.program, tt.status, oldest, newest, tt.oldest, tt.newest)
		}
	}
}

// A key in any file that BIND is started with, and in a command line that is not understood, is in no fact and no problem.
func TestBindOtherFilesHoldNoSecret(t *testing.T) {
	t.Parallel()
	const key = "key k { algorithm hmac-sha256; secret \"PLANTEDKEY==\"; };\n"
	m := bindHost(t, "debian-12", "").
		AddFile("/etc/default/named", "OPTIONS=\"-u bind -c /srv/dns/site.conf\"\nTOKEN=PLANTEDTOKEN\n", 0o644, 0, 0).
		AddFile("/srv/dns/site.conf", key+"include \"/etc/bind/extra.key\"; secret PLANTEDSTRAY;\n"+closedBind+"zone b { type master; allow-update { PLANTEDACL; key k; }; };\n", 0o644, 0, 0).
		AddFile("/etc/bind/extra.key", key+"key l { secret \"PLANTED", 0o600, 0, 0)
	startNamed(m)
	enable(m, "dns2.service", "[Service]\nExecStart=/usr/sbin/named -c /srv/dns/site.conf -Y PLANTEDARGUMENT\n")
	f, err := bindCollector{}.Collect(t.Context(), hostfs.NewTestHost(m, nil, false))
	if err != nil {
		t.Fatal(err)
	}
	b := f.Value.(*Bind)
	if text := fmt.Sprintf("%+v %v", *b, f.Skipped); strings.Contains(text, "PLANTED") || len(b.Zones) != 2 || len(f.Skipped) < 3 {
		t.Error(text)
	}
	if !slices.Equal(f.Partial, []string{"without_crypto_policy", "zones"}) {
		t.Errorf("partial %v", f.Partial)
	}
}

// The options have to include the crypto policy: in the file that BIND is started with, or in one that it includes.
func TestBindCryptoPolicy(t *testing.T) {
	t.Parallel()
	const include = "include \"/etc/crypto-policies/back-ends/bind.config\";"
	policy := func(m *hostfs.MemFS) {
		m.AddFile("/etc/crypto-policies/back-ends/bind.config", "disable-algorithms \".\" {\nRSASHA1;\n};\n", 0o644, 0, 0)
	}
	for _, tt := range []struct {
		name, text string
		change     func(*hostfs.MemFS)
		want       string
	}{
		{"as installed", "", policy, ""},
		{"a comment", "options {\n//" + include + "\n# " + include + "\n/* " + include + " */\n};\n", policy, "/etc/named.conf"},
		{"outside of the options", include + "\noptions { directory \"/var/named\"; };\n", policy, "/etc/named.conf"},
		{"in a view", "options { };\nview \"options\" { " + include + " };\n", policy, "/etc/named.conf"},
		{"in a block below the options", "options { x { " + include + " }; };\n", policy, "/etc/named.conf"},
		{"a zone with the name options", "zone options { " + include + " };\n", policy, "/etc/named.conf"},
		{"another file", "options { include \"/etc/crypto-policies/back-ends/bind.config.bak\"; };\n", policy, "/etc/named.conf?"},
		{"in capital letters", "OPTIONS { INCLUDE \"/etc/crypto-policies/back-ends/bind.config\"; };\n", policy, ""},
		{"through another file", "include \"/etc/named.options\";\n", func(m *hostfs.MemFS) {
			policy(m)
			m.AddFile("/etc/named.options", "options { "+include+" };\n", 0o644, 0, 0)
		}, ""},
		{"through a file inside of the options", "options { include \"/etc/named.options\"; };\n", func(m *hostfs.MemFS) {
			policy(m)
			m.AddFile("/etc/named.options", include+"\n", 0o644, 0, 0)
		}, ""},
		{"the policy cannot be read", "options { " + include + " };\n", func(m *hostfs.MemFS) {
			policy(m)
			m.SetError("/etc/crypto-policies/back-ends/bind.config", fsErrPermission)
		}, "?"},
		{"another file that BIND is started with", "", func(m *hostfs.MemFS) {
			policy(m)
			startNamed(m)
			m.AddFile("/etc/sysconfig/named", "NAMEDCONF=/etc/other.conf\n", 0o644, 0, 0).AddFile("/etc/other.conf", "options { };\n", 0o644, 0, 0)
		}, "/etc/other.conf of named.service"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			m := bindHost(t, "rocky-9", tt.text)
			tt.change(m)
			b, complete := collectBind(t, m)
			got := strings.Join(b.WithoutCryptoPolicy, "\n")
			if !complete {
				got += "?"
			}
			if got != tt.want || !b.Installed || !b.Present {
				t.Errorf("got %q, want %q (%+v)", got, tt.want, b)
			}
		})
	}
	if b, f := collectOf[Bind](t, bindCollector{}, hostfs.NewMemFS().AddFile("/usr/sbin/x", "x", 0o755, 0, 0), false); b.Installed || len(b.WithoutCryptoPolicy)+len(f.Unknown) != 0 {
		t.Errorf("without BIND: %+v %+v", b, f)
	}
	if _, f := collectOf[Bind](t, bindCollector{}, hostfs.NewMemFS().AddFile("/etc/named.conf", "", 0o640, 0, 0), false); !slices.Equal(f.Unknown, []string{"installed"}) {
		t.Errorf("a mounted root without programs: %+v", f)
	}
	if b, _ := collectBind(t, hostfs.NewMemFS().AddFile("/usr/sbin/named", "x", 0o755, 0, 0)); !b.Installed || b.Present {
		t.Errorf("without a configuration: %+v", b)
	}
	for _, build := range []string{"named-pkcs11", "named-sdb"} {
		if b, _ := collectBind(t, hostfs.NewMemFS().AddFile("/usr/sbin/"+build, "x", 0o755, 0, 0)); !b.Installed {
			t.Errorf("%s: %+v", build, b)
		}
	}
}
