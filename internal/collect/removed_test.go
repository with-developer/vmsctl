package collect

import (
	"io/fs"
	"strings"
	"testing"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

// removedLive is a running host with these files, and with the lines that
// systemctl printed on it.
func removedLive(m *hostfs.MemFS, units string) *hostfs.Host {
	return hostfs.NewTestHost(listen(m).AddDir("/run/systemd/system", 0o755, 0, 0), hostfs.RecordedRunner{"systemctl list-units": {Stdout: units}}, true)
}

// What "apt remove" and "yum remove" leave of services that were enabled starts
// nothing: links to unit files that are gone, and init scripts. Captured from
// the distributions.
func TestRemovedPackages(t *testing.T) {
	t.Parallel()
	e := builtinEngine(t)
	removed := func(name string) *hostfs.MemFS {
		return fixtureFS(t, "removed/"+name).AddFile("/usr/sbin/other", "x", 0o755, 0, 0)
	}
	// systemd makes a unit of the script that Ubuntu 22.04 leaves executable, and the unit stays active.
	generated := func(m *hostfs.MemFS) *hostfs.MemFS {
		const dir = "/run/systemd/generator.late/"
		return m.AddFile(dir+"tftpd-hpa.service", "[Unit]\nSourcePath=/etc/init.d/tftpd-hpa\n\n[Service]\nType=forking\nExecStart=/etc/init.d/tftpd-hpa start\nExecStop=/etc/init.d/tftpd-hpa stop\n", 0o644, 0, 0).
			AddSymlink(dir+"multi-user.target.wants/tftpd-hpa.service", "../tftpd-hpa.service")
	}
	debian := []string{"no-snmp", "no-rpc", "no-automount", "no-nis", "no-tftp-talk", "no-nfs-server"}
	for name, tc := range map[string]struct {
		host *hostfs.Host
		pass []string
	}{
		"Debian 12":           {hostfs.NewTestHost(removed("debian-12"), nil, false), debian},
		"Debian 12, live":     {removedLive(removed("debian-12"), "apt-daily.timer loaded active waiting x\n"), debian},
		"Debian 12, sysvinit": {hostfs.NewTestHost(removed("debian-12").AddFile("/sbin/init", "\x7fELF", 0o755, 0, 0), nil, false), debian},
		"Ubuntu 22.04":        {hostfs.NewTestHost(removed("ubuntu-22.04"), nil, false), debian},
		"Ubuntu 22.04, live":  {removedLive(generated(removed("ubuntu-22.04")), "tftpd-hpa.service loaded active exited LSB: HPA's tftp server\n"), debian},
		"CentOS 7":            {hostfs.NewTestHost(removed("centos-7"), nil, false), debian},
	} {
		s := servicesCollect(t, tc.host).Value.(*Services)
		for _, st := range s.Started {
			if st.Name != "apt-daily.timer" && st.Name != "remote-fs.target" {
				t.Errorf("%s: %+v is started", name, st)
			}
		}
		for unit, u := range s.Units {
			if u.Enabled && !u.Masked && unit != "apt-daily.timer" && unit != "remote-fs.target" {
				t.Errorf("%s: %s is enabled: %+v", name, unit, u)
			}
		}
		for script, sv := range s.SysV {
			if u := s.Units[script+".service"]; sv.Enabled && !u.Masked {
				t.Errorf("%s: %s is enabled: %+v", name, script, sv)
			}
		}
		got := scanChecks(t, e, tc.host)
		if c := got["services.time-sync"]; c.Status != engine.StatusFail {
			t.Errorf("%s: time-sync %s (%s), want FAIL", name, c.Status, c.Reason)
		}
		for _, check := range tc.pass {
			if c := got["services."+check]; c.Status != engine.StatusPass {
				t.Errorf("%s: %s %s (%s) %+v, want PASS", name, check, c.Status, c.Reason, c.Evidence)
			}
		}
		for _, check := range []string{"snmp-v3-only", "snmp-community-strong", "postfix-no-vrfy", "vsftpd-banner", "vsftpd-no-anonymous", "vsftpd-tls"} {
			if c := got["services."+check]; c.Status != engine.StatusNotApplicable {
				t.Errorf("%s: %s %s (%s), want NOT_APPLICABLE", name, check, c.Status, c.Reason)
			}
		}
	}
}

// Each case was started by systemd 249, 252, 257 and 259, or not. "either" is
// one that is not known and counts.
func TestUnitsWithoutAFile(t *testing.T) {
	t.Parallel()
	const (
		vendor = "/usr/lib/systemd/system/"
		wants  = unitDir + "multi-user.target.wants/"
		unit   = "[Service]\nExecStart=/usr/sbin/in.telnetd\n"
		script = "#!/bin/sh\nstart-stop-daemon --start --exec /usr/sbin/in.telnetd\n"
	)
	for name, tc := range map[string]struct {
		host    func(m *hostfs.MemFS)
		live    bool
		started string
	}{
		"nothing":         {func(m *hostfs.MemFS) { m.AddSymlink(wants+"x.service", vendor+"x.service") }, false, ""},
		"nothing, live":   {func(m *hostfs.MemFS) { m.AddSymlink(wants+"x.service", vendor+"x.service") }, true, ""},
		"a relative link": {func(m *hostfs.MemFS) { m.AddSymlink(wants+"x.service", "../x.service") }, false, ""},
		"a socket":        {func(m *hostfs.MemFS) { m.AddSymlink(unitDir+"sockets.target.wants/x.socket", vendor+"x.socket") }, false, ""},
		"only a drop-in": {func(m *hostfs.MemFS) {
			m.AddSymlink(wants+"x.service", vendor+"x.service").AddFile(unitDir+"x.service.d/o.conf", unit, 0o644, 0, 0)
		}, false, ""},
		"an instance without its template": {func(m *hostfs.MemFS) { m.AddSymlink(wants+"x@1.service", vendor+"x@.service") }, false, ""},
		"an instance with its template": {func(m *hostfs.MemFS) {
			m.AddSymlink(wants+"x@1.service", vendor+"x@.service").AddFile(unitDir+"x@.service", unit, 0o644, 0, 0)
		}, false, "unit:x@1.service"},
		"the unit is in another directory": {func(m *hostfs.MemFS) {
			m.AddSymlink(wants+"x.service", vendor+"x.service").AddFile(unitDir+"x.service", unit, 0o644, 0, 0)
		}, false, "unit:x.service"},
		"an alias": {func(m *hostfs.MemFS) {
			m.AddSymlink(wants+"y.service", vendor+"y.service").AddSymlink(unitDir+"y.service", "x.service").AddFile(unitDir+"x.service", unit, 0o644, 0, 0)
		}, false, "unit:y.service"},
		"an alias of nothing": {func(m *hostfs.MemFS) {
			m.AddSymlink(wants+"y.service", unitDir+"y.service").AddSymlink(unitDir+"y.service", vendor+"x.service")
		}, false, ""},
		"an init script without start links": {func(m *hostfs.MemFS) {
			m.AddSymlink(wants+"x.service", vendor+"x.service").AddFile("/etc/init.d/x", script, 0o755, 0, 0)
		}, false, "sysv:x"},
		"an init script that is not executable": {func(m *hostfs.MemFS) {
			m.AddSymlink(wants+"x.service", vendor+"x.service").AddFile("/etc/init.d/x", script, 0o644, 0, 0).AddSymlink("/etc/rc2.d/S01x", "../init.d/x")
		}, false, ""},
		"an init script with .sh": {func(m *hostfs.MemFS) {
			m.AddSymlink(wants+"x.service", vendor+"x.service").AddFile("/etc/init.d/x.sh", script, 0o755, 0, 0)
		}, false, "unit:x.service sysv:x.sh"},
		"an init script that provides it": {func(m *hostfs.MemFS) {
			m.AddSymlink(wants+"x.service", vendor+"x.service").AddFile("/etc/init.d/y", "#!/bin/sh\n### BEGIN INIT INFO\n# Provides:          y x\n### END INIT INFO\n", 0o755, 0, 0).
				AddFile("/etc/init.d/z", "#!/bin/sh\n# Provides: xx\necho Provides: x\n", 0o755, 0, 0)
		}, false, "unit:x.service sysv:y"},
		"an init script for an alias": {func(m *hostfs.MemFS) {
			m.AddSymlink(wants+"y.service", vendor+"x.service").AddSymlink(unitDir+"y.service", vendor+"x.service").AddFile("/etc/init.d/x", script, 0o755, 0, 0)
		}, false, "unit:y.service sysv:x"},
		"an init script that has a masked unit": {func(m *hostfs.MemFS) {
			m.AddSymlink(wants+"y.service", vendor+"x.service").AddSymlink(unitDir+"y.service", vendor+"x.service").AddSymlink(unitDir+"x.service", "/dev/null").
				AddFile("/etc/init.d/x", script, 0o755, 0, 0)
		}, false, ""},
		"an init script that has a unit": {func(m *hostfs.MemFS) {
			m.AddSymlink(wants+"x.service", vendor+"x.service").AddFile(vendor+"y.service", unit, 0o644, 0, 0).
				AddFile("/etc/init.d/y", "#!/bin/sh\n# Provides: y x\n", 0o755, 0, 0)
		}, false, ""},
		"an alias of a masked unit without a file": {func(m *hostfs.MemFS) {
			m.AddSymlink(wants+"y.service", vendor+"x.service").AddSymlink(unitDir+"y.service", "x.service").AddSymlink(unitDir+"x.service", "/dev/null")
		}, false, ""},
		"another init, which has no use for the link": {func(m *hostfs.MemFS) {
			m.AddFile("/sbin/init", "\x7fELF", 0o755, 0, 0).AddSymlink(wants+"x.service", vendor+"x.service").AddFile("/etc/init.d/x", script, 0o755, 0, 0)
		}, false, ""},
		"a mount": {func(m *hostfs.MemFS) {
			m.AddSymlink(unitDir+"local-fs.target.wants/srv.mount", "/run/systemd/generator/srv.mount")
		}, false, "unit:srv.mount"},

		// systemd 219 and 239 start these, 249 and later do not.
		"an alias of a masked unit": {func(m *hostfs.MemFS) {
			m.AddSymlink(wants+"y.service", vendor+"x.service").AddSymlink(unitDir+"y.service", vendor+"x.service").
				AddFile(vendor+"x.service", unit, 0o644, 0, 0).AddSymlink(unitDir+"x.service", "/dev/null")
		}, false, "unit:y.service"},
		"a link of the unit to nothing, above a unit": {func(m *hostfs.MemFS) {
			m.AddSymlink(wants+"x.service", vendor+"x.service").AddFile(vendor+"x.service", unit, 0o644, 0, 0).AddSymlink(unitDir+"x.service", unitDir+"gone.service")
		}, false, "unit:x.service"},
		"a link of the template to nothing, above a template": {func(m *hostfs.MemFS) {
			m.AddSymlink(wants+"x@1.service", unitDir+"x@.service").AddFile(vendor+"x@.service", unit, 0o644, 0, 0).AddSymlink(unitDir+"x@.service", unitDir+"gone@.service")
		}, false, "unit:x@1.service"},
		// systemd 219 makes a unit of this script, later ones do not.
		"a link of the unit to nothing, beside an init script": {func(m *hostfs.MemFS) {
			m.AddSymlink(wants+"x.service", vendor+"x.service").AddSymlink(unitDir+"x.service", vendor+"x.service").
				AddFile("/etc/init.d/x", script, 0o755, 0, 0).AddSymlink("/etc/rc2.d/S01x", "../init.d/x")
		}, false, "sysv:x"},

		// These may start.
		"another place, not mounted": {func(m *hostfs.MemFS) { m.AddSymlink(wants+"x.service", "/opt/x/x.service") }, false, "unit:x.service"},
		"another place, live":        {func(m *hostfs.MemFS) { m.AddSymlink(wants+"x.service", "/opt/x/x.service") }, true, ""},
		"the unit is in another place, not mounted": {func(m *hostfs.MemFS) {
			m.AddSymlink(wants+"x.service", vendor+"x.service").AddSymlink(unitDir+"x.service", "/opt/x/x.service")
		}, false, "unit:x.service"},
		"a directory that is not there": {func(m *hostfs.MemFS) { m.AddSymlink(wants+"x.service", "/usr/local/lib/systemd/system/x.service") }, false, "unit:x.service"},
		"an empty directory": {func(m *hostfs.MemFS) {
			m.AddSymlink(wants+"x.service", "/usr/local/lib/systemd/system/x.service").AddDir("/usr/local/lib/systemd/system", 0o755, 0, 0)
		}, false, "unit:x.service"},
		"an unreadable directory": {func(m *hostfs.MemFS) {
			m.AddSymlink(wants+"x.service", vendor+"x.service").AddDir("/usr/local/lib/systemd/system", 0o700, 0, 0).SetError("/usr/local/lib/systemd/system", fs.ErrPermission)
		}, true, "unit:x.service"},
		"an unreadable file": {func(m *hostfs.MemFS) {
			m.AddSymlink(wants+"x.service", vendor+"x.service").AddFile(vendor+"x.service", unit, 0o600, 0, 0).SetError(vendor+"x.service", fs.ErrPermission)
		}, true, "unit:x.service"},
	} {
		m := hostfs.NewMemFS().AddFile(vendor+"apt-daily.timer", "[Timer]\n", 0o644, 0, 0)
		tc.host(m)
		if got := removedStarted(t, m, tc.live); got != tc.started {
			t.Errorf("%s: started %q, want %q", name, got, tc.started)
		}
	}
	// A root without /usr, which is another file system.
	m := hostfs.NewMemFS().AddSymlink(wants+"x.service", vendor+"x.service").AddSymlink(wants+"y.service", "../y.service")
	if got := removedStarted(t, m, false); got != "unit:x.service unit:y.service" {
		t.Errorf("without /usr: started %q", got)
	}
}

func removedStarted(t *testing.T, m *hostfs.MemFS, live bool) string {
	t.Helper()
	h := hostfs.NewTestHost(m, nil, false)
	if live {
		h = removedLive(m, "")
	}
	var out []string
	for _, st := range servicesCollect(t, h).Value.(*Services).Started {
		out = append(out, st.Kind+":"+st.Name)
	}
	return strings.Join(out, " ")
}

// A script does nothing only when it ends for want of its program before any
// other command.
func TestScriptWithoutItsProgram(t *testing.T) {
	t.Parallel()
	const start = "\nstart-stop-daemon --start --exec $DAEMON\n"
	for name, tc := range map[string]struct {
		text string
		runs bool
	}{
		"test":                          {"#!/bin/sh\n# x\n\nset -e\nPATH=\"/sbin:/bin\"\nDAEMON=\"/usr/sbin/gone\"\ntest -x \"$DAEMON\" || exit 0" + start, false},
		"[":                             {"#! /bin/sh -e\nPREFIX=/usr # x\n[ -x $PREFIX/sbin/gone    ] || exit 0" + start, false},
		"${}, unset":                    {"#!/bin/bash\nunset TMPDIR\nNAME='gone'\nDAEMON=/usr/sbin/$NAME\n[ -f \"${DAEMON}\" ] || exit 5 # x" + start, false},
		"the second test":               {"#!/bin/sh\ntest -x /usr/sbin/there || exit 0\ntest -e /usr/sbin/gone || exit 0" + start, false},
		"set again":                     {"#!/bin/sh\nDAEMON=/usr/sbin/there\nDAEMON=/usr/sbin/gone\ntest -x $DAEMON || exit 0" + start, false},
		"it is there":                   {"#!/bin/sh\nDAEMON=/usr/sbin/there\ntest -x $DAEMON || exit 0" + start, true},
		"no test":                       {"#!/bin/sh\nDAEMON=/usr/sbin/gone" + start, true},
		"set to another":                {"#!/bin/sh\nDAEMON=/usr/sbin/gone\nDAEMON=`which there`\ntest -x $DAEMON || exit 0" + start, true},
		"unset":                         {"#!/bin/sh\nDAEMON=/usr/sbin/gone\nunset DAEMON\ntest -x $DAEMON || exit 0" + start, true},
		"a default":                     {"#!/bin/sh\ntest -x ${DAEMON:-/usr/sbin/gone} || exit 0" + start, true},
		"a file sets it":                {"#!/bin/sh\nDAEMON=/usr/sbin/gone\n. /etc/default/x\ntest -x $DAEMON || exit 0" + start, true},
		"a command before":              {"#!/bin/sh\n/usr/sbin/there &\ntest -x /usr/sbin/gone || exit 0" + start, true},
		"in the same line":              {"#!/bin/sh\nA=b /usr/sbin/there\ntest -x /usr/sbin/gone || exit 0" + start, true},
		"behind a value":                {"#!/bin/sh\nA=b; /usr/sbin/there\ntest -x /usr/sbin/gone || exit 0" + start, true},
		"in a value":                    {"#!/bin/sh\nA=\"$(/usr/sbin/there)\"\ntest -x /usr/sbin/gone || exit 0" + start, true},
		"another test":                  {"#!/bin/sh\n[ -x /usr/sbin/gone -o -x /usr/sbin/there ] || exit 0" + start, true},
		"a function":                    {"#!/bin/sh\nf() {\ntest -x /usr/sbin/gone || exit 0\n}" + start, true},
		"it goes on":                    {"#!/bin/sh\ntest -x /usr/sbin/gone || echo no" + start, true},
		"no shell":                      {"#!/usr/bin/python3\ntest -x /usr/sbin/gone || exit 0" + start, true},
		"another file system":           {"#!/bin/sh\ntest -x /opt/x/gone || exit 0" + start, true},
		"a pattern":                     {"#!/bin/sh\nD='/usr/sbin/the*'\ntest -x $D || exit 0" + start, true},
		"a file made at boot":           {"#!/bin/sh\ntest -f /etc/gone || exit 0" + start, true},
		"a mount point":                 {"#!/bin/sh\ntest -x /opt/empty/gone || exit 0" + start, true},
		"a kernel's file":               {"#!/bin/sh\ntest -e /proc/modules || exit 0" + start, true},
		"a link to another file system": {"#!/bin/sh\ntest -x /usr/sbin/away || exit 0" + start, true},
		"a link to nothing":             {"#!/bin/sh\ntest -x /usr/sbin/nowhere || exit 0" + start, false},
		"empty":                         {"", true},
	} {
		m := hostfs.NewMemFS().AddFile("/usr/sbin/there", "x", 0o755, 0, 0).AddFile("/etc/init.d/x", tc.text, 0o755, 0, 0).AddSymlink("/etc/rc2.d/S01x", "../init.d/x").
			AddDir("/opt/empty", 0o755, 0, 0).AddFile("/proc/1/x", "", 0o644, 0, 0).AddSymlink("/usr/sbin/away", "/opt/x/bin/x").AddSymlink("/usr/sbin/nowhere", "gone")
		if got := removedStarted(t, m, false); (got == "sysv:x") != tc.runs {
			t.Errorf("%s: started %q", name, got)
		}
	}
	m := hostfs.NewMemFS().AddFile("/etc/init.d/x", "#!/bin/sh\ntest -x /opt/x/gone || exit 0"+start, 0o755, 0, 0).AddSymlink("/etc/rc2.d/S01x", "../init.d/x")
	if got := removedStarted(t, m, true); got != "" {
		t.Errorf("live, nothing is at the path: started %q", got)
	}
}

// The unit of an init script: the script decides, but not of a socket, which
// systemd opens anyway, or of a unit with a tree of its own.
func TestUnitOfAnInitScript(t *testing.T) {
	t.Parallel()
	const runs = "[Service]\nExecStart=/etc/init.d/x start\n"
	dropin := func(text string) func(m *hostfs.MemFS) {
		return func(m *hostfs.MemFS) { m.AddFile(unitDir+"x.service.d/o.conf", "[Service]\n"+text, 0o644, 0, 0) }
	}
	for name, tc := range map[string]struct {
		host    func(m *hostfs.MemFS)
		live    bool
		started string
	}{
		"without its program": {func(*hostfs.MemFS) {}, false, ""},
		"not executable":      {func(m *hostfs.MemFS) { m.AddFile("/etc/init.d/x", "#!/bin/sh\n", 0o644, 0, 0) }, false, ""},
		"it does something":   {func(m *hostfs.MemFS) { m.AddFile("/etc/init.d/x", "#!/bin/sh\nx\n", 0o755, 0, 0) }, false, "unit:x.service"},
		"a link, not mounted": {func(m *hostfs.MemFS) {
			m.AddFile("/etc/init.d/y", "", 0o755, 0, 0).AddSymlink("/etc/init.d/x", "/opt/x/init")
		}, false, "unit:x.service"},
		"a link, live":         {func(m *hostfs.MemFS) { m.AddSymlink("/etc/init.d/x", "/opt/x/init") }, true, ""},
		"another command too":  {dropin("ExecStartPre=/bin/y\n"), false, "unit:x.service"},
		"a tree of its own":    {dropin("RootDirectory=/srv/x\n"), false, "unit:x.service"},
		"a program of its own": {dropin("BindReadOnlyPaths=/opt/x/gone:/usr/sbin/gone\n"), false, "unit:x.service"},
		"an image over /usr":   {dropin("ExtensionImages=/opt/x.raw\n"), false, "unit:x.service"},
		"an empty directory":   {dropin("TemporaryFileSystem=/var/tmp\n"), false, ""},
		"the tree of the host": {dropin("BindReadOnlyPaths=/srv\nBindPaths=\nRootDirectory=/\n"), false, ""},
		"another program":      {dropin("ExecStart=\nExecStart=/bin/y\n"), false, "unit:x.service"},
		"a drop-in for its alias": {func(m *hostfs.MemFS) {
			m.AddSymlink(unitDir+"y.service", "x.service").AddFile(unitDir+"y.service.d/o.conf", "[Service]\nExecStart=\nExecStart=/bin/y\n", 0o644, 0, 0)
		}, false, "unit:x.service"},
	} {
		m := hostfs.NewMemFS().AddFile("/usr/sbin/there", "x", 0o755, 0, 0)
		enable(m, "x.service", runs)
		m.AddFile("/etc/init.d/x", "#!/bin/sh\ntest -x /usr/sbin/gone || exit 0\nx\n", 0o755, 0, 0)
		tc.host(m)
		if got := removedStarted(t, m, tc.live); got != tc.started {
			t.Errorf("%s: started %q, want %q", name, got, tc.started)
		}
	}
	m := hostfs.NewMemFS().AddFile("/etc/init.d/x", "", 0o644, 0, 0).AddFile(unitDir+"x.service", runs, 0o644, 0, 0)
	enable(m, "x.socket", "[Socket]\nListenStream=23\n")
	if got := removedStarted(t, m, false); got != "unit:x.socket" {
		t.Errorf("a socket: started %q", got)
	}
	// One that has ended is not running; any other state is what systemd says.
	for state, want := range map[string]string{"exited": "", "running": "active:x.service"} {
		m := hostfs.NewMemFS().AddFile("/etc/init.d/x", "", 0o644, 0, 0).AddFile("/run/systemd/generator.late/x.service", runs, 0o644, 0, 0)
		var out []string
		for _, st := range servicesCollect(t, removedLive(m, "x.service loaded active "+state+" x\n")).Value.(*Services).Started {
			out = append(out, st.Kind+":"+st.Name)
		}
		if got := strings.Join(out, " "); got != want {
			t.Errorf("%s: started %q, want %q", state, got, want)
		}
	}
}

// Which script a template runs is known for an instance.
func TestInstanceOfAnInitScript(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct{ exec, started string }{
		"%i":            {"/etc/init.d/%i start", "unit:sysv@td.service"},
		"%p":            {"/etc/init.d/%p start", ""},
		"not known":     {"/etc/init.d/%H start", "unit:sysv@td.service"},
		"without a use": {"/etc/init.d/gone start", ""},
	} {
		m := hostfs.NewMemFS().AddFile(unitDir+"sysv@.service", "[Service]\nType=forking\nExecStart="+tc.exec+"\n", 0o644, 0, 0).
			AddSymlink(unitDir+"multi-user.target.wants/sysv@td.service", "../sysv@.service").
			AddFile("/etc/init.d/td", "#!/bin/sh\n/usr/sbin/in.telnetd\n", 0o755, 0, 0)
		if got := removedStarted(t, m, false); got != tc.started {
			t.Errorf("%s: started %q, want %q", name, got, tc.started)
		}
	}
}

// A drop-in changes what the unit of an init script runs also where
// systemd-sysv-generator has not made that unit.
func TestDropinOfAnInitScript(t *testing.T) {
	t.Parallel()
	for text, want := range map[string]string{
		"[Unit]\nAfter=y.service\n":                           "",
		"[Service]\nExecStart=\nExecStart=/bin/y\n":           "sysv:x sysv:x",
		"[Service]\nBindPaths=/opt/x/gone:/usr/sbin/gone\n":   "sysv:x",
		"[Service]\nExecStartPre=/usr/sbin/in.telnetd\nx=y\n": "sysv:x sysv:x",
	} {
		m := hostfs.NewMemFS().AddFile("/usr/sbin/there", "x", 0o755, 0, 0).AddFile("/etc/init.d/x", "#!/bin/sh\ntest -x /usr/sbin/gone || exit 0\nx\n", 0o755, 0, 0).
			AddSymlink("/etc/rc2.d/S01x", "../init.d/x").AddFile(unitDir+"x.service.d/o.conf", text, 0o644, 0, 0)
		if got := removedStarted(t, m, false); got != want {
			t.Errorf("%q: started %q, want %q", text, got, want)
		}
	}
}

// The programs that a drop-in adds to the unit of an init script are there.
func TestServerInDropinOfAnInitScript(t *testing.T) {
	t.Parallel()
	for _, link := range []string{"/etc/rc2.d/S01x", unitDir + "multi-user.target.wants/x.service"} {
		for _, text := range []string{"ExecStart=\nExecStart=/usr/sbin/in.telnetd\n", "ExecStartPre=/usr/sbin/in.telnetd\n"} {
			m := hostfs.NewMemFS().AddFile("/usr/lib/systemd/system/apt-daily.timer", "[Timer]\n", 0o644, 0, 0).AddFile("/etc/init.d/x", "#!/bin/sh\nx\n", 0o755, 0, 0).
				AddFile(unitDir+"x.service.d/o.conf", "[Service]\n"+text, 0o644, 0, 0)
			if strings.HasSuffix(link, ".service") {
				m.AddSymlink(link, "/usr/lib/systemd/system/x.service")
			} else {
				m.AddSymlink(link, "../init.d/x")
			}
			if c := scanChecks(t, builtinEngine(t), hostfs.NewTestHost(m, nil, false))["services.no-telnet"]; c.Status != engine.StatusFail {
				t.Errorf("%s, %q: %s (%s), want FAIL", link, text, c.Status, c.Reason)
			}
		}
	}
}

// The init script of the SSH server is known also when its unit is enabled by
// another name that it provides, or by an alias.
func TestSSHServerScriptByAnotherName(t *testing.T) {
	t.Parallel()
	script, err := fixtureFS(t, "sshd/debian-12").ReadFile("/etc/init.d/ssh")
	if err != nil {
		t.Fatal(err)
	}
	for _, alias := range []bool{false, true} {
		m := hostfs.NewMemFS().AddFile("/usr/lib/systemd/system/apt-daily.timer", "[Timer]\n", 0o644, 0, 0).
			AddSymlink(unitDir+"multi-user.target.wants/sshd.service", "/usr/lib/systemd/system/sshd.service").
			AddFile("/etc/init.d/ssh", string(script), 0o755, 0, 0).AddFile("/usr/sbin/sshd", "x", 0o755, 0, 0).
			AddFile("/etc/ssh/sshd_config", "PermitRootLogin no\n", 0o600, 0, 0)
		if alias {
			m.AddSymlink(unitDir+"sshd.service", "/usr/lib/systemd/system/ssh.service")
		}
		if c := scanChecks(t, builtinEngine(t), hostfs.NewTestHost(m, nil, false))["ssh.permit-root-login"]; c.Status != engine.StatusPass {
			t.Errorf("alias %v: %s (%s), want PASS", alias, c.Status, c.Reason)
		}
	}
}

// An init script that cannot be read may be the one of a unit without a file.
// That neither makes a check pass that wants a service on, nor one that wants
// it off.
func TestUnreadableInitScript(t *testing.T) {
	t.Parallel()
	const (
		vendor = "/usr/lib/systemd/system/"
		wants  = unitDir + "multi-user.target.wants/"
	)
	e := builtinEngine(t)
	scan := func(gone, script string, mode uint32) (*Services, map[string]engine.CheckResult) {
		m := hostfs.NewMemFS().AddFile(vendor+"apt-daily.timer", "[Timer]\n", 0o644, 0, 0).AddSymlink(wants+gone, vendor+gone).
			AddFile("/etc/init.d/"+script, "", mode, 0, 0).SetError("/etc/init.d/"+script, fs.ErrPermission).
			AddFile("/usr/sbin/sshd", "x", 0o755, 0, 0).AddFile("/etc/ssh/sshd_config", "PermitRootLogin no\n", 0o600, 0, 0)
		h := removedLive(m, "apt-daily.timer loaded active waiting x\n")
		return servicesCollect(t, h).Value.(*Services), scanChecks(t, e, h)
	}
	for _, gone := range []string{"snmpd.service", "chrony.service"} {
		s, got := scan(gone, "ntp", 0o700)
		if s.SysV["ntp"].Enabled || s.Units[gone].Enabled {
			t.Errorf("%s: %+v %+v", gone, s.SysV, s.Units)
		}
		for _, check := range []string{"time-sync", "no-snmp", "no-telnet"} {
			if c := got["services."+check]; c.Status != engine.StatusError || !strings.Contains(c.Reason, "services.") {
				t.Errorf("%s: %s %s (%s), want ERROR", gone, check, c.Status, c.Reason)
			}
		}
	}
	for gone, check := range map[string]string{"dropbear.service": "ssh.review-other-server", "ssh.service": "ssh.permit-root-login"} {
		_, got := scan(gone, "y", 0o700)
		_, other := scan("snmpd.service", "y", 0o700)
		if c, o := got[check], other[check]; c.Status != engine.StatusError || o.Status == engine.StatusError {
			t.Errorf("%s: %s %s (%s), for another service %s (%s)", gone, check, c.Status, c.Reason, o.Status, o.Reason)
		}
	}
	// Nobody may run it: systemd makes no unit of it.
	_, got := scan("snmpd.service", "ntp", 0o600)
	if a, b := got["services.time-sync"], got["services.no-snmp"]; a.Status != engine.StatusFail || b.Status != engine.StatusPass {
		t.Errorf("not executable: time-sync %s (%s), no-snmp %s (%s)", a.Status, a.Reason, b.Status, b.Reason)
	}
}

// What the units of init scripts, and what is not known, count as is what they
// were before this file was here: enabled, by the name of the unit.
func TestWantedUnitOfAnInitScript(t *testing.T) {
	t.Parallel()
	m := hostfs.NewMemFS().AddFile("/usr/lib/systemd/system/apt-daily.timer", "[Timer]\n", 0o644, 0, 0).
		AddSymlink(unitDir+"multi-user.target.wants/chrony.service", "/usr/lib/systemd/system/chrony.service").
		AddFile("/etc/init.d/chrony", "#!/bin/sh\nx\n", 0o755, 0, 0)
	h := hostfs.NewTestHost(m, nil, false)
	s := servicesCollect(t, h).Value.(*Services)
	if u := s.Units["chrony.service"]; !u.Enabled || u.File != "" || s.SysV["chrony"].Enabled {
		t.Errorf("%+v, %+v", u, s.SysV)
	}
	if c := scanChecks(t, builtinEngine(t), h)["services.time-sync"]; c.Status != engine.StatusPass {
		t.Errorf("time-sync %s (%s)", c.Status, c.Reason)
	}
}
