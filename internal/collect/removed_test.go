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
		"a link of the unit to nothing, beside an init script": {func(m *hostfs.MemFS) {
			m.AddSymlink(wants+"x.service", vendor+"x.service").AddSymlink(unitDir+"x.service", vendor+"x.service").
				AddFile("/etc/init.d/x", script, 0o755, 0, 0).AddSymlink("/etc/rc2.d/S01x", "../init.d/x")
		}, false, ""},
		"a link of the unit to nothing, above a unit": {func(m *hostfs.MemFS) {
			m.AddSymlink(wants+"x.service", vendor+"x.service").AddFile(vendor+"x.service", unit, 0o644, 0, 0).AddSymlink(unitDir+"x.service", unitDir+"gone.service")
		}, false, ""},
		"an init script without start links": {func(m *hostfs.MemFS) {
			m.AddSymlink(wants+"x.service", vendor+"x.service").AddFile("/etc/init.d/x", script, 0o755, 0, 0)
		}, false, "sysv:x"},
		"an init script that is not executable": {func(m *hostfs.MemFS) {
			m.AddSymlink(wants+"x.service", vendor+"x.service").AddFile("/etc/init.d/x", script, 0o644, 0, 0).AddSymlink("/etc/rc2.d/S01x", "../init.d/x")
		}, false, ""},
		"an init script with .sh": {func(m *hostfs.MemFS) {
			m.AddSymlink(wants+"x.service", vendor+"x.service").AddFile("/etc/init.d/x.sh", script, 0o755, 0, 0)
		}, false, "sysv:x.sh"},
		"an init script that provides it": {func(m *hostfs.MemFS) {
			m.AddSymlink(wants+"x.service", vendor+"x.service").AddFile("/etc/init.d/y", "#!/bin/sh\n### BEGIN INIT INFO\n# Provides:          y x\n### END INIT INFO\n", 0o755, 0, 0).
				AddFile("/etc/init.d/z", "#!/bin/sh\n# Provides: xx\necho Provides: x\n", 0o755, 0, 0)
		}, false, "sysv:y"},
		"an alias of a masked unit": {func(m *hostfs.MemFS) {
			m.AddSymlink(wants+"y.service", vendor+"x.service").AddSymlink(unitDir+"y.service", vendor+"x.service").
				AddFile(vendor+"x.service", unit, 0o644, 0, 0).AddSymlink(unitDir+"x.service", "/dev/null")
		}, false, ""},
		"another init, which has no use for the link": {func(m *hostfs.MemFS) {
			m.AddFile("/sbin/init", "\x7fELF", 0o755, 0, 0).AddSymlink(wants+"x.service", vendor+"x.service").AddFile("/etc/init.d/x", script, 0o755, 0, 0)
		}, false, ""},
		"a mount": {func(m *hostfs.MemFS) {
			m.AddSymlink(unitDir+"local-fs.target.wants/srv.mount", "/run/systemd/generator/srv.mount")
		}, false, "unit:srv.mount"},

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
		"an unreadable init script": {func(m *hostfs.MemFS) {
			m.AddSymlink(wants+"x.service", vendor+"x.service").AddFile("/etc/init.d/y", script, 0o700, 0, 0).SetError("/etc/init.d/y", fs.ErrPermission)
		}, true, "sysv:y"},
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
		"a link, live":        {func(m *hostfs.MemFS) { m.AddSymlink("/etc/init.d/x", "/opt/x/init") }, true, ""},
		"another command too": {dropin("ExecStartPre=/bin/y\n"), false, "unit:x.service"},
		"a tree of its own":   {dropin("RootDirectory=/srv/x\n"), false, "unit:x.service"},
		"another program":     {dropin("ExecStart=\nExecStart=/bin/y\n"), false, "unit:x.service"},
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
