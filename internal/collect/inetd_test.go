package collect

import (
	"path"
	"slices"
	"strings"
	"testing"

	"github.com/with-developer/vmsctl/internal/hostfs"
)

// inetdHost has the programs that the entries of these tests name.
func inetdHost() *hostfs.MemFS {
	m := hostfs.NewMemFS().
		AddFile("/bin/sh", "", 0o755, 0, 0).
		AddFile("/usr/local/bin/run.sh", "#!/bin/sh\nexec in.telnetd -x\n", 0o755, 0, 0).
		AddFile("/usr/local/bin/other.sh", "#!/bin/sh\nexec \"$PLUGIN\"\n", 0o755, 0, 0).
		AddSymlink("/usr/local/bin/bb", "/bin/busybox").
		AddSymlink("/usr/local/bin/wrap", "../../sbin/tcpd").
		AddFile("/opt/copy", "\x7fELFtcpd", 0o755, 0, 0).
		AddFile("/opt/real/in.telnetd", "\x7fELFtcpd", 0o755, 0, 0).
		AddSymlink("/usr/local/bin/files", "/usr/sbin/in.telnetd")
	for _, p := range []string{"/usr/sbin/tcpd", "/usr/sbin/in.telnetd", "/usr/sbin/in.fingerd", "/usr/sbin/rpc.rstatd", "/usr/bin/env", "/bin/busybox", "/usr/bin/rsync"} {
		m.AddFile(p, "\x7fELF"+path.Base(p), 0o755, 0, 0)
	}
	return m
}

// startedPartial is what is started, with "?" when the list is partial.
func startedPartial(t *testing.T, m *hostfs.MemFS) string {
	f := servicesCollect(t, hostfs.NewTestHost(m, nil, false))
	if !f.Complete {
		t.Errorf("not complete: %v", f.Skipped)
	}
	got := startedNames(f.Value.(*Services))
	if slices.Contains(f.Partial, "started") {
		got += "?"
	}
	return got
}

// The program of an entry of inetd is the one that runs in the end. Each was
// tried with openbsd-inetd, inetutils-inetd and the inetd of BusyBox, and the
// tcpd of Debian 12.
func TestInetdPrograms(t *testing.T) {
	const telnetd = "/usr/sbin/in.telnetd"
	for name, tt := range map[string]struct{ entry, want string }{
		"tcpd with a name":            {"/usr/sbin/tcpd in.telnetd -a", telnetd},
		"tcpd with a path":            {"/usr/sbin/tcpd /opt/x/in.telnetd -a", "/opt/x/in.telnetd"},
		"tcpd with a relative path":   {"/usr/sbin/tcpd ../../opt/x/in.telnetd", "/opt/x/in.telnetd"},
		"tcpd with a directory":       {"/usr/sbin/tcpd sub/in.telnetd", "/usr/sbin/sub/in.telnetd"},
		"tcpd with another program":   {"/usr/sbin/tcpd rsyncd --daemon", "/usr/sbin/rsyncd"},
		"tcpd without a program":      {"/usr/sbin/tcpd", "/usr/sbin/tcpd"},
		"tcpd that starts itself":     {"/usr/sbin/tcpd tcpd in.telnetd", "/usr/sbin/tcpd"},
		"tcpd by its name":            {"tcpd in.telnetd", telnetd},
		"tcpd in another place":       {"/usr/libexec/tcpd in.telnetd", telnetd},
		"a link to tcpd":              {"/usr/local/bin/wrap in.telnetd", telnetd},
		"a copy of tcpd":              {"/opt/copy /usr/local/bin/files", telnetd},
		"tcpd in a server's place":    {"/opt/real/in.telnetd in.telnetd -a", telnetd},
		"the same without a name":     {"/opt/real/in.telnetd", telnetd},
		"a wrapper like tcpd":         {"/opt/wrapper in.telnetd", telnetd},
		"tcpd and a server's link":    {"/usr/sbin/tcpd /usr/local/bin/files", telnetd},
		"tcpd and a shell":            {"/usr/sbin/tcpd /bin/sh -c /usr/sbin/in.telnetd", telnetd},
		"tcpd and env":                {"/usr/sbin/tcpd /usr/bin/env in.telnetd", telnetd},
		"quotes":                      {`/usr/sbin/tcpd "in.telnetd" 'a b'`, telnetd},
		"a server in quotes":          {`"/usr/sbin/in.telnetd" in.telnetd`, telnetd},
		"only another name":           {"/usr/sbin/in.telnetd files", telnetd},
		"a name for PATH":             {"in.telnetd in.telnetd", telnetd},
		"relative to the root":        {"usr/sbin/in.telnetd in.telnetd", telnetd},
		"a link with another name":    {"/usr/local/bin/files files", telnetd},
		"env":                         {"/usr/bin/env env /usr/sbin/in.telnetd", telnetd},
		"a shell":                     {"/bin/sh sh -c 'exec /usr/sbin/in.telnetd -q'", telnetd},
		"a script":                    {"/usr/local/bin/run.sh run.sh", telnetd},
		"BusyBox":                     {"/bin/busybox telnetd -i", "/usr/bin/telnetd"},
		"a server in the arguments":   {"/usr/bin/rsync rsyncd --exclude=/usr/sbin/in.telnetd", "/usr/bin/rsync inetd:demo:" + telnetd},
		"a quote without an end":      {"/usr/bin/env env FOO=it's in.telnetd -x", "/usr/bin/env inetd:demo:" + telnetd},
		"a login shell of BusyBox":    {"/bin/busybox -sh -c in.telnetd", telnetd},
		"a shell of something else":   {`/bin/sh sh -c "exec /usr/bin/nc 10.0.0.1 22"`, "/bin/sh"},
		"a shell of BusyBox":          {"/bin/busybox sh -c 'in.telnetd -i'", telnetd},
		"another one of BusyBox":      {"/bin/busybox nice -n 5 in.telnetd", telnetd},
		"a link to BusyBox":           {"/usr/local/bin/bb timeout 30 in.telnetd", telnetd},
		"BusyBox and a variable":      {"/bin/busybox sh -c '$SERVER'", "/bin/busybox?"},
		"BusyBox with its own name":   {"/bin/busybox busybox telnetd -i", "/usr/bin/telnetd"},
		"a script of something else":  {"/usr/local/bin/other.sh other.sh", "/usr/local/bin/other.sh"},
		"a program that is not known": {"/bin/sh sh -c '$SERVER'", "/bin/sh?"},
		"another program":             {"/usr/bin/rsync rsyncd --daemon", "/usr/bin/rsync"},
		"no arguments":                {"/usr/bin/rsync", "/usr/bin/rsync"},
		"a service of inetd itself":   {"internal", "internal"},
	} {
		m := inetdHost().AddFile(inetdConf, "demo stream tcp nowait root "+tt.entry+"\n", 0o644, 0, 0)
		if got, want := startedPartial(t, m), "inetd:demo:"+tt.want; got != want {
			t.Errorf("%s: %q, want %q", name, got, want)
		}
	}
}

// Tried with xinetd 2.3.15 of Debian 12.
func TestXinetdPrograms(t *testing.T) {
	const telnetd = "/usr/sbin/in.telnetd"
	for name, tt := range map[string]struct{ settings, want string }{
		"tcpd with a name":         {"flags = REUSE NAMEINARGS\nserver = /usr/sbin/tcpd\nserver_args = in.telnetd -a", telnetd},
		"tcpd with a path":         {"flags = nameinargs\nserver = /usr/sbin/tcpd\nserver_args = /opt/x/in.telnetd", "/opt/x/in.telnetd"},
		"tcpd without the flag":    {"server = /usr/sbin/tcpd\nserver_args = in.telnetd", telnetd},
		"a link to tcpd":           {"flags = NAMEINARGS\nserver = /usr/local/bin/wrap\nserver_args = in.telnetd", telnetd},
		"env":                      {"server = /usr/bin/env\nserver_args = /usr/sbin/in.telnetd -q", telnetd},
		"tcpd in a server's place": {"server = /opt/real/in.telnetd\nserver_args = -a", telnetd},
		"env with the flag":        {"flags = NAMEINARGS\nserver = /usr/bin/env\nserver_args = env /usr/sbin/in.telnetd -q", telnetd},
		"BusyBox":                  {"server = /bin/busybox\nserver_args = telnetd -i", "/usr/bin/telnetd"},
		"another program":          {"server = /usr/bin/rsync\nserver_args = --daemon in.telnetd", "/usr/bin/rsync"},
		"names in upper case":      {"FLAGS = NAMEINARGS\nSERVER = /usr/sbin/tcpd\nSERVER_ARGS = in.telnetd", telnetd},
		"the first server counts":  {"server = /usr/sbin/in.telnetd\nserver = /usr/bin/rsync\nserver += x", telnetd},
		"the first disable counts": {"disable = no\ndisable = yes\nserver = /usr/sbin/in.telnetd", telnetd},
		"disable is only set":      {"disable += yes\nserver = /usr/sbin/in.telnetd", telnetd},
		"flags are only set":       {"flags = NAMEINARGS REUSE\nflags -= NAMEINARGS\nserver = /usr/bin/env\nserver_args = env in.telnetd", telnetd},
		"a shell":                  {"server = /bin/sh\nserver_args = /usr/local/bin/run.sh", telnetd},
		"a service of its own":     {"type = INTERNAL", ""},
		"a name that is an option": {"server = /usr/bin/rsync\nserver_args = in.telnetd", "/usr/bin/rsync"},
	} {
		m := inetdHost().AddFile(xinetdConf, "service demo\n{\n"+tt.settings+"\n}\n", 0o644, 0, 0)
		if got, want := startedPartial(t, m), "xinetd:demo:"+tt.want; got != want {
			t.Errorf("%s: %q, want %q", name, got, want)
		}
	}
}

// openbsd-inetd reads an indented line as more of the one before.
func TestInetdLines(t *testing.T) {
	const finger, telnet = "inetd:finger:/usr/sbin/in.fingerd", "inetd:demo:/usr/sbin/in.telnetd"
	for name, tt := range map[string]struct{ conf, want string }{
		"the program on the next line":  {"demo stream tcp nowait root /usr/sbin/tcpd\n\tin.telnetd -x\n", telnet},
		"tcpd on the next line":         {"demo stream tcp nowait root\n  /usr/sbin/tcpd in.telnetd\n", telnet},
		"over three lines":              {"demo stream\n tcp nowait root\n /usr/sbin/tcpd in.telnetd", telnet},
		"an indented entry":             {"finger stream tcp nowait root /usr/sbin/tcpd in.fingerd\n  demo stream tcp nowait root /usr/sbin/tcpd in.telnetd\n", finger + " " + telnet},
		"an indented entry at the top":  {"# old\n  demo stream tcp nowait root /usr/sbin/tcpd in.telnetd\n", telnet},
		"an indented comment":           {"finger stream tcp nowait root /usr/sbin/tcpd in.fingerd\n  # x\ndemo stream tcp nowait root /usr/sbin/tcpd in.telnetd\n", finger + " " + telnet},
		"an indented line that is off":  {"#demo stream tcp nowait root /usr/sbin/tcpd\n\tin.telnetd -x\n", ""},
		"a line that is not indented":   {"demo stream tcp nowait root /usr/sbin/tcpd\nin.telnetd -x\n", "inetd:demo:/usr/sbin/tcpd"},
		"an indented line after a line": {"finger stream tcp nowait root /usr/sbin/in.fingerd in.fingerd\n\t-l -u\n", finger},
	} {
		if got := startedPartial(t, inetdHost().AddFile(inetdConf, tt.conf, 0o644, 0, 0)); got != tt.want {
			t.Errorf("%s: %q, want %q", name, got, tt.want)
		}
	}
}

// The checks know a service by its name, without its address and versions.
func TestInetdServiceNames(t *testing.T) {
	for line, want := range map[string]string{
		"rstatd/2-5 dgram rpc/udp wait root /usr/sbin/tcpd rpc.rstatd":  "inetd:rstatd:/usr/sbin/rpc.rstatd",
		"rstatd/3 dgram rpc/udp wait root /opt/x/statistics statistics": "inetd:rstatd:/opt/x/statistics",
		"127.0.0.1:telnet stream tcp nowait root /opt/x/remote remote":  "inetd:telnet:/opt/x/remote",
		"[::1]:telnet stream tcp6 nowait root /opt/x/remote remote":     "inetd:telnet:/opt/x/remote",
		"tcpmux/telnet stream tcp nowait root /opt/x/remote remote":     "inetd:tcpmux/telnet:/opt/x/remote",
		"127.0.0.1: stream tcp nowait root /opt/x/remote remote":        "inetd:127.0.0.1::/opt/x/remote",
	} {
		m := inetdHost().AddFile(inetdConf, line+"\n", 0o644, 0, 0)
		if got := startedPartial(t, m); got != want {
			t.Errorf("%s: %q, want %q", line, got, want)
		}
		s, _, _ := servicesFacts(t, m)
		if name, _, _ := strings.Cut(line, " "); s.Started[0].Name != name {
			t.Errorf("%s: name %q", line, s.Started[0].Name)
		}
	}
}

// The options of a server behind a shell or a script are not known, and those
// of one that names another server are read.
func TestInetdDaemons(t *testing.T) {
	const weak = "rocommunity public\n"
	for name, tt := range map[string]struct{ entry, want string }{
		"snmpd":                   {"/usr/sbin/snmpd snmpd -f", "known"},
		"snmpd behind tcpd":       {"/usr/sbin/tcpd snmpd -f", "known"},
		"snmpd in a script":       {"/usr/local/bin/snmp.sh snmp.sh", "unknown"},
		"snmpd in a shell":        {"/bin/sh sh -c '/usr/sbin/snmpd -c /etc/weak.conf'", "unknown"},
		"snmpd behind env":        {"/usr/bin/env env /usr/sbin/snmpd -c /etc/weak.conf", "unknown"},
		"a wrapper called snmpd":  {"/opt/wrapper snmpd -c /etc/weak.conf", "unknown"},
		"a script with something": {"/usr/local/bin/run.sh run.sh", "none"},
	} {
		m := inetdHost().AddFile("/usr/sbin/snmpd", "\x7fELFsnmpd", 0o755, 0, 0).
			AddFile("/usr/local/bin/snmp.sh", "#!/bin/sh\nexec /usr/sbin/snmpd -C -c /etc/weak.conf\n", 0o755, 0, 0).
			AddFile("/etc/snmp/snmpd.conf", "rocommunity x7Gq2 127.0.0.1\n", 0o600, 0, 0).AddFile("/etc/weak.conf", weak, 0o600, 0, 0).
			AddFile(inetdConf, "snmp dgram udp wait root "+tt.entry+"\n", 0o644, 0, 0)
		starts := snmpdDaemon.starts(t.Context(), hostfs.NewTestHost(m, nil, false))
		got := "none"
		if len(starts.servers) == 1 && len(starts.problems) == 0 {
			got = "known"
		} else if starts.found && len(starts.problems) > 0 {
			got = "unknown"
		}
		if got != tt.want {
			t.Errorf("%s: %s, want %s: %v", name, got, tt.want, starts.problems)
		}
		if found := strings.Contains(startedPartial(t, m), "/usr/sbin/snmpd"); found != (tt.want != "none") {
			t.Errorf("%s: snmpd among what is started: %v", name, found)
		}
	}
}

// The work on all entries is bounded, and what is left is not known: also of
// the entry that takes the last of it.
func TestInetdWork(t *testing.T) {
	text := "#!/bin/sh\n" + strings.Repeat("# nothing to see here\n", 11000) + "exec /usr/sbin/sshd -i\n"
	m := inetdHost().AddFile("/opt/ssh.sh", text, 0o755, 0, 0).
		AddFile(inetdConf, strings.Repeat("ssh stream tcp nowait root /opt/ssh.sh x\n", 2000), 0o644, 0, 0)
	h := hostfs.NewTestHost(m, nil, false)
	_, r, _ := readServices(t.Context(), h)
	if r.inetdWork > 0 || -r.inetdWork > 2*maxDaemonWork || len(r.unknownPrograms) != 1 {
		t.Errorf("work left %d, unknown %v", r.inetdWork, r.unknownPrograms)
	}
	for left := 1; left < 4*len(text); left += len(text) / 3 {
		r := newServiceReader(h)
		r.inetdWork = left
		r.inetdPrograms("ssh", inetdCommand{program: "/opt/ssh.sh"}, false)
		of := r.daemonRuns["ssh"]
		if !of.runs("sshd") && !of.unknown() || (r.inetdWork <= 0) != (len(r.unknownPrograms) > 0) {
			t.Errorf("with %d: work left %d, unknown %v", left, r.inetdWork, r.unknownPrograms)
		}
	}
}
