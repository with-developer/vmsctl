package collect

import (
	"context"
	"fmt"
	"path"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/with-developer/vmsctl/internal/hostfs"
)

// inetdHost has the programs that the entries of these tests name.
func inetdHost() *hostfs.MemFS {
	m := hostfs.NewMemFS().
		AddFile("/bin/sh", "", 0o755, 0, 0).
		AddFile("/usr/local/bin/run.sh", "#!/bin/sh\nexec in.telnetd -x\n", 0o755, 0, 0).
		AddFile("/usr/local/bin/dir.sh", "#!/bin/sh\nexec \"$DIR/run\"\n", 0o755, 0, 0).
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
	t.Parallel()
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
		"IFS for a space":             {"/bin/sh sh -c exec${IFS}/usr/local/bin/run.sh", telnetd},
		"IFS twice":                   {"/bin/sh sh -c exec$IFS/usr/bin/env${IFS}in.telnetd", telnetd},
		"IFS and a value":             {"/bin/sh sh -c A=/usr/local/bin/run.sh;exec$IFS$A", telnetd},
		"IFS with a default":          {"/bin/sh sh -c exec${IFS:-x}/usr/local/bin/run.sh", telnetd},
		"cd to one":                   {"/bin/sh sh -c cd${IFS}$DIR;./run", "/bin/sh?"},
		"cd to one that is known":     {"/bin/sh sh -c cd${IFS}/opt;./run", "/bin/sh"},
		"a folder that is not known":  {"/bin/sh sh -c $DIR/opt/run", "/bin/sh?"},
		"the same in a script":        {"/usr/local/bin/dir.sh dir.sh", "/usr/local/bin/dir.sh"},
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
	t.Parallel()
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

// Only the inetd of BusyBox joins a line that ends in a backslash with the next one. For openbsd-inetd and inetutils-inetd
// the next line is an entry of its own.
func TestInetdBackslash(t *testing.T) {
	t.Parallel()
	const (
		telnet = "telnet stream tcp nowait root /usr/sbin/tcpd in.telnetd"
		finger = "finger stream tcp nowait root /usr/sbin/in.fingerd in.fingerd"
		both   = "inetd:finger:/usr/sbin/in.fingerd inetd:telnet:/usr/sbin/in.telnetd"
		only   = "inetd:telnet:/usr/sbin/in.telnetd"
	)
	for name, tt := range map[string]struct{ conf, want string }{
		"behind an entry":            {finger + " \\\n" + telnet, both},
		"without a space":            {finger + "\\\n" + telnet, both},
		"with a carriage return":     {finger + " \\\r\n" + telnet + "\r\n", both},
		"behind a comment":           {"# old \\\n" + telnet, only},
		"behind a comment, indented": {"# old \\\n  " + telnet, only},
		"behind an old entry":        {"#" + finger + " \\\n" + telnet, only},
		"behind an entry's comment":  {finger + " # x \\\n" + telnet, both},
		"two times":                  {"# old \\\n" + finger + " \\\n" + telnet, both},
		"before a comment":           {finger + " \\\n#" + telnet, "inetd:finger:/usr/sbin/in.fingerd"},
		"before more of the entry":   {"telnet stream tcp nowait root \\\n/usr/sbin/tcpd in.telnetd -a -b -c -d", only},
		"before the name for tcpd":   {"telnet stream tcp nowait root /usr/sbin/tcpd \\\n in.telnetd", only},
		"and the name on a third":    {"# old \\\ntelnet stream tcp nowait root /usr/sbin/tcpd\n in.telnetd", only},
		"at the end":                 {telnet + " \\", only},
		"in the name for tcpd":       {"telnet stream tcp nowait root /usr/sbin/tcpd in.tel\\\nnetd -a", "inetd:telnet:/usr/sbin/in.tel " + only},
		"in the program":             {"telnet stream tcp nowait root /usr/sbin/in.tel\\\nnetd in.telnetd", "inetd:telnet:/usr/sbin/in.tel " + only},
		"in the type":                {"telnet st\\\nream tcp nowait root /usr/sbin/in.telnetd in.telnetd", only},
	} {
		if got := startedPartial(t, inetdHost().AddFile(inetdConf, tt.conf, 0o644, 0, 0)); got != tt.want {
			t.Errorf("%s: %q, want %q", name, got, tt.want)
		}
	}
}

// openbsd-inetd reads an indented line as more of the one before.
func TestInetdLines(t *testing.T) {
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
	text := "#!/bin/sh\n" + strings.Repeat("# nothing to see here\n", 11000) + "exec /usr/sbin/sshd -i\n"
	m := inetdHost().AddFile("/opt/ssh.sh", text, 0o755, 0, 0).
		AddFile(inetdConf, strings.Repeat("ssh stream tcp nowait root /opt/ssh.sh x\n", 2000), 0o644, 0, 0)
	h := hostfs.NewTestHost(m, nil, false)
	_, r, _ := readServices(t.Context(), h)
	if r.inetdWork > 0 || -r.inetdWork > 2*maxDaemonWork || len(r.unknownPrograms) != 1 {
		t.Errorf("work left %d, unknown %v", r.inetdWork, r.unknownPrograms)
	}
	for left := 1; left < 4*len(text); left += len(text) / 3 {
		r := newServiceReader(t.Context(), h)
		r.inetdWork = left
		r.inetdPrograms("ssh", inetdCommand{program: "/opt/ssh.sh"}, false)
		of := r.daemonRuns["ssh"]
		if !of.runs("sshd") && !of.unknown() || (r.inetdWork <= 0) != (len(r.unknownPrograms) > 0) {
			t.Errorf("with %d: work left %d, unknown %v", left, r.inetdWork, r.unknownPrograms)
		}
	}
}

// An entry that takes all that one may leaves enough for the next ones.
func TestInetdWorkOfOneEntry(t *testing.T) {
	t.Parallel()
	m := inetdHost().AddFile("/opt/heavy", heavyScript, 0o755, 0, 0).AddFile("/opt/long", "#!/bin/sh\n"+strings.Repeat("#", maxScript-100), 0o755, 0, 0).
		AddFile(inetdConf, "one stream tcp nowait root /opt/heavy x\nbar stream tcp nowait root /usr/local/bin/run.sh x\n", 0o644, 0, 0)
	f := servicesCollect(t, hostfs.NewTestHost(m, nil, false))
	if got := startedNames(f.Value.(*Services)); !strings.Contains(got, "inetd:bar:/usr/sbin/in.telnetd") || !slices.Contains(f.Partial, "started") {
		t.Errorf("started %s, partial %v", got, f.Partial)
	}
}

// xinetd passes over a line of disable, server or id that has not exactly one
// value, and a # that does not begin the line begins no comment. Each was tried
// with xinetd 2.3.15 of Debian 12 and CentOS 7.
func TestXinetdComments(t *testing.T) {
	t.Parallel()
	const telnetd, rsync = "server = /usr/sbin/in.telnetd\n", "server = /usr/bin/rsync"
	for name, tt := range map[string]struct {
		defaults, settings string
		want               string // the program, "off" when the service is off
	}{
		"a comment after disable":              {"", telnetd + "disable = yes # closed 2020", "/usr/sbin/in.telnetd"},
		"only a # after disable":               {"", telnetd + "disable = yes #", "/usr/sbin/in.telnetd"},
		"two values of disable":                {"", telnetd + "disable = yes no", "/usr/sbin/in.telnetd"},
		"disable without a comment":            {"", telnetd + "disable = yes", "off"},
		"a value that is not known":            {"", telnetd + "disable = yes#closed\ndisable = no", "/usr/sbin/in.telnetd"}, // off on Debian
		"only a value that is not known":       {"", telnetd + "disable = yes\r", "off"},
		"such a value two times":               {"", telnetd + "disable = true\ndisable = yes\r", "off"},
		"such a value, and yes":                {"", telnetd + "disable = yes\r\ndisable = yes", "off"},
		"such a value after no":                {"", telnetd + "disable = no\ndisable = yes\r", "/usr/sbin/in.telnetd"},
		"such a value that enabled names":      {"enabled = demo", telnetd + "disable = yes\r", "/usr/sbin/in.telnetd"},
		"a carriage return on its own":         {"", telnetd + "disable = yes \r", "/usr/sbin/in.telnetd"},
		"a comment before disable":             {"", telnetd + "\t# disable = no\ndisable = yes", "off"},
		"disable = no after a line that fails": {"", telnetd + "disable = yes # closed 2020\ndisable = no", "/usr/sbin/in.telnetd"},
		"disable = yes after such a line":      {"", telnetd + "disable = no # x\ndisable = yes", "off"},
		"such a line after disable = yes":      {"", telnetd + "disable = yes\ndisable = no # x", "off"},
		"a comment after the first server":     {"", rsync + " # old\n" + telnetd, "/usr/sbin/in.telnetd"},
		"two values of the first server":       {"", rsync + " -a\n" + telnetd, "/usr/sbin/in.telnetd"},
		"no value of the first server":         {"", "server =\n" + telnetd, "/usr/sbin/in.telnetd"},
		"a comment after the second server":    {"", telnetd + rsync + " # new", "/usr/sbin/in.telnetd"},
		"no server is left":                    {"", telnetd[:len(telnetd)-1] + " # x", ""},
		"a brace in what is no comment":        {"", "server_args = -a # with {x}\n" + telnetd, "/usr/sbin/in.telnetd"},
		"arguments after a #":                  {"", "server = /usr/bin/env\nserver_args = A=1 in.telnetd # x", "/usr/sbin/in.telnetd"},
		"a name after a # is enabled":          {"enabled = foo # demo", telnetd, "/usr/sbin/in.telnetd"},
		"a name after a # is disabled":         {"disabled = foo # demo", telnetd, "off"},
		"id":                                   {"disabled = foo", telnetd + "id = foo", "off"},
		"a comment after id":                   {"disabled = foo", telnetd + "id = foo # x", "/usr/sbin/in.telnetd"},
		"a second id":                          {"disabled = foo", telnetd + "id = bar\nid = foo", "/usr/sbin/in.telnetd"},
	} {
		conf := "defaults # of all\n{\n" + tt.defaults + "\n}\nservice demo # x\n{\n" + tt.settings + "\n}\n"
		want := "xinetd:demo:" + tt.want
		if tt.want == "off" {
			want = ""
		}
		m := inetdHost().AddFile(xinetdConf, "includedir /etc/xinetd.d # more\n", 0o644, 0, 0).AddFile("/etc/xinetd.d/demo", conf, 0o644, 0, 0)
		if got := startedPartial(t, m); got != want {
			t.Errorf("%s: %q, want %q", name, got, want)
		}
	}
}

// What xinetd reads as a section, and what it passes over: up to the next line with only "}". Each was tried with xinetd
// 2.3.15 of CentOS 7 and Amazon Linux 2, and with that of Debian 12 and 13, Ubuntu 22.04 and openSUSE Leap 15.6.
func TestXinetdSections(t *testing.T) {
	t.Parallel()
	const (
		on       = "xinetd:demo:/usr/sbin/in.telnetd"
		demo     = "service demo\n{\n server = /usr/sbin/in.telnetd\n}\n"
		disabled = "defaults\n{\n disabled = demo\n}\n"
	)
	in := func(line string) string { return strings.Replace(demo, "{\n", "{\n "+line+"\n", 1) }
	for name, tt := range map[string]struct{ conf, want string }{
		"braces in the arguments":              {in("server_args = -f {x}"), on},
		"braces in a variable":                 {in("env = A={x}"), on},
		"a brace on its own in the arguments":  {in("server_args = -a }"), on},
		"off after braces in the arguments":    {in("server_args = {x}\n disable = yes"), ""},
		"a comment before the brace":           {strings.Replace(demo, "\n{", "\n# x\n\n\t{ ", 1), on},
		"more words behind the name":           {strings.Replace(demo, "demo", "demo {x}", 1), on},
		"capitals":                             {strings.Replace(demo, "service", "SERVICE", 1), on},
		"includedir in capitals":               {"IncludeDir /etc/xinetd.d\n", on},
		"include in capitals":                  {"INCLUDE /etc/xinetd.d/demo\n", on},
		"includedir with a slash":              {"includedir /etc/xinetd.d/\n", on},
		"includedir with more slashes":         {"includedir /etc//./xinetd.d//\n", on},
		"include with more slashes":            {"include /etc//./xinetd.d//demo\n", on},
		"disabled":                             {disabled + demo, ""},
		"disabled, and a carriage return":      {strings.Replace(disabled, "demo", "demo\r", 1) + demo, on},
		"defaults and a carriage return":       {strings.Replace(disabled, "defaults", "defaults\r", 1) + demo, on},
		"braces and a carriage return":         {strings.ReplaceAll(strings.ReplaceAll(disabled, "{", "{\r"), "}", "}\r") + demo, ""},
		"a word and a space on their own":      {"service foo\n{\n word \n}\n" + demo, on},
		"disabled below":                       {demo + disabled, ""},
		"disabled in capitals":                 {strings.ToUpper(disabled) + demo, ""},
		"a -= that adds":                       {strings.Replace(disabled, "=", "-=", 1) + demo, ""},
		"a second defaults":                    {"defaults\n{\n}\n" + disabled + demo, on},
		"a second defaults in capitals":        {"DEFAULTS\n{\n}\n" + disabled + demo, on},
		"defaults of another file":             {"defaults\n{\n}\ninclude /etc/off\n" + demo, ""},
		"defaults without an end":              {demo + "defaults\n{\n disabled = demo\n", ""},
		"defaults with the brace behind":       {strings.Replace(disabled, "\n{", " {", 1) + demo, on},
		"defaults with more behind the brace":  {strings.Replace(disabled, "{", "{ # x", 1) + demo, on},
		"defaults after a line of nothing":     {"nothing\n" + disabled + demo, on},
		"defaults after a brace":               {"}\n" + disabled + demo, on},
		"defaults after a service on one line": {"service foo { }\n" + disabled + demo, on},
		"defaults after a mark of UTF-8":       {"\ufeff# x\n" + disabled + demo, on},
		"defaults after a line that fails":     {"service foo\n{\n a b\n}\n" + disabled + demo, ""},
		"disabled after a line that fails":     {"defaults\n{\n a b\n disabled = demo\n}\nservice foo\n{\n disable = yes\n}\n" + demo, on},
		"disabled=demo":                        {"defaults\n{\n disabled=demo\n}\nservice foo\n{\n disable = yes\n}\n" + demo, on},
		"a service without an end":             {strings.TrimSuffix(demo, "}\n"), ""},
		"a service with a line that fails":     {in("a b"), ""},
		"a service with the brace behind":      {strings.Replace(demo, "\n{", " {", 1), ""},
		"a service in one line":                {"service demo { server = /usr/sbin/in.telnetd }\n", ""},
		"a service in another one":             {"service foo\n{\n disable = yes\n" + demo, ""},
		"an include in a service":              {"service foo\n{\n include /etc/xinetd.d/demo\n}\n", ""},
	} {
		m := inetdHost().AddFile(xinetdConf, tt.conf, 0o644, 0, 0).AddFile("/etc/xinetd.d/demo", demo, 0o644, 0, 0).AddFile("/etc/off", disabled, 0o644, 0, 0)
		if got := startedPartial(t, m); got != tt.want {
			t.Errorf("%s: %q, want %q", name, got, tt.want)
		}
	}

}

// Some xinetds write behind the end of a line in a service that is a word on its own, into the next lines. The service is off,
// and a service behind it can only be missed. What else is there is not known: they can miss the defaults that turn a service
// off. The same holds for what xinetd cuts at another place. Tried as above.
func TestXinetdMisread(t *testing.T) {
	t.Parallel()
	const (
		on       = "xinetd:demo:/usr/sbin/in.telnetd"
		demo     = "service demo\n{\n server = /usr/sbin/in.telnetd\n}\n"
		disabled = "defaults\n{\n disabled = demo\n}\n"
		word     = "service foo\n{\n disable = yes\n only_from = 10.0.0.1 \\\n 10.0.0.2\n}\n"
	)
	long := func(n int) string { return "#" + strings.Repeat("x", n-1) + "\n" } // n without the end of the line
	for name, tt := range map[string]struct {
		conf, want string
		reports    int
	}{
		"a word":                        {word, "", 0},
		"a word, and a service":         {word + demo, on, 0},
		"a word, and a defaults":        {word + disabled + demo, "", 1},
		"a word, a service, a defaults": {word + demo + disabled, "", 1},
		"a word, and an includedir":     {word + "includedir /etc/xinetd.d\n", on, 1},
		"a word, and a stray one":       {word + "stray\n" + demo, "", 1},
		"a word, and a broken service":  {word + "service bar\n" + demo, "", 1},
		"a word that goes on":           {strings.Replace(demo, "}", "word\n\n = 5\n}", 1), "", 1},
		"a word in the defaults":        {"defaults\n{\n word\n disabled = demo\n}\n" + demo, on, 1},
		"many words":                    {strings.Repeat(word+disabled, 100), "", 1},
		"many words in the defaults":    {strings.Repeat("defaults\n{\n word\n}\n}\n", 100), "", 1},
		"a line of NULs":                {"\x00\x00\nincludedir /etc/xinetd.d\n", "", 1},
		"NULs in a service":             {strings.Replace(demo, "{\n", "{\n\x00 \x00\n", 1), "", 1},
		"a NUL in a list":               {strings.Replace(disabled, "demo", "x\x00 demo", 1) + demo, "", 1},
		"a line that fits":              {long(8191) + demo, on, 0},
		"a line that is too long":       {long(8192) + demo, on, 1},
		"many of them":                  {strings.Repeat(long(9000), 20) + demo, on, 1},
	} {
		m := inetdHost().AddFile(xinetdConf, tt.conf, 0o644, 0, 0).AddFile("/etc/xinetd.d/demo", demo, 0o644, 0, 0)
		s, complete, skipped := servicesFacts(t, m)
		if got := startedNames(s); got != tt.want || len(skipped) != tt.reports || complete != (tt.reports == 0) {
			t.Errorf("%s: %q, want %q; complete %v, %d reports, want %d: %.200s", name, got, tt.want, complete, len(skipped), tt.reports, fmt.Sprint(skipped))
		}
	}
}

// A service that "enabled" names is on for some xinetds with "disable = yes" too, and for all of them a list that does not
// name it turns it off. Tried as above.
func TestXinetdEnabled(t *testing.T) {
	t.Parallel()
	const on = "xinetd:demo:/usr/sbin/in.telnetd"
	for name, tt := range map[string]struct{ defaults, settings, want string }{
		"enabled":                        {"enabled = demo", "", on},
		"enabled and disable":            {"enabled = demo", "disable = yes", on}, // off on Debian, Ubuntu and SUSE
		"one of several":                 {"enabled = foo demo", "disable = yes", on},
		"added":                          {"enabled = foo\nenabled += demo", "disable = yes", on},
		"taken away, which adds":         {"enabled = foo\nenabled -= demo", "disable = yes", on},
		"in capitals":                    {"enabled = DEMO", "", on},
		"in capitals, and disable":       {"ENABLED = DEMO", "disable = yes", on},
		"by its id":                      {"enabled = foo", "id = Foo\ndisable = yes", on},
		"by its name, with an id":        {"enabled = demo", "id = foo", ""},
		"disabled too":                   {"enabled = demo\ndisabled = demo", "disable = yes", ""},
		"another one":                    {"enabled = foo", "", ""},
		"another one, and disable = no":  {"enabled = foo", "disable = no", ""},
		"another one, and disable = yes": {"enabled = foo", "disable = yes", ""},
		"none":                           {"enabled =", "", ""},
		"no list":                        {"", "disable = yes", ""},
	} {
		conf := "defaults\n{\n" + tt.defaults + "\n}\nincludedir /etc/xinetd.d\n"
		m := inetdHost().AddFile(xinetdConf, conf, 0o644, 0, 0).
			AddFile("/etc/xinetd.d/demo", "service demo\n{\nserver = /usr/sbin/in.telnetd\n"+tt.settings+"\n}\n", 0o644, 0, 0)
		if got := startedPartial(t, m); got != tt.want {
			t.Errorf("%s: %q, want %q", name, got, tt.want)
		}
	}
}

// The values of a setting are put together in the order of the lines.
func TestXinetdOperators(t *testing.T) {
	t.Parallel()
	for conf, want := range map[string]string{
		"only_from = a b\nonly_from += c":                   "a b c",
		"only_from += a\nonly_from += b":                    "a b",
		"only_from = a b a c\nonly_from -= a c":             "b",
		"only_from = a b\nonly_from -= a\nonly_from += a":   "b a",
		"only_from -= a\nonly_from += a b":                  "a b",
		"only_from = a b\nonly_from -= b\nonly_from = b c":  "b c",
		"only_from = a\nonly_from += b c\nonly_from -= b d": "a c",
	} {
		s, _, _ := servicesFacts(t, hostfs.NewMemFS().AddFile(xinetdConf, "service demo\n{\n"+conf+"\n}\n", 0o644, 0, 0))
		if got := s.Xinetd[0].Settings["only_from"]; got != want {
			t.Errorf("%q: %q, want %q", conf, got, want)
		}
	}
}

// Lines that go on are put together once.
func TestInetdLongLines(t *testing.T) {
	// Not parallel: it measures time.
	for name, line := range map[string]string{"only backslashes": "\\\n", "words": "x \\\n", "comments": "# \\\n"} {
		took := func(n int) time.Duration {
			data := []byte(strings.Repeat(line, n/len(line)))
			best := time.Hour
			for range 3 {
				start := time.Now()
				newServiceReader(t.Context(), hostfs.NewTestHost(hostfs.NewMemFS().AddFile(inetdConf, string(data), 0o644, 0, 0), nil, false)).inetd()
				best = min(best, time.Since(start))
			}
			return best
		}
		// The square would take 64 times as long.
		if small, large := took(128<<10), took(1<<20); large > 24*small+100*time.Millisecond {
			t.Errorf("%s: %v for 128 KB, %v for 1 MB", name, small, large)
		}
	}
}

// The time to read a file grows with its length, not with its square, and ends with the context.
func TestXinetdLongLists(t *testing.T) {
	// Not parallel: it measures time.
	const n = 60000
	var remove, add, many strings.Builder
	for i := range n {
		fmt.Fprintf(&remove, "only_from -= b%d\n", i)
		fmt.Fprintf(&add, "only_from += b%d\n", i)
		fmt.Fprintf(&many, "z%d ", i)
	}
	for name, conf := range map[string]string{
		"-= in many lines": "service demo\n{\nonly_from = " + strings.ReplaceAll(many.String(), "z", "a") + "\n" + remove.String() + "}\n",
		"-= in one line":   "service demo\n{\nonly_from = " + strings.ReplaceAll(many.String(), "z", "a") + "\nonly_from -= " + many.String() + "\n}\n",
		"+= in many lines": "service demo\n{\n" + add.String() + "}\n",
		"many services":    "defaults\n{\ndisabled = " + many.String() + "\nenabled = " + many.String() + "\n}\n" + strings.Repeat("service demo\n{\n}\n", n),
	} {
		m := hostfs.NewMemFS().AddFile(xinetdConf, conf, 0o644, 0, 0)
		start := time.Now()
		r := newServiceReader(t.Context(), hostfs.NewTestHost(m, nil, false))
		if x := r.xinetd(t.Context()); len(x) == 0 || len(r.skipped) > 1 || len(r.skipped) == 1 && !strings.Contains(r.skipped[0], "too long for xinetd") {
			t.Errorf("%s: %d services, skipped %v", name, len(x), r.skipped)
		}
		took := time.Since(start)
		t.Logf("%s: %v", name, took)
		if took > 10*time.Second { // some milliseconds; the square of n takes a minute
			t.Errorf("%s: %v", name, took)
		}
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if r.skipped = nil; len(r.xinetd(ctx)) > 0 || !strings.Contains(fmt.Sprint(r.skipped), context.Canceled.Error()) {
			t.Errorf("%s: read to the end after the context ended", name)
		}
	}
}
