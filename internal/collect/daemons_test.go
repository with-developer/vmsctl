package collect

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"slices"
	"strings"
	"testing"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

const (
	snmpdUnit   = "/lib/systemd/system/snmpd.service"
	vsftpdUnit  = "/usr/lib/systemd/system/vsftpd.service"
	otherSNMP   = "/root/other.conf"
	otherVsftpd = "/etc/vsftpd2.conf"
)

// snmpdHost is a host whose unit, that of Debian 12, starts snmpd, with a file
// in /root that lets everybody in.
func snmpdHost(t *testing.T, change func(*hostfs.MemFS)) *hostfs.Host {
	t.Helper()
	m := hostfs.NewMemFS().AddFile(snmpdUnit, loadTree(t, "debian-12")[snmpdUnit], 0o644, 0, 0).
		AddSymlink(unitDir+"multi-user.target.wants/snmpd.service", snmpdUnit).
		AddFile("/usr/sbin/snmpd", "", 0o755, 0, 0).
		AddFile("/etc/snmp/snmpd.conf", "agentaddress udp:161\nrouser alice\n", 0o600, 0, 0).
		AddFile(otherSNMP, "rocommunity public\n", 0o600, 0, 0)
	if change != nil {
		change(m)
	}
	return hostfs.NewTestHost(m, nil, false)
}

// startWith is a drop-in that gives a unit another command line.
func startWith(unit, command string) func(*hostfs.MemFS) {
	return func(m *hostfs.MemFS) {
		m.AddFile(unitDir+unit+".d/o.conf", "[Service]\nExecStart=\nExecStart="+command+"\n", 0o644, 0, 0)
	}
}

func snmpFacts(t *testing.T, h *hostfs.Host) (*SNMP, engine.Facts) {
	t.Helper()
	f, err := snmpCollector{}.Collect(t.Context(), h)
	if err != nil {
		t.Fatal(err)
	}
	return f.Value.(*SNMP), f
}

// Where the agent's configuration comes from. Each was compared with what
// snmpd of Debian 12, Ubuntu 22.04 and Rocky Linux 9 answers.
func TestSNMPAgentConfiguration(t *testing.T) {
	t.Parallel()
	add := func(file, text string) func(*hostfs.MemFS) {
		return func(m *hostfs.MemFS) { m.AddFile(file, text, 0o600, 0, 0) }
	}
	both := func(changes ...func(*hostfs.MemFS)) func(*hostfs.MemFS) {
		return func(m *hostfs.MemFS) {
			for _, c := range changes {
				c(m)
			}
		}
	}
	snmpd := func(options string) func(*hostfs.MemFS) {
		return startWith("snmpd.service", "/usr/sbin/snmpd -f "+options)
	}
	unit := func(service string) func(*hostfs.MemFS) {
		return add(unitDir+"snmpd.service.d/o.conf", "[Service]\n"+service+"\n")
	}
	const (
		public = "rocommunity public\n"
		dropin = unitDir + "snmpd.service.d/o.conf"
	)
	for name, tc := range map[string]struct {
		change func(*hostfs.MemFS)
		want   string // where the community entries are
		reason string // why the facts are not complete
	}{
		"stock":                       {nil, "", ""},
		"a file":                      {snmpd("-c " + otherSNMP), otherSNMP + ":1", ""},
		"two files in one":            {both(snmpd("-c /etc/a,"+otherSNMP), add("/etc/a", "rwcommunity private\n")), "/etc/a:1 " + otherSNMP + ":1", ""},
		"the last -c counts":          {both(snmpd("-c "+otherSNMP+" -c/etc/a"), add("/etc/a", "rwcommunity private\n")), "/etc/a:1", ""},
		"only its own file":           {both(snmpd("-C -c /etc/a"), add("/etc/snmp/snmpd.conf", public), add("/etc/a", "rouser x\n")), "", ""},
		"a setting":                   {snmpd("--rocommunity=public"), dropin + ":3", ""},
		"a setting with its source":   {snmpd("\"--rocommunity=public 10.0.0.1\""), dropin + ":3", ""},
		"-Y":                          {snmpd("-Y rwcommunity=private"), dropin + ":3", ""},
		"another name":                {both(snmpd("-n foo"), add("/etc/snmp/foo.conf", public), add("/etc/snmp/snmpd.conf", public)), "/etc/snmp/foo.conf:1", ""},
		"after an address":            {snmpd("udp:127.0.0.1:161 -c " + otherSNMP), otherSNMP + ":1", ""},
		"after a log file":            {snmpd("-Lf /var/log/c -LS w daemon -LSwd -LO 6 -LF 0-3 /x -c " + otherSNMP), otherSNMP + ":1", ""},
		"-L alone":                    {snmpd("-L -c " + otherSNMP), otherSNMP + ":1", ""},
		"after log options":           {snmpd("-Lf /var/log/c -LSwd -LO 6 -LE4 -LF0-3 /x -LS4d -c " + otherSNMP), otherSNMP + ":1", ""},
		"-D takes nothing":            {snmpd("-D -c " + otherSNMP + " -DALL"), otherSNMP + ":1", ""},
		"the state, Debian":           {add("/var/lib/snmp/snmpd.conf", public), "/var/lib/snmp/snmpd.conf:1", ""},
		"the state, Red Hat":          {add("/var/lib/net-snmp/snmpd.conf", public), "/var/lib/net-snmp/snmpd.conf:1", ""},
		"a state being saved":         {both(add("/var/lib/snmp/snmpd.0.conf", public), add("/var/lib/snmp/snmpd.1.conf", public), add("/var/lib/snmp/snmpd.3.conf", public)), "/var/lib/snmp/snmpd.0.conf:1 /var/lib/snmp/snmpd.1.conf:1", ""},
		"the library directory":       {add("/usr/lib/x86_64-linux-gnu/snmp/snmpd.conf", public), "/usr/lib/x86_64-linux-gnu/snmp/snmpd.conf:1", ""},
		"snmp.conf, not for snmpd":    {add("/etc/snmp/snmp.conf", public), "", ""},
		"snmp.conf, for snmpd":        {add("/etc/snmp/snmp.conf", "[snmpd] "+public+public), "/etc/snmp/snmp.conf:1", ""},
		"a section":                   {add("/etc/snmp/snmpd.conf", "[snmp]\n"+public+"[snmpd]\n"+public), "/etc/snmp/snmpd.conf:4", ""},
		"other directories":           {both(unit("Environment=SNMPCONFPATH=/srv/a:/srv/b"), add("/srv/b/snmpd.conf", public), add("/etc/snmp/snmpd.conf", public)), "/srv/b/snmpd.conf:1", ""},
		"another state directory":     {both(unit("Environment=SNMP_PERSISTENT_DIR=/srv/a"), add("/srv/a/snmpd.conf", public), add("/var/lib/snmp/snmpd.conf", public)), "/srv/a/snmpd.conf:1", ""},
		"the home of a user":          {both(unit("User=snmp"), add("/etc/passwd", "snmp:x:9:9::/home/snmp:/bin/false\n"), add("/home/snmp/.snmp/snmpd.conf", public)), "/home/snmp/.snmp/snmpd.conf:1", ""},
		"HOME":                        {both(unit("Environment=HOME=/root"), add("/root/.snmp/snmpd.conf", public)), "/root/.snmp/snmpd.conf:1", ""},
		"no home":                     {add("/root/.snmp/snmpd.conf", public), "", ""},
		"an include next to the file": {both(snmpd("-c /srv/a"), add("/srv/a", "includeFile b\n"), add("/srv/b", public)), "/srv/b:1", ""},
		"an environment file": {both(unit("EnvironmentFile=/etc/sysconfig/snmpd\nExecStart=\nExecStart=/usr/sbin/snmpd $OPTIONS"),
			add("/etc/sysconfig/snmpd", "OPTIONS=\"-c "+otherSNMP+"\"\n")), otherSNMP + ":1", ""},
		"a second agent": {func(m *hostfs.MemFS) {
			enable(m, "agent2.service", "[Service]\nExecStart=/usr/sbin/snmpd -C -c "+otherSNMP+" udp:1161\n")
		}, otherSNMP + ":1", ""},
		"another program of the same size": {func(m *hostfs.MemFS) {
			m.AddFile("/usr/sbin/snmpd", "a", 0o755, 0, 0).AddFile("/usr/sbin/snmptrapd", "b", 0o755, 0, 0)
			enable(m, "trap.service", "[Service]\nExecStart=/usr/sbin/snmptrapd -F x\n")
		}, "", ""},
		"a copy": {func(m *hostfs.MemFS) {
			m.AddFile("/usr/sbin/snmpd", "a", 0o755, 0, 0).AddFile("/opt/agent", "a", 0o755, 0, 0)
			enable(m, "agent2.service", "[Service]\nExecStart=/opt/agent -c "+otherSNMP+"\n")
		}, otherSNMP + ":1", ""},
		"equal signs first":              {snmpd("-Y =rocommunity=public"), dropin + ":3", ""},
		"a state directory as an option": {both(snmpd("--persistentDir=/srv/a"), add("/srv/a/snmpd.conf", public)), "/srv/a/snmpd.conf:1", ""},
		"inetd":                          {add(inetdConf, "snmp dgram udp wait root /usr/sbin/snmpd snmpd -c "+otherSNMP+"\n"), otherSNMP + ":1", ""},

		"-Y in words":        {snmpd(`-Y "rocommunity public=x"`), dropin + ":3", ""},
		"a searched include": {both(add("/etc/snmp/snmpd.conf", "includeSearch extra\n"), add("/usr/share/snmp/extra.conf", public)), "/usr/share/snmp/extra.conf:1", ""},
		"its own directories, not the state": {both(unit("Environment=SNMPCONFPATH=/srv/a SNMP_PERSISTENT_DIR=/srv/b"),
			add("/srv/a/snmpd.conf", "rouser x\n"), add("/srv/b/snmpd.conf", public), add("/var/lib/snmp/snmpd.conf", public)), "", ""},

		"a name with a space":     {snmpd(`"--rocommunity public=x"`), "", "a setting without its value"},
		"a variable as a value":   {unit("PassEnvironment=X\nExecStart=\nExecStart=/usr/sbin/snmpd -p $X"), "", "an option with a value that is not known"},
		"a variable after -L":     {unit("PassEnvironment=X\nExecStart=\nExecStart=/usr/sbin/snmpd -L${X}"), "", "that is not known"},
		"a variable to log to":    {unit("PassEnvironment=X\nExecStart=\nExecStart=/usr/sbin/snmpd -Lf $X"), "", "a log option that vmsctl does not know"},
		"a relative directory":    {unit("Environment=SNMPCONFPATH=conf"), "", "reads are not known (SNMPCONFPATH)"},
		"no directory":            {unit("Environment=SNMPCONFPATH="), "", "reads are not known (SNMPCONFPATH)"},
		"a relative state":        {unit("Environment=SNMP_PERSISTENT_DIR=x"), "", "reads are not known (SNMP_PERSISTENT_DIR)"},
		"a user not in passwd":    {unit("User=ldap"), "", "reads are not known (the home directory of its user)"},
		"a relative home":         {unit("Environment=HOME=x"), "", "reads are not known (HOME)"},
		"a missing file":          {snmpd("-c /etc/none"), "", "a configuration file that the agent is started with: read /etc/none"},
		"a relative file":         {snmpd("-c other.conf"), "", "a configuration file without a full path"},
		"a variable":              {unit("PassEnvironment=X\nExecStart=\nExecStart=/usr/sbin/snmpd $X"), "", "it has an argument that is not known at " + dropin},
		"part of a file":          {unit("PassEnvironment=X\nExecStart=\nExecStart=/usr/sbin/snmpd -c /etc/${X}"), "", "it has an option with a value that is not known"},
		"directories not known":   {unit("PassEnvironment=SNMPCONFPATH"), "", "the directories that the SNMP agent of snmpd.service reads are not known (SNMPCONFPATH)"},
		"a shell":                 {startWith("snmpd.service", "/bin/sh -c 'exec /usr/sbin/snmpd -c "+otherSNMP+"'"), "", "snmpd.service starts snmpd through another program"},
		"another program":         {startWith("snmpd.service", "/opt/start-agent"), "", "snmpd.service does not start snmpd itself"},
		"an option of the future": {snmpd("-Z"), "", "an option that vmsctl does not know"},
		"no option value":         {snmpd("-c"), "", "an option without its argument"},
		"an empty log option":     {snmpd(`-fL ""`), "", "a log option that vmsctl does not know"},
		"a file tree of its own":  {unit("RootDirectory=/srv"), "", "it has a file tree of its own"},
	} {
		s, f := snmpFacts(t, snmpdHost(t, tc.change))
		var where []string
		for _, c := range s.Communities {
			where = append(where, c.Where)
		}
		if got := strings.Join(where, " "); got != tc.want {
			t.Errorf("%s: communities at %q, want %q", name, got, tc.want)
		}
		reason := strings.Join(f.Skipped, "\n")
		if !strings.Contains(reason, tc.reason) || tc.reason == "" && reason != "" {
			t.Errorf("%s: reason %q, want %q", name, reason, tc.reason)
		}
		if !s.Present || (tc.reason != "") != slices.Contains(f.Partial, "communities") {
			t.Errorf("%s: present %v, partial %v", name, s.Present, f.Partial)
		}
	}
	// An agent without a configuration at the usual places: a review.
	if s, _ := snmpFacts(t, snmpdHost(t, func(m *hostfs.MemFS) {
		m.SetError("/etc/snmp/snmpd.conf", fs.ErrNotExist)
		startWith("snmpd.service", "/opt/start-agent")(m)
	})); s.Present {
		t.Error("an agent whose configuration is nowhere has none")
	}
}

// An agent built from source reads the directories it was built with. Compared with net-snmp 5.9.4 (./configure) and 5.9.1
// (--sysconfdir=/etc), which name them with -Dread_config:path, and what they answered. The one with the library of a package of the
// same version read the directories of the package.
func TestSNMPAgentBuiltFromSource(t *testing.T) {
	t.Parallel()
	const (
		public  = "rocommunity public\n"
		strong  = "rouser alice\n"
		local   = "/usr/local/etc/snmp/snmpd.conf"
		etc     = "/etc/snmp/snmpd.conf"
		share   = "/usr/local/share/snmp/snmpd.conf"
		eitherR = "whether the SNMP agent reads /usr/local/etc/snmp or /etc/snmp was decided"
		eitherE = "whether the SNMP agent reads /etc/snmp or /usr/local/etc/snmp was decided"
	)
	for name, tc := range map[string]struct {
		program  string // "" for /usr/local/sbin/snmpd
		files    map[string]string
		want     string // where the community entries are
		reason   string
		loopback string
	}{
		"its own file":                 {"", map[string]string{local: public}, local + ":1", "", "false"},
		"its own file, for the host":   {"", map[string]string{local: "agentaddress 127.0.0.1\n" + public}, local + ":2", "", "true"},
		"the shared directory":         {"", map[string]string{share: public}, share + ":1", "", "false"},
		"the library directory":        {"", map[string]string{"/usr/local/lib/snmp/snmpd.local.conf": public}, "/usr/local/lib/snmp/snmpd.local.conf:1", "", "false"},
		"the other library directory":  {"", map[string]string{"/usr/local/lib64/snmp/snmpd.conf": public}, "/usr/local/lib64/snmp/snmpd.conf:1", "", "false"},
		"settings for all programs":    {"", map[string]string{"/usr/local/etc/snmp/snmp.conf": "[snmpd] " + public}, "/usr/local/etc/snmp/snmp.conf:1", "", "false"},
		"its state":                    {"", map[string]string{local: strong, "/var/net-snmp/snmpd.conf": public}, "/var/net-snmp/snmpd.conf:1", "", "false"},
		"built for /etc":               {"", map[string]string{etc: public}, etc + ":1", "", "false"},
		"both, its own is weak":        {"", map[string]string{local: public, etc: "rwcommunity private\n"}, local + ":1", eitherR, "unknown"},
		"both, the other one is weak":  {"", map[string]string{local: strong, etc: public}, "", eitherR, "unknown"},
		"both, the other one listens":  {"", map[string]string{local: "agentaddress 127.0.0.1\n" + public, etc: "agentaddress udp:161\n"}, local + ":2", "", "true"},
		"both, the other one is empty": {"", map[string]string{local: public, etc: "# nothing\n"}, local + ":1", "", "false"},
		"client settings of a package": {"", map[string]string{local: public, "/etc/snmp/snmp.conf": "mibs :\n"}, local + ":1", "", "false"},
		"another prefix":               {"/opt/net-snmp/sbin/snmpd", map[string]string{"/opt/net-snmp/etc/snmp/snmpd.conf": public}, "/opt/net-snmp/etc/snmp/snmpd.conf:1", "", "false"},
		"a prefix below /usr": {"/usr/pkg/sbin/snmpd", map[string]string{"/usr/pkg/etc/snmp/snmpd.conf": public, etc: "agentaddress 127.0.0.1\n" + strong}, "/usr/pkg/etc/snmp/snmpd.conf:1",
			"", "false"},
		"the prefix /usr": {"/usr/sbin/snmpd", map[string]string{"/usr/etc/snmp/snmpd.conf": public}, "/usr/etc/snmp/snmpd.conf:1", "", "false"},
		"a limit to the host that it may not read": {"/usr/local/sbin/snmpd -c /srv/x", map[string]string{"/srv/x": public, etc: "agentaddress 127.0.0.1\n"}, "/srv/x:1",
			eitherE, "unknown"},
		"a limit in a file that it may not read": {"/usr/local/sbin/snmpd -c /srv/x", map[string]string{"/srv/x": public, local: "agentaddress 127.0.0.1\n", etc: strong}, "/srv/x:1",
			eitherR, "unknown"},
		"a limit in the command line too": {"/usr/local/sbin/snmpd -c /srv/x 127.0.0.1", map[string]string{"/srv/x": public, etc: "agentaddress 127.0.0.1\n"}, "/srv/x:1", "", "true"},
		"a searched include": {"/usr/local/sbin/snmpd -c /usr/local/etc/snmp/main.conf", map[string]string{"/usr/local/etc/snmp/main.conf": "includeSearch foo\n", "/usr/local/etc/snmp/foo.conf": public},
			"/usr/local/etc/snmp/foo.conf:1", "", "false"},
		"a searched include, and /etc": {"/usr/local/sbin/snmpd -c /usr/local/etc/snmp/main.conf",
			map[string]string{"/usr/local/etc/snmp/main.conf": "includeSearch foo\n", "/usr/local/etc/snmp/foo.conf": public, etc: strong}, "", eitherE, "unknown"},
		"the prefix /usr, and a package": {"/usr/sbin/snmpd", map[string]string{"/usr/etc/snmp/snmpd.conf": public, etc: "agentaddress 127.0.0.1\n"}, "",
			"whether the SNMP agent reads /etc/snmp or /usr/etc/snmp was decided", "unknown"},
		"stow":                           {"/srv/farm/sbin/snmpd", map[string]string{"/srv/farm/etc/snmp/snmpd.conf": public, etc: strong}, "/srv/farm/etc/snmp/snmpd.conf:1", "", "false"},
		"stow, its own":                  {"/srv/farm/sbin/snmpd", map[string]string{"/usr/local/stow/a/etc/snmp/snmpd.conf": public, etc: strong}, "/usr/local/stow/a/etc/snmp/snmpd.conf:1", "", "false"},
		"a limit to the host of its own": {"/usr/local/sbin/snmpd -C -c /srv/x udp:127.0.0.1:161", map[string]string{"/srv/x": public, etc: "agentaddress 127.0.0.1\n"}, "/srv/x:1", "", "true"},
		"both, the other one names a state directory": {"", map[string]string{share: strong, "/etc/snmp/snmp.conf": "persistentDir /srv/st\n", "/srv/st/snmpd.conf": public}, "", eitherR, "unknown"},
		"both, the other one has a searched include":  {"", map[string]string{share: strong, etc: "includeSearch x\n"}, "", "", "false"},
		"no prefix":                    {"/srv/agent/snmpd", map[string]string{etc: public}, etc + ":1", "the directories that the SNMP agent /srv/agent/snmpd reads are not known", "unknown"},
		"no prefix, its own file only": {"/srv/agent/snmpd -C -c /srv/agent/x", map[string]string{"/srv/agent/x": public, etc: public}, "/srv/agent/x:1", "", "false"},
		"a file with -c":               {"/usr/local/sbin/snmpd -c /srv/x", map[string]string{"/srv/x": public, local: strong}, "/srv/x:1", "", "false"},
		"only a file with -c":          {"/usr/local/sbin/snmpd -C -c /srv/x", map[string]string{"/srv/x": strong, local: public, etc: public}, "", "", "false"},
		"the agent of a package":       {"/usr/sbin/snmpd", map[string]string{local: public, etc: strong}, "", "", "false"},
		"a link to one from source":    {"/usr/bin/snmpd", map[string]string{local: public}, local + ":1", "", "false"},
	} {
		if tc.program == "" {
			tc.program = "/usr/local/sbin/snmpd"
		}
		m := hostfs.NewMemFS().AddFile("/usr/local/stow/a/sbin/snmpd", "\x7fELFa", 0o755, 0, 0).AddSymlink("/srv/farm/sbin/snmpd", "/usr/local/stow/a/sbin/snmpd")
		if !strings.HasPrefix(tc.program, "/opt/") {
			m.AddFile("/usr/local/sbin/snmpd", "\x7fELF", 0o755, 0, 0).AddSymlink("/usr/bin/snmpd", "../local/sbin/snmpd")
		}
		enable(m, "agent.service", "[Service]\nExecStart="+tc.program+"\n")
		for file, text := range tc.files {
			m.AddFile(file, text, 0o600, 0, 0)
		}
		s, f := snmpFacts(t, hostfs.NewTestHost(m, nil, false))
		var where []string
		for _, c := range s.Communities {
			where = append(where, c.Where)
		}
		loopback := fmt.Sprint(s.LoopbackOnly)
		if slices.Contains(f.Unknown, "loopback_only") {
			loopback = "unknown"
		}
		reason := strings.Join(f.Skipped, "\n")
		if got := strings.Join(where, " "); got != tc.want || loopback != tc.loopback || !strings.Contains(reason, tc.reason) || tc.reason == "" && reason != "" {
			t.Errorf("%s: communities at %q, want %q; loopback %s, want %s; reason %q, want %q", name, got, tc.want, loopback, tc.loopback, reason, tc.reason)
		}
		if (tc.reason != "") != slices.Contains(f.Partial, "communities") {
			t.Errorf("%s: partial %v", name, f.Partial)
		}
	}
	// A shell starts it, so its options are not known; that it has a configuration is.
	m := hostfs.NewMemFS().AddFile("/usr/local/sbin/snmpd", "\x7fELF", 0o755, 0, 0).AddFile(local, strong, 0o600, 0, 0)
	enable(m, "agent.service", "[Service]\nExecStart=/bin/sh -c 'exec /usr/local/sbin/snmpd'\n")
	if s, f := snmpFacts(t, hostfs.NewTestHost(m, nil, false)); !s.Present || len(f.Partial) == 0 {
		t.Errorf("behind a shell: present %v, partial %v", s.Present, f.Partial)
	}
}

// The addresses of the command line and of the files add up.
func TestSNMPAgentAddresses(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		options, conf, loopback string
	}{
		{"udp:127.0.0.1:161", "", "true"},
		{"127.0.0.1:1161,[::1]:1161 tcp:localhost:161", "", "true"},
		{"", "agentaddress 127.0.0.1\n", "true"},
		{"udp:161", "agentaddress 127.0.0.1\n", "false"},
		{"udp:127.0.0.1:161", "agentaddress udp:161\n", "false"},
		{"udp:mgmt.example:161", "", "false"},
		{"-- 127.0.0.1", "", "true"},
		{"", "", "false"},
		{"udp:127.0.0.1:161 word", "", "unknown"},
		{"--rocommunity word", "", "unknown"},
		{"udp:127.0.0.1:161 -c /etc/none", "", "unknown"},
		{"udp:161 -c /etc/none", "", "false"},
	} {
		s, f := snmpFacts(t, snmpdHost(t, func(m *hostfs.MemFS) {
			m.AddFile("/etc/snmp/snmpd.conf", tc.conf, 0o600, 0, 0)
			startWith("snmpd.service", "/usr/sbin/snmpd "+tc.options)(m)
		}))
		got := fmt.Sprint(s.LoopbackOnly)
		if slices.Contains(f.Unknown, "loopback_only") {
			got = "unknown"
		}
		if got != tc.loopback {
			t.Errorf("%q with %q: loopback %s, want %s (%v)", tc.options, tc.conf, got, tc.loopback, f.Skipped)
		}
	}
	// One agent for the host only and one for everybody.
	_, f := snmpFacts(t, snmpdHost(t, func(m *hostfs.MemFS) {
		enable(m, "agent2.service", "[Service]\nExecStart=/usr/sbin/snmpd -C -c "+otherSNMP+" udp:127.0.0.1:1161\n")
	}))
	if !slices.Equal(f.Unknown, []string{"loopback_only"}) || len(f.Partial) > 0 {
		t.Errorf("two agents: unknown %v, partial %v", f.Unknown, f.Partial)
	}
}

// Community strings of the command line, and what may be one, are nowhere.
func TestSNMPAgentSecrets(t *testing.T) {
	t.Parallel()
	for _, options := range []string{
		"--rocommunity=PLANTED", "--rocommunity PLANTED", "-Y rwcommunity=PLANTED", "-Y 'rocommunity \"PLANTED'", "PLANTED", "udp:127.0.0.1:161,PLANTED",
		"-c /etc/a", "-ZPLANTED", "-LPLANTED", "--PLANTED", "--createUser='x SHA PLANTED AES PLANTED'", "$TOKEN", "--rocommunity=${TOKEN}",
	} {
		s, f := snmpFacts(t, snmpdHost(t, func(m *hostfs.MemFS) {
			m.AddFile("/etc/a", "rocommunity PLANTED\ncom2sec n default PLANTED\nrocommunity \"PLANTED\n", 0o600, 0, 0).
				AddFile("/etc/tok.env", "TOKEN=PLANTED\n", 0o600, 0, 0).
				AddFile("/var/lib/snmp/snmpd.conf", "createUser x SHA PLANTED\nrocommunity PLANTED\n", 0o600, 0, 0).
				AddFile("/usr/local/etc/snmp/snmpd.conf", "createUser x SHA PLANTED\nrocommunity PLANTED\nrwcommunity \"PLANTED\nincludeDir PLANTED\n", 0o600, 0, 0).
				AddFile("/usr/local/sbin/snmpd", "", 0o755, 0, 0).
				AddFile(unitDir+"local.service", "[Service]\nEnvironmentFile=/etc/tok.env\nExecStart=/usr/local/sbin/snmpd "+options+"\n", 0o644, 0, 0).
				AddSymlink(unitDir+"multi-user.target.wants/local.service", "../local.service").
				AddFile(unitDir+"snmpd.service.d/o.conf", "[Service]\nEnvironmentFile=/etc/tok.env\nExecStart=\nExecStart=/usr/sbin/snmpd "+options+"\n", 0o644, 0, 0)
		}))
		data, err := json.Marshal([]any{s, f.Skipped, f.Unknown, f.Partial})
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(data), "PLANTED") {
			t.Errorf("%s: a secret is shown: %s", options, data)
		}
	}
}

// ftpHost is a host whose unit, that of Rocky Linux 9, starts vsftpd.
func ftpHost(t *testing.T, change func(*hostfs.MemFS)) *hostfs.Host {
	t.Helper()
	m := fixtureFS(t, "rocky-9").AddSymlink(unitDir+"multi-user.target.wants/vsftpd.service", vsftpdUnit).
		AddFile("/usr/sbin/vsftpd", "", 0o755, 0, 0).
		AddFile("/etc/vsftpd/vsftpd.conf", "anonymous_enable=NO\nssl_enable=YES\nftpd_banner=Hello\npam_service_name=vsftpd\n", 0o600, 0, 0).
		AddFile(otherVsftpd, "anonymous_enable=YES\nftpd_banner=Hello\npam_service_name=vsftpd\n", 0o600, 0, 0)
	if change != nil {
		change(m)
	}
	return hostfs.NewTestHost(m, nil, false)
}

func ftpFacts(t *testing.T, h *hostfs.Host) (*FTP, engine.Facts) {
	t.Helper()
	f, err := ftpCollector{}.Collect(t.Context(), h)
	if err != nil {
		t.Fatal(err)
	}
	return f.Value.(*FTP), f
}

// Which files and options vsftpd reads. Each was compared with an anonymous
// login on Debian 12 and Rocky Linux 9.
func TestVsftpdConfiguration(t *testing.T) {
	t.Parallel()
	const (
		conf   = "/etc/vsftpd/vsftpd.conf"
		dropin = unitDir + "vsftpd.service.d/o.conf"
	)
	vsftpd := func(args string) func(*hostfs.MemFS) { return startWith("vsftpd.service", "/usr/sbin/vsftpd "+args) }
	second := func(args string) func(*hostfs.MemFS) {
		return func(m *hostfs.MemFS) { enable(m, "ftp2.service", "[Service]\nExecStart=/usr/sbin/vsftpd "+args+"\n") }
	}
	for name, tc := range map[string]struct {
		change func(*hostfs.MemFS)
		want   string // anonymous_enable and its place
		reason string
	}{
		"stock":                      {nil, "NO " + conf + ":1", ""},
		"another file":               {vsftpd(otherVsftpd), "YES " + otherVsftpd + ":1", ""},
		"an option":                  {vsftpd(conf + " -oanonymous_enable=YES"), "YES " + dropin + ":3", ""},
		"an option with a space":     {vsftpd(conf + " \"-o anonymous_enable=YES\""), "YES " + dropin + ":3", ""},
		"an option before the file":  {vsftpd("-oanonymous_enable=YES " + conf), "NO " + conf + ":1", ""},
		"an option and no file":      {vsftpd("-oanonymous_enable=YES"), "NO " + conf + ":1", ""},
		"the second file":            {vsftpd(conf + " " + otherVsftpd), "YES " + otherVsftpd + ":1", ""},
		"the first file":             {vsftpd(otherVsftpd + " " + conf), "NO " + conf + ":1", ""},
		"another service allows":     {second(otherVsftpd), "YES " + otherVsftpd + ":1", ""},
		"another service forbids":    {second(otherVsftpd + " -oanonymous_enable=NO"), "NO " + unitDir + "ftp2.service:2", ""},
		"another service, not known": {second("-Z"), "unknown", "it has an argument that is not known at " + unitDir + "ftp2.service:2"},
		"worse than not known":       {func(m *hostfs.MemFS) { second("-Z")(m); vsftpd(otherVsftpd)(m) }, "YES " + otherVsftpd + ":1", "it has an argument that is not known"},
		"an instance": {func(m *hostfs.MemFS) {
			m.AddFile("/usr/lib/systemd/system/vsftpd@.service", "[Service]\nExecStart=/usr/sbin/vsftpd /etc/vsftpd/%i.conf\n", 0o644, 0, 0).
				AddSymlink(unitDir+"multi-user.target.wants/vsftpd@pub.service", "/usr/lib/systemd/system/vsftpd@.service").
				AddFile("/etc/vsftpd/pub.conf", "anonymous_enable=YES\nbanner_file=/etc/issue.net\n", 0o600, 0, 0)
		}, "YES /etc/vsftpd/pub.conf:1", "several vsftpd are started, with different values of banner_file, ftpd_banner, pam_service_name"},
		"inetd": {func(m *hostfs.MemFS) {
			m.AddFile(inetdConf, "ftp stream tcp nowait root /usr/sbin/tcpd /usr/sbin/vsftpd "+otherVsftpd+"\n", 0o644, 0, 0)
		}, "YES " + otherVsftpd + ":1", ""},
		"a file that nothing reads": {func(m *hostfs.MemFS) { m.AddFile("/etc/vsftpd/old.conf", "anonymous_enable=YES\n", 0o600, 0, 0) }, "NO " + conf + ":1", ""},
		"the target of all files": {func(m *hostfs.MemFS) {
			m.AddFile("/etc/vsftpd/old.conf", "anonymous_enable=YES\n", 0o600, 0, 0).AddSymlink(unitDir+"multi-user.target.wants/vsftpd.target", "/usr/lib/systemd/system/vsftpd.target").
				AddFile("/usr/lib/systemd/system/vsftpd.target", "[Unit]\n", 0o644, 0, 0)
		}, "unknown", "/etc/vsftpd/old.conf: another vsftpd configuration exists"},

		"a file for each session": {func(m *hostfs.MemFS) {
			vsftpd("-oanonymous_enable=NO")(m)
			m.AddFile(unitDir+"vsftpd.service.d/p.conf", "[Service]\nEnvironment=VSFTPD_LOAD_CONF="+otherVsftpd+"\n", 0o644, 0, 0)
		}, "YES " + otherVsftpd + ":1", ""},
		"a file for each session, not known": {func(m *hostfs.MemFS) {
			m.AddFile(dropin, "[Service]\nPassEnvironment=VSFTPD_LOAD_CONF\n", 0o644, 0, 0)
		}, "unknown", "which file vsftpd of vsftpd.service reads for a session is not known"},
		"access rules that name one": {func(m *hostfs.MemFS) {
			m.AddFile("/etc/hosts.allow", "vsftpd: ALL: setenv VSFTPD_LOAD_CONF /x\n", 0o644, 0, 0)
		}, "unknown", "/etc/hosts.allow may give a session of vsftpd another configuration"},
		"other access rules": {func(m *hostfs.MemFS) { m.AddFile("/etc/hosts.allow", "vsftpd: ALL\n", 0o644, 0, 0) }, "NO " + conf + ":1", ""},
		"a long file": {func(m *hostfs.MemFS) {
			m.AddFile(conf, "anonymous_enable=NO\n"+strings.Repeat("#\n", 50_000), 0o600, 0, 0)
		}, "unknown", conf + " is longer than what vsftpd reads of it"},
		"the target and an instance": {func(m *hostfs.MemFS) {
			m.AddFile(conf, "anonymous_enable=YES\n", 0o600, 0, 0).AddFile("/etc/vsftpd/pub.conf", "anonymous_enable=NO\n", 0o600, 0, 0).
				AddSymlink(unitDir+"multi-user.target.wants/vsftpd.target", "/usr/lib/systemd/system/vsftpd.target").
				AddFile("/usr/lib/systemd/system/vsftpd.target", "[Unit]\n", 0o644, 0, 0)
			vsftpd("/etc/vsftpd/pub.conf")(m)
		}, "unknown", conf + ": another vsftpd configuration exists"},
		"a missing file":        {vsftpd("/etc/none.conf"), "unknown", "read /etc/none.conf"},
		"a relative file":       {vsftpd("vsftpd.conf"), "unknown", "a configuration file without a full path"},
		"a secret file":         {vsftpd("/etc/shadow"), "unknown", "sensitive file"},
		"an unknown option":     {vsftpd("-x"), "unknown", "an argument that is not known"},
		"a setting without one": {vsftpd("-o " + otherVsftpd), "unknown", "a setting that vsftpd does not take"},
		"part of a setting": {func(m *hostfs.MemFS) {
			m.AddFile(dropin, "[Service]\nPassEnvironment=X\nExecStart=\nExecStart=/usr/sbin/vsftpd "+conf+" -oanonymous_enable=${X}\n", 0o644, 0, 0)
		}, "unknown", "a setting that is not known"},
		"a shell":          {startWith("vsftpd.service", "/bin/sh -c 'vsftpd "+otherVsftpd+"'"), "unknown", "vsftpd.service starts vsftpd through another program"},
		"only the version": {second("-v"), "NO " + conf + ":1", ""},
	} {
		s, f := ftpFacts(t, ftpHost(t, func(m *hostfs.MemFS) {
			m.AddFile("/etc/shadow", "anonymous_enable=NO\n", 0o600, 0, 0)
			if tc.change != nil {
				tc.change(m)
			}
		}))
		set := s.Settings["anonymous_enable"]
		got := set.Value + " " + set.Source
		if slices.Contains(f.Unknown, "settings.anonymous_enable") {
			got = "unknown"
		}
		if got != tc.want {
			t.Errorf("%s: anonymous_enable = %q, want %q", name, got, tc.want)
		}
		if reason := strings.Join(f.Skipped, "\n"); !strings.Contains(reason, tc.reason) || tc.reason == "" && reason != "" {
			t.Errorf("%s: reason %q, want %q", name, reason, tc.reason)
		}
		if !s.Present {
			t.Errorf("%s: not present", name)
		}
	}
}

// With several servers a fact is that of the least secure one, and what one of
// them hides can only make it worse.
func TestVsftpdServersMerge(t *testing.T) {
	t.Parallel()
	const listed = "pam_service_name=vsftpd\nftpd_banner=Hello\nssl_enable=YES\n"
	for name, tc := range map[string]struct {
		second, want string
	}{
		"the same":              {listed, "YES custom true"},
		"the default banner":    {"pam_service_name=vsftpd\nssl_enable=YES\n", "YES default true"},
		"an empty banner":       {listed + "ftpd_banner=\n", "YES default true"},
		"a banner not readable": {listed + "banner_file=/etc/none\n", "YES unknown true"},
		"root gets in":          {"pam_service_name=open\nftpd_banner=Hello\nssl_enable=YES\n", "YES custom false"},
		"root may get in":       {"pam_service_name=skip\nftpd_banner=Hello\nssl_enable=YES\n", "YES custom unknown"},
		"no TLS":                {listed + "ssl_enable=NO\n", "NO custom true"},
	} {
		s, f := ftpFacts(t, ftpHost(t, func(m *hostfs.MemFS) {
			m.AddFile("/etc/second.conf", tc.second, 0o600, 0, 0).
				AddFile("/etc/pam.d/skip", "auth sufficient pam_x.so\n"+pamFtpusers+"auth required pam_unix.so\n", 0o644, 0, 0).AddFile("/etc/ftpusers", "root\n", 0o644, 0, 0).
				AddFile("/etc/pam.d/open", "auth required pam_unix.so\n", 0o644, 0, 0)
			enable(m, "ftp2.service", "[Service]\nExecStart=/usr/sbin/vsftpd /etc/second.conf\n")
		}))
		field := func(name string, value any) string {
			if slices.Contains(f.Unknown, name) {
				return "unknown"
			}
			return fmt.Sprint(value)
		}
		got := field("settings.ssl_enable", s.Settings["ssl_enable"].Value) + " " + field("banner", s.Banner) + " " + field("root_denied", s.RootDenied)
		if got != tc.want {
			t.Errorf("%s: %s, want %s (%v)", name, got, tc.want, f.Skipped)
		}
		if known := !slices.Contains(f.Unknown, "root_denied") && s.RootDenied; known != (s.RootDeniedBy != "") {
			t.Errorf("%s: denied by %q", name, s.RootDeniedBy)
		}
	}
}

// The init scripts of Debian 12, where no unit starts the servers.
func TestInitScriptOptions(t *testing.T) {
	t.Parallel()
	tree := loadTree(t, "initscripts/debian-12")
	host := func(name string, change func(*hostfs.MemFS)) *hostfs.Host {
		m := fixtureFS(t, "initscripts/debian-12").AddSymlink("/etc/rc2.d/S01"+name, "../init.d/"+name).
			AddFile("/usr/sbin/snmpd", "", 0o755, 0, 0).AddFile("/etc/snmp/snmpd.conf", "rouser x\n", 0o600, 0, 0).AddFile(otherSNMP, "rocommunity public\n", 0o600, 0, 0).
			AddFile("/usr/sbin/vsftpd", "", 0o755, 0, 0).AddFile("/etc/vsftpd.conf", "anonymous_enable=NO\n", 0o600, 0, 0).AddFile(otherVsftpd, "anonymous_enable=YES\n", 0o600, 0, 0)
		if change != nil {
			change(m)
		}
		return hostfs.NewTestHost(m, nil, false)
	}
	file := func(name, text string) func(*hostfs.MemFS) {
		return func(m *hostfs.MemFS) { m.AddFile(name, text, 0o755, 0, 0) }
	}
	const (
		script   = "/etc/init.d/snmpd"
		defaults = "/etc/default/snmpd"
	)
	for name, tc := range map[string]struct {
		change       func(*hostfs.MemFS)
		want, reason string
	}{
		"stock":                {nil, "", ""},
		"options":              {file(defaults, "SNMPDOPTS='-LSwd -c "+otherSNMP+"'\n"), otherSNMP + ":1", ""},
		"directories":          {file(defaults, "export SNMPCONFPATH=/srv\n"), "", "are not known (" + defaults + ":1)"},
		"a computed value":     {file(defaults, "SNMPDOPTS=\"$X\"\n"), "", "are not known (" + defaults + ":1)"},
		"harmless ones":        {file(defaults, "export MIBS=\nMIBDIRS='/a b'\nSNMPDRUN=yes\n"), "", ""},
		"more in the line":     {file(defaults, "MIBS= SNMPCONFPATH=/srv\n"), "", "are not known (" + defaults + ":1)"},
		"a script in the file": {file(defaults, "# x\nDAEMON=/opt/x\n"), "", "are not known (" + defaults + ":2)"},
		"another script":       {file(script, tree[script]+"\n"), "", "are not known (" + script + " is not the packaged one)"},
	} {
		s, f := snmpFacts(t, host("snmpd", tc.change))
		got := ""
		if len(s.Communities) > 0 {
			got = s.Communities[0].Where
		}
		if reason := strings.Join(f.Skipped, "\n"); got != tc.want || !strings.Contains(reason, tc.reason) || tc.reason == "" && reason != "" {
			t.Errorf("snmpd, %s: %q, reason %q", name, got, reason)
		}
	}
	const vsftpdScript = "/etc/init.d/vsftpd"
	for name, tc := range map[string]struct {
		change       func(*hostfs.MemFS)
		want, reason string
	}{
		"stock":          {nil, "NO", ""},
		"another script": {file(vsftpdScript, tree[vsftpdScript]+"\n"), "", "are not known (" + vsftpdScript + " is not the packaged one)"},
		"of Debian 13":   {file(vsftpdScript, loadTree(t, "initscripts/debian-13")[vsftpdScript]), "NO", ""},
		"not readable":   {func(m *hostfs.MemFS) { m.SetError(vsftpdScript, fsErrPermission) }, "", "are not known (read " + vsftpdScript},
	} {
		s, f := ftpFacts(t, host("vsftpd", tc.change))
		if got, reason := s.Settings["anonymous_enable"].Value, strings.Join(f.Skipped, "\n"); got != tc.want || !strings.Contains(reason, tc.reason) || tc.reason == "" && reason != "" {
			t.Errorf("vsftpd, %s: %q, reason %q", name, got, reason)
		}
	}
}

// An init script with another name that starts a server, and one that several servers have.
func TestInitScriptOfAnotherName(t *testing.T) {
	t.Parallel()
	m := hostfs.NewMemFS().AddFile("/usr/sbin/snmpd", "", 0o755, 0, 0).AddFile("/etc/snmp/snmpd.conf", "rouser x\n", 0o600, 0, 0).
		AddFile("/etc/init.d/agents", "#!/bin/sh\n/usr/sbin/in.telnetd &\n/usr/sbin/snmpd -c /srv/x.conf\n", 0o755, 0, 0).
		AddSymlink("/etc/rc2.d/S01agents", "../init.d/agents")
	_, f := snmpFacts(t, hostfs.NewTestHost(m, nil, false))
	if len(f.Skipped) != 1 || !strings.Contains(f.Skipped[0], "the options that the init script /etc/init.d/agents starts snmpd with are not known") {
		t.Errorf("skipped %v", f.Skipped)
	}
}

// Arguments of any kind: no panic.
func FuzzDaemonArguments(f *testing.F) {
	f.Add("-LSwd -Lf /dev/null -c a,b --x=y -Y z udp:127.0.0.1:161", 3)
	f.Add("/etc/vsftpd.conf -oa=b -v", -1)
	f.Fuzz(func(_ *testing.T, line string, open int) {
		var args []commandArg
		for _, w := range strings.Split(line, " ") {
			args = append(args, commandArg{text: w, open: min(max(open, -1), len(w))})
		}
		_, _, _ = parseSNMPDOptions(args)
		_, _, _ = parseVsftpdOptions(args)
	})
}
