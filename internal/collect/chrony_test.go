package collect

import (
	"io/fs"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/with-developer/vmsctl/internal/facts"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

func TestChrony(t *testing.T) {
	t.Parallel()
	const (
		nothing = " | no line of /etc/chrony.conf or a file that it includes sets port"
		invalid = facts.InvalidPrefix + "not a port, so chronyd does not start | /etc/chrony.conf:1"
		other   = "? chronyd is started by chronyd.service in a way that vmsctl cannot follow, and may read other settings than those of /etc/chrony.conf ("
		unit    = "/usr/lib/systemd/system/chronyd.service:12)"
		args    = "/etc/sysconfig/chronyd"
	)
	conf := func(text string) map[string]string { return map[string]string{chronyConf: text} }
	with := func(m map[string]string, name, text string) map[string]string { m[name] = text; return m }
	tests := []struct {
		name    string
		changes map[string]string
		want    string
	}{
		{"stock", nil, nothing},
		{"set", conf("port 0\n"), "0 | /etc/chrony.conf:1"},
		{"another case, blanks and zeros", conf("\n  PORT\t+00\n"), "0 | /etc/chrony.conf:2"},
		{"comments", conf("#port 0\n! port 0\n;port 0\n% port 0\n"), nothing},
		{"the last line counts", conf("port 0\nport 123\n"), "123 | /etc/chrony.conf:2"},
		{"another setting", conf("cmdport 0\nacquisitionport 0\nserver port 0\n"), nothing},
		{"a comment after it", conf("port 0 # hunter2\n"), invalid},
		{"no number", conf("port hunter2\n"), invalid},
		{"no value", conf("port\n"), invalid},
		{"an include", with(conf("include /etc/chrony.d/*.conf\n"), "/etc/chrony.d/a.conf", "port 0\n"), "0 | /etc/chrony.d/a.conf:1"},
		{"an include after the line", with(conf("port 0\ninclude /etc/chrony.d/a.conf\n"), "/etc/chrony.d/a.conf", "port 123\n"), "123 | /etc/chrony.d/a.conf:1"},
		{"an include before the line", with(conf("include /etc/chrony.d/a.conf\nport 0\n"), "/etc/chrony.d/a.conf", "port 123\n"), "0 | /etc/chrony.conf:2"},
		{"an include of nothing", conf("include /etc/chrony.d/*.conf\nport 0\n"), "0 | /etc/chrony.conf:2"},
		{"an include that is not there", conf("port 0\ninclude /etc/hunter2\n"), "? /etc/chrony.conf:2: the files that it includes cannot be read"},
		{"an include of itself", conf("port 0\ninclude /etc/chrony.conf\n"), "? /etc/chrony.conf: too many files that include others"},
		{"confdir: the first directory counts for a name, then the names", map[string]string{chronyConf: "confdir /etc/a /etc/b /etc/c\n", "/etc/a/z.conf": "port 1\n", "/etc/b/z.conf": "port 2\n", "/etc/b/a.conf": "port 3\n", "/etc/b/zz": "port 4\n"}, "1 | /etc/a/z.conf:1"},
		{"confdir: a hidden file", with(conf("port 123\nconfdir /etc/a\n"), "/etc/a/.a.conf", "port 0\n"), "123 | /etc/chrony.conf:1"},
		{"confdir: a slash at the end", with(conf("confdir /etc//a/\n"), "/etc/a/x.conf", "port 0\n"), "0 | /etc/a/x.conf:1"},
		{"confdir: a relative path", conf("port 0\nconfdir hunter2/\n"), "? /etc/chrony.conf:2: a directory that it names cannot be read"},
		{"confdir: a path that goes up, maybe from a link", with(conf("port 0\nconfdir /etc/hunter2/../a\n"), "/etc/a/x.conf", "port 1\n"), "? /etc/chrony.conf:2: a directory that it names cannot be read"},
		{"sourcedir", with(conf("port 0\nsourcedir /etc/a\n"), "/etc/a/x.sources", "port 1\n"), "0 | /etc/chrony.conf:1"},
		{"an option with the usual file", with(conf("port 0\n"), args, "OPTIONS=\"-4 -F2 -u chrony -f /etc/chrony.conf\"\n"), "0 | /etc/chrony.conf:1"},
		{"another file", with(conf("port 0\n"), args, "OPTIONS=\"-F 2 -4f/etc/hunter2\"\n"), other + unit},
		{"settings on the command line", with(conf("port 0\n"), args, "OPTIONS=\"-F 2 'port 123'\"\n"), other + unit},
		{"another command", with(conf("port 0\n"), "/etc/systemd/system/chronyd.service.d/x.conf", "[Service]\nExecStart=\nExecStart=/usr/sbin/chronyd -f /srv/x\n"), other + "/etc/systemd/system/chronyd.service.d/x.conf:3)"},
		{"a wrapper", with(conf("port 0\n"), "/etc/systemd/system/chronyd.service.d/x.conf", "[Service]\nExecStart=\nExecStart=/bin/sh -c '/usr/sbin/chronyd -f /etc/hunter2'\n"), other + "/etc/systemd/system/chronyd.service.d/x.conf:3)"},
		{"a command before it", with(conf("port 0\n"), "/etc/systemd/system/chronyd.service.d/x.conf", "[Service]\nExecStartPre=/bin/sh -c hunter2\n"), "0 | /etc/chrony.conf:1"},
		{"a file mounted over it", with(conf("port 0\n"), "/etc/systemd/system/chronyd.service.d/x.conf", "[Service]\nBindReadOnlyPaths=/srv/hunter2:/etc/chrony.conf\n"), "? chronyd.service can give chronyd another /etc/chrony.conf than that of the host (/etc/systemd/system/chronyd.service.d/x.conf:2)"},
		{"a masked unit", with(conf("port 0\n"), "/etc/systemd/system/chronyd.service", "\x00/dev/null"), "0 | /etc/chrony.conf:1"},
		{"no file, but the program", conf("\x00"), nothing},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, f := collectOf[Chrony](t, chronyCollector{}, logsTimeHost(t, tt.changes), false)
			got := said(f, "settings", "port", c.Settings)
			if !f.Complete {
				got = "? " + strings.Join(f.Skipped, "; ")
			}
			if got != tt.want || !c.Present {
				t.Errorf("got  %s (present %v)\nwant %s", got, c.Present, tt.want)
			}
			noHunter2(t, f)
		})
	}
	if c, f := collectOf[Chrony](t, chronyCollector{}, logsTimeHost(t, map[string]string{chronyConf: "\x00", "/usr/sbin/chronyd": "\x00"}), false); c.Present || !f.Complete {
		t.Errorf("no chrony: %+v %+v", c, f)
	}
	for _, file := range []string{chronyConf, "/etc/chrony.d", "/etc/chrony.d/a.conf"} {
		m := logsTimeHost(t, map[string]string{chronyConf: "port 0\nconfdir /etc/chrony.d\n", "/etc/chrony.d/a.conf": ""}).SetError(file, fs.ErrPermission)
		if _, f := collectOf[Chrony](t, chronyCollector{}, m, false); f.Complete {
			t.Errorf("%s cannot be read, and the facts are complete", file)
		}
	}
}

// What chronyd 4.8 of Rocky Linux 9 took the same lines for: with those that have a problem it did not start.
func TestChronySources(t *testing.T) {
	t.Parallel()
	const (
		at   = "/etc/chrony.conf:"
		none = "no line `server` names a time server to take the time from"
	)
	conf := func(text string) map[string]string { return map[string]string{chronyConf: text} }
	for _, tt := range []struct {
		name    string
		changes map[string]string
		sources string
		want    []string
	}{
		{"stock", nil, "pool 2.rocky.pool.ntp.org -1", []string{none, "the line `pool` (" + at + "3) does not set maxpoll"}},
		{"as required", conf("server 192.0.2.1 iburst maxpoll 16\nserver ntp.example.org maxpoll 10\n"), "server 192.0.2.1 16, server ntp.example.org 10", nil},
		{"another case, blanks, zeros", conf(" SERVER\tntp.example.org  MaxPoll +016\n"), "server ntp.example.org 16", nil},
		{"a time that is too long", conf("server a maxpoll 17\n"), "server a 17", []string{"the line `server` (" + at + "1) lets chronyd ask less than once a day: 2^17 seconds"}},
		{"minpoll is longer", conf("server a minpoll 17 maxpoll 10\n"), "server a 17", []string{"the line `server` (" + at + "1) lets chronyd ask less than once a day: 2^17 seconds"}},
		{"the last option counts", conf("server a maxpoll 24 maxpoll 9\n"), "server a 9", nil},
		{"no maxpoll", conf("server a minpoll 4 key 7\n"), "server a -1", []string{"the line `server` (" + at + "1) does not set maxpoll"}},
		{"a pool and a peer count too", conf("server a maxpoll 10\npool b maxpoll 16\npeer c maxpoll 20\n"), "server a 10, pool b 16, peer c 20", []string{"the line `peer` (" + at + "3) lets chronyd ask less than once a day: 2^20 seconds"}},
		{"only a server that is watched", conf("server a noselect maxpoll 10\n"), "server a 10", []string{none}},
		{"values of every kind", conf("server a maxpoll 16 version 4 port 123 offset -0.5 maxdelay 0.1 extfield F323 presend -2 key 7 minstratum 0 xleave ipv4\n"), "server a 16", nil},
		{"a directory without such a file", map[string]string{chronyConf: "server a maxpoll 10\ninclude /etc/chrony.d/*.conf\n", "/etc/chrony.d/x": ""}, "server a 10", nil},
		{"comments", conf("#server a\n! server b\n%server c\n;server d\n"), "", []string{none}},
		{"in files", map[string]string{chronyConf: "confdir /etc/a\nsourcedir /run/b /etc/b\n", "/etc/a/x.conf": "server a maxpoll 10\n", "/etc/b/y.sources": "server b maxpoll 9\nport 0\n", "/etc/b/x.sources": "server c\n", "/run/b/x.sources": "server d maxpoll 8\n", "/etc/b/x.conf": "server e\n", "/run/b/.z.sources": "server f\n"},
			"server a 10, server d 8, server b 9", nil},
	} {
		c, f := collectOf[Chrony](t, chronyCollector{}, logsTimeHost(t, tt.changes), false)
		var got []string
		for _, s := range c.Sources {
			got = append(got, s.Kind+" "+s.Name+" "+strconv.FormatInt(s.MaxPoll, 10))
		}
		if strings.Join(got, ", ") != tt.sources || !slices.Equal(c.SourceProblems, tt.want) && len(c.SourceProblems)+len(tt.want) > 0 || !f.Complete {
			t.Errorf("%s: %q %q, want %q %q (%v)", tt.name, got, c.SourceProblems, tt.sources, tt.want, f.Skipped)
		}
		noHunter2(t, f)
	}
	// chronyd does not start, or may not ask: nothing passes, and what is wrong for certain still fails.
	line := func(why string) string { return "the line `server` (" + at + "1): " + why }
	const refused = " has a value that chronyd may not start with"
	for _, tt := range []struct {
		name, text, want string
		problems         int
	}{
		{"a comment after it", "server a maxpoll 10 # hunter2\n", line(chronyNoOption), 0},
		{"an option without its value", "server a maxpoll\n", line(chronyNoOption), 0},
		{"no number", "server a maxpoll hunter2\n", line("its maxpoll" + refused), 0},
		{"a number that goes around", "server a maxpoll 4294967312\n", line("its maxpoll" + refused), 0},
		{"a number with a fraction", "server a maxpoll 9.5\n", line("its maxpoll" + refused), 0},
		{"a version that is none", "server a maxpoll 10 version 9\n", line("its version" + refused), 0},
		{"a port that is none", "server a maxpoll 10 port 99999\n", line("its port" + refused), 0},
		{"a word for a number", "server a maxpoll 10 offset hunter2\n", line("its offset" + refused), 0},
		{"another field", "server a maxpoll 10 extfield hunter2\n", line("its extfield" + refused), 0},
		{"no name", "server\n", line("it names no server"), 0},
		{"an odd name", "server hunter2/x maxpoll 10\n", line("it names no server"), 0},
		{"offline", "server a maxpoll 10 offline\n", line(chronyOffline), 0},
		{"offline when it cannot send", "server a maxpoll 10 auto_offline\n", line(chronyOffline), 0},
		{"another directive", "hunter2 x\nserver a maxpoll 10\n", at + "1: a directive that vmsctl does not know, and chronyd does not start with one that it does not know", 0},
		{"a port that is no number", "port hunter2\nserver a maxpoll 10\n", at + "1: port is no number, so chronyd does not start", 0},
		{"files in a directory that is not there", "include /etc/none/*.conf\nserver a maxpoll 10\n", at + "1: the directory of the files that it includes is not there, so chronyd does not start", 0},
		{"another server is wrong too", "server a offline maxpoll 10\nserver b\n", line(chronyOffline), 1},
	} {
		c, f := collectOf[Chrony](t, chronyCollector{}, logsTimeHost(t, conf(tt.text)), false)
		if !f.Complete || !slices.Equal(f.Partial, []string{"source_problems"}) || !slices.Equal(f.Skipped, []string{tt.want}) || len(c.SourceProblems) != tt.problems {
			t.Errorf("%s: %q %+v, want %q", tt.name, c.SourceProblems, f, tt.want)
		}
		noHunter2(t, f)
	}
	for _, tt := range []struct{ name, text, want string }{
		{"a line that is not taken", "server a hunter2\nserver b maxpoll 9\n", "b"},
		{"no newline at the end", "server b maxpoll 9\nserver a maxpoll 9", "b"},
		{"a long line", "server b maxpoll 9\nserver a maxpoll 9" + strings.Repeat(" ", chronyMaxLine) + "\nserver c maxpoll 9\n", "b"},
	} {
		c, f := collectOf[Chrony](t, chronyCollector{}, logsTimeHost(t, map[string]string{chronyConf: "sourcedir /run/b\n", "/run/b/x.sources": tt.text}), false)
		if len(c.Sources) != 1 || c.Sources[0].Name != tt.want || len(c.SourceProblems) != 0 || !f.Complete {
			t.Errorf("%s: %+v", tt.name, c)
		}
	}
	if _, f := collectOf[Chrony](t, chronyCollector{}, logsTimeHost(t, map[string]string{chronyConf: "sourcedir /run/b\n", "/run/b/x.sources": "server b maxpoll 9\nserver a maxpoll 0x20\n"}), false); len(f.Partial) != 1 {
		t.Errorf("a value that chronyd may take: %+v", f)
	}
	// What was not read decides nothing, and what was read still does.
	for _, tt := range []struct {
		name, text, args string
		want             int
	}{
		{"right so far", "server a maxpoll 10\ninclude /etc/none\n", "", 0},
		{"no server so far", "include /etc/none\n", "", 0},
		{"wrong already", "server a\ninclude /etc/none\n", "", 1},
		{"another file on the command line", "server a\n", "OPTIONS=\"-f /etc/x\"\n", 0},
	} {
		c, f := collectOf[Chrony](t, chronyCollector{}, logsTimeHost(t, map[string]string{chronyConf: tt.text, "/etc/sysconfig/chronyd": tt.args}), false)
		if len(c.SourceProblems) != tt.want || f.Complete {
			t.Errorf("%s: %+v, complete %v", tt.name, c, f.Complete)
		}
	}
	if c, f := collectOf[Chrony](t, chronyCollector{}, logsTimeHost(t, nil).SetError(chronyConf, fs.ErrPermission), false); len(c.SourceProblems) != 0 || f.Complete {
		t.Errorf("unreadable: %+v, complete %v", c, f.Complete)
	}
	for name, m := range map[string]*hostfs.MemFS{
		"a file that cannot be read":       logsTimeHost(t, map[string]string{chronyConf: "sourcedir /run/b\n", "/run/b/x.sources": ""}).SetError("/run/b/x.sources", fs.ErrPermission),
		"a directory that cannot be read":  logsTimeHost(t, map[string]string{chronyConf: "sourcedir /run/b\n", "/run/b/x.sources": ""}).SetError("/run/b", fs.ErrPermission),
		"more servers than are read":       logsTimeHost(t, conf(strings.Repeat("server a maxpoll 10\n", chronyMaxSources+1))),
		"another file on the command line": logsTimeHost(t, map[string]string{chronyConf: "server a maxpoll 10\n", "/etc/sysconfig/chronyd": "OPTIONS=\"-f /etc/x\"\n"}),
	} {
		if c, f := collectOf[Chrony](t, chronyCollector{}, m, false); f.Complete || len(c.Sources) > chronyMaxSources {
			t.Errorf("%s: complete", name)
		}
	}
}

func FuzzChronySources(f *testing.F) {
	f.Add([]byte("server a maxpoll 16\npool b iburst\nport 0\nSERVER\nserver x key\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		m := hostfs.NewMemFS().AddFile("/run/chrony-dhcp/eth0.sources", string(data), 0o644, 0, 0).AddFile(chronyConf, "sourcedir /run/chrony-dhcp\n", 0o644, 0, 0)
		if c, _ := collectOf[Chrony](t, chronyCollector{}, m, false); len(c.Sources) > chronyMaxSources {
			t.Fatal("too many")
		}
	})
}

func FuzzChronyConf(f *testing.F) {
	f.Add([]byte("port 0\nPORT x\ninclude /etc/chrony.conf\nconfdir /etc /usr/lib\n! x\ninclude [\n"))
	fuzzCollector(f, chronyCollector{}, chronyConf, "logs-time/rocky-9")
}

func TestRsyslogNetworkInputs(t *testing.T) {
	t.Parallel()
	const include = "/etc/rsyslog.d/x.conf"
	tests := []struct{ name, text, want string }{
		{"nothing", "", ""},
		{"a module", `module(load="imtcp")`, "imtcp:1"},
		{"a path of the old syntax", "\n$ModLoad /usr/lib64/rsyslog/imudp.so", "imudp:2"},
		{"both", "input(\n type = \"IMRELP\"\n port=\"2514\")", "imrelp:2"},
		{"directives", "$InputTCPServerRun 514\n $udpserverrun 514", "$inputtcpserverrun:1 $udpserverrun:2"},
		{"two in a line", `module(load="imtcp") input(type="imtcp" port="514")`, "imtcp:1 imtcp:1"},
		{"in a block", `if $x == "y" then { input(type="imptcp") }`, "imptcp:1"},
		{"comments", "#module(load=\"imtcp\")\nmodule(load=\"imfile\") # not imtcp", ""},
		{"no comment", `module(load="a" x="\"#") module(load="imtcp")`, "imtcp:1"},
		{"another name", "$InputTCPServerStreamDriverMode 1\nmodule(load=\"myimtcp\")\nmodule(load=\"omfwd\")", ""},
		{"an include in a block", `ruleset(name="x") { include(file="/etc/y.conf") }`, "? " + include + ":1: an include or a module that vmsctl does not follow"},
		{"an include of two lines", "include(\n file=\"/etc/y.conf\")", "? " + include + ":1: an include or a module that vmsctl does not follow"},
		{"a module that goes on", "$ModLoad im\\\n  tcp\n$ModLoad imudp", "imtcp:1 imudp:3"},
		{"no end", "$ModLoad im\\", "? " + include + ":1: a line that goes on after the end of the file"},
		{"a comment does not go on", "# x \\\nmodule(load=\"imtcp\")", "imtcp:2"},
		{"a comment in a comment", `/* # */ module(load="imtcp")`, "? " + include + ":1: a comment that may end before the end of its line"},
		{"a line of a comment", "/*\n# old */ module(load=\"imtcp\")", "? " + include + ":2: a comment that may end before the end of its line"},
		{"a pattern in a string is no comment", "input(type=\"imfile\" File=\"/var/log/app/*.log\")\n#input(type=\"imfile\" File=\"/var/log/containers/*/app.log\")\n# rotate: */5 * * * *", ""},
		{"a pattern of an include is no comment", "include(file=\"/etc/y/*.conf\")\n$IncludeConfig /etc/z/*.conf # all\n# rotate: */5 * * * *", ""},
		{"a comment after a pattern", "include(file=\"/etc/y/*.conf\") /*\n# old */ module(load=\"imtcp\")", "? " + include + ":2: a comment that may end before the end of its line"},
		{"a comment after an include", "$IncludeConfig /etc/z/*.conf /*\n# old */ module(load=\"imtcp\")", "? " + include + ":1: an include or a module that vmsctl does not follow" + "; " + include + ":2: a comment that may end before the end of its line"},
		{"a comment after a string of two lines", "input(type=\"imfile\" tag=\"a\nb\" /* \"\n# old */ )\nmodule(load=\"imudp\")", "imudp:4 " + "? " + include + ":3: a comment that may end before the end of its line"},
		{"a file name of the old syntax", "*.* /var/log/*x\n# rotate: */5 * * * *", "? " + include + ":2: a comment that may end before the end of its line"},
		{"a # in the name of an include", "$IncludeConfig /etc/hunter2/a#b.conf", "? " + include + ":1: an include or a module that vmsctl does not follow"},
		{"a module with an escape", `module(load="im\164cp")`, "? " + include + ":1: an include or a module that vmsctl does not follow"},
		{"an input with an escape", `input(type="im\164cp" port="514")`, "? " + include + ":1: an include or a module that vmsctl does not follow"},
		{"an include with an escape", `include(file="/etc/x/z\056conf")`, "? " + include + ":1: an include or a module that vmsctl does not follow"},
		{"an escape in the next line", "module(load=\n\"im\\164cp\")", "? " + include + ":1: an include or a module that vmsctl does not follow"},
		{"an escape elsewhere", `input(type="imfile" tag="a\tb")`, ""},
		{"ZeroMQ", `input(type="imczmq" endpoints="@tcp://*:24555")`, "imczmq:1"},
		{"an include of a variable", "include(file=`echo $HUNTER2hunter2`)", "? " + include + ":1: an include or a module that vmsctl does not follow"},
		{"an include of two patterns", "$IncludeConfig /etc/y.conf /etc/z.conf", "? " + include + ":1: an include or a module that vmsctl does not follow"},
		{"a module of a variable", "module(load=`echo $M`)", "? " + include + ":1: an include or a module that vmsctl does not follow"},
		{"a # in single quotes", `if $msg contains '#' then stop module(load="imtcp")`, "imtcp:1"},
		{"a comment with an apostrophe", `module(load="imfile") # don't load imtcp`, ""},
		{"an include that is off", `# include(`, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r, f := collectOf[Rsyslog](t, rsyslogCollector{}, logsTimeHost(t, map[string]string{include: tt.text + "\n"}), false)
			var got []string
			for _, i := range r.NetworkInputs {
				got = append(got, i.Name+strings.TrimPrefix(i.Where, include))
			}
			if len(f.Partial) > 0 {
				got = append(got, "? "+strings.Join(f.Skipped, "; "))
			}
			if s := strings.Join(got, " "); s != tt.want {
				t.Errorf("got  %s (complete %v)\nwant %s", s, f.Complete, tt.want)
			}
			noHunter2(t, f)
		})
	}
	for _, line := range []string{
		`$IncludeConfig /etc/extra/*.conf # all of them`,
		`$IncludeConfig "/etc/extra/x.conf"`,
		`include(file="/etc/extra/*.conf" mode="optional") # was include(file="/etc/old/*.conf")`,
		`include(mode="optional" file="/etc/extra/x.conf")`,
	} {
		r, f := collectOf[Rsyslog](t, rsyslogCollector{}, logsTimeHost(t, map[string]string{include: line + "\n", "/etc/extra/x.conf": "input(type=\"imudp\")\n"}), false)
		if len(r.NetworkInputs) != 1 || r.NetworkInputs[0].Where != "/etc/extra/x.conf:1" || len(f.Partial)+len(f.Skipped) > 0 {
			t.Errorf("%s: %+v %+v", line, r.NetworkInputs, f)
		}
	}
	for options, want := range map[string]int{"": 0, "-f /etc/hunter2": 1} {
		r, f := collectOf[Rsyslog](t, rsyslogCollector{}, logsTimeHost(t, map[string]string{rsyslogConf: "\x00", "/etc/sysconfig/rsyslog": "SYSLOGD_OPTIONS=\"" + options + "\"\n"}), false)
		if r.Present || len(f.Unknown) != want {
			t.Errorf("no rsyslog.conf, %q: %+v %+v", options, r, f)
		}
		noHunter2(t, f)
	}
	for options, known := range map[string]bool{"-4 -x": true, "-f /etc/rsyslog.conf": true, "-f/srv/hunter2": false, "-T /srv": false} {
		_, f := collectOf[Rsyslog](t, rsyslogCollector{}, logsTimeHost(t, map[string]string{"/etc/sysconfig/rsyslog": "SYSLOGD_OPTIONS=\"" + options + "\"\n"}), false)
		if known != (len(f.Partial) == 0) {
			t.Errorf("%s: %+v", options, f)
		}
		noHunter2(t, f)
	}
}
