package collect

import (
	"io/fs"
	"slices"
	"strings"
	"testing"

	"github.com/with-developer/vmsctl/internal/hostfs"
)

// unitArgs returns the arguments that a unit's first command gets, "?" after
// one that is not known to its end.
func unitArgs(t *testing.T, h *hostfs.Host, unit string) []string {
	t.Helper()
	_, r, _ := readServices(t.Context(), h)
	cmds := r.unitFiles.commands(unit)
	if len(cmds) == 0 {
		t.Fatalf("%s has no command", unit)
	}
	if cmds[0].problem != "" {
		return []string{"problem: " + cmds[0].problem}
	}
	out := []string{}
	for _, a := range cmds[0].args {
		text := a.text
		if a.open >= 0 {
			text += "?"
		}
		out = append(out, text)
	}
	return out
}

func checkArgs(t *testing.T, what string, got, want []string) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Errorf("%s: %q, want %q", what, got, want)
	}
}

// What systemd 249 and 257 passed to a program that printed its arguments
// (`printf "<%s>\n" $A ${A} $B`), for an environment file.
func TestUnitEnvironmentFile(t *testing.T) {
	t.Parallel()
	for file, want := range map[string][]string{
		"A=1 2  3\n":                         {"1", "2", "3", "1 2  3"},
		"A=\"x y\" z\n":                      {"x", "yz", "x yz"},
		"A=-o \"X Y\"\n":                     {"-o", "X Y", `-o "X Y"`},
		"A='-o \"X Y\"' -b\n":                {"-o", "X Y-b", `-o "X Y"-b`},
		"A=\"-o 'X Y' q\"\n":                 {"-o", "X Y", "q", "-o 'X Y' q"},
		"A=a\\ b\n":                          {"a", "b", "a b"},
		"A=\"a\\\nb c\"\n":                   {"ab", "c", "ab c"},
		"A=a\\\nb\n":                         {"ab", "ab"},
		"A = 5 \n":                           {"5", "5"},
		"  A=  7  # not a comment\n":         {"7", "#", "not", "a", "comment", "7  # not a comment"},
		"export A=1\n":                       {""},
		"A=x\r\nB=y z\r\n":                   {"x", "x", "y", "z"},
		"A=\"one\" two'three'\n":             {"onetwothree", "onetwo'three'"},
		"A=one\"two three\"\n":               {"onetwo three", `one"two three"`},
		"A=\"tr\\$il \\` \\q \\\\\"\n":       {"tr$il", "`", "q", "", "tr$il ` \\q \\"},
		"A=1\nA=2 3\n":                       {"2", "3", "2 3"},
		"A=\"multi\nline v\"\n":              {"multi", "line", "v", "multi\nline v"},
		"; A=3\nB=4\n":                       {"", "4"},
		"A=\"unterminated x\n":               {"unterminated", "x", "unterminated x\n"},
		"A=%n $B ${B}\nB=b1 b2\n":            {"%n", "$B", "${B}", "%n $B ${B}", "b1", "b2"},
		"A='it'\"'\"'s' q\n":                 {"itsq", "it'sq"},
		"A=1;B=2\n":                          {"1;B=2", "1;B=2"},
		"\ufeffA=1\n":                        {""},
		"# a comment\\\nA=1\n":               {"${A}?", "${A}?"}, // its next line is part of it before systemd 254
		"# a comment\\\n\nA=1\n# also\\\\\n": {"1", "1"},
	} {
		m := hostfs.NewMemFS().AddFile("/etc/default/x", file, 0o644, 0, 0).
			AddFile("/lib/systemd/system/x.service", "[Service]\nEnvironmentFile=-/etc/default/none\nEnvironmentFile=/etc/default/x\nExecStart=/bin/x $A ${A} $B\n", 0o644, 0, 0)
		checkArgs(t, file, unitArgs(t, hostfs.NewTestHost(m, nil, false), "x.service"), want)
	}
}

// The same, for the words of a command line and the unit's own environment.
func TestUnitCommandWords(t *testing.T) {
	t.Parallel()
	for line, want := range map[string][]string{
		"A=e1\n$A$B":                      {}, // one variable, of that name
		"A=e1\n${A}${B}":                  {"e1"},
		"A=e1\npre${A}post":               {"pree1post"},
		"A=e1\nx$A":                       {"x$A"},
		"A=e1\n$A-x":                      {},
		"A=e1\n${A":                       {"${A"},
		"A=e1\n${A:-d}":                   {"${A:-d}"},
		"A=e1\n$$A $${A} $":               {"$A", "${A}"},
		"A=e1\n$NOPE ${NOPE} end":         {"", "end"},
		"\"A=x y\"\n$A \"$A\" \"${A} z\"": {"x", "y", "x", "y", "x y z"},
		"A=a\\qb B=2\n${A}${B}":           {""}, // systemd drops the line at an unknown escape
		"A=1 \"B=bad\n${A}${B}":           {"1"},
		"A=1\nEnvironment=\nEnvironment=B=2\n${A}${B}": {"2"},
		"'A=%n %%' B=b\\x20c\n${A} ${B}":               {"x-y@i\\x2dj.service %", "b c"},
		"A=1\nUnsetEnvironment=A\n${A}":                {""},
		"A=1\nUnsetEnvironment=A=2\n${A}":              {"1"},
		"A=1\nUnsetEnvironment=A=1\n${A}":              {""},
		"A=1\n\"q w\" e 's p'\"d q\"":                  {"q w", "e", "s pd q"},
		"A=1\na\\x20b a\\sb a\\tb \\101b \\u00e9":      {"a b", "a b", "a\tb", "Ab", "é"},
		"A=1\n\"\\\"in\\\"\" a\\;b a\\qz":              {`"in"`, `a\;b`, `a\qz`},
		"A=1\n\"\" z":                                  {"", "z"},
		"A=1\na \";\" \\; b ; /bin/second c":           {"a", ";", ";", "b"},
		"A=1\n%p %N %i %I %j %% %P":                    {"x-y", `x-y@i\x2dj`, `i\x2dj`, "i-j", "y", "%", "x/y"},
		"A=1\n%m":                                      {"%m?"}, // the machine ID
		"A=1\n\"unclosed":                              {"problem: systemd cannot read the command line"},
		"A=1\na${HOME}b $MAINPID":                      {"a${HOME}b?", "${MAINPID}?"},
		"A=1\nPassEnvironment=A Q\n$Q ${A}":            {"${Q}?", "1"},
	} {
		i := strings.LastIndex(line, "\n")
		m := hostfs.NewMemFS().AddFile("/lib/systemd/system/x-y@.service", "[Service]\nEnvironment="+line[:i]+"\nExecStart=/bin/x "+line[i+1:]+"\n", 0o644, 0, 0)
		checkArgs(t, line, unitArgs(t, hostfs.NewTestHost(m, nil, false), `x-y@i\x2dj.service`), want)
	}
}

// Lines of a unit file: a comment inside a continued line, white space, CRLF,
// a byte order mark, and the prefixes of a command.
func TestUnitFileLines(t *testing.T) {
	t.Parallel()
	for unit, want := range map[string][]string{
		"[Service]\nExecStart=/bin/x a \\\n# comment\n; other\n  b\\\n c\n":        {"a", "b", "c"},
		"\ufeff[Service]\nExecStart = @/bin/x argv0 at $V\n":                       {"at", "v"},
		"[Service]\nExecStart=:/bin/x $V ${V}\n":                                   {"$V", "${V}"},
		"[Service]\nExecStart=-+/bin/x a\n":                                        {"a"},
		"[Service]\nExecStart=|/bin/x a\n":                                         {"problem: a shell runs the command line"},
		"[Service]\r\nExecStart=/bin/x a\r\n":                                      {"a"},
		"[Unit]\nExecStart=/bin/x no\n[Service]\nExecStart=/bin/x yes":             {"yes"},
		"[Service]\nExecStart=/bin/x a\nExecStart=\nExecStart=/bin/x b":            {"b"},
		"[Service]\nExecStart=\"/bin/x\" b\n":                                      {"b"},
		"[Service]\nExecStart=%v/x b\n":                                            {"problem: the path of the program is not known"},
		"[Service]\nExecStart=-\n":                                                 {"problem: systemd cannot read the command line"},
		"[Service]\n#ExecStart=/bin/x no \\\nExecStart=/bin/x yes \\\\\n":          {"yes", `\`},
		"[Service]\nEnvironmentFile=/etc/a\nEnvironmentFile=\nExecStart=/bin/x $V": {"v"},
	} {
		m := hostfs.NewMemFS().AddFile("/etc/a", "V=file", 0o644, 0, 0).
			AddFile("/lib/systemd/system/x.service", unit, 0o644, 0, 0).
			AddFile("/lib/systemd/system/x.service.d/v.conf", "[Service]\nEnvironment=V=v\n", 0o644, 0, 0)
		checkArgs(t, unit, unitArgs(t, hostfs.NewTestHost(m, nil, false), "x.service"), want)
	}
}

// systemd does not load a unit with a broken line, and of a drop-in it takes what is before one (systemd 252). Both are a problem.
func TestUnitFileThatIsBroken(t *testing.T) {
	t.Parallel()
	const main, dropin = "/lib/systemd/system/x.service", "/lib/systemd/system/x.service.d/a.conf"
	const good = "[Service]\nExecStart=/bin/x main\n"
	for name, tt := range map[string]struct {
		main, dropin string
		args         []string
		problem      string
	}{
		"good":               {good, "[Service]\nType=simple\n", []string{"main"}, ""},
		"the unit":           {"[Unit\n" + good, "", []string{"main"}, main + ":1: "},
		"no UTF-8":           {good + "KillMode=\xff\n", "", []string{"main"}, main + ":3: "},
		"a drop-in":          {good, "[Service]\nExecStart=\nExecStart=/bin/x a\n[Bad\n[Service]\nExecStart=\nExecStart=/bin/x b\n", []string{"a"}, dropin + ":4: "},
		"a drop-in at first": {good, "[Service # x\nExecStart=\n", []string{"main"}, dropin + ":1: "},
	} {
		m := hostfs.NewMemFS().AddFile(main, tt.main, 0o644, 0, 0).AddFile(dropin, tt.dropin, 0o644, 0, 0)
		h := hostfs.NewTestHost(m, nil, false)
		checkArgs(t, name, unitArgs(t, h, "x.service"), tt.args)
		_, r, _ := readServices(t.Context(), h)
		if got := strings.Join(r.unitFiles.load("x.service").problems, "; "); !strings.HasPrefix(got, tt.problem) || tt.problem == "" && got != "" {
			t.Errorf("%s: problems %q", name, got)
		}
	}
}

// Which drop-ins count, and in which order (systemd.unit(5)); the results are
// those of systemd 249 and 257.
func TestUnitDropins(t *testing.T) {
	t.Parallel()
	const etc, usr = "/etc/systemd/system/", "/usr/lib/systemd/system/"
	set := func(arg string) string { return "[Service]\nExecStart=\nExecStart=/bin/x " + arg + "\n" }
	tests := map[string]struct {
		unit  string
		files map[string]string
		want  []string
	}{
		"/etc over /usr":     {"a.service", map[string]string{usr + "a.service.d/50.conf": set("usr"), etc + "a.service.d/50.conf": set("etc")}, []string{"etc"}},
		"sorted by name":     {"a.service", map[string]string{usr + "a.service.d/60.conf": set("usr60"), etc + "a.service.d/50.conf": set("etc50")}, []string{"usr60"}},
		"/run over /usr":     {"a.service", map[string]string{"/run/systemd/system/a.service.d/50.conf": set("run"), usr + "a.service.d/50.conf": set("usr")}, []string{"run"}},
		"system.control":     {"a.service", map[string]string{"/etc/systemd/system.control/a.service.d/b.conf": set("control"), etc + "a.service.d/a.conf": set("etc")}, []string{"control"}},
		"dash prefix":        {"d-e-f.service", map[string]string{etc + "d-.service.d/4.conf": "[Service]\nEnvironment=X=1\n", etc + "d-e-.service.d/5.conf": set("dash $X")}, []string{"dash", "1"}},
		"not a prefix":       {"d-e-f.service", map[string]string{etc + "d.service.d/4.conf": set("no"), etc + "d-e.service.d/4.conf": set("no")}, []string{"main", "0"}},
		"service.d":          {"a.service", map[string]string{etc + "service.d/30.conf": "[Service]\nEnvironment=X=9\n"}, []string{"main", "9"}},
		"own over service.d": {"a.service", map[string]string{etc + "service.d/30.conf": set("all"), usr + "a.service.d/30.conf": set("own")}, []string{"own"}},
		"only .conf":         {"a.service", map[string]string{etc + "a.service.d/30.txt": set("no"), etc + "a.service.d/x": set("no")}, []string{"main", "0"}},
		"template":           {"t@two.service", map[string]string{etc + "t@.service.d/a.conf": set("template %i")}, []string{"template", "two"}},
		"instance":           {"t@one.service", map[string]string{etc + "t@.service.d/a.conf": set("template %i"), etc + "t@one.service.d/a.conf": set("instance %i")}, []string{"instance", "one"}},
		"of an alias":        {"a.service", map[string]string{etc + "alias.service.d/a.conf": set("alias")}, []string{"alias"}},
		"by the alias":       {"alias.service", map[string]string{etc + "a.service.d/a.conf": set("own")}, []string{"own"}},
		"masked":             {"a.service", map[string]string{usr + "a.service.d/m.conf": set("usr")}, []string{"main", "0"}},
		"the whole unit":     {"a.service", map[string]string{"/run/systemd/transient/a.service": set("transient")}, []string{"transient"}},
	}
	for name, tc := range tests {
		m := hostfs.NewMemFS().AddSymlink(etc+"alias.service", usr+"a.service").AddSymlink(etc+"a.service.d/m.conf", "/dev/null")
		for _, unit := range []string{"a.service", "t@.service", "d-e-f.service"} {
			m.AddFile(usr+unit, "[Service]\nEnvironment=X=0\nExecStart=/bin/x main $X\n", 0o644, 0, 0)
		}
		for file, text := range tc.files {
			m.AddFile(file, text, 0o644, 0, 0)
		}
		checkArgs(t, name, unitArgs(t, hostfs.NewTestHost(m, nil, false), tc.unit), tc.want)
	}
}

// What cannot be read is not known, and never taken as not set.
func TestUnitUnknownVariables(t *testing.T) {
	t.Parallel()
	unit := func(service string) *hostfs.MemFS {
		return hostfs.NewMemFS().AddFile("/lib/systemd/system/x.service", "[Service]\n"+service+"\nExecStart=/bin/x $A\n", 0o644, 0, 0)
	}
	tests := map[string]struct {
		fsys *hostfs.MemFS
		live bool
		want []string
	}{
		"unreadable file":       {unit("EnvironmentFile=-/etc/e").AddFile("/etc/e", "A=1", 0o600, 0, 0).SetError("/etc/e", fs.ErrPermission), true, []string{"${A}?"}},
		"missing file":          {unit("EnvironmentFile=-/etc/e"), false, []string{}},
		"missing in /run, live": {unit("EnvironmentFile=-/run/e"), true, []string{}},
		"missing in /run":       {unit("EnvironmentFile=-/run/e"), false, []string{"${A}?"}},
		"it could change this":  {unit("Environment=A=0\nEnvironmentFile=-/run/e"), false, []string{"${A}?"}},
		"another file sets it":  {unit("EnvironmentFile=-/run/e\nEnvironment=A=0\nEnvironmentFile=/etc/e").AddFile("/etc/e", "A=1", 0o600, 0, 0), false, []string{"1"}},
		"a file by specifier":   {unit("EnvironmentFile=/etc/%N").AddFile("/etc/x", "A=1", 0o600, 0, 0), false, []string{"1"}},
		"a file of the host":    {unit("EnvironmentFile=/etc/%H"), false, []string{"${A}?"}},
		"a pattern":             {unit("EnvironmentFile=/etc/e.d/*.env").AddFile("/etc/e.d/1.env", "A=1", 0o600, 0, 0).AddFile("/etc/e.d/2.env", "A=2", 0o600, 0, 0), false, []string{"2"}},
		"DefaultEnvironment":    {unit("").AddFile("/etc/systemd/system.conf", "[Manager]\nDefaultEnvironment=A=1\n", 0o644, 0, 0), false, []string{"1"}},
		"its drop-in":           {unit("").AddFile("/etc/systemd/system.conf", "[Manager]\nDefaultEnvironment=A=1\n", 0o644, 0, 0).AddFile("/usr/lib/systemd/system.conf.d/a.conf", "[Manager]\nDefaultEnvironment=A=2\n", 0o644, 0, 0), false, []string{"2"}},
		"unreadable, too":       {unit("").AddFile("/etc/systemd/system.conf", "", 0o600, 0, 0).SetError("/etc/systemd/system.conf", fs.ErrPermission), false, []string{"${A}?"}},
	}
	for name, tc := range tests {
		checkArgs(t, name, unitArgs(t, hostfs.NewTestHost(tc.fsys, nil, tc.live), "x.service"), tc.want)
	}

	// An unreadable drop-in may change the command: the services say so.
	m := unit("").AddFile("/etc/systemd/system/x.service.d/a.conf", "", 0o600, 0, 0).SetError("/etc/systemd/system/x.service.d/a.conf", fs.ErrPermission)
	if _, complete, skipped := servicesFacts(t, m); complete || len(skipped) == 0 {
		t.Errorf("an unreadable drop-in: complete %v, skipped %v", complete, skipped)
	}
}

// Variables cannot make a command line grow without end.
func TestUnitLongCommandLine(t *testing.T) {
	t.Parallel()
	for what, words := range map[string]string{"words": strings.Repeat(" $A", 50_000), "one word": strings.Repeat("${A}", 50_000)} {
		m := hostfs.NewMemFS().AddFile("/etc/e", "A="+strings.Repeat("x", 100_000), 0o644, 0, 0).
			AddFile("/lib/systemd/system/x.service", "[Service]\nEnvironmentFile=/etc/e\nExecStart=/bin/x "+words+"\n", 0o644, 0, 0)
		checkArgs(t, what, unitArgs(t, hostfs.NewTestHost(m, nil, false), "x.service"), []string{"problem: the command line is too long"})
	}
}

// See fuzz_test.go: any content gives facts or an error.
func FuzzUnitDropin(f *testing.F) {
	f.Add([]byte("[Service]\nEnvironment='A=x y' B=1\nEnvironmentFile=/etc/default/ssh\nExecStart=\nExecStart=-@/usr/sbin/sshd a \\\n $A \"${B}\" %n ; /bin/x\n"))
	fuzzCollector(f, sshdCollector{}, "/etc/systemd/system/ssh.service.d/fuzz.conf", "sshd/ubuntu-22.04")
}

func FuzzUnitEnvironmentFile(f *testing.F) {
	f.Add([]byte("# x \\\nSSHD_OPTS=\"-o 'PermitRootLogin yes'\" -p22 -f/etc/x \\\n -g 1m\n"))
	fuzzCollector(f, sshdCollector{}, "/etc/default/ssh", "sshd/ubuntu-22.04")
}

func TestUnitActivation(t *testing.T) {
	t.Parallel()
	const dir = "/lib/systemd/system/"
	m := hostfs.NewMemFS().
		AddFile(dir+"a.socket", "[Socket]\nListenStream=1\n", 0o644, 0, 0).
		AddFile(dir+"b.socket", "[Socket]\nAccept=Yes\n", 0o644, 0, 0).
		AddFile(dir+"c.socket", "[Socket]\nAccept=no\n", 0o644, 0, 0).
		AddFile("/etc/systemd/system/c.socket.d/a.conf", "[Socket]\nService=other-%p.service\n", 0o644, 0, 0).
		AddFile(dir+"d@.timer", "[Timer]\nOnBootSec=1\n", 0o644, 0, 0).
		AddFile(dir+"e.path", "[Path]\nUnit=real.service\n", 0o644, 0, 0).
		AddFile(dir+"f.timer", "[Timer]\nUnit=typo\nUnit=real.service\nUnit=a.service\n", 0o644, 0, 0).
		AddFile(dir+"real.service", "[Service]\nExecStart=/bin/x\n", 0o644, 0, 0)
	_, r, _ := readServices(t.Context(), hostfs.NewTestHost(m, nil, false))
	for unit, want := range map[string]string{
		"a.socket": "a.service", "b.socket": "b@.service", "c.socket": "other-c.service", "d@x.timer": "d@x.service",
		"e.path": "real.service", "f.timer": "real.service", "real.service": "real.service", "x.target": "x.target",
	} {
		if got := r.unitFiles.service(unit); got != want {
			t.Errorf("%s starts %s, want %s", unit, got, want)
		}
	}
}
