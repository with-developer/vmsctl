package collect

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

// startupFacts collects a host with these startup files. /etc/profile is the stock loop when it is not one of them.
func startupFacts(t *testing.T, files map[string]string) (engine.Facts, *ShellEnv) {
	t.Helper()
	m := hostfs.NewMemFS()
	if _, ok := files["/etc/profile"]; !ok {
		m.AddFile("/etc/profile", profileLoop, 0o644, 0, 0)
	}
	for name, content := range files {
		m.AddFile(name, content+"\n", 0o644, 0, 0)
	}
	f, err := collect(t, shellEnvCollector{}, m)
	if err != nil {
		t.Fatal(err)
	}
	return f, f.Value.(*ShellEnv)
}

// What a child of the shell sets is gone with it. Every case was run in login shells of root and of a user, on
// Rocky Linux 9 and Debian 12: want is the TMOUT they have.
func TestShellEnvSubshells(t *testing.T) {
	for _, tt := range []struct{ file, want, umask string }{
		{"TMOUT=600 &", "", ""},
		{"(TMOUT=600)", "", ""},
		{"TMOUT=600 | cat", "", ""},
		{"TMOUT=600 |\ncat", "", ""},
		{"true | TMOUT=600", "", ""},
		{"export TMOUT=600 |& cat", "", ""},
		{"readonly TMOUT=600 &\nTMOUT=300", "300", ""},
		{"{\n  TMOUT=600\n} &", "", ""},
		{"{\n  TMOUT=600\n  umask 000\n} | cat", "", ""},
		{"if true; then\n  TMOUT=0\nfi &\nTMOUT=600", "600", ""},
		{"[ -r /x ] || TMOUT=0 &\nTMOUT=600", "600", ""},
		{"TMOUT=600\nunset TMOUT &", "600", ""},
		{"TMOUT=600\n(TMOUT=0; unset TMOUT)", "600", ""},
		{"TMOUT=600\n(\n  TMOUT=0\n  umask 000\n)", "600", ""},
		{"TMOUT=600 & TMOUT=300", "300", ""},
		{"TMOUT=600; true & umask 027", "600", "027"},
		{"umask 077 &", "", ""},
		{"umask 000 | cat; umask 022", "", "022"},
		{"f() ( TMOUT=0; umask 000 )\nTMOUT=600", "600", ""},
		// The line before is not part of what a | or & ends.
		{"TMOUT=0\numask 000\n>/dev/null | cat", "0", "000"},
		{"umask 000\n2>&1 &", "", "000"},
		{"true | >/dev/null\numask 000", "", "000"},
		{"true | time\numask 000", "", "000"},
		{"umask 000\ntime | cat", "", "000"},
		{"TMOUT=600\ntime\ntime; ! true | cat; time { umask 000; }", "600", "000"},
		{"TMOUT=600\ntrue | 2>&1\nunset TMOUT", "", ""},
		{"TMOUT=600\n{ >/dev/null\n}\nif true; then\n  >/dev/null\nfi", "600", ""},
		// With this option, the last command of a pipeline runs in the shell itself.
		{"TMOUT=600\nshopt -s lastpipe\ntrue | unset TMOUT\ntrue | umask 000", "", "000"},
	} {
		t.Run(tt.file, func(t *testing.T) {
			f, env := profileFacts(t, tt.file+"\n")
			if got := systemTMOUT(f, env); got != tt.want {
				t.Errorf("TMOUT %q, want %q; %v", got, tt.want, f.Skipped)
			}
			var masks []string
			for _, u := range env.Umask {
				masks = append(masks, u.Value)
			}
			if got := strings.Join(masks, " "); got != tt.umask {
				t.Errorf("umask %q, want %q", got, tt.umask)
			}
			if tt.want == "" && len(env.TMOUT) > 0 && env.TMOUT[0].Value == "600" && !env.TMOUT[len(env.TMOUT)-1].Unset {
				t.Errorf("tmout lists %+v", env.TMOUT)
			}
		})
	}
}

// The TMOUT that the files leave, not the one that is written last: each was run as those above.
func TestShellEnvTMOUTLeft(t *testing.T) {
	const a, b = "/etc/profile.d/a.sh", "/etc/profile.d/b.sh"
	for name, tt := range map[string]struct {
		files map[string]string
		want  string
	}{
		"a function that runs after it": {map[string]string{a: "f() { unset TMOUT; }\nTMOUT=600\nf"}, ""},
		"a function that keeps it":      {map[string]string{a: "f() { TMOUT=300; }\nTMOUT=600\nf"}, "300"},
		"a function that may run":       {map[string]string{a: "f() { unset TMOUT; }\nTMOUT=600\n[ -r /x ] && f"}, "unknown"},
		"a function that does not":      {map[string]string{a: "f() { TMOUT=0; }\nTMOUT=600"}, "600"},
		"in the function of another":    {map[string]string{a: "f() { TMOUT=0; }\ng() { f; }", b: "TMOUT=600\ng"}, ""},
		"a function in a subshell":      {map[string]string{a: "f() ( cd /; unset TMOUT )\nTMOUT=600\nf && f x"}, "600"},
		"a function that is a number":   {map[string]string{a: "f() ((TMOUT=0))", b: "TMOUT=600\nf"}, "unknown"},
		"a local variable":              {map[string]string{a: "f() { local TMOUT=0; }\nTMOUT=600\nf"}, "600"},
		"a file a second time":          {map[string]string{a: ". /etc/x\nTMOUT=600\n. /etc/x", "/etc/x": "TMOUT=0"}, ""},
		"a file, then a command":        {map[string]string{a: ". /etc/x; unset TMOUT", "/etc/x": "TMOUT=600"}, ""},
		"a loop, then a command":        {map[string]string{"/etc/profile": "for i in /etc/profile.d/*.sh; do . $i; done; TMOUT=0", a: "TMOUT=600"}, ""},
		"a file in the background":      {map[string]string{a: ". /etc/x &", "/etc/x": "TMOUT=600"}, ""},
		"a file in a pipeline":          {map[string]string{a: ". /etc/x | cat", "/etc/x": "TMOUT=600"}, ""},
		"a loop in the background":      {map[string]string{"/etc/profile": "for i in /etc/profile.d/*.sh; do\n  . $i\ndone &", a: "TMOUT=600"}, ""},
		"bashrc for some users":         {map[string]string{a: "[ $UID -ge 1000 ] && . /etc/bashrc", "/etc/bashrc": "TMOUT=600"}, "unknown"},
		"read-only, then a function":    {map[string]string{a: "f() { TMOUT=0; }\nreadonly TMOUT=600\nf"}, "600"},
		"a file without a known name":   {map[string]string{a: "TMOUT=600\n. \"$(cat /etc/y)\"/x"}, "unknown"},
		"read-only before such a file":  {map[string]string{a: "readonly TMOUT=600\n. \"$(cat /etc/y)\"/x"}, "600"},
		"a function run by eval":        {map[string]string{a: "f() { TMOUT=0; }\nTMOUT=600\neval f"}, "unknown"},
		"code that a tool prints":       {map[string]string{a: "TMOUT=600\neval \"$(tool init)\""}, "600"},
		"a name that a file tells":      {map[string]string{a: "TMOUT=600\nwhile read -r k v; do eval \"export $k=$v\"; done < /etc/y"}, "unknown"},
		"a name in two parts":           {map[string]string{a: "TMOUT=600\nn=OUT\nunset TM$n"}, ""},
		"a part that is not known":      {map[string]string{a: "TMOUT=600\nunset TM$(cat /etc/y)"}, "unknown"},
		"a part of another name":        {map[string]string{a: "TMOUT=600\nunset TERM$(cat /etc/y)"}, "600"},
		"a value in two parts":          {map[string]string{a: "TMOUT=600\nn=OUT\nexport \"TM$n=0\""}, "unknown"},
		"a function in a last pipe":     {map[string]string{a: "f() { unset TMOUT; }\nTMOUT=600\nshopt -s lastpipe\ntrue | f"}, "unknown"},
		"a command that may be empty":   {map[string]string{a: "TMOUT=600\nTMOUT=0 $SUDO"}, "unknown"},
		"a redirection that may fail":   {map[string]string{a: "export TMOUT=600 > /var/log/x"}, "unknown"},
		// A file of the home directory is that of each user.
		"a file of root":             {map[string]string{a: ". ~/.x", "/root/.x": "TMOUT=600"}, ""},
		"a file of root, in quotes":  {map[string]string{a: ". \"$HOME/.x\"", "/root/.x": "TMOUT=600"}, ""},
		"a file of root, that unset": {map[string]string{a: "TMOUT=600\n. $HOME/.x", "/root/.x": "unset TMOUT"}, "600"},
		// The shell runs nothing from the first command that it cannot read.
		"no command between & and ;": {map[string]string{a: "true &; true\nTMOUT=600"}, "unknown"},
		"no command before &&":       {map[string]string{a: "&& true\nTMOUT=600"}, "unknown"},
		"a ! inside a pipeline":      {map[string]string{a: "true | ! true\nTMOUT=600"}, "unknown"},
		"a time inside a pipeline":   {map[string]string{a: "time | true\nTMOUT=600"}, "unknown"},
		"a time before a )":          {map[string]string{a: "(true; time)\nTMOUT=600"}, "unknown"},
		"no command in an if":        {map[string]string{a: "if true; then\nfi\nTMOUT=600"}, "unknown"},
		"no command in a group":      {map[string]string{a: "TMOUT=600\nx() {\n}\nunset TMOUT"}, "unknown"},
		"a redirection is a command": {map[string]string{a: ">/dev/null; 2>&1 && true\nTMOUT=600"}, "600"},
		// pam_env reads /etc/environment, not a shell.
		"of the environment":             {map[string]string{envFile: "TMOUT=600"}, "600"},
		"exported there":                 {map[string]string{envFile: "export TMOUT=\"600\" # ten minutes"}, "600"},
		"read-only there":                {map[string]string{envFile: "readonly TMOUT=600"}, ""},
		"of the environment, then unset": {map[string]string{envFile: "TMOUT=600", a: "unset TMOUT"}, ""},
		"a file sourced there":           {map[string]string{envFile: ". /etc/x", "/etc/x": "TMOUT=600"}, ""},
		// bash keeps an int: these never end a session.
		"the longest":  {map[string]string{a: "TMOUT=2147483647"}, "2147483647"},
		"one too long": {map[string]string{a: "TMOUT=2147483648"}, ""},
		"2 to the 32":  {map[string]string{a: "TMOUT=4294967296"}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			f, env := startupFacts(t, tt.files)
			if got := systemTMOUT(f, env); got != tt.want {
				t.Errorf("TMOUT %q, want %q; %v", got, tt.want, f.Skipped)
			}
		})
	}
}

// Quotes around a part of a name are not part of it: the file is read, and nothing is taken for a directory.
func TestShellEnvSourcedNameInQuotes(t *testing.T) {
	for _, name := range []string{`"$HOME"/.cargo/env`, `"$HOME/.cargo/env"`, `$HOME/".cargo"/env`, `~/'.cargo/env'`} {
		for _, file := range []string{"/root/.profile", "/etc/profile.d/a.sh"} {
			f, env := startupFacts(t, map[string]string{file: ". " + name, "/root/.cargo/env": "umask 002\nTMOUT=600"})
			if !f.Complete || len(env.Umask) != 1 || env.Umask[0].Source != "/root/.cargo/env:1" || env.Effective["TMOUT"].Value != "600" {
				t.Errorf("%s in %s: complete %v, umask %+v, effective %+v; %v", name, file, f.Complete, env.Umask, env.Effective, f.Skipped)
			}
			if got := env.SystemEffective["TMOUT"].Value; got != "" {
				t.Errorf("%s in %s: every user has the TMOUT of root's file: %q", name, file, got)
			}
		}
	}
}

// The guard of /etc/profile around /etc/bashrc in RHEL 10 holds in every login shell.
func TestShellEnvBashrcOfRHEL10(t *testing.T) {
	profile := profileLoop + `if test "$BASH" &&\
   test -z "$POSIXLY_CORRECT" &&\
   test "${0#-}" != sh &&\
   test -r /etc/bashrc
then
   . /etc/bashrc
fi`
	for file, want := range map[string]string{"TMOUT=600": "600", "readonly TMOUT=600": "600", "[ $UID = 0 ] || return\nTMOUT=600": "unknown", "TMOUT=0": "0"} {
		if f, env := startupFacts(t, map[string]string{"/etc/profile": profile, "/etc/bashrc": file}); systemTMOUT(f, env) != want {
			t.Errorf("%q: TMOUT %q, want %q; %v", file, systemTMOUT(f, env), want, f.Skipped)
		}
	}
}

// eval may run a file that sets the umask, or TMOUT.
func TestShellEnvEvaluatedFile(t *testing.T) {
	for file, want := range map[string]bool{
		`eval ". /etc/x"`: true, `eval . /etc/x`: true, `eval source /etc/x`: true, `eval "true; source $F"`: true,
		`eval ". $(cat /etc/y)"`: true, `eval "builtin source /etc/x"`: true,
		`eval "$(tool init)"`: false, `eval "$(. /etc/x)"`: false, `eval "find . -name x"`: false, `eval 'x=$(. /etc/os-release; echo $ID)'`: false,
	} {
		if f, _ := profileFacts(t, "TMOUT=600\n"+file+"\n"); slices.Contains(f.Partial, "umask") != want || slices.Contains(f.Partial, "tmout") != want {
			t.Errorf("%s: partial %v, want umask and tmout in it: %v", file, f.Partial, want)
		}
	}
}

// (( )) as the body of a function is not a subshell: what it sets is not left out as if nothing did.
func TestShellEnvArithmeticFunction(t *testing.T) {
	if f, _ := startupFacts(t, map[string]string{"/etc/profile.d/a.sh": "f() ((TMOUT=0))\nf"}); !slices.Contains(f.Partial, "tmout") {
		t.Errorf("partial %v, want tmout in it", f.Partial)
	}
}

// Commands past the limit of what is kept are not there to be marked by the & or | after them:
// it must not go to the command before, which the shell runs itself.
func TestShellEnvPastTheLimit(t *testing.T) {
	const a = "/etc/profile.d/a.sh"
	many := ":" + strings.Repeat(" x", maxShellNodes)
	for name, tt := range map[string]struct {
		files map[string]string
		umask int
		tmout string
	}{
		"changes in the shell": {map[string]string{a: "umask 000\nTMOUT=600\nTMOUT=0\n" + many + " &"}, 1, "0"},
		"a timeout":            {map[string]string{a: "TMOUT=600\n" + many + " | cat"}, 0, "unknown"},
		"a file that is found by its variable": {map[string]string{
			a: "D=/etc\n. $D/x\n. /etc/y\nTMOUT=600\nf", "/etc/x": many, "/etc/y": "f() { unset TMOUT; }"}, 0, "unknown"},
	} {
		t.Run(name, func(t *testing.T) {
			f, env := startupFacts(t, tt.files)
			if got := systemTMOUT(f, env); got != tt.tmout || len(env.Umask) != tt.umask {
				t.Errorf("TMOUT %q, want %q; umask %+v, want %d; %v", got, tt.tmout, env.Umask, tt.umask, f.Skipped)
			}
			if !slices.Contains(f.Partial, "path_current_dir") {
				t.Errorf("PATH is known: partial %v", f.Partial)
			}
		})
	}
}

// What is said of the changes that are not read is bounded; that they are not read stays.
func TestShellEnvManyNotes(t *testing.T) {
	f, env := startupFacts(t, map[string]string{"/etc/profile.d/a.sh": strings.Repeat("eval . x\n", 3*maxShellNotes)})
	if len(f.Skipped) != maxShellNotes+1 || !strings.Contains(f.Skipped[maxShellNotes], "more") {
		t.Errorf("%d notes, the last %q", len(f.Skipped), f.Skipped[len(f.Skipped)-1])
	}
	if !slices.Contains(f.Partial, "umask") || !slices.Contains(f.Partial, "tmout") || systemTMOUT(f, env) != "unknown" {
		t.Errorf("partial %v, TMOUT %q", f.Partial, systemTMOUT(f, env))
	}
}

// The body of each of these loops is all that follows it, up to 2000 lines.
func TestShellEnvManyLoops(t *testing.T) {
	m := hostfs.NewMemFS().AddFile("/etc/profile", strings.Repeat("for i in /etc/profile.d/*; do\n", 3000), 0o644, 0, 0)
	s := newShellScanner(t.Context(), hostfs.NewTestHost(m, nil, false).FS)
	f, err := s.collect()
	if err != nil || f.Complete || len(f.Skipped) == 0 || s.loopLines > maxLoopLines+3000 {
		t.Errorf("complete %v, skipped %v, %d lines read, %v", f.Complete, f.Skipped, s.loopLines, err)
	}
}

// checkGrowth fails when run takes more than ten times as long for four times as much: 4 is in proportion,
// 16 is with the square. Unlike a number of seconds, that is the same on a slow machine and with the race detector.
func checkGrowth(t *testing.T, size int, run func(size int)) {
	t.Helper()
	var small, large time.Duration
	for range 5 { // something else may run at the same time
		start := time.Now()
		run(size)
		small = time.Since(start)
		start = time.Now()
		run(4 * size)
		if large = time.Since(start); large < 10*small {
			return
		}
	}
	t.Errorf("%v for %d, and %v for four times as much", small, size, large)
}

// The time to read a file does not grow with the square of its length.
func TestShellEnvManySubshells(t *testing.T) {
	for name, content := range map[string]func(n int) string{
		"in the background": func(n int) string { return strings.Repeat("TMOUT=1&", n) },
		"umasks":            func(n int) string { return strings.Repeat("umask 0|cat\n", n) },
		"deep": func(n int) string {
			return strings.Repeat("{\n", 900) + strings.Repeat("TMOUT=1\n", n) + strings.Repeat("}\n", 900) + "&"
		},
		"no commands": func(n int) string { return strings.Repeat(";&", n) + "TMOUT=1" },
	} {
		t.Run(name, func(t *testing.T) {
			checkGrowth(t, 6000, func(n int) { startupFacts(t, map[string]string{"/etc/profile.d/a.sh": content(n)}) })
		})
	}
}
