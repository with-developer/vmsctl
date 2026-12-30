package collect

import (
	"io/fs"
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
	t.Parallel()
	for _, tt := range []struct{ file, want, umask string }{
		{"declare -xr TMOUT=600", "600", ""},
		{"declare -xr TMOUT=600\nTMOUT=0", "600", ""},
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
	t.Parallel()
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
		"exec in a function of another": {map[string]string{a: "f() { g; }\ng() { exec /bin/zsh; }\n[ -x /bin/zsh ] && f\nTMOUT=600"}, "unknown"},
		"a name that eval expands":      {map[string]string{a: "TMOUT=600\nk=TMOUT\neval 'unset \"$k\"'"}, "unknown"},
		"a name that eval sets":         {map[string]string{a: "TMOUT=600\neval 'k=TMOUT; export \"$k=0\"'"}, "unknown"},
		"two names that eval expands":   {map[string]string{a: "TMOUT=600\nx='FOO TMOUT'\neval 'unset $x'"}, "unknown"},
		"names in braces":               {map[string]string{a: "TMOUT=600\nunset {TMOUT,X}"}, "unknown"},
		"other names in braces":         {map[string]string{a: "TMOUT=600\nunset {A,B} \"{TMOUT,X}\""}, "600"},
		"names in braces, exported":     {map[string]string{a: "TMOUT=600\nexport {TMOUT,X}\nreadonly {TMOUT,Y}"}, "600"},
		"values in braces":              {map[string]string{a: "TMOUT=600\nexport {TMOUT=0,X=1}"}, "unknown"},
		"a part of a name in braces":    {map[string]string{a: "TMOUT=600\nunset \"TM\"OU{T,X}"}, "unknown"},
		"longer names in braces":        {map[string]string{a: "TMOUT=600\nexport {TMOUT_A,A_TMOUT}=TMOUT"}, "600"},
		"a printf -vX that eval runs":   {map[string]string{a: "TMOUT=600\neval 'printf -vTMOUT 0'"}, "unknown"},
		"a value of names in braces":    {map[string]string{a: "TMOUT=600\nexport {TMOUT,X}=0"}, "unknown"},
		"a printf that eval runs":       {map[string]string{a: "TMOUT=600\nk=TMOUT; eval 'printf -v \"$k\" 0; printf \"$k\"'"}, "unknown"},
		"another that eval prints":      {map[string]string{a: "TMOUT=600\nk=X; eval 'printf -v \"$k\" 0; printf %s \"$z\"'"}, "600"},
		"another that eval expands":     {map[string]string{a: "TMOUT=600\nk=FOO\neval 'unset \"$k\"'"}, "600"},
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
		"a line without a value":         {map[string]string{envFile: "TMOUT=600\nTMOUT"}, ""},
		"with a comment after it":        {map[string]string{envFile: "TMOUT=600\nTMOUT#x"}, ""},
		"a blank after the name":         {map[string]string{envFile: "TMOUT=600\nTMOUT # x\nTMOUT \nTMOUT\r"}, "600"},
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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

// A file that users cannot read sets TMOUT for root only, and one that ends in an error does not get to it.
// Each was run in login shells of root and of a user.
func TestShellEnvNotReadByAll(t *testing.T) {
	t.Parallel()
	const a, b, d = "/etc/profile.d/a.sh", "/etc/profile.d/b.sh", "/etc/profile.d"
	for name, tt := range map[string]struct {
		files map[string]string
		modes map[string]uint32
		gid   int64
		want  string
		path  string
	}{
		"for root only":         {map[string]string{a: "TMOUT=600"}, map[string]uint32{a: 0o600}, 0, "", "PASS"},
		"for the group of root": {map[string]string{a: "TMOUT=600"}, map[string]uint32{a: 0o640}, 0, "", "PASS"},
		"not for a group":       {map[string]string{a: "TMOUT=600"}, map[string]uint32{a: 0o604}, 10, "unknown", "PASS"},
		"nor its directory":     {map[string]string{a: "TMOUT=600"}, map[string]uint32{d: 0o705}, 10, "unknown", "PASS"},
		"cannot be found":       {map[string]string{a: "f() { unset TMOUT; }\nTMOUT=600\n[ -f /opt/x/t.sh ] || f\n[ -r /opt/x/t.sh ] && . /opt/x/t.sh", "/opt/x/t.sh": "X=1"}, map[string]uint32{"/opt/x": 0o700}, 0, "", "PASS"},
		"can be found":          {map[string]string{a: "f() { unset TMOUT; }\nTMOUT=600\n[ -f /opt/x/t.sh ] || f\n[ -r /opt/x/t.sh ] && . /opt/x/t.sh", "/opt/x/t.sh": "X=1"}, map[string]uint32{"/opt/x/t.sh": 0o600}, 0, "600", "PASS"},
		"for another group":     {map[string]string{a: "TMOUT=600"}, map[string]uint32{a: 0o640}, 10, "unknown", "PASS"},
		"in a directory":        {map[string]string{a: "TMOUT=600"}, map[string]uint32{d: 0o750}, 0, "", "PASS"},
		"cannot be listed":      {map[string]string{a: "TMOUT=600"}, map[string]uint32{d: 0o711}, 0, "unknown", "PASS"},
		"the profile itself":    {map[string]string{"/etc/profile": "TMOUT=600"}, map[string]uint32{"/etc/profile": 0o600}, 0, "", "PASS"},
		"unset for root only":   {map[string]string{a: "TMOUT=600", b: "unset TMOUT"}, map[string]uint32{b: 0o600}, 0, "", "PASS"},
		"longer for others":     {map[string]string{a: "TMOUT=900", b: "TMOUT=300"}, map[string]uint32{b: 0o600}, 0, "900", "PASS"},
		"something else":        {map[string]string{a: "TMOUT=600", b: "X=1"}, map[string]uint32{b: 0o600}, 0, "600", "PASS"},
		"a link to one":         {map[string]string{a: "-> /opt/x/t.sh", "/opt/x/t.sh": "TMOUT=600"}, map[string]uint32{"/opt/x": 0o700}, 0, "", "PASS"},
		"a link through a link": {map[string]string{a: "-> d/../t", "/etc/profile.d/t": "X=1", "/etc/profile.d/d": "-> /opt/x/y", "/opt/x/y/z": "", "/opt/x/t": "TMOUT=600"}, map[string]uint32{"/opt/x/t": 0o600}, 0, "unknown", "PASS"},
		"PATH for root only":    {map[string]string{a: "D=.\nPATH=$D:$PATH", b: "PATH=/usr/bin:/bin\nTMOUT=600"}, map[string]uint32{b: 0o600}, 0, "", "FAIL"},
		"tested first":          {map[string]string{a: "TMOUT=600", b: "[ -r /etc/z ] && . /etc/z || TMOUT=0", "/etc/z": "TMOUT=300"}, map[string]uint32{"/etc/z": 0o600}, 0, "", "PASS"},
	} {
		t.Run(name, func(t *testing.T) {
			m := hostfs.NewMemFS().AddFile("/etc/profile", profileLoop, 0o644, 0, 0)
			for file, content := range tt.files {
				mode, ok := tt.modes[file]
				if !ok {
					mode = 0o644
				}
				if target, link := strings.CutPrefix(content, "-> "); link {
					m.AddSymlink(file, target)
				} else {
					m.AddFile(file, content+"\n", mode, 0, tt.gid)
				}
			}
			for dir, mode := range tt.modes {
				if _, file := tt.files[dir]; !file {
					m.AddDir(dir, mode, 0, tt.gid)
				}
			}
			f, err := collect(t, shellEnvCollector{}, m)
			if err != nil {
				t.Fatal(err)
			}
			if got, path := systemTMOUT(f, f.Value.(*ShellEnv)), pathVerdict(f); got != tt.want || path != tt.path {
				t.Errorf("TMOUT %q, want %q; PATH %s, want %s; %v", got, tt.want, path, tt.path, f.Skipped)
			}
		})
	}
}

// privateRoot is a tree that was extracted into a directory that only its owner can enter.
type privateRoot struct{ hostfs.FS }

func (r privateRoot) Lstat(name string) (hostfs.FileInfo, error) {
	fi, err := r.FS.Lstat(name)
	if name == "/" {
		fi.Mode = fs.ModeDir | 0o700
	}
	return fi, err
}

// The mode of what --root names says nothing of the host.
func TestShellEnvPrivateRoot(t *testing.T) {
	t.Parallel()
	m := hostfs.NewMemFS().AddFile("/etc/profile", "TMOUT=600\n", 0o644, 0, 0)
	f, err := shellEnvCollector{}.Collect(t.Context(), hostfs.NewTestHost(privateRoot{m}, nil, false))
	if err != nil {
		t.Fatal(err)
	}
	if got := systemTMOUT(f, f.Value.(*ShellEnv)); got != "600" {
		t.Errorf("TMOUT %q; %v", got, f.Skipped)
	}
}

// With \r\n at the ends of its lines, a file has other words than it seems: "fi\r" ends no if.
func TestShellEnvCarriageReturns(t *testing.T) {
	t.Parallel()
	const a, b = "/etc/profile.d/a.sh", "/etc/profile.d/b.sh"
	for name, tt := range map[string]struct{ a, b, tmout, path string }{
		"an if":                        {"if [ -n \"$PS1\" ]; then\n  X=1\nfi\nTMOUT=600", "", "unknown", "PASS"},
		"a loop":                       {"TMOUT=600\nfor i in 1 2\ndo\n  :\ndone", "", "unknown", "PASS"},
		"a function":                   {"f() {\n  :\n}\nTMOUT=600", "", "unknown", "PASS"},
		"a case":                       {"case $- in\n*i*) TMOUT=600 ;;\nesac\nTMOUT=600", "", "unknown", "PASS"},
		"a subshell":                   {"( : )\nTMOUT=600", "", "unknown", "PASS"},
		"a condition":                  {"[[ a ]]\nTMOUT=600", "", "unknown", "PASS"},
		"arithmetic":                   {"((1))\nTMOUT=600", "", "unknown", "PASS"},
		"no block at the end":          {"(:); [[ a ]] && x=$(:)\nx=$((1))\nx=(1 2)\nTMOUT=600", "", "600", "PASS"},
		"return with a word":           {"TMOUT=600\n[ a ] && return\nTMOUT=0", "", "0", "PASS"},
		"a blank after a value":        {"TMOUT=600 ", "", "", "PASS"},
		"after a tab":                  {"TMOUT=600\t", "", "", "PASS"},
		"after it, a comment":          {"TMOUT=600 # x ", "", "600", "PASS"},
		"after export":                 {"export TMOUT=600 ", "", "600", "PASS"},
		"after a name":                 {"TMOUT=600\nunset TMOUT ", "", "", "PASS"},
		"after a then":                 {"if :; then \n:\nfi; :\nTMOUT=600", "", "600", "PASS"},
		"after a fi":                   {"if :; then :; fi \nTMOUT=600", "", "unknown", "PASS"},
		"after the ) of a line before": {"( :\n: )\nTMOUT=600", "", "unknown", "PASS"},
		"after a ) of a case":          {"case a in a)\n:\nesac; :\nTMOUT=600", "", "600", "PASS"},
		"after a file for a block":     {"{ :\n} >/dev/null\nTMOUT=600", "", "600", "PASS"},
		"after a ( )":                  {"( : ) \nTMOUT=600", "", "unknown", "PASS"},
		"after an &&":                  {"TMOUT=600\nfalse && \nTMOUT=0", "", "0", "PASS"},
		"after a <<E":                  {"cat <<E \nx\nE\nTMOUT=600", "", "unknown", "PASS"},
		"after a fi in a $( )":         {"x=$(\nif :; then :; fi \n)\nTMOUT=600", "", "unknown", "PASS"},
		"blanks only":                  {"  \nTMOUT=600\n  ", "", "600", "PASS"},
		"a here-document":              {"cat <<E\n}\nfi\nE\nTMOUT=600", "", "600", "PASS"},
		"one that never ends":          {"cat <<E >/dev/null\n}\nE\nTMOUT=600", "", "unknown", "PASS"},
		"after a here-document":        {"if true; then cat <<E\n}\nE\nfi\nTMOUT=600", "", "unknown", "PASS"},
		"a line that is read":          {"TMOUT=600\nread x <<E\nTMOUT=0\nE", "", "600", "PASS"},
		"a quote":                      {"x='a\n}\nfi\n'\nx=\"a\n( : )\n\"\ntrap '\nfi\n' 0\nTMOUT=600", "", "600", "PASS"},
		"after a quote":                {"x='a\n'; { :; }\nTMOUT=600", "", "unknown", "PASS"},
		"an array":                     {"x=(a\nfi\n)\nTMOUT=600", "", "600", "PASS"},
		"old commands":                 {"x=`\nif true; then echo; fi\n`\nTMOUT=600", "", "600", "PASS"},
		"commands":                     {"x=$(\n  echo a # fi\n  awk '\n{ print }\n' /x\n)\nTMOUT=600", "", "600", "PASS"},
		"a block in commands":          {"x=\"$(\nif true; then echo; fi\n)\"\nTMOUT=600", "", "unknown", "PASS"}, // for bash 5.2
		"a list that ends":             {"TMOUT=600\nfalse &&\nTMOUT=0", "", "0", "PASS"},
		"a line that ends":             {"TMOUT=0\nTMOUT=600 \\\nx=1", "", "0", "PASS"},
		"no block":                     {"# then\n\nTMOUT=600\nreadonly TMOUT\nexport TMOUT\necho done", "", "600", "PASS"},
		"a comment after it":           {"if true; then # x\n  X=1 # then\nfi # y\nTMOUT=600", "", "600", "PASS"},
		"readonly has no name":         {"TMOUT=600\nreadonly TMOUT", "unset TMOUT", "", "PASS"},
		"nor has typeset -r":           {"TMOUT=600\ntypeset -r TMOUT", "unset TMOUT", "", "PASS"},
		"nor a second name":            {"TMOUT=600\nreadonly X TMOUT", "unset TMOUT", "", "PASS"},
		"unset has no name":            {"TMOUT=600\nunset TMOUT", "", "600", "PASS"},
		"no file has the name":         {". /etc/profile.d/b.sh", "N=x$N\n[ $N = xx ] && TMOUT=600", "", "PASS"},
		"nor after a test":             {"TMOUT=600\n[ -r /etc/x ] && . /etc/x", "", "600", "PASS"},
		"PATH is not set again":        {"if true; then\n  X=1\nfi\nPATH=/usr/bin:/bin", "", "", "ERROR"},
		"PATH":                         {"PATH=$PATH:/opt/x\nexport PATH", "", "", "PASS"},
	} {
		t.Run(name, func(t *testing.T) {
			f, env := startupFacts(t, map[string]string{a: strings.ReplaceAll(tt.a, "\n", "\r\n") + "\r", b: tt.b})
			if got, path := systemTMOUT(f, env), pathVerdict(f); got != tt.tmout || path != tt.path {
				t.Errorf("TMOUT %q, want %q; PATH %s, want %s; %v", got, tt.tmout, path, tt.path, f.Skipped)
			}
		})
	}
}

// bash runs nothing of a file from a syntax error on. Each line was run in login shells of bash 5.1 and
// 5.2: they take the coproc { }, and 5.2 the then after a ]].
func TestShellEnvSyntaxErrors(t *testing.T) {
	t.Parallel()
	for want, lines := range map[string][]string{
		"unknown": {
			"if true; then :", "if true\n:\nfi", "if true; then :; else :; else :; fi", "if true; then fi", "fi", "if true; then :; fi x", "if true; do :; done",
			"for i in a; :; done", "for i in a; do :", "while true; :; done", "while read l do :; done", "{ :; }; }", "{ :", "( :", "( : ) x", ":; )", "f() { }", "f() :", "f()",
			"case a in a) :", "case a in a :;; esac", "case a in a b) :;; esac", "case a in\n:\na) :;; esac", "case a in ;; a) :;; esac", ":;; :",
			": &; :", ": | | :", ": && && :", "&& :", "function", ": ; ; :", ": >", ": > ; :", ": < <", ": (a)", "echo \"a", "echo 'a", "x=$(:", "x=(1", "<<<<<<< HEAD", ">>>>>>> x",
			"[[ a -a b ]]", "[[ a = ]]", "[[ a && ]]", "[[ $x =~ ^(a) (b)$ ]]", "[[ $x == a b ]]", "[[ $x == [a b] ]]", "[[ $x == (a|b) ]]", "[[ $x == a|b ]]", "[[ a -eq 1 2 ]]", "[[ ( a ]]", "[[ ( $x =~ b ]]", "[[ x =~ a[)]b ]]",
			"if ((UID>0)\nthen :; fi", "((UID>0)", "((1)); ((2)", "case", "x=$((1", "$((", "echo $((1)", "a >/dev/null () { :; }", "f ( )", "{ :\nf ( )\n}", "if :; then\n: &&\nfi", "( : | )", "case () { :; }", "f() { shopt -s extglob; case a in +([0-9])) ;; esac; }", "shopt -s extglob; echo +(a)", "f() {\nshopt -s extglob\ncase a in +(a)) ;; esac\n}", "[[ a b ]]", "[[ -n ]] || [[ ]]", "for f in /x/*(N); do :; done", "case a in @(a|b)) :;; esac", "{ :; } { :; }",
			"for ((i = 0; i < 2)); do :; done", "(( 1", "case a in a|) :;; esac", "case a in ) :;; esac", "if [[ a ]] then :; fi", "if (( 1 )) then :; fi", "coproc { :; }",
			"true | !(true)", "case a in !(b)) :;; esac", "echo !(b)", "x=1 !(true)", "!(b)*", "(:) !(b)", "f() [[ a -a b ]]", "x=$[1",
			"((a) (b))", "f() { ((a) (b)); }", "((1)+(2))", "if ((1) && (2) (3)); then :; fi", "((:)\n(:))", "((:) # valid, but read as the one before\n(:))", "f() {\n((:)\n)\n}",
		},
		"600": {
			"if (:) then :; fi", "if true; then { :; } fi", "for i do :; done", "for i\ndo :; done", "for i in; do :; done",
			"for ((i = 0; i < 2; i++)) do :; done", "for ((i = 0; i < 2; i++)); do :; done", "until true; do :; done &", "f()\n\n{ :; }", "f() # x\n{ :; }", "function f { :; }", "f() ( : )", "f() { :; } >/dev/null",
			"case a in esac", "case a in (a|b) ;; esac", "case a in\na | \\\nb) :;;\n*) :\nesac", "case a in a) : ;& b) ;; esac", ": | \\\n:", ": |\n:", ": &&\n\n:", "! :", "time", "{ { :; } }", "( (:) )",
			"x=(1\n2)", ": >/dev/null 2>&1", "exec 3>&1 3>&-", "cat <<E\nfi ( ;;\nE", ": <<<x", ": < <(:)", "[[ a &&\nb ]] || :", ": {a,b} } fi", ":; # fi",
			"[[ -n $a && ! ( $a == b* || $a =~ ^(a|b c)$ ) ]]", "[[ $a -gt 1 || -z $b && a < b ]] || :", "[[ -f /x &&\n! -e /y ]] || :", "shopt -s extglob\ncase a in @(a|b)) :;; esac", "if :; then\nshopt -s extglob\nfi\necho +(a)", "x=$((1 +\n2))", "((1 +\n2)) && :", "if ((1 <\n2)); then :; fi", "((1\n))", "f() {\nshopt -s extglob\n[[ a == +(a) ]]\n}",
			"[[ $x == @(a|b)* && $x =~ (a b) ]]", "[[ ($x =~ b) ]]", "[[ ($x == b*) || c ]]", "[[ $x != \"a b\"* || $x =~ a\\ b || $x == $(echo a b) ]]", ": 'a*(b)' $((2*(3)))",
			"f() for i in a; do :; done", "f() if :; then TMOUT=0; fi", "f() case a in a) :;; esac", "{ :; } {fd}>/dev/null", ": <-", ": >>>(:)", "((a) )", "((a); (b))", "((a) | (b))", "((1) && (2))", "(((1) + (2)))", "((1 <\n2))", "((:);\n(:))", "(((a) (b)))", "((:\n:) )", "((\")\" + (1)))", "coproc ( : )",
			"if !(command -v foo >/dev/null 2>&1); then :; fi", "while !(true); do break; done", "[ -d /x ] && !(true)", "if !((UID % 2)); then :; fi", "! !(true)", "time !(true)", "{ !(true); }",
			"f() [[ -n \"$1\" ]]", "f()\n[[ a &&\nb ]] 2>/dev/null", "function f [[ a ]]", "x=$[(1+2)*3]", "echo \"$[(1+2)*3]\" $[ 1 ]",
		},
	} {
		for _, line := range lines {
			f, env := startupFacts(t, map[string]string{"/etc/profile.d/a.sh": line + "\nTMOUT=600"})
			if got := systemTMOUT(f, env); got != want {
				t.Errorf("%q: TMOUT %q, want %q; %v", line, got, want, f.Skipped)
			}
		}
	}
}

// An interactive shell takes the name of a function for an alias, when there is one: g() is then grep --color(), a
// syntax error that ends the file. Each was run in login shells of bash 5.1 and 5.2.
func TestShellEnvFunctionOfAlias(t *testing.T) {
	t.Parallel()
	const alias, function = "alias g='grep --color'\n", "g() { :; }\nTMOUT=600"
	for name, tt := range map[string]struct{ a, b, want string }{
		"of a file before":              {alias, function, "unknown"},
		"on the line before":            {alias + function, "", "unknown"},
		"on the same line":              {"alias g='grep --color'; " + function, "", "600"},
		"in the same block":             {"if :; then\n" + alias + "g() { :; }\nfi\nTMOUT=600", "", "600"},
		"in a block before":             {"if :; then\n" + alias + "fi\n" + function, "", "unknown"},
		"in some sessions":              {"[ -n \"$X\" ] && " + alias, function, "unknown"},
		"in none":                       {"false && " + alias, function, "600"},
		"in a subshell":                 {"(alias g='grep --color')", function, "600"},
		"in a function that is called":  {"f() { alias g='grep --color'; }\nf", function, "unknown"},
		"with others":                   {"alias h='x y' g='grep --color' i=j", function, "unknown"},
		"of a name in a variable":       {"for c in f g; do alias $c=\"grep --color\"; done", function, "unknown"},
		"of a name that is not known":   {"alias $(cat /x)='grep --color'", function, "unknown"},
		"later":                         {function, alias, "600"},
		"of another name":               {"alias h='grep --color'", function, "600"},
		"that only lists one":           {"alias g", function, "600"},
		"with the word function":        {alias, "function g { :; }\nfunction g() { :; }\nTMOUT=600", "600"},
		"with the body on the next":     {alias, "g ()\n{ :; }\nTMOUT=600", "unknown"},
		"with a [[ ]]":                  {alias, "g() [[ -n $1 ]]\nTMOUT=600", "unknown"},
		"in a block that does not run":  {alias, "if false; then\n g() { :; }\nfi\nTMOUT=600", "unknown"},
		"in a function":                 {alias, "f() {\n g() { :; }\n}\nTMOUT=600", "unknown"},
		"in a subshell that defines it": {alias, "( g() { :; } )\nTMOUT=600", "unknown"},
		"after it on the line":          {alias, "TMOUT=600; g() (:)", "unknown"},
		"after an &&":                   {alias, ": && " + function, "unknown"},
		"after it":                      {alias, "TMOUT=600\ng() { :; }", "600"},
		"of a file after it":            {"TMOUT=600\n" + alias, "g() { :; }", "600"},
		"in quotes":                     {alias, "\\" + function, "600"},
		"that an eval sets":             {"eval \"alias g='grep --color'\"", function, "unknown"},
		"in BASH_ALIASES":               {"BASH_ALIASES[g]='grep --color'", function, "unknown"},
		"of names in braces":            {"alias {g,h}='grep --color'", function, "unknown"},
		"when aliases are off":          {"shopt -u expand_aliases\n" + alias, function, "600"},
		"when they are on again":        {"shopt -u expand_aliases\nshopt -s expand_aliases\n" + alias, function, "unknown"},
		"unalias when there is one":     {alias, "alias g >/dev/null 2>&1 && unalias g\n" + function, "600"},
		"alias when there is none":      {"[ -n \"$X\" ] && " + alias, "alias g || g() { :; }\nTMOUT=600", "unknown"},
		"in an eval":                    {alias, "eval 'g() (:)'\nTMOUT=600", "600"},
		"unalias":                       {alias, "unalias g 2>/dev/null || true\n" + function, "600"},
		"unalias -a":                    {alias, "unalias -a\n" + function, "600"},
		"unalias on the same line":      {alias, "unalias g; " + function, "unknown"},
		"unalias of another":            {alias, "unalias h\n" + function, "unknown"},
		"unalias in some sessions":      {alias, "[ -n \"$X\" ] && unalias g\n" + function, "unknown"},
		"of one word":                   {"alias g=egrep", function, "600"},
		"of one word and a blank":       {"alias g='egrep '", function, "600"},
		"of a command before a word":    {"alias g='clear; ls'", function, "600"},
		"of a command before an alias":  {"alias g='clear; ls' ls='ls -l'", function, "unknown"},
		"of a command and a ;":          {"alias g='clear;'", function, "unknown"},
		"of an assignment":              {"alias g=x=1", function, "unknown"},
		"of a reserved word":            {"alias g=time", function, "unknown"},
		"of what is in quotes":          {"alias g='\"a b\"'", function, "600"},
		"of a variable":                 {"alias g='$x'", function, "600"},
		"of itself":                     {"alias g=g", function, "600"},
		"of another alias":              {"alias g=egrep egrep='egrep --color'", function, "unknown"},
		"of nothing":                    {"alias g=", function, "unknown"},
		"set again to one word":         {alias + "alias g=grep", function, "600"},
		"a word of a case":              {alias, "case g in g) : ;; esac\nTMOUT=600", "600"},
	} {
		t.Run(name, func(t *testing.T) {
			f, env := startupFacts(t, map[string]string{"/etc/profile.d/a.sh": tt.a, "/etc/profile.d/b.sh": tt.b})
			if got := systemTMOUT(f, env); got != tt.want {
				t.Errorf("TMOUT %q, want %q; %v", got, tt.want, f.Skipped)
			}
			if tt.want == "unknown" && !slices.ContainsFunc(f.Skipped, func(note string) bool { return strings.Contains(note, "alias") }) {
				t.Errorf("no note of the alias: %v", f.Skipped)
			}
		})
	}
	for _, tt := range []struct{ name, a, b, want, note string }{ // only a function that the alias may be is in doubt
		{"~", "alias ~=\"cd ~\"", function, "600", ""},
		{"~ after --", "alias -- ~='cd ~'", function, "600", ""},
		{"a name in a variable that is not set", "alias ${_Z_CMD:-z}='_z 2>&1'", function, "600", ""},
		{"a name in a variable that is not set, the same", "alias ${_G_CMD:-g}='_z 2>&1'", function, "unknown", ""},
		{"a name in a variable that is not known", "K=$(cat /x)\nalias ${K:-z}='_z 2>&1'", function, "unknown", ""},
		{"names with a known start", "for al in $(git --list-cmds=alias); do alias h$al=\"git $al\"; done", function, "600", ""},
		{"names with a known start, the same", "for al in $(git --list-cmds=alias); do alias g$al=\"git $al\"; done", "gst() { :; }\nTMOUT=600", "unknown", ""},
		{"names with a known start, taken away", "for al in $(git --list-cmds=alias); do alias g$al=\"git $al\"; done", "unalias gst\ngst() { :; }\nTMOUT=600", "600", ""},
		{"a name with a known start, in quotes", "alias \"h$(cat /x)\"='a b'", function, "600", ""},
		{"a name that may be several words", "alias h$(cat /x)='a b'", function, "unknown", ""},
		{"a name of a loop that is set again", "for al in $(cat /x); do al=$(cat /y); alias h$al='a b'; done", function, "unknown", ""},
		{"several names in a variable", "for a in 'x g' h; do alias $a='a b'; done", function, "unknown", ""},
		{"names of a loop over quotes", "for al in \"$(cat /x)\"; do alias h$al='a b'; done", function, "unknown", ""},
		{"names in braces", "alias {a,b}='ls -l' h{i,{j,k}}='x y'", function, "600", ""},
		{"names in braces, the same", "alias {a,{b,g}}='ls -l'", function, "unknown", ""},
		{"a range of names", "alias {a..z}='ls -l'", function, "unknown", ""},
		{"an entry of BASH_ALIASES", "BASH_ALIASES[x]='a b'", function, "600", ""},
		{"an entry of BASH_ALIASES that is not known", "BASH_ALIASES[h$(cat /x)]='a b'", function, "600", ""},
		{"BASH_ALIASES", "BASH_ALIASES=([g]='a b')", function, "unknown", ""},
		// The note is of a function that TMOUT depends on.
		{"a function before that of TMOUT", alias + "alias h='x y'\nh() { :; }", function, "unknown", "/etc/profile.d/b.sh:1: a function"},
		{"a function that TMOUT does not depend on", alias + "h() { :; }\ng() { :; }", "[ -n \"$SSH_TTY\" ] && return\nTMOUT=600", "unknown", "/etc/profile.d/b.sh:1: "},
		{"a function before the file that sets it is read", alias + "g() { :; }\n. /etc/x", "", "unknown", "/etc/profile.d/a.sh:2: a function"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f, env := startupFacts(t, map[string]string{"/etc/profile.d/a.sh": tt.a, "/etc/profile.d/b.sh": tt.b, "/etc/x": "TMOUT=600"})
			if got := systemTMOUT(f, env); got != tt.want {
				t.Errorf("TMOUT %q, want %q; %v", got, tt.want, f.Skipped)
			}
			if tt.note != "" && !slices.ContainsFunc(f.Skipped, func(note string) bool { return strings.HasPrefix(note, tt.note) }) {
				t.Errorf("no note %q: %v", tt.note, f.Skipped)
			}
		})
	}
	// What the file does before it counts, and PATH is not set again after it.
	f, _ := startupFacts(t, map[string]string{"/etc/profile.d/a.sh": alias + "D=.\nPATH=$D:$PATH\ng() { :; }\nPATH=/usr/bin:/bin"})
	if got := pathVerdict(f); got != "FAIL (conditional)" {
		t.Errorf("PATH %s; %v", got, f.Skipped)
	}
}

// What a function does whose body is a [[ ]] is not followed: that is unknown once something calls it.
func TestShellEnvConditionFunction(t *testing.T) {
	t.Parallel()
	for file, want := range map[string]string{
		"f() [[ -n $1 ]]\nTMOUT=600":                                "600",
		"TMOUT=600\nf() [[ -n $1 ]]\nf a":                           "unknown",
		"f() [[ -n $1 ]]\nunset TMOUT\nif true; then :; fi\n{ :; }": "",
	} {
		if f, env := startupFacts(t, map[string]string{"/etc/profile.d/a.sh": file}); systemTMOUT(f, env) != want {
			t.Errorf("%q: TMOUT %q, want %q; %v", file, systemTMOUT(f, env), want, f.Skipped)
		}
	}
}

// extglob stays on when a file that turns it on is only found by following a variable.
func TestShellEnvExtglobOfFoundFile(t *testing.T) {
	t.Parallel()
	f, _ := startupFacts(t, map[string]string{
		"/etc/profile.d/a.sh": "d=/opt/x\n. $d/a\n. $d/b",
		"/opt/x/a":            "shopt -s extglob",
		"/opt/x/b":            "case a in @(a|b)) X=1 ;; esac\nPATH=/usr/bin:/bin",
	})
	if got := pathVerdict(f); got != "PASS" {
		t.Errorf("PATH %s; %v", got, f.Skipped)
	}
}

// A file that ends after a && has no command there either.
func TestShellEnvEndsInAList(t *testing.T) {
	t.Parallel()
	if f, env := startupFacts(t, map[string]string{"/etc/profile.d/a.sh": "TMOUT=600 &&\n# x"}); systemTMOUT(f, env) != "unknown" {
		t.Errorf("TMOUT %q; %v", systemTMOUT(f, env), f.Skipped)
	}
}

// (( )) as the body of a function is not a subshell: what it sets is not left out as if nothing did.
func TestShellEnvArithmeticFunction(t *testing.T) {
	t.Parallel()
	if f, _ := startupFacts(t, map[string]string{"/etc/profile.d/a.sh": "f() ((TMOUT=0))\nf"}); !slices.Contains(f.Partial, "tmout") {
		t.Errorf("partial %v, want tmout in it", f.Partial)
	}
}

// Commands past the limit of what is kept are not there to be marked by the & or | after them:
// it must not go to the command before, which the shell runs itself.
func TestShellEnvPastTheLimit(t *testing.T) {
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	// Not parallel: it measures time.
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

// checkLeft compares the TMOUT that each of these files leaves. All were run in login shells of Rocky Linux 9 and
// Debian 12: under "600", TMOUT is 600 there; elsewhere mostly not, or vmsctl does not tell.
func checkLeft(t *testing.T, want map[string][]string) {
	t.Helper()
	for want, contents := range want {
		for _, content := range contents {
			f, env := startupFacts(t, map[string]string{"/etc/profile.d/a.sh": content})
			if got := systemTMOUT(f, env); got != want {
				t.Errorf("%q: TMOUT %q, want %q; %v", content, got, want, f.Skipped)
			}
		}
	}
}

// The word of a block in quotes, or in a $( ), is text.
func TestShellEnvQuotedBlockWords(t *testing.T) {
	t.Parallel()
	checkLeft(t, map[string][]string{
		"600": {
			"eval 'g() { :; }'\nTMOUT=600", "eval \"g() { \"\nTMOUT=600", "x='{ '; y=\" { \"\nTMOUT=600", "x=\"$(echo '{ a' | awk '{ print }  { for (;;) { if (a) b } ')\"\nTMOUT=600",
			"x=$(printf 'a { b' | cat)\nTMOUT=600", "eval 'f() { return; }'\nf\nTMOUT=600", "eval 'exec 3>&1'\nTMOUT=600",
			"f() {\n eval \"return\"\n}\nTMOUT=600", "(eval return)\nTMOUT=600", "TMOUT=600\neval return", "false && eval return\nTMOUT=600", "eval 'for i in 1 2; do break; done'\nTMOUT=600", "eval '(return); (exec sh </dev/null)'\nTMOUT=600",
			"eval 'g() { return; }; g'\nTMOUT=600",
		},
		"": {
			"if [ -r /x ]; then\n x='a fi b'\n TMOUT=600\nfi", "f() {\n x=' } '\n TMOUT=600\n}", "if false; then\n x=\"$(echo ' fi ')\"\n TMOUT=600\nfi",
		},
		"unknown": { // what eval runs may end the file, or the shell
			"eval '{ return; }'\nTMOUT=600", "eval '[ -d / ] && { return; }'\nTMOUT=600", "eval 'g() { exec sh; }; g'\nTMOUT=600", "eval 'g() { exec sh; }'\nTMOUT=600\ng",
			"eval 'exec sh'\nTMOUT=600", "eval return\nTMOUT=600", "f() { exec sh; }\neval f\nTMOUT=600", "eval 'g() { unset TMOUT; }'\nTMOUT=600\ng", "eval 'g() { :; }\nTMOUT=600",
		},
	})
}

// What is on the line of TMOUT besides it.
func TestShellEnvLineOfTMOUT(t *testing.T) {
	t.Parallel()
	checkLeft(t, map[string][]string{
		"600": {
			"TMOUT=600; f() { :; }", "f() { :; }; TMOUT=600", "f() {\n :\n}; TMOUT=600", "f() { :; }; g() ( : ); TMOUT=600", "export TMOUT=600; f() { :; }", "readonly TMOUT=600; f() { :; }; TMOUT=0",
			"TMOUT=600; if :; then :; fi", "TMOUT=600; f() { x=${y:?z}; }", "f() { :; } & TMOUT=600",
		},
		"": {
			"f() { TMOUT=600; }", "TMOUT=600; f() { TMOUT=0; }; f", "TMOUT=600; f() { TMOUT=0; }", "TMOUT=600; f() { :; }; unset TMOUT", "TMOUT=600 | f() { :; }", "TMOUT=600 & f() { :; }", "f() { :; } | TMOUT=600", "f() { :; } || TMOUT=600",
			"[ -r /x ] && TMOUT=600; f() { :; }", "[ -r /x ] && { TMOUT=600; f() { :; }; }", "if false; then TMOUT=600; f() { :; }; fi", "f() { false; }; f && TMOUT=600", "TMOUT=600 f; f() { :; }",
			"return; TMOUT=600; f() { :; }", "[ -r /etc/profile ] && return; TMOUT=600; f() { :; }", "f() { :; }; return; TMOUT=600",
			": ${x:?}; f() {\n :\n}; TMOUT=600", "X=1; readonly X\nX=2; f() {\n :\n}; TMOUT=600", "X=1; readonly X\nf() { :; }; X=2 TMOUT=600", "f() { :; }; a[0/0]=1 TMOUT=600",
			// An error, of the shell that reads the line or runs it, takes the rest of it along.
			"TMOUT=600; f() {\n :\n}",
			"export TMOUT=600 $((08)); f() { :; }", "export TMOUT=600 ${x:?}; f() { :; }", ": ${x:?}; f() { :; }; TMOUT=600", "X=1; readonly X; X=2; f() { :; }; TMOUT=600",
		},
		"unknown": {"TMOUT=600; f() { :; } )", "TMOUT=600; f() { }", "alias g='a b'\nTMOUT=600; g() { :; }",
			// The shell cannot read these: they are no arithmetic.
			"TMOUT=600; f() {\n ((a) (b))\n}", "f() {\n ((a) (b))\n}; TMOUT=600", "TMOUT=600; f() { :; }; ((a) (b))", "f() { :; }; ((a) (b)); TMOUT=600", "TMOUT=600; f() { :; } &&\n((a) (b))"},
	})
	// Not of a file that may not be read.
	f, env := startupFacts(t, map[string]string{"/etc/profile.d/a.sh": "[ -r /x ] && . /etc/x", "/etc/x": "TMOUT=600; f() { :; }"})
	if got := systemTMOUT(f, env); got != "" {
		t.Errorf("in a file that may not be read: TMOUT %q", got)
	}
}

// Before TMOUT on its line, what cannot keep the shell from it.
func TestShellEnvBeforeOnTheLine(t *testing.T) {
	t.Parallel()
	checkLeft(t, map[string][]string{
		"600": {
			"x=(a b); TMOUT=600", "x=(a\n\"b *\" 'c $d'); y=2; export TMOUT=600", "((1)); TMOUT=600", "(:); TMOUT=600", "(exit 1); TMOUT=600", "(${x:?}); TMOUT=600", "(TMOUT=0; return); TMOUT=600", "(\n:\n); readonly TMOUT=600", "((:); (:)); TMOUT=600",
			"((0)) && (:); TMOUT=600", "! (:); TMOUT=600", "(:) & TMOUT=600", "(:) >/nope/x; TMOUT=600", "(:); f() { :; }; ((1)); x=(a); TMOUT=600", "TMOUT=600; ((1))", "readonly X\n(X=2); TMOUT=600", "trap 'return' EXIT\n(:); TMOUT=600", "trap 'return' ERR\nTMOUT=600; f() { :; }",
		},
		"0": {"(:); TMOUT=600; TMOUT=0"},
		"": {
			"(:) || TMOUT=600", "((1)) && TMOUT=600", "(:); TMOUT=600 | cat", "(:); TMOUT=600 &", "(:); return; TMOUT=600", "(TMOUT=600); x=(a)", "if false; then\n (:); TMOUT=600\nfi",
			"readonly x\nx=(a b); TMOUT=600", "x=(a [0/0]=b); TMOUT=600", "shopt -s failglob\nx=(/nope*); TMOUT=600", "declare -i x\nx=(a 08); TMOUT=600", "x=(${y:?}); TMOUT=600", "x=(a) y=${z:?}; TMOUT=600", "GROUPS=(1); TMOUT=600", "SECONDS=(a/0); TMOUT=600", "UID=(1); TMOUT=600",
			"((${x:?})); TMOUT=600", "((x[)); TMOUT=600", "((1)) <<<\"${x:?}\"; TMOUT=600", "((1)) <<E; TMOUT=600\n${x:?}\nE", "((1)) 2>&\"${x:?}\"; TMOUT=600", "trap 'return' ERR\n(false); TMOUT=600", "trap return DEBUG\n(:); TMOUT=600", "x=(a & b); TMOUT=600",
			"readonly X+=1\nX=(a b); TMOUT=600", "OPTIND=08; (:); TMOUT=600", "(:); HISTCMD=08; TMOUT=600", "trap return CHLD\n(:); TMOUT=600", "S=ERR; trap return $S\n(false); TMOUT=600", "eval 'trap return ERR'\n(false); TMOUT=600", "declare -n r=UID\nr=1; (:); TMOUT=600",
		},
		"unknown": {"(return; fi); TMOUT=600", "((1)); TMOUT=600; ((a) (b))", "(:) x; TMOUT=600"},
	})
}

// An error in an expansion, or in an assignment to a read-only variable, ends the line it is on, but not the file.
func TestShellEnvErrorOnTheLine(t *testing.T) {
	t.Parallel()
	checkLeft(t, map[string][]string{
		"600": {
			"echo ${x:?}\nTMOUT=600", "TMOUT=600; echo ${x:?}", "TMOUT=600 y=${x:?}", "echo '${x:?}'; TMOUT=600", "y=$(echo ${x:?}); TMOUT=600", "echo ${x:?} | cat; TMOUT=600", "echo ${x:?} & TMOUT=600", "eval ': ${x:?}'; TMOUT=600",
			"f() { : ${x:?}; }\nTMOUT=600", "f() { : ${x:?}; }\nf\nTMOUT=600", "echo ${x//?/a} ${x:=1} ${#x} $?; TMOUT=600",
			"readonly X=1\nX=2\nTMOUT=600", "readonly X=1\nTMOUT=600 X=2", "readonly X=1\nexport X=2; TMOUT=600", "readonly X=1\nX=2 true; TMOUT=600", "(readonly X)\nX=2; TMOUT=600", "X=2; TMOUT=600; readonly X", "readonly -f f\nf=1; TMOUT=600", "readonly TMOUT=600\nx=1; TMOUT=0",
			"declare -i n=0\nn=5; TMOUT=600", "PS1='${x:?}'; TMOUT=600", "alias ll='echo ${x:?}'; TMOUT=600", "echo \\${x:?} \"\\${x:?}\"; TMOUT=600",
		},
		"": {
			"echo ${x:?}; TMOUT=600", "echo \"${x?m}\"; TMOUT=600", "y=${x:?}; TMOUT=600", "echo ${x:-${y:?}}; TMOUT=600", "echo ${x:?}; umask 022; readonly TMOUT=600", "f() { : ${x:?}; }\ng() { f; }\ng; TMOUT=600",
			"readonly X=1; X=2; TMOUT=600", "readonly X=1\nX=2 TMOUT=600", "readonly X Y\nY+=1; TMOUT=600", "declare -r X=1\nX[0]=2; TMOUT=600", "readonly X\necho ${X:=2}; TMOUT=600", "readonly X=1\nf() { X=2; }\nf; TMOUT=600", "UID=0; TMOUT=600",
			": <<<\"${x:?}\"; TMOUT=600", "y='a'${x:?}; TMOUT=600", "echo \"it's \\\\${x:?}\"; TMOUT=600",
			"declare -i x\nx=08; TMOUT=600", "readonly X; X=2; TMOUT=600; function f\n{ :; }",
		},
	})
}

// A long line takes no longer than it should.
func TestShellEnvLongLines(t *testing.T) {
	// Not parallel: it measures time.
	start := time.Now()
	for _, line := range []string{
		strings.Repeat("TMOUT=1;", 16000) + "(:)", strings.Repeat("(", 30000) + "a" + strings.Repeat(" )", 30000), strings.Repeat("(( ", 30000) + strings.Repeat(") ) ", 30000),
		strings.Repeat(": ${x:?} | :;TMOUT=1;", 6000),
	} {
		startupFacts(t, map[string]string{"/etc/profile.d/a.sh": line})
	}
	if d := time.Since(start); d > 20*time.Second {
		t.Errorf("took %v", d)
	}
}

// The in of a case may be on a line after it.
func TestShellEnvCaseIn(t *testing.T) {
	t.Parallel()
	checkLeft(t, map[string][]string{
		"600": {
			"case x\nin\n a) ;;\nesac\nTMOUT=600", "case x\n\n# c\nin a) ;;\nesac\nTMOUT=600", "case \"a\nb\"\nin a) ;; esac\nTMOUT=600", "case in\nin a) ;; esac\nTMOUT=600", "f() case x\nin a) TMOUT=0;; esac\nTMOUT=600",
			"if true; then case x\nin a) ;; esac; fi\nTMOUT=600", "true && case x\nin a) ;; esac\nTMOUT=600", "! case x\nin a) ;; esac\nTMOUT=600", "case x\nin a) ;; esac | cat\nTMOUT=600",
			"case $-\nin\n *i*) ;;\n *) return;;\nesac\nTMOUT=600", "case x\nin\n a) TMOUT=0;;\nesac\nTMOUT=600", "echo case x\nTMOUT=600",
		},
		"": {
			"case x\nin\n a) TMOUT=600;;\nesac", "case x\nin x) TMOUT=600;; esac &",
		},
		"unknown": {
			"case $-\nin\n *i*) return;;\nesac\nTMOUT=600", "case x\nin *) return;; esac\nTMOUT=600",
			"case x\nfoo\nTMOUT=600", "TMOUT=600\ncase x", "case x\nin\nTMOUT=600", "case x\n# in\nTMOUT=600", "case x;\nin a) ;; esac\nTMOUT=600", "case x\n; in a) ;; esac\nTMOUT=600", "case x &\nin a) ;; esac\nTMOUT=600",
			"case x >/dev/null\nin a) ;; esac\nTMOUT=600", "case x\n\"in\" a) ;; esac\nTMOUT=600", "case x y\nin a) ;; esac\nTMOUT=600", "case x\nindigo a) ;; esac\nTMOUT=600", "case x\n(in a) ;; esac\nTMOUT=600",
			"case x\nTMOUT=600\nin a) ;; esac", "case x\nin\r\n a) ;;\nesac\nTMOUT=600", "case x\r\nin\r\n a) ;;\r\nesac\r\nTMOUT=600", "case x\nin a) ;; esac x\nTMOUT=600",
		},
	})
}
