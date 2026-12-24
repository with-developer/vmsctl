package collect

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

// munge is the function of the /etc/profile of RHEL, with a removal at the end of the files.
const munge = `pathmunge () {
    case ":${PATH}:" in
        *:"$1":*)
            ;;
        *)
            if [ "$2" = "after" ] ; then
                PATH=$PATH:$1
            else
                PATH=$1:$PATH
            fi
    esac
}
`

// pathVerdict is what env.path-current-dir makes of the facts.
func pathVerdict(f engine.Facts) string {
	for _, e := range f.Value.(*ShellEnv).PathCurrentDir {
		if !e.Last && e.Conditional {
			return "FAIL (conditional)"
		} else if !e.Last {
			return "FAIL"
		}
	}
	if !f.Complete || slices.Contains(f.Partial, "path_current_dir") {
		return "ERROR"
	}
	return "PASS"
}

// Every case was compared with the PATH of `bash -lic` for root and for a user on Debian 12 and Rocky Linux 9.
func TestShellEnvPathCurrentDir(t *testing.T) {
	for _, tt := range []struct {
		name  string
		files []string
		want  string
	}{
		// The value as it is written.
		{"first", []string{"PATH=.:$PATH"}, "FAIL"},
		{"first, with a slash", []string{"PATH=./:$PATH"}, "FAIL"},
		{"last", []string{"export PATH=$PATH:."}, "PASS"},
		{"an empty entry first", []string{"PATH=:$PATH"}, "FAIL"},
		{"an empty entry last", []string{"PATH=$PATH:"}, "PASS"},
		{"an empty entry in the middle", []string{"PATH=/opt/a::$PATH"}, "FAIL"},
		{"a relative directory", []string{"PATH=bin:$PATH"}, "FAIL"},
		{"a home directory", []string{"PATH=~/bin:$HOME/bin:$PATH:~"}, "PASS"},
		{"the directory /.", []string{"PATH=/.:$PATH"}, "PASS"},
		// What follows quotes, and other ways to assign.
		{"after a quoted part", []string{`export PATH="/opt/app/bin":.:$PATH`}, "FAIL"},
		{"+=", []string{"PATH+=:.:/opt/x/bin"}, "FAIL"},
		{"+= at the end", []string{"PATH+=:."}, "PASS"},
		{"a quoted assignment", []string{`export "PATH=.:$PATH"`}, "FAIL"},
		{"for one command", []string{"PATH=.:$PATH ls"}, "PASS"},
		{"in a subshell", []string{"(PATH=.:$PATH)\nx=$(PATH=.:$PATH; ls)\nPATH=.:$PATH | cat"}, "PASS"},
		{"printed", []string{"echo 'PATH=.:$PATH'; cat <<EOF\nPATH=.:$PATH\nEOF"}, "PASS"},
		{"another variable", []string{"MANPATH=.:$MANPATH; export INFOPATH=:$INFOPATH"}, "PASS"},
		// Later assignments.
		{"a later file adds after it", []string{"PATH=$PATH:.", "PATH=$PATH:/opt/app/bin"}, "FAIL"},
		{"a later file adds before it", []string{"PATH=$PATH:.", "PATH=/opt/app/bin:$PATH"}, "PASS"},
		{"a later file replaces it", []string{"PATH=.:$PATH", "PATH=/usr/bin:/bin"}, "PASS"},
		{"what follows makes it another directory", []string{"PATH=$PATH:", "PATH=$PATH/opt/a:/opt/b"}, "PASS"},
		{"read-only before it", []string{"readonly PATH", "PATH=.:$PATH"}, "PASS"},
		{"read-only after it", []string{"readonly PATH=.:$PATH", "PATH=/usr/bin"}, "FAIL"},
		{"added again by a function", []string{munge + "pathmunge . after", "pathmunge . after"}, "PASS"},
		// Variables.
		{"a variable that holds it", []string{"MYBIN=.\nexport PATH=$MYBIN:$PATH"}, "FAIL"},
		{"a variable of another file", []string{"MYBIN=.", "export PATH=${MYBIN}:$PATH"}, "FAIL"},
		{"a variable that is a directory", []string{"JAVA_HOME=/usr/lib/jvm/java\nexport PATH=$JAVA_HOME:$PATH"}, "PASS"},
		{"a variable that is not set", []string{"export PATH=$EXTRA:$PATH"}, "FAIL"},
		{"a variable that is not set, last", []string{"export PATH=$PATH:$EXTRA"}, "PASS"},
		{"a part that is not set", []string{"export PATH=$PATH:$JAVA_HOME/bin:$M2_HOME/bin"}, "PASS"},
		{"a relative part", []string{"D=.\nexport PATH=$D/bin:$PATH"}, "FAIL"},
		{"only when it is set", []string{`PATH="${EXTRA:+$EXTRA:}$PATH${MORE:+:$MORE}"`}, "PASS"},
		{"a default", []string{`PATH="${EXTRA:-/opt/a}:$PATH"`}, "PASS"},
		{"a default that is it", []string{`: ${EXTRA:=.}` + "\n" + `PATH="$EXTRA:$PATH"`}, "FAIL"},
		{"tested first", []string{`[ -n "$EXTRA" ] && PATH=$EXTRA:$PATH` + "\n" + `if [ -d "$MORE" ]; then PATH=$MORE:$PATH; fi`}, "PASS"},
		{"tested without quotes", []string{`[ -d $EXTRA ] && PATH=$EXTRA:$PATH`}, "FAIL"},
		{"set in some sessions", []string{"[ -r /opt/x ] && EXTRA=/opt/x/bin\nPATH=$EXTRA:$PATH"}, "FAIL (conditional)"},
		{"tested with -v", []string{`[[ -v EXTRA ]] && PATH=$EXTRA:$PATH`}, "PASS"},
		{"set in some sessions, and compared", []string{"[ -r /opt/x ] && EXTRA=/opt/x/bin\n" + `[ "$EXTRA" != "" ] && PATH=$EXTRA:$PATH; if [ "x$EXTRA" != x ]; then PATH=$EXTRA:$PATH; fi`}, "PASS"},
		{"set in some sessions, and tested in parentheses", []string{"[ -r /opt/x ] && EXTRA=/opt/x/bin\n" + `[[ ( -n $EXTRA || -z $PATH ) && -d $EXTRA ]] && PATH=$EXTRA:$PATH`}, "PASS"},
		{"set in some sessions, and tested", []string{"[ -r /opt/x ] && EXTRA=/opt/x/bin\n" + `[ "$EXTRA" ] && PATH=$EXTRA:$PATH`}, "PASS"},
		{"unset", []string{"EXTRA=/opt/a\nunset EXTRA\nPATH=$EXTRA:$PATH"}, "FAIL"},
		// Functions and loops.
		{"pathmunge", []string{munge, "pathmunge ."}, "FAIL"},
		{"pathmunge after", []string{munge, "pathmunge . after"}, "PASS"},
		{"pathmunge after, twice", []string{munge, "pathmunge . after; pathmunge /opt/a after"}, "FAIL (conditional)"},
		{"a function that is removed", []string{munge + "unset -f pathmunge", "pathmunge ."}, "PASS"},
		{"a function that is not called", []string{"f() { PATH=.:$PATH; }"}, "PASS"},
		{"a local PATH", []string{"f() { local PATH=.:$PATH; ls; }\nf"}, "PASS"},
		{"a local read-only PATH", []string{"f() { local -r PATH=/usr/bin; ls; }\nf\nPATH=.:$PATH"}, "FAIL"},
		{"a function over its arguments", []string{`add() { for d in "$@"; do PATH=$PATH:$d; done; }` + "\nadd /opt/a . /opt/b"}, "FAIL"},
		{"a function with shift", []string{"add() { while [ $# -gt 0 ]; do PATH=$PATH:$1; shift; done; }\nadd /opt/a /opt/b /opt/c /opt/d ."}, "PASS"},
		{"a function with shift, and more after it", []string{"add() { while [ $# -gt 0 ]; do PATH=$PATH:$1; shift; done; }\nadd /opt/a /opt/b /opt/c . /opt/d"}, "FAIL"},
		{"a function that tells", []string{`has() { case ":$PATH:" in *":$1:"*) return 0;; esac; return 1; }` + "\nhas . || PATH=$PATH:.\nhas . || PATH=.:$PATH"}, "PASS"},
		{"a loop over directories", []string{"for d in /opt/a . /opt/b; do\n  PATH=$PATH:$d\ndone"}, "FAIL"},
		{"for another system", []string{"X=no\n" + `if [ -n "${BASH_VERSION:-}" ] || [ -n "${ZSH_VERSION:-}" ]; then case $OSTYPE in darwin*) X=yes;; esac; else X=$(uname); fi; [ "$X" = yes ] && PATH=${PATH//a:/}`}, "PASS"},
		{"a version of bash", []string{`[ "$BASH_VERSION" = 5 ] && PATH=.:$PATH`}, "FAIL (conditional)"},
		{"a loop over what set makes the arguments", []string{"set /opt/a . /opt/b\nfor d; do PATH=$PATH:$d; done"}, "FAIL"},
		{"options of set", []string{"set -o noglob -f\nfor d; do PATH=$PATH:$d; done\nset -f -- .\nPATH=$PATH:$1"}, "PASS"},
		{"a loop over a pattern", []string{"for d in /opt/*; do PATH=$PATH:$d; done", `[[ ":$PATH:" == *:/opt/a:* ]] && PATH=.:$PATH`}, "FAIL (conditional)"},
		{"a loop that tests them", []string{"for d in /opt/*/bin /srv/bin; do [ -d \"$d\" ] && PATH=\"$PATH:$d\"; done"}, "PASS"},
		// Conditions.
		{"in some sessions", []string{"if [ -r /opt/x ]; then PATH=.:$PATH; fi"}, "FAIL (conditional)"},
		{"in both branches", []string{"if [ -r /opt/x ]; then PATH=.:$PATH; else PATH=:$PATH; fi"}, "FAIL (conditional)"},
		{"not in an interactive shell", []string{"case $- in *i*) ;; *) PATH=.:$PATH;; esac\n[ \"$PS1\" ] || PATH=.:$PATH"}, "PASS"},
		{"unless it is there", []string{`[[ ":$PATH:" == *:.:* ]] || PATH=.:$PATH`}, "FAIL"},
		{"after a return", []string{"return\nPATH=.:$PATH"}, "PASS"},
		{"a return of some sessions", []string{"[ $UID = 0 ] || return\nPATH=.:$PATH"}, "FAIL (conditional)"},
		{"a case that goes on", []string{"X=a\ncase $X in a) D=. ;;& a*) PATH=$D:$PATH ;; esac"}, "FAIL"},
		{"for the program that replaces the shell", []string{"PATH=.:$PATH exec bash"}, "FAIL"},
		{"for a program that has only redirections", []string{"PATH=.:$PATH exec 3>&1"}, "PASS"},
		// What is not followed.
		{"env of the program that replaces the shell", []string{"exec env PATH=.:$PATH bash"}, "ERROR"},
		{"the output of a command", []string{"PATH=$(getconf PATH):/opt/a"}, "ERROR"},
		{"a directory a command prints", []string{"PATH=$PATH:$(go env GOPATH)/bin"}, "PASS"},
		{"replaced after that", []string{"PATH=$(getconf PATH)", "PATH=/usr/bin:/bin"}, "PASS"},
		{"a variable that other code may set", []string{`eval "$(app env)"` + "\nPATH=$EXTRA:$PATH"}, "ERROR"},
		{"a file that is not followed", []string{`. "$(app env)"` + "\nPATH=$EXTRA:$PATH"}, "ERROR"},
		{"a part that other code may set", []string{`eval "$(app env)"` + "\nPATH=$APP_HOME/bin:$PATH"}, "PASS"},
		{"what the stock files evaluate", []string{`eval "$(dircolors -b)"` + "\nPATH=$EXTRA:$PATH"}, "FAIL"},
		{"eval of an assignment", []string{`eval "PATH=.:$PATH"`}, "ERROR"},
		{"eval that prints one", []string{`eval "$(echo 'export PATH=.:$PATH')"`}, "ERROR"},
		{"read", []string{"read -r PATH < /etc/path"}, "ERROR"},
		{"a loop over a file", []string{"while read -r d; do PATH=$PATH:$d; done < /etc/paths"}, "ERROR"},
		{"cut to size", []string{"PATH=${PATH//:.:/:}"}, "ERROR"},
		{"a name in a variable", []string{"V=PATH\nexport $V=$(app path):.:/x"}, "FAIL (conditional)"},
		{"a file with a syntax error", []string{"fi\nPATH=/opt/a:$PATH"}, "ERROR"},
		{"a function that calls itself", []string{"f() { PATH=$PATH:$1; [ -r $1 ] && f $1; }\nf /opt/a"}, "ERROR"},
		{"a text that grows", []string{"PATH=" + strings.Repeat("$A", 40) + "\n"}, "PASS"},
		// Files of others.
		{"cargo", []string{"case \":${PATH}:\" in\n    *:\"$HOME/.cargo/bin\":*)\n        ;;\n    *)\n        export PATH=\"$HOME/.cargo/bin:$PATH\"\n        ;;\nesac"}, "PASS"},
		{"nvm", []string{"export NVM_DIR=\"$HOME/.nvm\"\n[ -s \"$NVM_DIR/nvm.sh\" ] && \\. \"$NVM_DIR/nvm.sh\""}, "PASS"},
		{"snapd", []string{"snap_bin_path=\"/snap/bin\"\nif [ -n \"${PATH##*${snap_bin_path}}\" ] && [ -n \"${PATH##*${snap_bin_path}:*}\" ]; then\n    export PATH=\"$PATH:${snap_bin_path}\"\nfi"}, "PASS"},
		{"conda", []string{"export CONDA_EXE='/opt/conda/bin/conda'\nif [ -z \"${CONDA_SHLVL+x}\" ]; then\n    \\export CONDA_SHLVL=0\n    PATH=\"$(\\dirname \"$(\\dirname \"$CONDA_EXE\")\")/condabin${PATH:+\":${PATH}\"}\"\n    \\export PATH\nfi"}, "PASS"},
		{"the functions of bash-completion", []string{"f()\n{\n    x=${option%%[<{().[]*}\n    local PATH=$PATH:/sbin\n}\n"}, "PASS"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f, env := profileFacts(t, tt.files...)
			if got := pathVerdict(f); got != tt.want {
				t.Errorf("%s, want %s: %+v %v", got, tt.want, env.PathCurrentDir, f.Skipped)
			}
		})
	}
}

// The assignment that adds the entry is named, and the one that adds what follows it.
func TestShellEnvPathSources(t *testing.T) {
	m := fixtureFS(t, "rocky-9").
		AddFile("/etc/profile.d/dot.sh", "export PATH=$PATH:.\n", 0o644, 0, 0).
		AddFile("/root/.bash_profile", "# User specific environment and startup programs\nPATH=$PATH:$HOME/bin\nexport PATH\n", 0o644, 0, 0)
	env := shellEnv(t, m)
	want := ShellPathEntry{Entry: ".", Value: "$PATH:.", Source: "/etc/profile.d/dot.sh:1", FollowedBy: "/root/.bash_profile:2"}
	if len(env.PathCurrentDir) != 1 || env.PathCurrentDir[0] != want {
		t.Errorf("%+v, want %+v", env.PathCurrentDir, want)
	}
	m = fixtureFS(t, "rocky-9").AddFile("/etc/profile.d/zz.sh", "pathmunge .\n", 0o644, 0, 0)
	want = ShellPathEntry{Entry: ".", Value: "$1:$PATH", Source: "/etc/profile.d/zz.sh:1"}
	if env := shellEnv(t, m); len(env.PathCurrentDir) != 1 || env.PathCurrentDir[0] != want {
		t.Errorf("a function: %+v, want the line that calls it", env.PathCurrentDir)
	}
}

// Files that set PATH before the shell starts: their values are taken as they are written.
func TestShellEnvPathBeforeTheShell(t *testing.T) {
	const reset = "if [ \"$(id -u)\" -eq 0 ]; then\n  PATH=/usr/sbin:/usr/bin\nelse\n  PATH=/usr/bin\nfi\nexport PATH\n"
	for _, tt := range []struct{ name, environment, loginDefs, profile, want string }{
		{"a variable of environment", "EXTRA=/opt/a\n", "", "PATH=$EXTRA:$PATH\n", "PASS"},
		{"environment", "PATH=\".:/usr/bin\"\n", "", "", "FAIL"},
		{"environment, replaced in a login shell", "PATH=.:/usr/bin\n", "", reset, "FAIL"},
		{"environment, last", "PATH=/usr/bin:.\n", "", "", "PASS"},
		{"environment, last until the profile", "PATH=/usr/bin:.\n", "", "PATH=$PATH:/opt/a\n", "FAIL"},
		{"environment, last and replaced", "PATH=/usr/bin:.\n", "", reset, "PASS"},
		{"environment expands nothing", "PATH=$PATH:/opt/a\n", "", "", "FAIL"},
		{"environment has what is added", "PATH=/usr/sbin:/usr/bin:.\n", "", munge + "pathmunge /usr/sbin after\n", "PASS"},
		{"login.defs", "", "ENV_SUPATH\tPATH=.:/usr/bin\n", reset, "FAIL"},
		{"login.defs, without the name", "", "ENV_PATH /usr/bin::/bin\n", reset, "FAIL"},
		{"login.defs, last until the profile", "", "ENV_SUPATH PATH=/usr/bin:.\n", "PATH=$PATH:/opt/a\n", "FAIL"},
		{"login.defs, last", "", "ENV_SUPATH PATH=/usr/bin:.\n", reset, "PASS"},
		{"login.defs of Debian", "", "ENV_SUPATH\tPATH=/usr/sbin:/usr/bin\nENV_PATH\tPATH=/usr/bin\n", reset, "PASS"},
	} {
		m := hostfs.NewMemFS().AddFile("/etc/environment", tt.environment, 0o644, 0, 0).
			AddFile("/etc/login.defs", tt.loginDefs, 0o644, 0, 0).AddFile("/etc/profile", tt.profile, 0o644, 0, 0)
		f, err := collect(t, shellEnvCollector{}, m)
		if err != nil {
			t.Fatal(err)
		}
		if got := pathVerdict(f); got != tt.want {
			t.Errorf("%s: %s, want %s: %+v %v", tt.name, got, tt.want, f.Value.(*ShellEnv).PathCurrentDir, f.Skipped)
		}
	}
	m := hostfs.NewMemFS().AddFile("/etc/login.defs", "", 0o600, 0, 0).SetError("/etc/login.defs", fsErrPermission)
	if f, err := collect(t, shellEnvCollector{}, m); err != nil || pathVerdict(f) != "ERROR" {
		t.Errorf("a login.defs that cannot be read: %v, %v", err, f.Partial)
	}
}

// In the files of root, a test of the user is one of root.
func TestShellEnvPathOfRoot(t *testing.T) {
	for file, want := range map[string]string{
		"[ \"$(id -u)\" = 0 ] || PATH=.:$PATH\n": "PASS",
		"[ $UID -ge 1000 ] && PATH=.:$PATH\n":    "PASS",
		"[ $EUID -eq 0 ] && PATH=.:$PATH\n":      "FAIL",
	} {
		m := hostfs.NewMemFS().AddFile("/root/.bashrc", file, 0o644, 0, 0).
			AddFile("/root/.profile", "if [ \"$BASH\" ]; then\n  if [ -f ~/.bashrc ]; then\n    . ~/.bashrc\n  fi\nfi\n", 0o644, 0, 0)
		f, err := collect(t, shellEnvCollector{}, m)
		if err != nil || pathVerdict(f) != want {
			t.Errorf("%q: %s, want %s; %v", file, pathVerdict(f), want, err)
		}
	}
}

// A shell that is started in a login shell reads .bashrc once more, with the variables that are exported.
func TestShellEnvPathOfInnerShells(t *testing.T) {
	for _, tt := range []struct{ profile, bashrc, bashProfile, want string }{
		{"", "PATH=.:$PATH\n", ". ~/.bashrc\nPATH=/usr/bin:/bin\n", "FAIL"},
		{"", "PATH=$PATH:.\n", ". ~/.bashrc\n", "PASS"},
		{"", "PATH=/opt/a:$PATH\n", "PATH=$PATH:.\n. ~/.bashrc\n", "PASS"},
		{"export EXTRA=/opt/a\n", "PATH=$EXTRA:$PATH\n", ". ~/.bashrc\n", "PASS"},
		{"EXTRA=/opt/a\nexport EXTRA\n", "PATH=$EXTRA:$PATH\n", ". ~/.bashrc\n", "PASS"},
		{"EXTRA=/opt/a\n", "PATH=$EXTRA:$PATH\n", ". ~/.bashrc\n", "FAIL"},
		{"readonly PATH\n", "PATH=.:$PATH\n", ". ~/.bashrc\n", "FAIL"},
		{"set -a\nEXTRA=/opt/a\nset +a\n", "PATH=$EXTRA:$PATH\n", ". ~/.bashrc\n", "PASS"},
		{"", "PATH=$PATH:/opt/a\n", ". ~/.bashrc\nPATH=/usr/bin:/bin:.\n", "FAIL"},
		{"", "PATH=$PATH:/opt/a\n", ". ~/.bashrc\nPATH=$PATH:.\n", "PASS"}, // PATH has /opt/a before the . too
		{"", "PATH=$PATH:/opt/a:.\n", ". ~/.bashrc\n", "PASS"},
	} {
		m := hostfs.NewMemFS().AddFile("/etc/profile", tt.profile, 0o644, 0, 0).
			AddFile("/root/.bashrc", tt.bashrc, 0o644, 0, 0).AddFile("/root/.bash_profile", tt.bashProfile, 0o644, 0, 0)
		f, err := collect(t, shellEnvCollector{}, m)
		if err != nil || pathVerdict(f) != tt.want {
			t.Errorf("%+v: %s, %v", tt, pathVerdict(f), err)
		}
	}
	// The bashrc of RHEL reads /etc/profile.d in a shell that is not a login shell.
	m := fixtureFS(t, "rocky-9").AddFile("/etc/profile.d/dot.sh", "PATH=.:$PATH\n", 0o644, 0, 0).
		AddFile("/root/.bashrc", ". /etc/bashrc\n", 0o644, 0, 0).AddFile("/root/.bash_profile", ". ~/.bashrc\n", 0o644, 0, 0).
		AddFile("/etc/profile.d/zz.sh", "shopt -q login_shell && PATH=/usr/bin:/bin\n", 0o644, 0, 0)
	if env := shellEnv(t, m); len(env.PathCurrentDir) != 1 || env.PathCurrentDir[0].Last || env.PathCurrentDir[0].Source != "/etc/profile.d/dot.sh:1" {
		t.Errorf("RHEL: %+v", env.PathCurrentDir)
	}
}

// The startup files of the distributions have nothing to report, and nothing that is not followed.
func TestShellEnvPathStock(t *testing.T) {
	for _, distro := range []string{"debian-12", "debian-13", "rocky-8", "rocky-9", "centos-7", "ubuntu-26.04", "alpine-3.22"} {
		f, err := collect(t, shellEnvCollector{}, fixtureFS(t, distro))
		if err != nil || pathVerdict(f) != "PASS" {
			t.Errorf("%s: %s, %v, %v", distro, pathVerdict(f), err, f.Skipped)
		}
	}
}

// Values of variables, and commands, may hold secrets: the facts have neither.
func TestShellEnvPathHoldsNoValues(t *testing.T) {
	f, env := profileFacts(t, "TOKEN=hunter2\nPATH=$TOKEN:$(curl -H hunter2 x):$PATH\nPATH=${NONE:-$TOKEN}:$PATH\nf() { PATH=$1:$PATH; }\nf hunter2\nPATH=`echo hunter2`:$PATH\nPATH=${X:-$(curl -u hunter2 x)}:.:$PATH\nPATH=${X:-`curl hunter2`}:.:$PATH\nV=PATH\nexport $V=$(curl -u hunter2 x):.:/x\n")
	if len(env.PathCurrentDir) != 6 || len(f.Skipped) == 0 {
		t.Fatalf("%+v %v", env.PathCurrentDir, f.Skipped)
	}
	for _, e := range env.PathCurrentDir {
		if e.Entry != "relative" && e.Entry != "." || strings.Contains(e.Value, "hunter2") {
			t.Errorf("%+v", e)
		}
	}
	for _, e := range env.Path {
		if strings.Contains(e.Value, "hunter2") {
			t.Errorf("%+v", e)
		}
	}
	if notes := strings.Join(f.Skipped, " "); strings.Contains(notes, "hunter2") {
		t.Error(notes)
	}
}

// A file made to take long is not followed to its end.
func TestShellEnvPathIsBounded(t *testing.T) {
	const n = 16_000
	for name, profile := range map[string]string{
		"defaults in defaults": "PATH=" + strings.Repeat("${a:-", n) + strings.Repeat("}", n) + ":$PATH\n",
		"negations":            "[ " + strings.Repeat("! ", 5*n) + "-n $x ] && PATH=$x:$PATH; PATH=$(x)\n",
		"parentheses":          "[[ " + strings.Repeat("( ", 3*n) + "-n $x" + strings.Repeat(" )", 3*n) + " ]] || PATH=$(x)\n",
	} {
		start := time.Now()
		f, _ := profileFacts(t, profile)
		if pathVerdict(f) == "PASS" || time.Since(start) > 30*time.Second { // under a second, but not with the race detector
			t.Errorf("%s: %s after %v", name, pathVerdict(f), time.Since(start))
		}
	}
}
