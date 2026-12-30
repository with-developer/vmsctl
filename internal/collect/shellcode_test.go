package collect

import (
	"slices"
	"strings"
	"testing"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

// profileFacts collects a host whose /etc/profile sources the given files of /etc/profile.d.
func profileFacts(t *testing.T, files ...string) (engine.Facts, *ShellEnv) {
	t.Helper()
	m := hostfs.NewMemFS().AddFile("/etc/profile", profileLoop, 0o644, 0, 0)
	for k, content := range files {
		m.AddFile("/etc/profile.d/"+string(rune('a'+k))+".sh", content, 0o644, 0, 0)
	}
	f, err := collect(t, shellEnvCollector{}, m)
	if err != nil {
		t.Fatal(err)
	}
	env := f.Value.(*ShellEnv)
	if writtenFirst(env) && pathVerdict(f) == "PASS" {
		t.Errorf("PATH has the current directory as it is written, and passes: %q", files)
	}
	return f, env
}

// systemTMOUT is what a check reads: the value, "" when there is none, "unknown" when it cannot be told.
func systemTMOUT(f engine.Facts, env *ShellEnv) string {
	if !f.Complete || slices.Contains(f.Unknown, "system_effective") {
		return "unknown"
	}
	return env.SystemEffective["TMOUT"].Value
}

// A file can end before it sets TMOUT. Every case was run in login shells of root and of a user, on Rocky Linux 9 and Debian 12.
func TestShellEnvEarlyEnd(t *testing.T) {
	t.Parallel()
	const set = "\nTMOUT=600\n"
	for _, tt := range []struct{ name, file, want string }{
		// Conditions that hold, or fail, in any interactive bash login shell.
		{"no prompt", `[ -z "$PS1" ] && return` + set, "600"},
		{"no prompt, unset allowed", `[ -z "${PS1-}" ] && return` + set, "600"},
		{"a prompt", `[ -n "$PS1" ] || return 0` + set, "600"},
		{"a prompt, short", `[ "$PS1" ] || return` + set, "600"},
		{"compared with nothing", `[ "$PS1" = "" ] && return` + set, "600"},
		{"the flags", `[[ $- == *i* ]] || return` + set, "600"},
		{"the flags, not", `[[ $- != *i* ]] && return` + set, "600"},
		{"the flags, regex", `[[ $- =~ i ]] || return` + set, "600"},
		{"the flags with i cut out", `[ "${-#*i}" = "$-" ] && return` + set, "600"},
		{"a case over the flags", "case $- in\n    *i*) ;;\n      *) return;;\nesac" + set, "600"},
		{"a case on one line", `case "$-" in *i*) ;; *) return ;; esac` + set, "600"},
		{"a terminal", `[ ! -t 0 ] && return` + set, "600"},
		{"tty", `tty -s || return` + set, "600"},
		{"bash", `[ -n "$BASH_VERSION" ] || return` + set, "600"},
		{"bash or another shell", `[ -n "$BASH_VERSION" -o -n "$KSH_VERSION" -o -n "$ZSH_VERSION" ] || return 0` + set, "600"},
		{"zsh", `if [ -n "$ZSH_VERSION" ]; then return; fi` + set, "600"},
		{"two conditions", `[[ -z $PS1 || $- != *i* ]] && return` + set, "600"},
		{"the else branch of a prompt", "if [ \"$PS1\" ]; then\n  :\nelse\n  return\nfi" + set, "600"},
		{"negated", `! [ -t 0 ] && return` + set, "600"},
		// A return that ends something else, or a session that ends.
		{"in a function", "f() {\n  [ \"$1\" ] || return 1\n}\nfunction g { return; }\nh()\n{\n  return 1\n}\nf" + set, "600"},
		{"in a subshell", "(return 0)\nx=$(\n  [ -r /x ] || exit\n)\necho x | return" + set, "600"},
		{"in a loop that reads a pipe", "cat /etc/x | while read l; do [ $l ] && return; done" + set, "600"},
		{"in a group that reads a pipe", "cat /etc/x | { read l; return; }" + set, "600"},
		{"no prompt, unquoted", `[ -z $PS1 ] && return` + set, "600"},
		{"a pattern with a quoted letter", `case $- in *"i"*) ;; *) return;; esac` + set, "600"},
		{"in text", "MSG='\nreturn\n'\ncat <<END\nreturn\nEND\necho return; true \"return\"" + set, "600"},
		{"exit ends the session", `[ "$USER" = backup ] && exit` + set, "600"},
		{"exec with redirections only", `exec 5>/dev/null 2>&1` + set, "600"},
		{"redirections in a function", "log() { exec 3>&1; }\nlog" + set, "600"},
		{"continue inside a loop", "for i in 1 2; do [ $i = 1 ] && continue; done" + set, "600"},
		{"a return after it", "TMOUT=600\n[ -r /x ] || return\nPATH=/x\n", "600"},
		// Conditions that some sessions fail.
		{"root only", `[ "$(id -u)" -eq 0 ] || return 0` + set, "unknown"},
		{"a block for users", "if [ $UID -ge 1000 ]; then return; fi" + set, "unknown"},
		{"a block over lines", "if [ $UID -ge 1000 ]\nthen\n  echo user\n  return\nfi" + set, "unknown"},
		{"a group", "[ -r /x ] || { echo no; return; }" + set, "unknown"},
		{"a list over lines", "[ -r /x ] ||\n  return" + set, "unknown"},
		{"a program", "/usr/libexec/grepconf.sh -c || return" + set, "unknown"},
		{"a case over the user", "case $USER in\n  root) ;;\n  *) return ;;\nesac" + set, "unknown"},
		{"the interactive branch", "case $- in\n  *i*)\n    return ;;\nesac" + set, "unknown"},
		{"a prompt ends it", `[ "$PS1" ] && return` + set, "unknown"},
		{"an unquoted variable that is empty", `[ -n $ZSH_VERSION ] && return` + set, "unknown"},
		{"an unquoted variable compared", `[ $ZSH_VERSION = "" ] || return` + set, "unknown"},
		{"an unquoted prompt is several words", `[ -n $PS1 ] || return` + set, "unknown"},
		{"a quoted pattern", `[[ $- == "*i*" ]] || return` + set, "unknown"},
		{"a quoted pattern of a case", `case $- in "*i*") ;; *) return;; esac` + set, "unknown"},
		{"a negated group", `! { [ -t 0 ]; } || return` + set, "unknown"},
		{"a negated subshell", `! ( [ -t 0 ] ) || return` + set, "unknown"},
		{"no condition", "return" + set, "unknown"},
		{"a loop body", "while read -r x; do return; done" + set, "unknown"},
		{"continue of the profile.d loop", `[ $UID = 0 ] || continue` + set, "unknown"},
		{"an exec of another shell", `[ "$TMUX" ] || exec tmux` + set, "unknown"},
		{"an exec in a function that is called", "f() {\n  exec tmux\n}\nTMOUT=600\nf\n", "unknown"},
		{"an exec in a function that is not", "f() { exec tmux; }\nTMOUT=600\n", "600"},
		{"an exec after it", "readonly TMOUT=600\n[ $UID = 0 ] || exec zsh\n", "unknown"},
		{"a list that goes on after &&", "[ -n \"$SSH_TTY\" ] &&\n  TMOUT=600\n", ""},
		{"a word of a string does not close a block", "if [ $UID = 0 ]; then\n  true \"all done\" done\n  TMOUT=600\nfi\n", ""},
		{"a zero before it does not matter", "TMOUT=0\n[ $UID = 0 ] || return\nTMOUT=0\n", "0"},
		{"the same value before it", "TMOUT=600\n[ $UID = 0 ] || return\nTMOUT=300\n", "600"},
		{"read-only after it", "TMOUT=600\n[ $UID = 0 ] || return\nTMOUT=0\nreadonly TMOUT\n", "unknown"},
		{"a longer one after it", "TMOUT=600\n[ $UID = 0 ] || return\nTMOUT=900\n", "unknown"},
		{"an unset after it", "TMOUT=600\n[ $UID = 0 ] || return\nunset TMOUT\n", "unknown"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f, env := profileFacts(t, tt.file)
			if got := systemTMOUT(f, env); got != tt.want {
				t.Errorf("TMOUT %q, want %q; %v", got, tt.want, f.Skipped)
			}
			if tt.want == "unknown" && (len(f.Skipped) == 0 || !strings.HasPrefix(f.Skipped[0], "/etc/profile.d/a.sh:")) {
				t.Errorf("the notes do not name the line: %v", f.Skipped)
			}
		})
	}
}

// A return ends its own file, and a break the loop over the files; a later file still decides.
func TestShellEnvEarlyEndOfOneFile(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name  string
		files []string
		want  string
	}{
		{"a return of another file", []string{"[ $UID = 0 ] || return\nX=1\n", "TMOUT=600\n"}, "600"},
		{"a break of the loop", []string{"[ $UID = 0 ] || break\n", "TMOUT=600\n"}, "unknown"},
		{"a later file sets it for all", []string{"[ $UID = 0 ] || return\nTMOUT=600\n", "TMOUT=300\n"}, "300"},
		{"a later file makes what is left read-only", []string{"TMOUT=600\n", "[ $UID = 0 ] || return\nTMOUT=0\n", "readonly TMOUT\n"}, "unknown"},
		{"a later file makes it read-only, if it is there", []string{"[ $UID = 0 ] || return\nTMOUT=600\n", "readonly TMOUT\n"}, "unknown"},
		{"a file with a syntax error before", []string{"fi\nreadonly TMOUT=600\n"}, "unknown"},
		{"a quote that does not close before", []string{"X='\nreadonly TMOUT=600\n"}, "unknown"},
		{"a syntax error after a read-only one", []string{"readonly TMOUT=600\n", "fi\nTMOUT=0\n"}, "600"},
		{"a syntax error of another file", []string{"fi\n", "TMOUT=600\n"}, "600"},
		{"a later file cannot change a read-only one", []string{"[ $UID = 0 ] || return\nreadonly TMOUT=600\n", "TMOUT=300\n"}, "unknown"},
	} {
		if f, env := profileFacts(t, tt.files...); systemTMOUT(f, env) != tt.want {
			t.Errorf("%s: TMOUT %q, want %q; %v", tt.name, systemTMOUT(f, env), tt.want, f.Skipped)
		}
	}
	// A return of /etc/profile is before all of them, and before what it sources by name.
	m := hostfs.NewMemFS().AddFile("/etc/profile", "[ $UID = 0 ] || return\n. /etc/bashrc\n", 0o644, 0, 0).AddFile("/etc/bashrc", "TMOUT=600\n", 0o644, 0, 0)
	f, err := collect(t, shellEnvCollector{}, m)
	if err != nil || systemTMOUT(f, f.Value.(*ShellEnv)) != "unknown" {
		t.Errorf("a return of /etc/profile: %v, unknown %v, want system_effective", err, f.Unknown)
	}
}

// Commands that set TMOUT or the umask other than by NAME=value and umask 022: read where they are plain, noted where not.
func TestShellEnvOtherWaysToSet(t *testing.T) {
	t.Parallel()
	const unread = "unread"
	for _, tt := range []struct{ file, tmout, umask string }{
		// Read as what they do.
		{`unset "TMOUT"`, "", ""},
		{`unset -v A 'TMOUT'`, "", ""},
		{`export "TMOUT=0"`, "0", ""},
		{`A=1 TMOUT=0`, "0", ""},
		{`declare -r -x TMOUT=300; TMOUT=0`, "300", ""},
		{`\umask 000`, "600", "000"},
		{`command umask 000`, "600", "000"},
		{`builtin umask -- 0`, "600", "0"},
		{`umask 2>/dev/null 002`, "600", "002"},
		{`time -p umask 000`, "600", "000"},
		// They set nothing in the shell.
		{"M=\"$(cat <<EOF\nDon't idle\numask 000\nEOF\n)\"", "600", ""},
		{"M=$(cat <<EOF\nDon't idle\nEOF\n)", "600", ""},
		{"x=(\n# don't\na # it's\n)", "600", ""},
		{"x=\"$(\n# don't\necho a)\"", "600", ""},
		{`TMOUT=0 vi`, "600", ""},
		{"x=$(umask 000; TMOUT=0)", "600", ""},
		{"x=$(\n  umask 000\n  TMOUT=0\n)", "600", ""},
		{"umask 2>/dev/null; command -v umask", "600", ""},
		{`grep -q TMOUT= /etc/profile; sh -c 'umask 000'`, "600", ""},
		{`[ "${TMOUT:-0}" -gt 0 ] && echo "TMOUT=$TMOUT"; export X="$TMOUT ${TMOUT:+x}"`, "600", ""},
		{"read -r a b <<< word\ntrue \"<<END\"", "600", ""},
		{"x=${y%%[<{(]*}\ncase $x in a) x=b ;;& *) x=c ;; esac", "600", ""},
		{"x=1;# don't\ncat <<EOF\nEOF \n  EOF\nTMOUT=0; umask 000\nEOF", "600", ""},
		{"cat <<-EOF\n\tTMOUT=0\n\tEOF\nbash <<EOF\nTMOUT=0\numask 000\nEOF", "600", ""},
		{"x=1;# don't\ncat <<-EOF\n\tEOF\nTMOUT=0; umask 000", "0", "000"},
		{"[[ ($x == 1 || $x == 2) && -n $x ]]\nTMOUT=0", "0", ""},
		{`old=$(umask); MSG="TMOUT and umask are set"; printf '%s' TMOUT; printf -v x TMOUT`, "600", ""},
		{"alias ll='ls -l'; trap 'echo bye' EXIT; eval \"$(dircolors -b)\"", "600", ""},
		{"awk '\n  TMOUT == 1 { return }\n  umask { }\n' /etc/x", "600", ""},
		// Not read.
		{`printf -v TMOUT 0`, unread, ""},
		{`TMOUT+=000`, unread, ""},
		{`TMOUT[0]=0`, unread, ""},
		{`for TMOUT in 0; do :; done`, unread, ""},
		{`for v in TMOUT; do unset $v; done`, unread, ""},
		{`read TMOUT < /etc/x`, unread, ""},
		{`read -r A TMOUT <<< "1 0"`, unread, ""},
		{`((TMOUT = 0))`, unread, ""},
		{`((TMOUT--))`, unread, ""},
		{`for ((TMOUT=0;0;)); do :; done`, unread, ""},
		{`let TMOUT=0`, unread, ""},
		{`: ${TMOUT:=900}`, unread, ""},
		{`X=TMOUT; unset $X`, unread, ""},
		{`eval "TMOUT=0"`, unread, ""},
		{`eval "unset TMOUT"`, unread, ""},
		{`PROMPT_COMMAND='TMOUT=0'`, unread, ""},
		{`. /dev/stdin <<< "TMOUT=0"`, unread, ""},
		{`declare -n r=TMOUT; r=0`, unread, ""},
		{`TMOUT=0 export TMOUT`, unread, ""},
		{`eval "umask 000"`, "600", unread},
		{`eval "$(echo umask 000)"`, "600", unread},
		{`source <(echo umask 000)`, "600", unread},
		{`trap 'umask 0' DEBUG`, "600", unread},
		{`alias umask='umask 000'`, "600", unread},
		{"run() { \"$@\"; }\nrun umask 000", "600", unread},
		{`C=umask; $C 000`, "600", unread},
		{"umask() { command umask 000; }", "600", "000 " + unread},
		// A quote or a block that does not close.
		{"X='\numask 022\n", unread, "022 " + unread},
		{"if true; then\numask 022\n", unread, "022 " + unread},
	} {
		t.Run(tt.file, func(t *testing.T) {
			f, env := profileFacts(t, "TMOUT=600\n"+tt.file+"\n")
			if !f.Complete {
				t.Fatalf("incomplete: %v", f.Skipped)
			}
			got := systemTMOUT(f, env)
			if slices.Contains(f.Partial, "tmout") != (got == "unknown") {
				t.Errorf("partial %v, unknown %v: the list and the value must agree", f.Partial, f.Unknown)
			}
			if got == "unknown" {
				got = unread
			}
			if got != tt.tmout {
				t.Errorf("TMOUT %q, want %q; %v", got, tt.tmout, f.Skipped)
			}
			var masks []string
			for _, u := range env.Umask {
				masks = append(masks, u.Value)
			}
			if slices.Contains(f.Partial, "umask") {
				masks = append(masks, unread)
			}
			if got := strings.Join(masks, " "); got != tt.umask {
				t.Errorf("umask %q, want %q; %v", got, tt.umask, f.Skipped)
			}
		})
	}
}

// The notes name the file and line, never the text, which may hold a secret.
func TestShellEnvUnreadNotesHoldNoSourceText(t *testing.T) {
	t.Parallel()
	f, _ := profileFacts(t, "eval \"TOKEN=hunter2 TMOUT=0; umask 000\"\nTOKEN=hunter2 read TMOUT\n[ \"$X\" = hunter2 ] && return\nTMOUT=1\n")
	if len(f.Skipped) == 0 {
		t.Fatal("no notes")
	}
	for _, note := range f.Skipped {
		if strings.Contains(note, "hunter2") {
			t.Errorf("a note holds source text: %q", note)
		}
	}
}

// Files of the supported distributions with returns of their own: a TMOUT set after them, or in the next file, is still read.
func TestShellEnvStockReturns(t *testing.T) {
	t.Parallel()
	bashrc := "[ -z \"${PS1-}\" ] && return\nif [ -x /usr/lib/command-not-found ]; then\n\tfunction command_not_found_handle {\n\t\tif [ -x /usr/lib/x ]; then\n\t\t   return $?\n\t\telse\n\t\t   return 127\n\t\tfi\n\t}\nfi\nTMOUT=600\n"
	m := hostfs.NewMemFS().AddFile("/etc/profile", "if [ \"${PS1-}\" ]; then\n  if [ -f /etc/bash.bashrc ]; then\n    . /etc/bash.bashrc\n  fi\nfi\n", 0o644, 0, 0).
		AddFile("/etc/bash.bashrc", bashrc, 0o644, 0, 0)
	if env := shellEnv(t, m); env.SystemEffective["TMOUT"].Value != "600" {
		t.Errorf("Debian's bash.bashrc: %+v", env.SystemEffective)
	}
	colorls := "[ ! -t 0 ] && return\nfor colors in \"$HOME/.dir_colors.$TERM\" \"$HOME/.dir_colors\"; do\n  [ -e \"$colors\" ] && COLORS=\"$colors\" && \\\n  INCLUDE=\"`/usr/bin/cat \"$COLORS\" | /usr/bin/grep '^INCLUDE'`\" && \\\n  break\ndone\n[ -z \"$COLORS\" ] || return\n"
	if f, env := profileFacts(t, colorls, "/usr/libexec/grepconf.sh -c || return\nalias grep='grep --color=auto' 2>/dev/null\n", "TMOUT=600\n"); systemTMOUT(f, env) != "600" {
		t.Errorf("RHEL's profile.d: %+v, %v", env.SystemEffective, f.Skipped)
	}
}
